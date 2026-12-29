//! Hand-written argument parsing (std only).
//!
//! File names are kept exactly as the system gives them, because they need not be valid Unicode.
//! Everything else must be, or it is a usage error (issue #70).

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use afterq::{KemId, MAX_CONTEXT_LEN, Suite};

/// A usage error, with its message.
#[derive(Debug, PartialEq, Eq)]
pub struct Usage(pub String);

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Keygen(Keygen),
    Seal(Seal),
    Open(Open),
    Inspect(Option<PathBuf>),
    Leftovers(Leftovers),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Keygen {
    pub kem: Option<KemId>,
    pub suite: Option<Suite>,
    pub output: PathBuf,
    pub force: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Seal {
    pub recipients: Vec<PathBuf>,
    pub suite: Suite,
    pub context: Vec<u8>,
    pub allow_experimental: bool,
    pub armor: bool,
    pub output: Option<PathBuf>,
    pub force: bool,
    pub input: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Open {
    pub keys: Vec<PathBuf>,
    pub context: Vec<u8>,
    pub require_suite: Option<Suite>,
    pub provisional: bool,
    pub output: Option<PathBuf>,
    pub force: bool,
    pub input: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Leftovers {
    pub file: PathBuf,
    pub delete: bool,
}

fn usage<T>(message: impl Into<String>) -> Result<T, Usage> {
    Err(Usage(message.into()))
}

pub fn parse_suite(name: &str) -> Result<Suite, Usage> {
    Suite::ALL
        .iter()
        .copied()
        .find(|s| s.cli_name() == name)
        .map_or_else(
            || {
                usage(format!(
                    "unknown suite {name:?} (default, default-xchacha, cnsa2, embedded)"
                ))
            },
            Ok,
        )
}

fn parse_kem(name: &str) -> Result<KemId, Usage> {
    match name {
        "x-wing" => Ok(KemId::X_WING),
        "ml-kem-768" => Ok(KemId::ML_KEM_768),
        "ml-kem-1024" => Ok(KemId::ML_KEM_1024),
        _ => usage(format!(
            "unknown KEM {name:?} (x-wing, ml-kem-768, ml-kem-1024)"
        )),
    }
}

fn parse_hex(text: &str) -> Result<Vec<u8>, Usage> {
    // `from_str_radix` alone would take `+f` as 0f, and so bind a context the user did not mean.
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return usage("--context-hex is not hex");
    }
    if !text.len().is_multiple_of(2) {
        return usage("--context-hex needs an even number of hex digits");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| Usage("--context-hex is not hex".into()))
        })
        .collect()
}

/// The options shared by the subcommands, collected before each is checked.
#[derive(Default)]
struct Raw {
    suite: Option<Suite>,
    kem: Option<KemId>,
    recipients: Vec<PathBuf>,
    keys: Vec<PathBuf>,
    context: Option<Vec<u8>>,
    allow_experimental: bool,
    require_suite: Option<Suite>,
    armor: bool,
    output: Option<PathBuf>,
    force: bool,
    provisional: bool,
    delete: bool,
    positional: Vec<PathBuf>,
}

/// Splits `--name=value`, which is the same as `--name value`, at the first `=`. Any other option
/// is all name.
fn split_option(arg: &OsStr) -> Result<(&str, Option<OsString>), Usage> {
    // In this encoding ASCII is itself, and part of nothing else.
    let bytes = arg.as_encoded_bytes();
    let equals = match bytes.iter().position(|b| *b == b'=') {
        // Not `--=value`: `--` takes none.
        Some(at) if at > 2 && bytes.starts_with(b"--") => Some(at),
        _ => None,
    };
    let name = &bytes[..equals.unwrap_or(bytes.len())];
    let Ok(name) = str::from_utf8(name) else {
        return usage(format!("unknown option \"{}\"", name.escape_ascii()));
    };
    let value = equals.map(|_| value_after(arg, name)).transpose()?;
    Ok((name, value))
}

/// The value in `arg`, which is `name`, `=` and the value, exactly as given.
///
/// `OsStr` cannot be cut without `unsafe` (`slice_encoded_bytes` is unstable, rust-lang/rust
/// issue 118485), so this goes through what a string is made of on each platform: bytes on Unix,
/// 16-bit units on Windows. Elsewhere only a value that is valid Unicode can be taken out.
// Only the last branch can fail.
#[allow(clippy::unnecessary_wraps)]
fn value_after(arg: &OsStr, name: &str) -> Result<OsString, Usage> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(&arg.as_bytes()[name.len() + 1..]).to_owned())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let start = name.encode_utf16().count() + 1;
        let value: Vec<u16> = arg.encode_wide().skip(start).collect();
        Ok(OsString::from_wide(&value))
    }
    #[cfg(not(any(unix, windows)))]
    match arg.to_str() {
        Some(arg) => Ok(arg[name.len() + 1..].into()),
        None => usage(format!("give {name} and its value as two arguments")),
    }
}

/// Parses the arguments after the program name.
pub fn parse(args: &[OsString]) -> Result<Command, Usage> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    let command = match first.to_str() {
        Some("-h" | "--help" | "help") => return Ok(Command::Help),
        Some("-V" | "--version" | "version") => return Ok(Command::Version),
        Some(name @ ("keygen" | "seal" | "open" | "inspect" | "leftovers")) => name,
        _ => return usage(format!("unknown command {first:?}")),
    };
    let mut raw = Raw::default();
    let mut it = rest.iter();
    let mut only_positional = false;
    while let Some(arg) = it.next() {
        if only_positional || arg == "-" || !arg.as_encoded_bytes().starts_with(b"-") {
            raw.positional.push(PathBuf::from(arg));
            continue;
        }
        let (name, mut inline) = split_option(arg)?;
        if inline.is_some()
            && matches!(
                name,
                "--help"
                    | "--allow-experimental"
                    | "--armor"
                    | "--force"
                    | "--provisional"
                    | "--delete"
            )
        {
            return usage(format!("{name} takes no value"));
        }
        let mut value = || -> Result<OsString, Usage> {
            inline
                .take()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| Usage(format!("{name} needs a value")))
        };
        // For every value that is not a file name.
        let mut text = || -> Result<String, Usage> {
            value()?
                .into_string()
                .map_err(|_| Usage(format!("the value of {name} is not valid Unicode")))
        };
        match name {
            "--" => only_positional = true,
            "-h" | "--help" => return Ok(Command::Help),
            "-s" | "--suite" => raw.suite = Some(parse_suite(&text()?)?),
            "--kem" => raw.kem = Some(parse_kem(&text()?)?),
            "-r" | "--recipient" => raw.recipients.push(PathBuf::from(value()?)),
            "-k" | "--key" | "-i" | "--identity" => raw.keys.push(PathBuf::from(value()?)),
            "-c" | "--context" => {
                if raw.context.is_some() {
                    return usage("give the context once");
                }
                let context = value()?.into_string().map_err(|_| {
                    Usage(format!(
                        "the value of {name} is not valid Unicode; --context-hex takes any bytes"
                    ))
                })?;
                raw.context = Some(context.into_bytes());
            }
            "--context-hex" => {
                if raw.context.is_some() {
                    return usage("give the context once");
                }
                raw.context = Some(parse_hex(&text()?)?);
            }
            "--allow-experimental" => raw.allow_experimental = true,
            "--require-suite" => raw.require_suite = Some(parse_suite(&text()?)?),
            "-a" | "--armor" => raw.armor = true,
            "-o" | "--output" => raw.output = Some(PathBuf::from(value()?)),
            "--force" => raw.force = true,
            "--provisional" => raw.provisional = true,
            "--delete" => raw.delete = true,
            other => return usage(format!("unknown option {other:?} for {command}")),
        }
    }
    if raw.positional.len() > 1 {
        return usage(format!("{command} takes at most one input file"));
    }
    if raw
        .context
        .as_ref()
        .is_some_and(|c| c.len() > MAX_CONTEXT_LEN)
    {
        return usage(format!(
            "the context is longer than {MAX_CONTEXT_LEN} bytes"
        ));
    }
    let input = raw.positional.pop();
    let allowed: &[&str] = match command {
        "keygen" => &["suite", "kem", "output", "force"],
        "seal" => &[
            "suite",
            "recipients",
            "context",
            "allow_experimental",
            "armor",
            "output",
            "force",
            "input",
        ],
        "open" => &[
            "keys",
            "context",
            "require_suite",
            "provisional",
            "output",
            "force",
            "input",
        ],
        "leftovers" => &["delete", "input"],
        _ => &["input"],
    };
    let given = [
        ("suite", raw.suite.is_some()),
        ("kem", raw.kem.is_some()),
        ("recipients", !raw.recipients.is_empty()),
        ("keys", !raw.keys.is_empty()),
        ("context", raw.context.is_some()),
        ("allow_experimental", raw.allow_experimental),
        ("require_suite", raw.require_suite.is_some()),
        ("armor", raw.armor),
        ("output", raw.output.is_some()),
        ("force", raw.force),
        ("provisional", raw.provisional),
        ("delete", raw.delete),
        ("input", input.is_some()),
    ];
    if let Some((name, _)) = given.iter().find(|(n, g)| *g && !allowed.contains(n)) {
        return usage(format!(
            "{command} does not take {}",
            name.replace('_', "-")
        ));
    }
    Ok(match command {
        "keygen" => {
            if raw.kem.is_some() && raw.suite.is_some() {
                return usage("give --kem or --suite, not both");
            }
            Command::Keygen(Keygen {
                kem: raw.kem,
                suite: raw.suite,
                output: raw
                    .output
                    .ok_or_else(|| Usage("keygen needs -o FILE".into()))?,
                force: raw.force,
            })
        }
        "seal" => {
            if raw.recipients.is_empty() {
                return usage("seal needs at least one -r PUBKEY");
            }
            Command::Seal(Seal {
                recipients: raw.recipients,
                suite: raw.suite.unwrap_or(Suite::Default),
                context: raw.context.unwrap_or_default(),
                allow_experimental: raw.allow_experimental,
                armor: raw.armor,
                output: raw.output,
                force: raw.force,
                input,
            })
        }
        "open" => {
            if raw.keys.is_empty() {
                return usage("open needs at least one -k KEY");
            }
            if raw.provisional && raw.output.is_some() {
                return usage("--provisional is for standard output; -o is always verified");
            }
            Command::Open(Open {
                keys: raw.keys,
                context: raw.context.unwrap_or_default(),
                require_suite: raw.require_suite,
                provisional: raw.provisional,
                output: raw.output,
                force: raw.force,
                input,
            })
        }
        "leftovers" => match input {
            Some(file) if file.as_os_str() != "-" => Command::Leftovers(Leftovers {
                file,
                delete: raw.delete,
            }),
            _ => return usage("leftovers needs a FILE"),
        },
        _ => Command::Inspect(input),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &str) -> Result<Command, Usage> {
        let v: Vec<OsString> = args.split_whitespace().map(OsString::from).collect();
        parse(&v)
    }

    /// `before` and `after` around something that is not valid Unicode, as a file name can have.
    #[cfg(any(unix, windows))]
    fn odd(before: &str, after: &str) -> OsString {
        #[cfg(unix)]
        let middle = <OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]);
        // A surrogate without its other half.
        #[cfg(windows)]
        let middle = <OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[0xd800]);
        let mut s = OsString::from(before);
        s.push(middle);
        s.push(after);
        assert!(s.to_str().is_none());
        s
    }

    /// Issue #70: a file name reaches the command exactly as given, wherever it stands.
    #[cfg(any(unix, windows))]
    #[test]
    fn file_names_need_not_be_unicode() {
        let command = |args: &[&OsStr]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            parse(&args).unwrap()
        };
        let s = OsStr::new;
        // The last has an `=` and a character of several bytes, or two units, of its own.
        for name in [
            odd("k", ".key"),
            odd("", ""),
            odd("-", ""),
            odd("--output=", ""),
            odd("a=\u{1f511}", "=é"),
        ] {
            let path = PathBuf::from(&name);
            let inline = |option: &str| {
                let mut arg = OsString::from(option);
                arg.push("=");
                arg.push(&name);
                arg
            };
            let keygen = Command::Keygen(Keygen {
                kem: None,
                suite: None,
                output: path.clone(),
                force: false,
            });
            assert_eq!(command(&[s("keygen"), s("-o"), &name]), keygen);
            assert_eq!(command(&[s("keygen"), s("--output"), &name]), keygen);
            assert_eq!(command(&[s("keygen"), &inline("--output")]), keygen);

            let seal = [
                s("seal"),
                s("-r"),
                &name,
                &inline("--recipient"),
                s("--"),
                &name,
            ];
            let Command::Seal(seal) = command(&seal) else {
                panic!("not seal")
            };
            assert_eq!(seal.recipients, [path.clone(), path.clone()]);
            assert_eq!(seal.input, Some(path.clone()));

            let open = [
                s("open"),
                s("-k"),
                &name,
                &inline("--key"),
                &inline("--identity"),
            ];
            let Command::Open(open) = command(&open) else {
                panic!("not open")
            };
            assert_eq!(open.keys, [path.clone(), path.clone(), path.clone()]);

            let inspect = Command::Inspect(Some(path.clone()));
            assert_eq!(command(&[s("inspect"), s("--"), &name]), inspect);
            if !name.as_encoded_bytes().starts_with(b"-") {
                assert_eq!(command(&[s("inspect"), &name]), inspect);
            }
            assert_eq!(
                command(&[s("leftovers"), s("--delete"), s("--"), &name]),
                Command::Leftovers(Leftovers {
                    file: path,
                    delete: true,
                })
            );
        }
    }

    /// Issue #70: what is not a file name must be valid Unicode.
    #[cfg(any(unix, windows))]
    #[test]
    fn text_that_is_not_unicode_is_a_usage_error() {
        let refused = |args: &[&OsStr]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            let Err(Usage(message)) = parse(&args) else {
                panic!("accepted {args:?}")
            };
            message
        };
        let s = OsStr::new;
        let value = odd("x-wing", "");
        assert!(refused(&[&value]).starts_with("unknown command \"x-wing"));
        for (command, options) in [
            ("keygen", &["-s", "--suite", "--kem"][..]),
            ("seal", &["-c", "--context", "--context-hex"]),
            ("open", &["--require-suite"]),
        ] {
            for option in options {
                let message = refused(&[s(command), s(option), &value]);
                let want = format!("the value of {option} is not valid Unicode");
                assert!(message.starts_with(&want), "{message}");
                let is_context = matches!(*option, "-c" | "--context");
                assert_eq!(
                    message.ends_with("--context-hex takes any bytes"),
                    is_context
                );
                if option.starts_with("--") {
                    let inline = odd(&format!("{option}=x-wing"), "");
                    assert_eq!(refused(&[s(command), &inline]), message);
                }
            }
        }
        for option in [
            odd("-", ""),
            odd("--", ""),
            odd("--output", "=f"),
            odd("-o=", ""),
            odd("--=", ""),
        ] {
            let message = refused(&[s("keygen"), &option]);
            assert!(message.starts_with("unknown option \"-"), "{message}");
        }
        for option in ["--force", "--help"] {
            let message = refused(&[s("keygen"), &odd(&format!("{option}="), "")]);
            assert_eq!(message, format!("{option} takes no value"));
        }
        let message = refused(&[s("keygen"), &odd("--forced=", "")]);
        assert_eq!(message, "unknown option \"--forced\" for keygen");
    }

    #[test]
    fn a_missing_value_is_named() {
        for option in ["-c", "--context", "--context-hex", "--kem", "-o"] {
            let Err(Usage(message)) = p(&format!("keygen {option}")) else {
                panic!("accepted {option}")
            };
            assert_eq!(message, format!("{option} needs a value"));
        }
    }

    #[test]
    fn a_value_after_an_equals_sign() {
        for (args, output) in [
            ("keygen --output=a=b", "a=b"),
            ("keygen --output=é=🔑", "é=🔑"),
            ("keygen --output==", "="),
            ("keygen --output=--force", "--force"),
            ("keygen --output=", ""),
        ] {
            let Command::Keygen(k) = p(args).unwrap() else {
                panic!("{args}")
            };
            assert_eq!(k.output, PathBuf::from(output), "{args}");
        }
    }

    #[test]
    fn parses_each_command() {
        assert_eq!(p("").unwrap(), Command::Help);
        assert_eq!(p("--version").unwrap(), Command::Version);
        assert_eq!(
            p("keygen --kem ml-kem-1024 -o k --force").unwrap(),
            Command::Keygen(Keygen {
                kem: Some(KemId::ML_KEM_1024),
                suite: None,
                output: "k".into(),
                force: true,
            })
        );
        assert_eq!(
            p("seal -r a.pub --recipient=b.pub -s cnsa2 -c ctx --allow-experimental -a in")
                .unwrap(),
            Command::Seal(Seal {
                recipients: vec!["a.pub".into(), "b.pub".into()],
                suite: Suite::Cnsa2,
                context: b"ctx".to_vec(),
                allow_experimental: true,
                armor: true,
                output: None,
                force: false,
                input: Some("in".into()),
            })
        );
        assert_eq!(
            p("open -k a.key -k b.key --context-hex 0aff --require-suite default -o out -")
                .unwrap(),
            Command::Open(Open {
                keys: vec!["a.key".into(), "b.key".into()],
                context: vec![0x0a, 0xff],
                require_suite: Some(Suite::Default),
                provisional: false,
                output: Some("out".into()),
                force: false,
                input: Some("-".into()),
            })
        );
        assert_eq!(p("inspect f").unwrap(), Command::Inspect(Some("f".into())));
        for (args, delete) in [("leftovers f", false), ("leftovers --delete f", true)] {
            assert_eq!(
                p(args).unwrap(),
                Command::Leftovers(Leftovers {
                    file: "f".into(),
                    delete,
                })
            );
        }
    }

    /// Issue #79: `+f` was read as the byte 0f.
    #[test]
    fn context_hex_takes_only_hex_digits() {
        assert_eq!(parse_hex("").unwrap(), b"");
        assert_eq!(parse_hex("0aFf09").unwrap(), [0x0a, 0xff, 0x09]);
        for bad in ["+f", "0a+f", "+0a", "-f", " f", "0x0a", "0g", "é", "0é0"] {
            assert_eq!(
                parse_hex(bad).unwrap_err().0,
                "--context-hex is not hex",
                "{bad}"
            );
        }
        for args in ["seal -r a --context-hex +f", "open -k a --context-hex=0a+f"] {
            assert_eq!(p(args).unwrap_err().0, "--context-hex is not hex", "{args}");
        }
    }

    #[test]
    fn usage_errors() {
        for bad in [
            "frobnicate",
            "keygen",
            "keygen -o k --kem rsa",
            "keygen -o k --kem x-wing -s default",
            "seal",
            "seal -r a -s nope",
            "seal -r a in1 in2",
            "seal -r a -k b",
            "seal -r a --provisional",
            "seal -r a --force=yes",
            "open",
            "open -k a --provisional -o out",
            "open -k a --context-hex abc",
            "open -k a -c x -c y",
            "inspect -o x",
            "leftovers",
            "leftovers -",
            "leftovers a b",
            "leftovers a --force",
            "leftovers --delete",
            "leftovers --delete=yes a",
            "open -k a --delete",
            "inspect --delete a",
            "inspect --=a",
            "inspect --help=a",
            "inspect --help=",
            "inspect --é=a",
            "keygen -o=a",
            "seal -r",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
