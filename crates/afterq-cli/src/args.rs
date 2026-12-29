//! Hand-written argument parsing (std only).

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

/// Parses the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Command, Usage> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    let command = first.as_str();
    match command {
        "-h" | "--help" | "help" => return Ok(Command::Help),
        "-V" | "--version" | "version" => return Ok(Command::Version),
        "keygen" | "seal" | "open" | "inspect" | "leftovers" => {}
        other => return usage(format!("unknown command {other:?}")),
    }
    let mut raw = Raw::default();
    let mut it = rest.iter();
    let mut only_positional = false;
    while let Some(arg) = it.next() {
        let arg = arg.as_str();
        if only_positional || arg == "-" || !arg.starts_with('-') {
            raw.positional.push(PathBuf::from(arg));
            continue;
        }
        // `--name=value` is the same as `--name value`.
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
            _ => (arg, None),
        };
        let mut value = || -> Result<String, Usage> {
            match &inline {
                Some(v) => Ok(v.clone()),
                None => it
                    .next()
                    .cloned()
                    .ok_or_else(|| Usage(format!("{name} needs a value"))),
            }
        };
        match name {
            "--" => only_positional = true,
            "-h" | "--help" => return Ok(Command::Help),
            "-s" | "--suite" => raw.suite = Some(parse_suite(&value()?)?),
            "--kem" => raw.kem = Some(parse_kem(&value()?)?),
            "-r" | "--recipient" => raw.recipients.push(PathBuf::from(value()?)),
            "-k" | "--key" | "-i" | "--identity" => raw.keys.push(PathBuf::from(value()?)),
            "-c" | "--context" => {
                if raw.context.is_some() {
                    return usage("give the context once");
                }
                raw.context = Some(value()?.into_bytes());
            }
            "--context-hex" => {
                if raw.context.is_some() {
                    return usage("give the context once");
                }
                raw.context = Some(parse_hex(&value()?)?);
            }
            "--allow-experimental" => raw.allow_experimental = true,
            "--require-suite" => raw.require_suite = Some(parse_suite(&value()?)?),
            "-a" | "--armor" => raw.armor = true,
            "-o" | "--output" => raw.output = Some(PathBuf::from(value()?)),
            "--force" => raw.force = true,
            "--provisional" => raw.provisional = true,
            "--delete" => raw.delete = true,
            other => return usage(format!("unknown option {other:?} for {command}")),
        }
        if inline.is_some()
            && matches!(
                name,
                "--allow-experimental" | "--armor" | "--force" | "--provisional" | "--delete"
            )
        {
            return usage(format!("{name} takes no value"));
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
        let v: Vec<String> = args.split_whitespace().map(String::from).collect();
        parse(&v)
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
            "seal -r",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
