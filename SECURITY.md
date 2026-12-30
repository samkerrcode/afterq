# Security policy

> **AfterQ is experimental and unaudited.** It is an R&D project and has had no external
> security review. Don't use it to protect real data. Releases stay `0.x` until an external
> audit, if one is funded.

## Reporting a vulnerability

Please report vulnerabilities **privately**, through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability):
on the repository page, open **Security → Report a vulnerability**. Don't open a public
issue, pull request or discussion for a suspected vulnerability.

Useful to include: the affected version or commit, the backend feature (`rustcrypto`, …),
the target platform, and a proof of concept or test vector if you have one.

What to expect, on a best-effort basis since this is a volunteer R&D project: an
acknowledgement within 7 days, an assessment within 30 days, and coordinated disclosure
through a GitHub security advisory once a fix or mitigation exists. Reporters are credited
unless they ask not to be.

## Scope

In scope: this repository's code, its wire formats as specified in `docs/SPEC.md`, its
documentation where it could lead users to an unsafe configuration, and how AfterQ uses its
cryptography libraries (for example a missing key validation or a misused API).

Out of scope, but please report them upstream: vulnerabilities inside a dependency such as
`ml-kem`, `x-wing` or `aes-gcm`. RustSec advisories for dependencies fail AfterQ's CI
(`cargo deny check`), so tell us as well if an upstream fix needs a version bump here.

## Supported versions

| Version | Supported |
|---|---|
| [Latest release on crates.io](https://crates.io/crates/afterq) | Yes |
| `main` | Yes: security fixes land here first |
| Latest release of the Python package [on PyPI](https://pypi.org/project/afterq/) | Yes: a fix in the Rust code it contains needs a release of its own |
| Older releases | No: upgrade to the latest release |

Security fixes are made on `main` and ship in the next release. If a fix is urgent and `main`
has changes that can't go out yet, we branch from the affected release's tag (for example
`v0.1.0`), apply the fix there, and tag a patch release (`v0.1.1`); the fix is also made on
`main`. While AfterQ is `0.x`, only the latest minor series gets patch releases. If a fix needs a
breaking change, it comes in a new minor release, and the advisory says how to upgrade.
