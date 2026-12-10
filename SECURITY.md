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

In scope: this repository's code, its wire format once `docs/SPEC.md` exists, its
documentation where it could lead users to an unsafe configuration, and how AfterQ uses its
cryptography libraries (for example a missing key validation or a misused API).

Out of scope, but please report them upstream: vulnerabilities inside a dependency such as
`ml-kem`, `x-wing` or `aes-gcm`. RustSec advisories for dependencies fail AfterQ's CI
(`cargo deny check`), so tell us as well if an upstream fix needs a version bump here.

## Supported versions

Only the latest commit on `main` is supported until the first release.
