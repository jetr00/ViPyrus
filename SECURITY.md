# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories:

<https://github.com/jetr00/Vipyrus/security/advisories/new>

Do not open a public issue for a suspected vulnerability. Include the ViPyrus
version, Windows version, steps to reproduce, and the expected impact. Do not
attach live malware samples; share a SHA-256 hash or a safe, minimal reproducer
instead.

Never include API keys or `.env` contents in a report, issue, or commit. If you
believe an API key was exposed, revoke and replace it through
<https://auth.abuse.ch/>.

## Scope

In scope:

- Memory-safety, crash, or denial-of-service bugs in the Rust extension, PE
  parser, YARA-X integration, or file handling.
- Vulnerabilities in Python code, including unsafe handling of threat
  intelligence responses or user-supplied YARA rules.
- Dependency vulnerabilities that affect ViPyrus users.
- Release or CI integrity issues.

Out of scope:

- Detection gaps, false positives, and false negatives without a security
  impact. Report those as regular GitHub issues with a sample hash or safe
  reproduction steps.
- Issues that require an already-compromised local machine or a modified
  ViPyrus build.

## Dependency checks

The Security workflow runs gitleaks, `cargo audit`, and `pip-audit` on pushes,
pull requests, and a weekly schedule. See the Security section of
[README.md](README.md) for commands to run the audits locally.
