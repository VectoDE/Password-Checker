# Security Policy

## Supported versions

Only the latest release / `main` branch is supported.

## Reporting a vulnerability

Please report security issues privately via GitHub's
[private vulnerability reporting](https://github.com/VectoDE/Password-Checker/security/advisories/new)
instead of opening a public issue. Never include real passwords in reports.

## Security model notes

- Breach checks use HIBP k-anonymity (5-char SHA-1 prefix) and require HTTPS
  (loopback HTTP is only allowed for local testing).
- Saved passwords are stored locally in plain text with restrictive file
  permissions; this is not an encrypted vault. Reports that improve this
  (e.g. authenticated encryption at rest) are welcome.
