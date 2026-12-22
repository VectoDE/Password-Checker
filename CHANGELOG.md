# Changelog

All notable changes are documented here. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning:
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- HIBP base URL must now use HTTPS (loopback HTTP only for local testing);
  URLs with credentials/query/fragment are rejected, responses are size
  bounded and suffix matching is exact.
- Pre-existing password store file/directory permissions are tightened to
  0600/0700 on startup.
- Password length is measured in runes instead of bytes.

### Changed
- Minimum Go version raised from 1.21 (end of life) to 1.23; no third-party
  dependencies are used.
- Release builds can inject the version via `-ldflags -X`.

### Added
- Governance baseline (SECURITY, CONTRIBUTING, Code of Conduct), issue/PR
  templates, `.editorconfig`, golangci-lint configuration, Dependabot
  (Go modules + GitHub Actions) and documented CI/CD, security-scanning and
  release automation (`docs/automation.md`).
- README security notes (stdin over `--password`, plain-text local store).
- README mit Badges (CodeQL, Release, Lizenz, Go-Version), Demo-Aufnahme
  (`docs/demo.svg`), Beispielausgaben für `check`, `generate`, `save` und
  `list` sowie getesteten Installationswegen (`go install`, Release-Binary
  mit Prüfsummen-Verifikation).

## [1.0.0]

### Added
- Initial release: strength evaluation, HIBP breach check with offline
  dataset aggregation, secure generator, local password store, interactive
  CLI (German) and JSON output.
