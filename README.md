# Password Checker

[![CodeQL](https://img.shields.io/badge/CodeQL-default%20setup-blue)](https://github.com/VectoDE/Password-Checker/security)
[![Latest release](https://img.shields.io/github/v/release/VectoDE/Password-Checker)](https://github.com/VectoDE/Password-Checker/releases)
[![License](https://img.shields.io/github/license/VectoDE/Password-Checker)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/VectoDE/Password-Checker)](go.mod)

Password Checker is a Go CLI that validates password strength, checks the Have I Been Pwned (HIBP) breach database, correlates official offline breach datasets, and generates cryptographically secure passwords. It has no third-party dependencies and is structured into small domain packages with automated tests.

## Features

- **Deterministic policy enforcement** - centralised password policy validation with detailed findings that highlight improvement areas.
- **Global leak coverage** - aggregates the official HIBP password range API with curated governmental leak datasets to flag compromised credentials worldwide.
- **Secure password generator** - cryptographically secure generator that guarantees character set coverage and configurable entropy targets.
- **Local password store** - persists generated or validated passwords on disk and lists them again. The store is plain text, see [Security](#security).
- **CLI with five sub-commands** - `check`, `generate`, `save`, `list` and `interactive`, with JSON or human-readable output.
- **Configuration & observability** - environment-based configuration, sensible defaults and structured logging through Go's `slog`.
- **Automated quality gates** - unit tests for the policy, generator, HIBP client, dataset aggregation and storage packages.

## Demo

Interactive mode (German UI), recorded from a real session:

![Interactive session of the Password Checker CLI](docs/demo.svg)

Example outputs (built from source with Go 1.23.12 on Windows):

```console
$ password-checker check --password "correct-horse-battery-staple-42!"
Stärke: MODERATE
Hinweise:
 - [WARN] add at least one uppercase character
Keine Treffer in bekannten Datenlecks.
```

```console
$ password-checker check --password "correct-horse-battery-staple-42!" --json
{
  "strength": "moderate",
  "findings": [
    {
      "Code": "charset.uppercase",
      "Message": "add at least one uppercase character",
      "Severity": "warn",
      "Requirement": "character_sets"
    }
  ],
  "breached": false
}
```

```console
$ password-checker generate --bits 192
a8rGXAvx$3,Xcw(^r:]Lbm)h8%CaL5D;w
```

```console
$ password-checker save --label mail --password "correct-horse-battery-staple-42!"
Passwort 'mail' gespeichert (Tue, 22 Dec 2026 12:51:13 UTC).

$ password-checker list
Gespeicherte Passwörter:
- mail: correct-horse-battery-staple-42! (zuletzt aktualisiert Tue, 22 Dec 2026 12:51:13 UTC)
```

After `check` and `generate` the CLI offers to save the result (`Passwort speichern? (j/n)`).

## Getting Started

### Prerequisites

- Go **1.23** or newer (only needed to build or install from source).

### Installation

#### Option 1: Prebuilt release binary (Windows)

The releases contain `password-checker.exe` (and a ZIP bundle) plus `checksums.txt`:

```powershell
gh release download 1.0.1 -R VectoDE/Password-Checker -p password-checker.exe -p checksums.txt
(Get-FileHash .\password-checker.exe -Algorithm SHA256).Hash.ToLower()
Select-String -Path .\checksums.txt -Pattern 'password-checker.exe'
```

The computed hash must match the value in `checksums.txt`. Without the GitHub CLI, download both files from the [releases page](https://github.com/VectoDE/Password-Checker/releases) and verify them the same way.

#### Option 2: `go install`

```bash
go install github.com/vectode/password-checker/cmd/password-checker@latest
```

The binary is written to `$(go env GOPATH)/bin` (on Windows `%USERPROFILE%\go\bin`), which should be on `PATH`.

#### Option 3: From source

```bash
git clone https://github.com/VectoDE/Password-Checker.git
cd Password-Checker
go build ./...
```

### Building

```bash
go build -o password-checker ./cmd/password-checker
```

On Windows use `go build -o password-checker.exe ./cmd/password-checker`.

### Running

The CLI exposes five sub-commands:

#### 1. Check a password

```bash
# Provide the password via flag
./password-checker check --password "Sup3r\$ecret!"

# Or pipe it from stdin for improved secrecy
printf "Sup3r\$ecret!" | ./password-checker check

# Render the assessment as JSON
./password-checker check --password "Sup3r\$ecret!" --json
```

> **PowerShell:** double quotes expand `$ecret` as a variable. Use single quotes (`--password 'Sup3r$ecret!'`) or escape the dollar sign.

#### 2. Generate a password

```bash
# Generate a password with the default 128-bit entropy
./password-checker generate

# Specify a custom entropy target
./password-checker generate --bits 192
```

#### 3. Save a password

```bash
# Store a password under a custom label
./password-checker save --label "mail" --password "Sup3r\$ecret!"

# Pipe the password value securely
printf "Sup3r\$ecret!" | ./password-checker save --label "mail"
```

#### 4. List stored passwords

```bash
./password-checker list
```

#### 5. Interactive mode

```bash
./password-checker interactive
```

Starting the binary without arguments launches the interactive mode automatically. The interactive mode is available in German and guides users through evaluation, generation, and password store flows.

## Configuration

All options are configured via environment variables. Defaults are designed for production usage.

| Variable | Default | Description |
|----------|---------|-------------|
| `HIBP_BASE_URL` | `https://api.pwnedpasswords.com/range` | Base URL for the HIBP password range API. |
| `HIBP_HTTP_TIMEOUT` | `5s` | Timeout for outbound HIBP requests. |
| `HIBP_USER_AGENT` | `password-checker/1.0` | User agent sent to HIBP (required by their API). |
| `PASSWORD_MIN_LENGTH` | `12` | Minimum password length enforced during evaluation. |
| `GENERATOR_MIN_LENGTH` | `16` | Minimum length for generated passwords. |
| `GENERATOR_DEFAULT_BITS` | `128` | Default entropy target for password generation. |
| `CLI_MAX_PROMPT_RETRIES` | `3` | Maximum invalid menu attempts in interactive mode. |
| `PASSWORD_STORE_PATH` | `%USERPROFILE%\.password-checker\passwords.json` | File used by the local password store (directory `0700`, file `0600` on Unix). |

## Logging

Structured JSON logs are emitted via Go's `slog` package to `stderr` and can be ingested by observability platforms.

## Testing

Execute the full test suite with:

```bash
go test ./...
```

## Project Layout

```
cmd/password-checker/   # Application entry point
internal/app/           # Domain orchestration service
internal/cli/           # Command-line interface implementation
internal/config/        # Environment-backed configuration loader
internal/password/      # Password policy and generator
internal/pwned/         # HIBP API client, offline datasets and aggregation
internal/storage/       # Local JSON password store
internal/version/       # Application version metadata
```

## Security

- Prefer piping the password via stdin over `--password`: command-line arguments can be visible in shell history and process listings. In PowerShell, use single quotes so `$` is not expanded.
- Saved passwords are stored **locally in plain text** in a JSON file (directory `0700`, file `0600` on Unix). This is a convenience store, not an encrypted vault - do not use it as your only password manager, and protect backups of the file accordingly. Encrypted storage is tracked in [#15](https://github.com/VectoDE/Password-Checker/issues/15).
- Breach checks use the Have I Been Pwned k-anonymity model: only the first five characters of the SHA-1 hash are sent, over HTTPS.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Changelog and automation

Changes are tracked in [CHANGELOG.md](CHANGELOG.md) using Semantic Versioning. CI/CD, linting, security scanning and the automated release process (cross-platform binaries + checksums) are documented in [docs/automation.md](docs/automation.md) and [RELEASING.md](RELEASING.md).

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
