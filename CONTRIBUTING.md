# Contributing

## Ground rules

- Never commit real passwords, tokens or personal data; use examples only.
- Keep the security model intact: no plaintext password logging, HTTPS-only
  breach lookups, restrictive storage permissions.

## Workflow

1. Branch from `main`, keep changes small and focused.
2. Run `gofmt -l .`, `go vet ./...` and `go test ./...` before pushing.
3. Add or update tests for behaviour changes and a CHANGELOG entry under
   `[Unreleased]`.
4. Open a pull request describing plan, changes and test results.
