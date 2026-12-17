# Automation: CI/CD, security scanning and releases

> **Status / blocker:** The GitHub App used by the automation agent cannot
> write files under `.github/workflows/` (`403 Resource not accessible by
> integration`, missing Workflows permission) and no tool is available to
> create tags/releases or change branch protection. Exact workflow contents
> are documented here; the owner enables them by granting the Workflows
> permission or copying each block into the named file.

## Versioning and releases

- Semantic Versioning `vMAJOR.MINOR.PATCH`; current version 1.0.0.
- `CHANGELOG.md` is updated under `[Unreleased]` per change; on release the
  section becomes the new version.
- Pushing a `v*.*.*` tag runs the release workflow: tests, cross-platform
  binaries (linux/darwin/windows, amd64/arm64) with the version injected via
  `-ldflags -X .../internal/version.Version=<tag>`, SHA-256 checksums and a
  GitHub Release with generated notes.

## `.github/workflows/ci.yml`

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - name: Format check
        run: test -z "$(gofmt -l .)"
      - run: go vet ./...
      - run: go test -race -count=1 ./...
      - run: go build ./...
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - uses: golangci/golangci-lint-action@v6
```

## `.github/workflows/security.yml`

```yaml
name: Security
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "23 5 * * 1"
permissions:
  contents: read
  security-events: write
jobs:
  codeql:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - uses: github/codeql-action/init@v3
        with:
          languages: go
      - uses: github/codeql-action/analyze@v3
  govulncheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go run golang.org/x/vuln/cmd/govulncheck@latest ./...
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

## `.github/workflows/release.yml`

```yaml
name: Release
on:
  push:
    tags: ["v*.*.*"]
permissions:
  contents: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go test -count=1 ./...
      - name: Build cross-platform binaries
        run: |
          mkdir -p dist
          for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
            os="${target%/*}"; arch="${target#*/}"; ext=""
            [ "$os" = windows ] && ext=".exe"
            CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
              -ldflags "-s -w -X github.com/vectode/password-checker/internal/version.Version=${GITHUB_REF_NAME}" \
              -o "dist/password-checker-${GITHUB_REF_NAME}-${os}-${arch}${ext}" \
              ./cmd/password-checker
          done
          cd dist && sha256sum * > checksums.txt
      - name: Create GitHub Release
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          gh release create "${GITHUB_REF_NAME}" dist/* \
            --title "Password Checker ${GITHUB_REF_NAME}" \
            --generate-notes
```

## Branch protection (owner setting)

Settings → Branches → rule for `main`: PR required, status checks required
(CI test/lint, Security codeql/govulncheck/secrets), branches up to date,
no force pushes/deletions. Enable Dependabot alerts + security updates,
secret scanning + push protection and private vulnerability reporting.
