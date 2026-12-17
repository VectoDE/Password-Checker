# Releases

Password-Checker nutzt [Semantic Versioning](https://semver.org/lang/de/)
(`MAJOR.MINOR.PATCH`) und GitHub Releases mit Tags `vX.Y.Z`.

## Ausgangslage

- `CHANGELOG.md` sammelt aktuell Fixes unter `[Unreleased]`
  (u. a. HIBP-HTTPS-Härtung); das nächste Release und der zugehörige Tag
  sind als Owner-Schritt offen (siehe offenes Owner-Issue im Repo).
- Es gibt noch kein `.github/workflows/`-Verzeichnis: Die verwendete GitHub-App kann aktuell keine Workflows schreiben (HTTP 403, fehlende
  Workflows-Berechtigung).

## Welche Nummer steigt?

- **Patch** (`1.0.0` -> `1.0.1`): Bug- und Security-Fixes ohne
  Verhaltensbruch, Doku, Dependency-Patches.
- **Minor** (`1.0.0` -> `1.1.0`): neue Features und abwärtskompatible
  Erweiterungen.
- **Major** (`1.0.0` -> `2.0.0`): brechende Änderungen an CLI, Store-
  Format oder Konfiguration. Breaking Changes werden im Changelog und
  in den Release Notes ausdrücklich markiert.

## Ablauf

1. Änderungen unter `[Unreleased]` in `CHANGELOG.md` sammeln.
2. Release-PR: `[Unreleased]` in `[X.Y.Z] - YYYY-MM-DD` umbenennen,
   per PR nach `main` mergen (Checks grün, Review erfolgt).
3. Tag auf dem Merge-Commit setzen und pushen:
   `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. GitHub Release aus dem Tag erstellen; Release Notes mit den
   Kategorien aus `.github/release.yml` generieren und prüfen.
5. Artefakte: GitHub hängt Source-Archive (`.zip`/`.tar.gz`) automatisch
   an. Binär-Artefakte werden erst angehängt, wenn ein Release-Workflow
   sie reproduzierbar baut (Go-Builds je Zielplattform, mit
   Prüfsummen); keine manuell gebauten Binaries und niemals
   Store-Dateien oder Secrets hochladen.

## Automatisierung und Owner-Schritte

- `.github/closed-issue-checkbox-guard.workflow.yml` liegt bereit und
  muss vom Owner als
  `.github/workflows/closed-issue-checkbox-guard.yml` aktiviert werden
  (Workflows-Berechtigung, siehe oben).
- Sobald Workflows möglich sind: CI- und Tag-Release-Workflow ergänzen
  (Tests, Lint, Build-Artefakte mit Prüfsummen) und Branch-Schutz für
  `main` aktivieren.

Es werden keine kostenpflichtigen Dienste genutzt.
