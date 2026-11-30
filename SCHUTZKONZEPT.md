# Pontifex - Überblick und Schutzkonzept

Prüfungsprojekt *Security by Design*.

Vertiefungen: **1. Building von Artefakten** und **3. Build & Supply Chain**.

- [1. Überblick](#1-überblick)
- [2. Schutzkonzept nach den fünf Feldern](#2-schutzkonzept-nach-den-fünf-feldern)
  - [Feld 1: Building von Artefakten (Vertiefung)](#feld-1-building-von-artefakten-vertiefung)
  - [Feld 2: Code Security](#feld-2-code-security)
  - [Feld 3: Build & Supply Chain (Vertiefung)](#feld-3-build--supply-chain-vertiefung)
  - [Feld 4: Logging & Betrieb](#feld-4-logging--betrieb)
  - [Feld 5: Dynamisches Testing](#feld-5-dynamisches-testing)
- [3. Weitere sinnvolle Maßnahmen](#3-weitere-sinnvolle-maßnahmen)

---

## 1. Überblick

### Was ist Pontifex?

Pontifex ist eine Web-Anwendung zum Verwalten und Aufwecken von Geräten im lokalen Netzwerk (Wake-on-LAN). Nutzer legen Geräte mit Name, IP/Hostname und MAC-Adresse an, überwachen deren Erreichbarkeit sowie Latenz in Echtzeit und wecken sie per Magic Packet auf. Ein Administrator verwaltet Konten; jeder reguläre Nutzer sieht und steuert ausschließlich seine eigenen Geräte.

Die Anwendung ist in Python 3.11 mit Flask implementiert und läuft als Stack aus vier Containern unter Podman / Docker Compose:

| Container | Aufgabe | Erreichbar von |
|---|---|---|
| `frontend` | Weboberfläche (Flask, serverseitige HTML-Templates) | Browser, Standard: `127.0.0.1:8443` (HTTPS) |
| `backend` | REST-API, Authentifizierung, Geschäftslogik, Statusprüfung | Browser / API-Clients, Standard: `127.0.0.1:7337` (HTTPS) |
| `database` | SQLite-Datenbankdienst, kein veröffentlichter Port | Nur `backend` über das interne Compose-Netzwerk |
| `wake-relay` | Sendet Magic Packets (UDP-Broadcast) | Nur `backend` über einen Unix-Domain-Socket |

```mermaid
flowchart LR
    B[Browser] -->|HTTPS 8443| F[frontend]
    C[API-Client] -->|HTTPS 7337| BE[backend]
    F -->|HTTPS, HMAC-signiert| BE
    BE -->|HTTPS, HMAC-signiert| D[(database<br/>SQLite)]
    BE -->|Unix-Socket, nur MAC| W[wake-relay<br/>Host-Netzwerk]
    W -->|UDP-Broadcast| L[Geräte im LAN]
```

### Angriffsfläche

| Einstiegspunkt | Verarbeitete Daten | Sicherheitsrelevanz |
|---|---|---|
| Authentifizierung (`/api/login`, `/api/token`, `/api/reset-password`) | Benutzername, Passwort, Tokens | Schutz vor Brute-Force, Credential Stuffing und Token-Diebstahl |
| Admin-Initialisierung (`/api/create-user/admin`) | Einmaliger `INITIAL_API_KEY` | Schutz vor unbefugter Übernahme des Administrator-Kontos |
| Geräteverwaltung (`/api/devices`) | Name, Hostname/IP, MAC, Profilbild | Schutz vor Injection in Datenbank, Host-Netzwerk und UI |
| Wake-on-LAN (`/api/devices/<id>/wake`) | Geräte-ID | Schutz vor Broadcast-Flooding und unberechtigtem Aufwecken |
| Statusprüfung (`/api/metrics`) | Zieladressen aus der Datenbank | Schutz vor Server-Side Request Forgery (SSRF) |
| Inter-Container-Kommunikation | REST-Anfragen über TLS | Schutz vor Man-in-the-Middle und Container-Spoofing |
| Supply Chain & Abhängigkeiten | Python-Pakete, Basis-Images, CI Actions | Schutz vor manipulierten Abhängigkeiten und CVEs |

### Relevante Datenflüsse

1. **Nutzereingabe:** Browser → `frontend` (Validierung) → `backend` (strikte Re-Validierung) → `database` (Prepared Statements). Das Backend vertraut den Daten des Frontends nicht.
2. **Wake-on-LAN:** Das Backend prüft die Berechtigung und übergibt ausschließlich die validierte MAC-Adresse über einen lokalen Unix-Socket an das `wake-relay`. Broadcast-Adresse und Port sind fest in der Server-Konfiguration verankert.
3. **Container-Vertrauen:** Jedes Containerpaar teilt ein Geheimnis (`BACKEND_FRONTEND_SECRET`, `BACKEND_DATABASE_SECRET`, mind. 32 Zeichen). Jede interne REST-Anfrage wird kryptografisch per HMAC (inkl. SHA256-Fingerprint des TLS-Zertifikats, Zeitstempel und Nonce gegen Replay-Angriffe) signiert ([`src/shared/container_auth.py`](src/shared/container_auth.py)).
4. **Audit-Logging:** Jeder Dienst protokolliert sicherheitsrelevante Vorgänge und Anfragen mit Aufrufer-Identität in isolierten Log-Volumes mit automatischer Rotation ([`src/shared/logger.py`](src/shared/logger.py)).

---

## 2. Schutzkonzept nach den fünf Feldern

Übersicht über die fünf Felder:

| Feld | Mindestniveau | Erfüllte Kriterien | Modus |
|---|---|---|---|
| 1. Building von Artefakten | mind. 1 | Kriterium 1 | **Vertiefung** |
| 2. Code Security | mind. 1 | Kriterium 3 (sowie Härtung aus Kriterium 2) | Mindestmaß |
| 3. Build & Supply Chain | mind. 2 | Kriterien 1, 2, 3, 4 | **Vertiefung** |
| 4. Logging & Betrieb | mind. 1 | Kriterien 1 und 2 | Mindestmaß |
| 5. Dynamisches Testing | mind. 1 | Kriterium 1 | Mindestmaß |

---

### Feld 1: Building von Artefakten (Vertiefung)

**Erfüllte Kriterien:** Kriterium 1 (Dokumentierter Build/Packaging) und **Vertiefung** (vollautomatisiertes Build, Packaging und Registry-Publishing bei Merge auf den Deployment-Branch).

**Artefakte:** Drei gehärtete OCI-Container-Images (`pontifex-backend`, `pontifex-frontend`, `pontifex-database`).

**Umsetzung:**
- Jede Komponente besitzt ein minimales, gehärtetes `Containerfile`: [`src/backend/Containerfile`](src/backend/Containerfile), [`src/frontend/Containerfile`](src/frontend/Containerfile), [`src/database/Containerfile`](src/database/Containerfile).
- Alle Container laufen als unprivilegierter Systemnutzer `10001:10001` (non-root), installieren Python-Wheels ausschließlich mit `--require-hashes` und entfernen Build-Tools vor Abschluss des Images.
- Notwendige Verzeichnisse (`/app/certs`, `/app/logs`, `/app/data`) werden mit restriktiven Rechten (`0700`, Owner `10001:10001`) direkt im Build angelegt.
- Build und lokale Ausführung sind in der [`README.md`](README.md) dokumentiert:
  ```bash
  ./scripts/init-env.sh
  podman build -t ghcr.io/claaswenk/pontifex-backend:local  -f src/backend/Containerfile .
  podman build -t ghcr.io/claaswenk/pontifex-frontend:local -f src/frontend/Containerfile .
  podman build -t ghcr.io/claaswenk/pontifex-database:local -f src/database/Containerfile .
  PONTIFEX_TAG=local podman compose up -d
  ```

**Vertiefung: Vollautomatisierte CI/CD-Pipeline** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))

```mermaid
flowchart LR
    PR[PR dev → main] --> G[Gates:<br/>Gitleaks, Hadolint,<br/>Bandit, pip-audit, Tests]
    G --> B[build je Dienst:<br/>Image-Build, SBOM, Trivy,<br/>non-root Check, Smoke-Test]
    B -->|Merge auf main| P[publish:<br/>Push sha-commit & latest<br/>nach GHCR]
    P -.->|Tag v* auf main| PR2[promote:<br/>Setzt Versions-Tag auf<br/>exakten sha-Digest]
    PR2 -.-> R[release:<br/>GitHub Release<br/>mit Image-Digests]
```

- **Automatisches Publishing:** Bei Merge auf `main` baut der Job `build` die Images, führt Smoke-Tests und Trivy-Scans durch und der Job `publish` lädt exakt dieses geprüfte Image nach GHCR hoch (`sha-<commit>` und `latest`).
- **Promotion bei Releases:** Ein Git-Tag `v*` auf `main` stößt den Job `promote` an. Dieser baut nicht neu, sondern überträgt per `skopeo copy --preserve-digests` den Versions-Tag auf den geprüften Digest und erzeugt das GitHub-Release.
- **Sofortige Nutzbarkeit:** Das veröffentlichte Compose-Setup ist ohne lokalen Build direkt einsatzbereit: `podman compose up -d`.

**Gewählte Werkzeuge & Begründung:**
- *Podman:* Ermöglicht daemonlose, rootless Builds in CI und Produktion.
- *Skopeo:* Erlaubt digest-treue Tag-Promotions in der Registry ohne zeitaufwändigen oder abweichenden Rebuild.
- *GitHub Container Registry (GHCR):* Sichere OCI-Registry mit kurzlebigem `GITHUB_TOKEN` ohne statische Zugangsdaten.

**Mitigierte Risiken:**
- *Ungetestete Artefakte in Produktion:* Nur Images, die alle vorgeschalteten Gates (SAST, Tests, Trivy) erfolgreich durchlaufen, werden veröffentlicht.
- *Abweichungen zwischen Release und Teststand:* Versions-Tags referenzieren bitgenau denselben SHA-256 Digest wie der vorangegangene CI-Testlauf.
- *Manuelle Fehler im Deployment:* Vollständige Automatisierung von Test über Build bis zum Registry-Push.
- *Unbefugte direkte Pushes auf den Deployment-Branch:* Geschützt durch GitHub Branch Protection Rules auf `main` (Require PR, Pflicht-Check `Enforce dev-to-main policy`).
- *Kompromittierte Registry-Credentials:* Keine langlebigen Secrets im Repo; Authentifizierung erfolgt über kurzlebige CI-Tokens mit Least-Privilege-Berechtigungen (`packages: write` nur in `publish`/`promote`).
- *Unkontrolliertes Überschreiben im Release-Environment:* Das Environment `release` schützt den Release-Zweig.

**Verbleibende Risiken:**
- *Fehlende kryptografische Image-Signierung:* Images sind bisher nicht via Cosign signiert; Integrität wird über SHA-256 Digests der Registry sichergestellt.
- *Tag-Beweglichkeit bei `latest`:* `latest` wird bei jedem Merge aktualisiert. Für produktive Setups wird das Pinnen auf feste Release-Tags oder Digests empfohlen (optional nutzbar über Tags, s. o.).

**Lokale Reproduktion:**
```bash
./scripts/init-env.sh
podman build -t ghcr.io/claaswenk/pontifex-backend:local  -f src/backend/Containerfile .
podman build -t ghcr.io/claaswenk/pontifex-frontend:local -f src/frontend/Containerfile .
podman build -t ghcr.io/claaswenk/pontifex-database:local -f src/database/Containerfile .
PONTIFEX_TAG=local podman compose up -d
podman compose ps
```

**Nachweise:**
- CI-Workflow: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (Jobs `build`, `publish`, `promote`)
- GitHub Container Registry: [GHCR Packages](https://github.com/claaswenk?tab=packages&repo_name=pontifex)
- GitHub Releases mit Digests: [Releases](https://github.com/claaswenk/pontifex/releases)
- Pipeline Build & Push: ![Build and Push](assets/build-and-push.png)
- Branch Protection auf `main`: ![Branch Protection](assets/require-pr-main.png)
- Ruleset für Release-Tags `v*`: ![Ruleset v*](assets/rulesets-gh.png)
- Demonstration des Publishing-Vorgangs: [`assets/publish.mp4`](assets/publish.mp4)

---

### Feld 2: Code Security

**Erfüllte Kriterien:** Kriterium 3 (automatisierte SAST & Secret Scanning) sowie Härtungsmaßnahmen aus Kriterium 2.

**Umsetzung:**
- **Secret Scanning:** Gitleaks prüft die gesamte Git-Historie vor jedem Commit ([`.pre-commit-config.yaml`](.pre-commit-config.yaml)) und bei jedem Push/PR in der CI (Job `secrets-and-lint`).
- **SAST (Bandit):** Scannt Python-Code auf Schwachstellen; Befunde ab Schweregrad `MEDIUM` brechen den Build ab ([`.bandit.yaml`](.bandit.yaml)).
- **SAST (CodeQL):** Automatisierte Tiefenanalyse für Python und GitHub Actions Workflows bei jedem PR und wöchentlich ([`.github/workflows/codeql.yml`](.github/workflows/codeql.yml)).
- **Containerfile Linting:** Hadolint prüft alle `Containerfile`s auf Best Practices und Non-Root-Vorgaben.
- **Sichere Defaults & Fehlerbehandlung:**
  - Strikte Eingabevalidierung aller Daten (Längenbegrenzung, Whitelisting, keine NUL-Bytes) in [`src/shared/input_validator.py`](src/shared/input_validator.py).
  - Ausschließliche Verwendung parametrisierter SQL-Queries (Prepared Statements).
  - Passwort-Hashing mit Argon2id und adaptive Login-Drosselung (5 Versuche pro Account/IP).
  - Sicherheits-Header im Frontend und Backend (CSP, `X-Content-Type-Options: nosniff`, HSTS, `Cross-Origin-Resource-Policy: same-origin`, Maskierung des Server-Headers als `pontifex`).
  - Container-Härtung in [`docker-compose.yml`](docker-compose.yml): `cap_drop: ALL`, `no-new-privileges: true`, User `10001`.

**Lokale Reproduktion:**
```bash
pre-commit run --all-files
bandit -r src -c .bandit.yaml -ll
```

**Nachweise:**
- CI-Jobs `secrets-and-lint` und `sast` in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
- CodeQL Workflow: [`.github/workflows/codeql.yml`](.github/workflows/codeql.yml)
- GitHub Security Dashboard: [Security Alerts](https://github.com/claaswenk/pontifex/security)
- Validierungs-Tests: [`tests/test_input_validator.py`](tests/test_input_validator.py)

---

### Feld 3: Build & Supply Chain (Vertiefung)

**Erfüllte Kriterien:** Alle vier Kriterien (1 Pinning, 2 SBOM, 3 Schwachstellen-Audit, 4 Automatisierte Updates).

| Kriterium | Umsetzung | Nachweis |
|---|---|---|
| **1. Versionen & Hash-Pinning** | Basis-Images mit Tag und SHA-256 Digest (`python:3.11.18-slim@sha256:07d4...`). Alle CI Actions in `ci.yml` und `codeql.yml` auf vollständige Commit-SHAs gepinnt. Python-Pakete in `requirements.txt` mit SHA-256 Hashes generiert und mit `--require-hashes` installiert. | [`Containerfile`s](src/backend/Containerfile), [`requirements.txt`](requirements.txt), [`ci.yml`](.github/workflows/ci.yml), [`codeql.yml`](.github/workflows/codeql.yml) |
| **2. SBOM-Erzeugung** | Trivy generiert bei jedem Build automatisch eine SBOM im CycloneDX-JSON-Format je Container-Image. | Job `build` in [`ci.yml`](.github/workflows/ci.yml), Artefakte `sbom-<service>` |
| **3. Vulnerability Scanning** | `pip-audit` scannt Python-Pakete gegen PyPI-Advisories; Trivy scannt fertige Container-Images auf OS- und Library-Schwachstellen (HIGH/CRITICAL führt zum Build-Abbruch). | Jobs `dependency-audit` und `build`, Artefakte `dependency-audit-report` |
| **4. Automatisierte Updates** | Dependabot prüft wöchentlich Python-Pakete, GitHub Actions und Basis-Images und öffnet PRs nach `dev`. | [`.github/dependabot.yml`](.github/dependabot.yml) |

**Vertiefung: Dependency Management & Risikobewertung**

**Gewählte Werkzeuge & Begründung:**
- *Trivy & pip-audit:* Kombinierter Schutz auf Paket- und OS-Ebene. `pip-audit` bricht schnell vor dem Image-Build ab; Trivy analysiert das fertige Image ganzheitlich.
- *CycloneDX SBOM:* Standardisiertes, maschinenlesbares Format zur vollständigen Erfassung aller Komponenten.
- *Pip Hash-Pinning (`uv pip compile --generate-hashes`):* Verhindert Dependency-Confusion und Manipulation kompromittierter Upstream-Repositories.

**Mitigierte Risiken:**
- *Manipulierte Upstream-Pakete / Typosquatting:* Installation schlägt fehl, wenn Paket-Hashes nicht exakt übereinstimmen.
- *Known Vulnerabilities in Production:* Bilder mit ungepatchten HIGH/CRITICAL-Sicherheitslücken werden im CI-Gate blockiert.
- *Compromised CI-Actions:* Durch SHA-Pinning führen nachträglich veränderte Tags externer Actions nicht zur Ausführung fremden Codes.
- *Veraltete Softwarestände:* Dependabot meldet Updates und CVE-Patches automatisiert.

**Verbleibende Risiken:**
- *Zero-Day Schwachstellen:* Scanner erkennen nur bereits bekannte und gelistete CVEs.
- *Unfixed OS-Schwachstellen (`ignore-unfixed: true`):* Lücken in Basis-Paketen, für die Upstream noch kein Patch existiert, werden dokumentiert toleriert, um die Build-Pipeline entwicklungsfähig zu halten.

**Lokale Reproduktion:**
```bash
# Dependency Audit
uvx pip-audit -r requirements.txt --no-deps --disable-pip

# SBOM & Image-Scan
trivy image --format cyclonedx --output sbom-backend.cdx.json ghcr.io/claaswenk/pontifex-backend:local
trivy image --severity CRITICAL,HIGH --ignore-unfixed ghcr.io/claaswenk/pontifex-backend:local
```

**Nachweise:**
- Dependabot-Konfiguration: [`.github/dependabot.yml`](.github/dependabot.yml)
- SBOM-Artefakt in GitHub Actions: ![SBOM Nachweis](assets/sbom.png) ([Beispiel Action Run](https://github.com/claaswenk/pontifex/actions/runs/46051539628/artifacts/15224542350))
- Dependency Audit Report: Artefakt `dependency-audit-report` in CI

---

### Feld 4: Logging & Betrieb

**Erfüllte Kriterien:** Kriterium 1 (strukturiertes Audit-Logging) und Kriterium 2 (Health Checks).

**Umsetzung:**
- **Strukturiertes Request- & Security-Logging ([`src/shared/logger.py`](src/shared/logger.py)):**
  - Jeder Container (`backend`, `frontend`, `database`) führt ein isoliertes Logfile im dedizierten Volume (`backend_logs`, `frontend_logs`, `database_logs`).
  - Format: `<ISO-8601> [LEVEL] [container:pontifex.<name>] [<Aufrufer>] <Nachricht>`. Aufrufer wird differenziert aufgelöst (`user:<name>`, `peer:<container>`, `ip:<addr>`).
  - Sicherheitsereignisse (fehlgeschlagene Logins, Drosselung) werden explizit mit `security()` protokolliert (`[LEVEL: WARNING] ... [SECURITY: ...]`).
  - Schutz vor Log-Injection: Steuerzeichen, Umbrüche und NUL-Bytes werden vor dem Schreiben bereinigt.
  - Dateizugriffsschutz: Log-Dateien werden mit `0600`, Verzeichnisse mit `0700` angelegt.
  - **Automatische Log-Rotation:** `RotatingFileHandler` rotiert Dateien bei 10 MB mit bis zu 5 Backups.
- **Health Checks:**
  - Endpunkte: `GET /api/health` (Backend, Database) und `GET /health` (Frontend).
  - In allen `Containerfile`s und `docker-compose.yml` als `HEALTHCHECK` hinterlegt; die CI prüft die Funktionsfähigkeit im Smoke-Test.
  - Gegenseitige Überwachung: Container prüfen periodisch die Erreichbarkeit und Integrität der Nachbardienste (`PEER_CHECK_INTERVAL_SECONDS`).

**Lokale Reproduktion:**
```bash
podman compose ps                      # Zeigt Container-Status "healthy"
podman compose exec backend tail -n 20 /app/logs/backend.log
```

**Nachweise:**
- Logging-Modul & Tests: [`src/shared/logger.py`](src/shared/logger.py), [`tests/test_logger.py`](tests/test_logger.py)
- Dokumentation: [`docs/logging.md`](docs/logging.md)
- Healthcheck-Definitionen in [`docker-compose.yml`](docker-compose.yml) und [`src/backend/Containerfile`](src/backend/Containerfile)

---

### Feld 5: Dynamisches Testing

**Erfülltes Kriterium:** Kriterium 1 (automatisierte Anwendungstests mit Nachweis des Scheiterns bei fehlerhafter Änderung).

**Umsetzung:**
- 273 automatisierte Tests in 14 Modulen unter [`tests/`](tests/) prüfen Authentifizierung, Rechteprüfung, Drosselung, Geräteverwaltung, Wake-on-LAN, Validierung und Inter-Container-Kommunikation.
- CI-Job `unit-tests` führt die Testsuite bei jedem Push und PR aus; fehlgeschlagene oder übersprungene Tests blockieren den Build.

**Positivnachweis (Test scheitert bei fehlerhafter Änderung):**
Auf dem Test-Branch `test/failing-unit-test` ([Pull Request #94](https://github.com/claaswenk/pontifex/pull/94)) wurde in [`src/backend/app/services.py`](src/backend/app/services.py) die Login-Drosselung sabotiert (`MAX_PER_ACCOUNT = 500` statt `5`). 

![Codeänderung Positivtest](assets/field5-failed-ci-change.png)

Die CI-Pipeline schlug im Job `unit-tests` sofort reproduzierbar fehl:
```text
FAIL: test_repeated_failures_lock_the_account_with_429 (AssertionError: 401 != 429)
FAIL: test_guessing_the_current_password_is_throttled (AssertionError: 403 != 429)
FAIL: test_guessing_the_password_to_delete_an_account_is_throttled (AssertionError: 403 != 429)
FAIL: test_guessing_the_password_to_rename_is_throttled (AssertionError: 403 != 429)
FAIL: test_guessing_tokens_is_throttled_and_does_not_lock_out_the_real_one (AssertionError: 401 != 429)

FAILED (failures=5, errors=5)
```

![Fehlgeschlagener CI-Lauf](assets/field5-failed-ci.png)

**Lokale Reproduktion:**
```bash
python -W error::UserWarning -m unittest discover -s tests -t . -v
```

**Nachweise:**
- Testsuite: [`tests/`](tests/)
- CI-Job `unit-tests` in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
- Nachweis-PR: [Pull Request #94](https://github.com/claaswenk/pontifex/pull/94)

---

## 3. Weitere sinnvolle Maßnahmen

- Signierung veröffentlichter Container-Images mittels Cosign und Generierung von SLSA-Provenance-Attestationen.
- Ergänzung eines statischen Type Checkers (mypy) in Pre-commit und CI.
- Zentrale Ausleitung der rotierenden Container-Logs an einen separaten Log-Collector (z. B. Fluentbit / Grafana Loki).
