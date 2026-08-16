# oci-scan

A static security scanner for container image archives (the tar produced by
`docker save`). It extracts OS packages and language dependency manifests from the
image layers, matches installed OS packages against a bundled vulnerability
database, and runs CIS-style compliance and Dockerfile best-practice checks.
Everything runs offline (no network, no external services).

## Build

```bash
go build -o oci-scan .
```

Requires Go 1.21+. Pure standard library; builds offline.

## Usage

```bash
# scan an image archive
go run . -image example/sample-image.tar

# also lint a Dockerfile
go run . -image example/sample-image.tar -dockerfile example/Dockerfile

# JSON / SARIF output, only Medium-and-above
go run . -image example/sample-image.tar -format json -min Medium
go run . -image example/sample-image.tar -format sarif

# ignore specific findings (CVE IDs or rule names), one per line
go run . -image example/sample-image.tar -ignore .trivyignore
```

Exit codes:

- `0` — no findings at or above the configured minimum severity
- `1` — at least one finding (CI failure signal)
- `2` — usage or input error (bad path, malformed archive, etc.)

## What it checks

| Area            | Rule                     | Severity | Notes                                  |
|-----------------|--------------------------|----------|----------------------------------------|
| Vulnerability   | `CVE-*`                  | varies   | bundled DB matches dpkg/apk versions   |
| Compliance      | `running-as-root`        | High     | container user is root                 |
| Compliance      | `suid-binary`            | Medium   | setuid bit set on a file               |
| Compliance      | `world-writable`         | Low      | world-writable file in the image       |
| Dockerfile      | `unpinned-base-image`    | Medium   | `FROM` without a specific tag          |
| Dockerfile      | `no-user-directive`      | Info     | no `USER` directive                    |
| Dockerfile      | `use-of-sudo`            | Low      | `sudo`/`su` inside the Dockerfile      |
| Dockerfile      | `multi-stage`            | Info     | multi-stage build (good practice)      |

## Architecture

- `internal/image` — extract files, OS package DBs and dependency manifests from the image archive
- `internal/pkgdb` — parse dpkg / apk package databases
- `internal/vuln` — embedded vulnerability DB + version-aware matching
- `internal/lint` — compliance (CIS-style) and Dockerfile best-practice checks
- `internal/report` — text / JSON / SARIF rendering and severity filtering
