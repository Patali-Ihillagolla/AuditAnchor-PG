# AuditAnchor-PG

Tamper-evident audit data management for PostgreSQL: hash-chained audit logs, independent
checkpoint anchoring and metadata reconciliation, designed to detect (not prevent) manipulation by
privileged insiders. Undergraduate research project.

> **Status: Phase 1 of 6 - foundation only.** Secure configuration, least-privilege PostgreSQL roles,
> a two-server Docker development environment, database connectivity, threat model and test
> infrastructure are implemented and tested.
> **Audit capture, hash chaining, verification, checkpoints, reconciliation and RFC 3161 do not
> exist yet.** The system cannot detect tampering today; see `docs/threat-model.md` for exactly
> what is implemented versus planned.

**Target platform:** Windows 11, PostgreSQL 16 in Docker Desktop (WSL 2). Python 3.10+.

## Quick start (Windows 11, PowerShell)

Prerequisites: [Python 3.10+](https://www.python.org/downloads/) (tick "Add python.exe to PATH") and
[Docker Desktop](https://www.docker.com/products/docker-desktop/) running with the WSL 2 backend.

```powershell
git clone <your-repo-url> AuditAnchor-PG ; cd AuditAnchor-PG

# 1. one-time: virtual env, dependencies, .env / .env.test with generated random passwords
powershell -ExecutionPolicy Bypass -File scripts\windows\setup.ps1

# 2. start the database host and trust host containers, create roles/schemas, verify
powershell -ExecutionPolicy Bypass -File scripts\windows\dev-env.ps1 -Action up

# 3. run everything: lint, unit, smoke and (against disposable test containers) integration tests
powershell -ExecutionPolicy Bypass -File scripts\windows\run-tests.ps1 -Integration
```

Stop with `dev-env.ps1 -Action down`; delete all dev data with `-Action reset`. Details, manual
steps and troubleshooting: [docs/setup.md](docs/setup.md).

## CLI

Run inside the virtual environment (`.venv\Scripts\Activate.ps1`) from the repository root.

| Command | Purpose |
|---------|---------|
| `version` | Print the version |
| `check-config [--role db-host\|trust-host\|admin\|all] [--strict-separation]` | Validate configuration; never prints secrets |
| `check-db [--target app\|trust-reader\|trust-store\|all]` | Connect and verify privilege expectations (non-superuser, reader read-only) |
| `bootstrap-db --component db-host\|trust-store` | Create roles, databases, schemas and grants (superuser, idempotent) |

All commands accept `--profile dev|test`, `--env-file PATH`, `--log-level`.
Exit codes: `0` success, `1` runtime failure, `2` configuration error.

## Repository layout

```
src/auditanchor/   config, redaction, logging_setup, db, bootstrap, cli, errors
db/sql/            numbered idempotent SQL (schemas, privileges)
docker/            compose.dev.yml, compose.test.yml (database host + trust host servers)
config/postgresql/ example hardened pg_hba.conf / postgresql.conf for real deployments
scripts/windows/   setup.ps1, dev-env.ps1, run-tests.ps1  (supported)
scripts/linux/     dev_postgres.sh (unsupported helper, not used on Windows)
tests/             unit/, integration/, smoke/
docs/              threat-model, decision-log, architecture, setup, testing, roadmap, phase-1-report
```

## Documentation

| Document | Contents |
|----------|----------|
| [docs/threat-model.md](docs/threat-model.md) | Attacker levels, outcomes, A1-A14, C1-C2, implemented vs planned controls |
| [docs/decision-log.md](docs/decision-log.md) | Technical decisions D-001...D-021 and open questions |
| [docs/architecture.md](docs/architecture.md) | Deployment view, code layout, privilege matrix |
| [docs/setup.md](docs/setup.md) | Windows 11 + Docker installation, configuration, troubleshooting |
| [docs/testing.md](docs/testing.md) | Running and interpreting tests |
| [docs/roadmap.md](docs/roadmap.md) | The six phases and Phase 1 exit criteria |
| [docs/phase-1-report.md](docs/phase-1-report.md) | What was verified, what was not |

## Security notes

* No credentials in the repository. Secrets come from environment variables; `.env*` files are
  git-ignored and masked in all output. `setup.ps1` generates random passwords and restricts the
  files to your Windows account. The loader cannot verify NTFS ACLs (decision D-021).
* The signing key (Phase 3) lives only on the trust host; the database-host configuration has no
  setting for it, and Phase 1 code never reads key files.
* The development setup runs both "hosts" as containers on one workstation, bound to loopback,
  without TLS. It is for development only and is not a security boundary.
* Report security problems privately to the project supervisor rather than in public issues.

## Verified environment

See [docs/phase-1-report.md](docs/phase-1-report.md). In short: the scripts, Docker stacks and the
full test suite (**134 passed, 3 expected skips**) were run on Windows 11 with Docker Desktop and
Python 3.14, and separately on Linux with Python 3.13 (136 passed, 1 skip). TLS, separate physical
hosts, other PostgreSQL/Python versions and a Windows ACL check in the config loader are not
covered.
