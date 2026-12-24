# Phase 1 completion report

Date: 2026-12-24 (updated after a first run on the owner's Windows 11 machine). Scope: foundation only (roadmap phase 1). Phases 2-6 are not started.
Confirmed target: **Windows 11, PostgreSQL 16 in Docker** (decisions D-018, D-019).

## What was run, and where

The build sandbox is Linux with PostgreSQL 16.15 binaries but **no running Docker daemon** and no
Windows. The first verification round was therefore done on Linux; the project owner then ran the
Windows scripts on a real Windows 11 + Docker Desktop machine. Both rounds are listed.

### Verified on Windows 11 (owner's machine, Docker Desktop 4.46.0, Docker Engine 28.4.0, Python 3.14.2)

| Check | Result |
|-------|--------|
| `scripts\windows\setup.ps1` (project path contains spaces) | succeeded: venv, dependencies, `.env` and `.env.test` generated, `check-config` OK for both profiles |
| `icacls .env` afterwards | only the owner's Windows account has `(R,W)`; no inherited access |
| `dev-env.ps1 -Action up` (dev stack) | both containers `Healthy`; roles, databases and schemas created; `check-db`: `app`, `trust-reader` (`read_only=yes`), `trust-store` all OK on PostgreSQL 16.15 |
| `run-tests.ps1 -Integration` (ruff, then disposable test stack, then full suite with integration required) | lint and format clean; **134 passed, 3 skipped** in 16 s; test containers and networks removed afterwards |
| The 3 skips | 2 POSIX-permission tests (expected on Windows) and 1 git-checkout test (folder was not a git repository) |

### Verified on Linux (build sandbox)

| Check | Environment | Result |
|-------|-------------|--------|
| `ruff check .` and `ruff format --check .` | Linux, ruff | passed (31 files) |
| Fresh checkout, no database configured: `pytest` | Linux, Python 3.13 | **110 passed, 27 skipped** (26 integration tests skipped with reason printed, 1 git-only test) |
| Full suite, integration required (`AA_REQUIRE_INTEGRATION=1`) against **two separate** PostgreSQL 16.15 servers on ports 54331 and 54332 (stand-ins for the two containers) | Linux, native PostgreSQL | **136 passed, 1 skipped** (the skip is the git-only test below) |
| `.gitignore` test in a real scratch git repo | Linux | passed (19 hygiene tests, 0 skipped): `.env`, `.env.test`, `*.pem`, `*.key`, `witness/` ignored; both `*.example` templates tracked |
| CLI: `bootstrap-db` (both components) and `check-db` | Linux, two servers | all exit 0; `app`, `trust-reader` (`read_only=yes`), `trust-store` OK |
| Drift detection: `GRANT USAGE ON SCHEMA audit TO aa_test_app`, then `AA_TEST_SKIP_BOOTSTRAP=1 pytest` | Linux, two servers | **fails** `test_application_has_no_access_to_audit_schema`; a normal run (bootstrap) heals it and passes |
| `docker compose config` for both Compose files (with dummy values, and with none) | Docker CLI, no daemon | both valid; missing secrets produce a clear `required variable ... missing` error |
| PowerShell parse check of all four scripts | PowerShell 7.4.6 on Linux | no syntax errors |
| `setup.ps1 -SkipDockerCheck` executed | PowerShell 7.4.6 on Linux | created venv, installed dependencies, generated `.env`/`.env.test` (mode 600, 43-character random passwords, no `REPLACE_ME` assignments left). The final `check-config` step correctly failed only because `C:\...` is not an absolute path on Linux |

### Defects found and fixed in this session
* `test_roles_cannot_connect_to_each_others_databases` assumed one shared server; against two
  servers it failed (`role ... does not exist`). It now checks the stronger property for separate
  servers (roles do not exist on the other server) and keeps the CONNECT-privilege check for a
  single shared server.
* A new hygiene test regex did not match `${VAR:-default}` port mappings; fixed.

Earlier-session findings (kept): re-running bootstrap now revokes manual default privileges and
`CREATE` on `public`; `conn.pgconn.ssl_in_use` is the correct psycopg 3.3 attribute.

## NOT verified

| Item | Status |
|------|--------|
| Windows PowerShell 5.1 vs PowerShell 7 | The owner's run used the `powershell` command (Windows PowerShell 5.1 on a default Windows 11), so 5.1 is exercised; PowerShell 7 on Windows was not. |
| `dev-env.ps1 -Action reset`, `logs`, `status`, `down` for the dev stack | Not run on Windows (`down` for the test stack ran as part of `run-tests.ps1`). |
| Git-checkout hygiene test on Windows | Skipped because the folder was not a git repository; passes in a real git repo (verified on Linux). |
| TLS (`sslmode=require/verify-*`) against a TLS-enabled server | Not tested; only configuration validation is unit-tested. Dev containers have no TLS. |
| Separate physical hosts, non-superuser bootstrap, PostgreSQL 14/15, Python 3.10-3.12 | Not tested. |
| NTFS ACL verification by the config loader | Not implemented (D-021, threat model R-8). |

## Honest scope notes
* The Docker development setup is two containers on one workstation: not a security boundary.
* Level-4 (root) attack scenarios may need a different setup than Docker in Phase 6 (D-019).
* Credentials: throw-away passwords used in the Linux verification were generated outside the
  project directory and are not included in the deliverable.

## Open items for the supervisor / Phase 2
1. **Approve the attack catalogue.** The proposal says 14 attacks and 2 benign controls but does not
   list them; A1-A14 and C1-C2 were designed in Phase 1 (`threat-model.md`, provenance note).
2. **Rules R1-R5** are referenced but not defined in the proposal; deliberately not invented (D-011).
3. Decisions D-010, D-011, D-012, D-014 remain open (see decision log).
4. **Proposal claim refined (D-009):** replica mode suppresses *ordinary* triggers, but `ENABLE ALWAYS`
   triggers still fire; a superuser can nevertheless disable them. Verified on PostgreSQL 16.15.
5. **Level-2 outcome (D-012):** a DBA who can write audit rows can also recompute an unkeyed hash
   chain, so "caught by broken links" holds only for naive edits.
