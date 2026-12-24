# Setup guide - Windows 11 + Docker Desktop

Target: Windows 11, Docker Desktop (WSL 2 backend), Python 3.10+, PostgreSQL 16 in containers
(decisions D-018, D-019). Commands are PowerShell. See
[phase-1-report.md](phase-1-report.md) for what was verified on Windows.

## 1. Prerequisites

| Tool | Notes |
|------|-------|
| Python 3.10+ | python.org installer; tick **Add python.exe to PATH**. `py -3 --version` should work. |
| Docker Desktop | Settings -> General: **Use the WSL 2 based engine**. Wait for "Engine running". Docker Compose v2 is included. |
| Git | Optional but recommended (`.gitattributes` keeps line endings correct). |
| PowerShell | The built-in Windows PowerShell 5.1 is enough. |

Allow local scripts for your user once, or use the `-ExecutionPolicy Bypass` form shown below:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## 2. One-time setup

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\setup.ps1
```

This (a) finds Python, (b) creates `.venv` and installs `-e ".[dev]"`, (c) creates `.env` and
`.env.test` from the templates with **freshly generated random passwords** (32 random bytes each),
restricts both files to your Windows account (`icacls`), and (d) validates the configuration.
It never overwrites existing files (`-Force` regenerates and rotates passwords) and never prints
secrets. Use `-SkipDockerCheck` if you only want to run unit tests.

Manual alternative: `copy .env.example .env`, replace every `REPLACE_ME`
(`python -c "import secrets; print(secrets.token_urlsafe(24))"`), and restrict the file yourself:
`icacls .env /inheritance:r /grant:r "$env:USERNAME:(R,W)"`. Do the same for `.env.test` with
**different** passwords. Do not put `$` or spaces in values; Docker Compose reads the same file.

## 3. The two PostgreSQL servers

| | Dev stack (`.env`) | Test stack (`.env.test`) |
|--|--------------------|--------------------------|
| Compose file | `docker/compose.dev.yml` | `docker/compose.test.yml` |
| Database host server | `127.0.0.1:54321` | `127.0.0.1:54331` |
| Trust host server | `127.0.0.1:54322` | `127.0.0.1:54332` |
| Storage | named volumes (persist) | tmpfs (gone on stop) |
| Superusers | `AA_ADMIN_*`, `AA_TRUST_STORE_ADMIN_*` | `AA_TEST_ADMIN_*`, `AA_TEST_TRUST_STORE_ADMIN_*` |
| Databases | `auditanchor_dev`, `auditanchor_trust_dev` | `auditanchor_test`, `auditanchor_trust_test` |

```powershell
.\scripts\windows\dev-env.ps1 -Action up                 # start, wait healthy, bootstrap, verify
.\scripts\windows\dev-env.ps1 -Action status
.\scripts\windows\dev-env.ps1 -Action logs
.\scripts\windows\dev-env.ps1 -Action down               # keeps dev data
.\scripts\windows\dev-env.ps1 -Action reset              # deletes dev data (asks first)
.\scripts\windows\dev-env.ps1 -Action up -Profile test   # the disposable test stack
```

`up` runs `bootstrap-db` for both servers and `check-db`. Expected output ends with three `OK`
lines: `app`, `trust-reader` (`read_only=yes`) and `trust-store`. Bootstrap is idempotent; re-running
re-asserts every privilege and rotates the role passwords from your `.env`.

Why Docker and not a native install: reproducible, disposable, two truly separate servers (roles
and superusers are server-wide in PostgreSQL), and dev/test isolation by construction. The cost is
that it models root-level (level 4) attacks less faithfully; see D-019.

**Security properties of the dev containers:** ports bind to loopback only; `scram-sha-256`
authentication only; no credentials in Compose files; `no-new-privileges`. There is **no TLS**
(loopback only; the loader refuses weak TLS for non-loopback hosts). Both containers share one
workstation, so this is not a security boundary.

## 4. Configuration reference

The templates `.env.example` / `.env.test.example` are commented. Key rules enforced by the loader
(`python -m auditanchor check-config`):

* all passwords present, at least 12 characters, not placeholders;
* identifiers (roles, databases) lowercase letters, digits, underscore; all role names distinct;
* test database names end in `_test`, dev names do not;
* non-loopback hosts require `sslmode` of `require`, `verify-ca` or `verify-full`;
* signing-key and witness paths are **absolute** (`C:\...`); the key file is never read in Phase 1;
* the trust store must be a different database from the audited one.

Real environment variables override `.env` values (PowerShell: `$env:AA_LOG_LEVEL = "DEBUG"`).

## 5. Deployment separation (guidance for real deployments)

| Host | May hold | Must NOT hold |
|------|----------|---------------|
| Database host | `AA_DB_*`, `AA_APP_USER/PASSWORD`, `AA_OWNER_ROLE` | signing key, trust-reader/trust-store passwords, any admin password |
| Trust host | `AA_DB_*` (to reach the database host), `AA_TRUST_READER_*`, `AA_TRUST_STORE_*`, `AA_SIGNING_KEY_PATH`, `AA_WITNESS_DIR` | application password, any admin password |
| Bootstrap workstation | `AA_ADMIN_*`, `AA_TRUST_STORE_ADMIN_*` + role passwords, only while bootstrapping | long-lived copies |

Check a host with `python -m auditanchor check-config --role db-host --strict-separation` (or
`--role trust-host`). Hardened server settings: `config/postgresql/*.example.conf`.

## 6. Running the tests

See [testing.md](testing.md). Short form: `scripts\windows\run-tests.ps1 [-Integration]`.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `running scripts is disabled on this system` | Use `powershell -ExecutionPolicy Bypass -File ...` or `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. |
| `The Docker engine is not running` | Start Docker Desktop; wait for "Engine running". If it will not start: enable virtualization in BIOS/UEFI, run `wsl --update`, then `wsl --status`. |
| `port is already allocated` / `bind: ... only one usage of each socket address` | Something else uses 54321/54322 (or 54331/54332). Change `AA_DB_PORT` / `AA_TRUST_STORE_PORT` (and the `_TEST_` ones) in the env file, then `down` and `up` again. Find the owner: `Get-NetTCPConnection -LocalPort 54321`. |
| `required variable AA_..._PASSWORD is missing a value` | Compose could not read the env file: run from the repository root, use the scripts, and check the file exists. |
| `password authentication failed` after editing `.env` passwords | Dev data persists with the *old* admin password. `dev-env.ps1 -Action reset`, then `up`. (Role passwords are rotated by bootstrap; the container superuser password is fixed at first start.) |
| `cannot connect ... Connection refused` | Containers not running/healthy: `dev-env.ps1 -Action status` / `-Action logs`. |
| `... is still a template placeholder` / `must be at least 12 characters` | A `REPLACE_ME` or short password remains. Re-run `setup.ps1 -Force` (rotates all passwords) or edit the file. |
| `... must be an absolute path` | `AA_SIGNING_KEY_PATH` / `AA_WITNESS_DIR` need a drive letter, e.g. `C:\AuditAnchor\trust\signing_key.pem`. |
| `initdb: ... permission denied` or data directory errors | Do not bind-mount an NTFS folder as the data directory; the Compose files use Docker volumes on purpose. |
| `exec ... no such file or directory` in a container, or garbled `.sh`/`.sql` | CRLF line endings. Re-checkout after `git config core.autocrlf true` (the repo's `.gitattributes` handles this). |
| `the bootstrap account must be a PostgreSQL superuser` | `AA_ADMIN_USER` / `AA_TRUST_STORE_ADMIN_USER` do not match the container's `POSTGRES_USER` (both come from the same variables). |
| `... is a superuser session; refusing` | Application or reader credentials point at a superuser. |
| `... is not read-only` | Re-run `bootstrap-db --component db-host`. |
| `ModuleNotFoundError: auditanchor` | Activate `.venv` (`.venv\Scripts\Activate.ps1`) or run `setup.ps1`. |
| `UnicodeDecodeError` / first variable ignored in `.env` | The file was saved with a BOM or non-UTF-8 encoding by an editor. Save as UTF-8 **without BOM**. |
| Windows Defender / VPN breaks Docker networking | Loopback ports are used; if `127.0.0.1:<port>` is unreachable, check `docker ps` port mappings and try `wsl --shutdown` then restart Docker Desktop. |
