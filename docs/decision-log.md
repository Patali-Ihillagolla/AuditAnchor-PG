# Technical Decision Log

Format: **Status** (Accepted / Open / Deferred), **Context**, **Decision**, **Consequences**.
Add new decisions at the end; never rewrite history, supersede instead.

| ID | Title | Status |
|----|-------|--------|
| D-001 | Language, driver and runtime versions | Accepted |
| D-002 | Repository layout | Accepted |
| D-003 | Configuration from environment variables | Accepted |
| D-004 | One configuration loader per deployment role | Accepted |
| D-005 | Database role model and privileges | Accepted |
| D-006 | Development/test isolation | Accepted |
| D-007 | Bootstrap approach | Accepted |
| D-008 | Signing key handling in Phase 1 | Accepted |
| D-009 | Validation of the `session_replication_role` claim | Accepted (verified) |
| D-010 | Trust reader access to application data | **Open** |
| D-011 | Reconciler rules R1-R5 and `xmin` feasibility | **Open** |
| D-012 | Level-2 (DBA) chain recomputation | **Open** |
| D-013 | TLS policy | Accepted |
| D-014 | Checkpoint cadence and the vulnerability window | **Open** |
| D-015 | Testing strategy | Accepted |
| D-016 | Tooling, dependencies and support claims | Accepted |
| D-017 | Logging and redaction | Accepted |
| D-018 | Target platform: Windows 11 | Accepted |
| D-019 | PostgreSQL in Docker: two servers, dev and test stacks | Accepted |
| D-020 | One bootstrap administrator per host | Accepted |
| D-021 | Secret-file protection on Windows | Accepted (limitation documented) |

---

## D-001 Language, driver and runtime versions
**Context.** The proposal does not mandate a language. The project needs trust-host services, an
attack harness and PostgreSQL access.
**Decision.** Python with `psycopg` 3 (`psycopg[binary]`). Python was chosen for rapid, readable
security tooling and because psycopg 3 exposes libpq's client-side password hashing
(`encrypt_password`), which D-007 needs. `python-dotenv` is the only other runtime dependency.
**Consequences.** `requires-python >= 3.10`. Verified only on Python 3.13 / PostgreSQL 16.15 (D-016).
Alternatives considered: Go (static binaries, more boilerplate for a student project), psycopg2
(no server-side-binding, older API).

## D-002 Repository layout
**Decision.** `src/` layout (prevents accidental imports of the working tree), SQL in a top-level
`db/sql/` as numbered, idempotent scripts (`NNN_name.sql`), docs in `docs/`, example server config
in `config/`, helper scripts in `scripts/`, tests split into `unit/`, `integration/`, `smoke/`.
**Consequences.** `bootstrap-db` needs a source checkout (`pip install -e .`), because `db/sql/` is
not packaged in the wheel. This is deliberate for a project whose scripts students must read.

## D-003 Configuration from environment variables
**Context.** Requirement: no hard-coded credentials, secrets never committed.
**Decision.** All configuration comes from environment variables. A git-ignored `.env`
(`.env.test`) is a *development convenience*; real environment variables override it. Files are
rejected if group/other-readable (POSIX). Values are read literally (`interpolate=False`) so a `$`
in a password is not silently rewritten. Placeholders (`REPLACE_ME`...) and passwords under 12
characters are rejected. All problems are reported together; messages never contain secret values.
**Consequences.** Safe by default; first-time setup requires `chmod 600` (documented). The
12-character minimum is a floor, not a recommendation: generate with `secrets.token_urlsafe(24)`.

## D-004 One configuration loader per deployment role
**Context.** Proposal Figure 2: database host and trust host are separate machines and
administrators; the signing key must never be on the database host.
**Decision.** Separate loaders: `load_database_host_config`, `load_trust_host_config`, and bootstrap
settings. Each parses only its own variables. `--strict-separation` additionally fails if the other
host's secrets are present in the environment.
**Consequences.** A dev `.env` holds everything (one machine); production hosts receive only their
own variables. Separation is enforced by construction (no key field exists on the database-host
config) and by an explicit check, but cannot prove how an operator deploys files.

## D-005 Database role model and privileges
**Decision.** Four roles per profile:

| Role | Login | Purpose | Privileges |
|------|-------|---------|-----------|
| `aa_owner` | no, no password | Owns schemas and (from P2) all objects in them | owner |
| `aa_app` | yes | The application | `USAGE` on `app`, default DML on tables the owner creates in `app`; **nothing** on `audit` |
| `aa_trust_reader` | yes, `default_transaction_read_only=on` | Used by the trust host | `USAGE` on `audit` + default `SELECT` there; **nothing** on `app` (D-010) |
| bootstrap admin | yes (superuser) | `bootstrap-db` only | not used at runtime |

All login roles are created `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION
NOBYPASSRLS`. `PUBLIC` is revoked on the databases and on the `public` schema. Bootstrap re-runs
re-assert every privilege and explicitly revoke the ones that must not exist, so drift is corrected.
**Consequences.** Nobody logs in as the owner; Phase 2 applies owner-level changes with
`SET ROLE aa_owner` from the bootstrap account. Row-level security is not used in Phase 1.

## D-006 Development/test isolation
**Context.** Roles are cluster-wide in PostgreSQL, so dev and test sharing a cluster would also
share roles and passwords.
**Decision.** Profiles `dev` (`AA_*`, `.env`) and `test` (`AA_TEST_*`, `.env.test`), different default
role names (`aa_test_*`), and a guard: test database names must end in `_test` and dev names must
not. Integration tests only ever run DDL inside rolled-back transactions.
**Consequences.** A mistyped `.env.test` cannot point the tests at a development database.

## D-007 Bootstrap approach
**Decision.** `bootstrap-db` connects as a **superuser** (the only configuration tested; non-superuser
`CREATEROLE` semantics changed in PostgreSQL 16 and are untested here), is fully idempotent, and
renders SQL templates only with identifiers validated against `^[a-z_][a-z0-9_]{0,62}$` and quoted.
Passwords are hashed client-side (SCRAM-SHA-256 via libpq) so plaintext never appears in the server
log, `pg_stat_activity` or statement logging.
**Consequences.** Re-running rotates passwords and re-asserts privileges. The superuser credentials
are used only for this command and the optional dev-cluster script.

## D-008 Signing key handling in Phase 1
**Decision.** No key generation, loading or signing code in Phase 1. The proposal's Ed25519 choice is
retained; the `cryptography` dependency is deferred to Phase 3. Phase 1 only validates that
`*_SIGNING_KEY_PATH` is absolute and, if the file exists, not group/other-accessible, and **never
opens the file** (tested).
**Consequences.** The key location contract (trust host only) exists before any key does.

## D-009 Validation of the `session_replication_role` claim
**Context.** The proposal says that setting `session_replication_role = 'replica'` disables "all
normal triggers" so changes go unlogged.
**Findings (PostgreSQL 16.15, automated):**
1. Ordinary triggers are suppressed in replica mode - claim confirmed.
2. Triggers marked `ENABLE ALWAYS` **still fire** in replica mode.
3. A superuser can still `DISABLE TRIGGER` even an `ENABLE ALWAYS` trigger; the catalog records it
   (`pg_trigger.tgenabled = 'D'`).
4. A non-superuser cannot change `session_replication_role` (`InsufficientPrivilege`).
**Decision.** Phase 2 capture triggers will be `ENABLE ALWAYS`. This removes the replica-mode bypass
(A8) but **not** A7/A9, so the reconciler remains necessary.
**Consequences.** On PostgreSQL 15+ the privilege to set this parameter can be delegated
(`GRANT SET ON PARAMETER`); audit such grants.

## D-010 Trust reader access to application data - OPEN
**Context.** The reconciler (Phase 4) wants row counts and `xmin` of application rows to spot changes
made without triggers. That requires reading application tables, which pulls personal data across the
database boundary and conflicts with the research question's privacy requirement.
**Options.** (a) `SELECT` on `app` for the reader; (b) column-restricted views; (c)
`SECURITY DEFINER` functions owned by `aa_owner` that return only counts/`xmin` aggregates (note a
superuser can replace them, so their definitions must be baselined).
**Phase 1 position.** No access to `app` is granted (test: `expect_denied(... app.probe_rows)`).
Decide after the `xmin` feasibility result (D-011).

## D-011 Reconciler rules R1-R5 and `xmin` feasibility - OPEN
**Context.** The proposal refers to rules R1-R5 (and "report R3 as a negative result" if the proofs
of concept fail) but never defines them. `xmin` is a 32-bit id, is replaced by a frozen marker by
`VACUUM`, wraps around, and identifies the *last writing transaction*, not the content.
**Decision.** Phase 1 does **not** invent R1-R5. They are to be specified with the supervisor in
Phase 2 (milestone M2 "xmin feasibility decided"). Benign control C2 exists specifically to expose
`VACUUM FREEZE` false positives.

## D-012 Level-2 (DBA) chain recomputation - OPEN
**Context.** The proposal expects a DBA to be "caught by broken hash links", and assigns "rebuilds
entire audit hash chains" to the superuser. But any role that may `UPDATE` audit rows can also
recompute an unkeyed, public SHA-256 chain.
**Implication.** Hash links catch only *naive* edits (A3-A5). A rebuilt chain is caught only by an
anchor (A10), at any privilege level with write access.
**Options for Phase 2/3.** Grant `INSERT` only (no `UPDATE`/`DELETE`) to every role except the owner;
consider including a trust-host-held secret or the previous *anchored* head in the chain input.
Re-state the Level-2 outcome in the final report accordingly.

## D-013 TLS policy
**Decision.** Non-loopback hosts must use `sslmode` of `require`, `verify-ca` or `verify-full`
(default `verify-full`); `disable/allow/prefer` are rejected. Loopback defaults to `prefer`.
**Consequences.** The loopback development cluster runs **without TLS** (shown as `tls=no`). The
remote/TLS code path is covered by configuration unit tests but **has not been exercised against a
TLS-enabled server** in Phase 1.

## D-014 Checkpoint cadence and the vulnerability window - OPEN
**Context.** Entries are only protected against a superuser once an external checkpoint covers
them (A11). The proposal's "bounded detection delay" is therefore also a bounded vulnerability
window.
**Direction.** The trust host can poll stream heads often and record each observed `(seq, hash)` in
its own store; the window then equals the polling interval. Choose the interval from measurements in
Phase 6 and report it explicitly.

## D-015 Testing strategy
**Decision.** `pytest` with markers `unit`, `integration`, `smoke`. Integration tests: no `AA_TEST_*`
configuration -> *skipped* (reason printed); configuration present but invalid -> *fail*; server
unreachable -> skipped, or *fail* when `AA_REQUIRE_INTEGRATION=1`. A skip is never reported as a
pass. Probes run inside rolled-back transactions. `AA_TEST_SKIP_BOOTSTRAP=1` audits a cluster
without first re-asserting its state.
**Rationale.** During Phase 1 verification the integration fixture's own bootstrap initially hid
deliberately injected privilege drift; the skip switch plus mutation checks (see
`phase-1-report.md`) were added to prove the tests can fail.

## D-016 Tooling, dependencies and support claims
**Decision.** `ruff` for lint and format (`E,F,I,B,UP,S,SIM,C4`). Runtime dependencies are limited to
`psycopg[binary]` and `python-dotenv`. **Verified combination:** Python 3.13, PostgreSQL 16.15,
psycopg 3.3.10, pytest 9.1.1, ruff 0.17.7. Python >= 3.10 and PostgreSQL >= 14 are *targets*, not
verified claims. `psycopg[binary]` is a development convenience; production deployments should build
against the system libpq.

## D-017 Logging and redaction
**Decision.** Credentials are wrapped in `Secret` (masked in `repr`/`str`/f-strings, unpicklable) and
logs pass through a redacting filter (known secret values, `password=...`, `scheme://user:pw@`).
**Limits.** Redaction is defence in depth, not a guarantee: a transformed secret (for example
base64-encoded) will not be recognised, and `bootstrap-db` deliberately logs only role and
database *names*.

## D-018 Target platform: Windows 11
**Context.** The supervisor-facing developer works on Windows 11. The first Phase 1 baseline was
built and verified on Linux; the owner then confirmed Windows 11 as the target.
**Decision.** Windows 11 with Docker Desktop (WSL 2 backend) is the supported development platform.
Operational scripts are PowerShell (`scripts/windows/`, compatible with Windows PowerShell 5.1 and
PowerShell 7). The Python code is platform-neutral (`pathlib`, no shell calls) and the unit tests
build absolute paths from the OS temp directory so they hold on Windows. The Linux helper
`scripts/linux/dev_postgres.sh` is kept only as an unsupported convenience; it is how the
integration tests were exercised in the Linux build sandbox where Docker was unavailable.
**Consequences.** Setup instructions, line-ending rules (`.gitattributes`), and troubleshooting
target Windows. The Windows scripts and Docker stacks were first checked on Linux (parse check, PowerShell 7) and
then run successfully on the owner's Windows 11 + Docker Desktop machine (`phase-1-report.md`).

## D-019 PostgreSQL in Docker: two servers, dev and test stacks
**Context.** The proposal separates a database host from a trust host with different
administrators. A single server with two databases cannot model that (roles, superusers and
`pg_hba` are server-wide).
**Decision.** Run two official `postgres:16` containers per profile: `db-host` (audited database)
and `trust-host` (trust store), each with its own volume, network, superuser and password. Ports
are published on `127.0.0.1` only. The dev stack (`docker/compose.dev.yml`) uses named volumes and
ports 54321/54322; the test stack (`docker/compose.test.yml`) uses tmpfs, ports 54331/54332, other
container/project/network names, and `fsync=off` for speed. Both use `scram-sha-256` and never
`trust` authentication. Named volumes (inside the WSL 2 VM), not NTFS bind mounts, hold data.
No credentials appear in the Compose files; they are required from `.env`/`.env.test`
(`${VAR:?message}`).
**Trade-offs.** Docker gives reproducible, disposable, parallel dev/test servers and a realistic
two-server topology. It is less faithful than a native install for root-level attack scenarios
(A-series level 4 file/OS tampering) because the container filesystem and the "root" of the host are
one workstation; those scenarios are evaluated in Phase 6 and may need a native or VM-based setup.
**Consequences.** Both containers share one workstation: not a security boundary (threat model R-7).
The image tag is pinned to the major version only; pin a digest for reproducible research results
in Phase 6.

## D-020 One bootstrap administrator per host
**Decision.** `AA_ADMIN_*` administers the database host; optional
`AA_TRUST_STORE_ADMIN_USER/PASSWORD` administers the trust-host server and falls back to `AA_ADMIN_*`
when unset (single-server setups). Docker requires the separate pair. `--strict-separation` rejects
`ADMIN_PASSWORD` and `TRUST_STORE_ADMIN_PASSWORD` on both runtime hosts.
**Consequences.** Compromise of the database-host administrator no longer yields the trust-host
administrator credential in the supported setup. Admin role names must differ from all runtime roles.

## D-021 Secret-file protection on Windows
**Context.** The POSIX mode check (`chmod 600`) does not exist on Windows; NTFS uses ACLs.
**Decision.** The loader's permission check stays POSIX-only and **does not verify NTFS ACLs**.
`scripts/windows/setup.ps1` creates `.env`/`.env.test` with generated random passwords and applies
`icacls /inheritance:r` granting access to the current user only. A manually created file on
Windows is not checked.
**Consequences.** On Windows, protection of secret files is a setup-script convention, not an
enforced invariant. A Windows ACL verifier is a possible later hardening. `.env` files are
git-ignored and `.gitattributes` keeps scripts at the right line endings.

