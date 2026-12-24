# Architecture (Phase 1 foundation)

AuditAnchor-PG is a *tamper-evident* audit system for single-organisation PostgreSQL deployments
(proposal: hash-chained logs, independent checkpoint anchoring, metadata reconciliation). Phase 1
builds the foundation those mechanisms will sit on. It contains **no audit capture or verification
logic yet**; see `roadmap.md` for what each later phase adds.

## 1. Deployment view

```
            DATABASE HOST (assumed under attack)                TRUST HOST (separate machine + admin)
 +-----------------------------------------------+      +----------------------------------------------+
 |  PostgreSQL: database "auditanchor"           |      |  PostgreSQL: database "auditanchor_trust"    |
 |    schema app    <- aa_app  (DML)             |      |    (trust store; schema arrives in Phase 3)  |
 |    schema audit  <- aa_owner (owns)           |      |                                              |
 |                     aa_trust_reader (SELECT) -+--TLS-+-> read-only connection from trust host      |
 |                     aa_app: NO ACCESS         |      |  future: verifier, reconciler, checkpoint    |
 |                                               |      |  service, Ed25519 signing key (this host ONLY)|
 +-----------------------------------------------+      +----------------------+-----------------------+
                                                                                 | signed checkpoint digest
                                                                       witness store      RFC 3161 TSA
```

Rules baked into Phase 1:

* The trust host connects to the database host only as `aa_trust_reader` (read-only sessions).
* The signing key lives only on the trust host. The database-host configuration has no field for it.
* Development models the two hosts as two separate PostgreSQL containers (`db-host`,
  `trust-host`) on one workstation, each with its own administrator, volume and network
  (D-019, D-020). That is a convenience, **not** a security boundary (`threat-model.md`, R-7).

```
 Windows 11 workstation (Docker Desktop, WSL 2)
 +----------------------------------+      +-----------------------------------+
 | container db-host   (postgres 16)|      | container trust-host (postgres 16)|
 |  127.0.0.1:54321  (test: 54331)  |      |  127.0.0.1:54322  (test: 54332)   |
 |  db auditanchor_dev  admin A     |      |  db auditanchor_trust_dev admin B |
 +----------------------------------+      +-----------------------------------+
        ^  aa_app / aa_trust_reader                    ^  aa_trust_store
        +--------------- Python tooling (.venv, auditanchor CLI) ----------------+
```

## 2. Code layout

```
src/auditanchor/
  config.py         env -> validated, immutable settings; one loader per deployment role
  redaction.py      Secret wrapper, log redaction filter
  logging_setup.py  stderr logging that always passes through the redactor
  db.py             psycopg connect(), check_connection() privilege self-checks
  bootstrap.py      roles, databases, schemas, grants (idempotent, superuser)
  cli.py            python -m auditanchor {version,check-config,check-db,bootstrap-db}
  errors.py         exception hierarchy (messages never contain secrets)
db/sql/             010_schemas.sql, 020_privileges.sql  (numbered, idempotent)
docker/             compose.dev.yml, compose.test.yml (two PostgreSQL servers per profile)
scripts/windows/    setup.ps1, dev-env.ps1, run-tests.ps1 (supported); scripts/linux/ (unsupported helper)
config/postgresql/  pg_hba / postgresql.conf examples
tests/              unit/ (78)   smoke/ (7)   integration/ (26, need PostgreSQL)
docs/               threat-model, decision-log, architecture, setup, roadmap, phase-1-report
```

Planned (not present yet), added phase by phase:

| Package | Runs on | Phase |
|---------|---------|-------|
| `capture/` (trigger DDL generation) and `chain/` (hash definitions) | database host | 2 |
| `verify/`, `checkpoint/`, `anchors/` (witness store) | trust host | 3 |
| `reconcile/`, `anchors/rfc3161` | trust host | 4 |
| `lifecycle/` (partitioning, archiving, HMAC masking) | both | 5 |
| `attacks/`, `bench/` | test harness | 2-6 |

## 3. Configuration flow

```
.env / .env.test  (git-ignored, mode 600)        process environment
          \_______________  merge  ______________/   (environment wins)
                           |
                 load_environment(profile)
                           |
        +------------------+---------------------+---------------------+
 load_database_host_   load_trust_host_       load_db_host_         load_trust_store_
 config (app role)     config (reader, store, bootstrap_settings     bootstrap_settings
                       key path, witness)     (admin + both roles)
                           |
        immutable dataclasses; passwords are `Secret`; all problems reported together
```

Profiles: `dev` reads `AA_*`, `test` reads `AA_TEST_*`. Test database names must end in `_test`.

## 4. Privilege matrix (what `bootstrap-db` establishes)

| Principal | `app` schema | `audit` schema | `public` schema | Other |
|-----------|--------------|----------------|-----------------|-------|
| `aa_owner` (NOLOGIN) | owns | owns | none | owns the database |
| `aa_app` | `USAGE`, DML on owner-created tables | **none**, incl. no default privileges | none | `CONNECT` |
| `aa_trust_reader` | **none** (open decision D-010) | `USAGE`, `SELECT` on owner-created tables | none | `CONNECT`; sessions read-only by default |
| `PUBLIC` | none | none | none | `CONNECT` revoked |
| trust-store role | n/a | n/a | n/a | owns its own database only; `PUBLIC` revoked |

Verified by `tests/integration/test_roles_least_privilege.py`. Phase 1 has no real audit tables, so
those tests create probe tables inside rolled-back transactions.

## 5. Initial security decisions (summary)

Full reasoning is in `decision-log.md`.

1. Credentials only via environment variables; secrets are masked in reprs and logs (D-003, D-017).
2. Per-role configuration loaders; separation of duties is checkable (`--strict-separation`) (D-004).
3. Least-privilege roles, `PUBLIC` revoked, privileges re-asserted on every bootstrap (D-005).
4. Client-side SCRAM hashing of role passwords (D-007).
5. TLS required for non-loopback connections (D-013).
6. Capture triggers will be `ENABLE ALWAYS`, based on a verified PostgreSQL behaviour (D-009).
7. The system is tamper-*evident*: it does not claim prevention against privileged insiders.
