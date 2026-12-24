# Running the tests

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\run-tests.ps1                # ruff + unit + smoke
powershell -ExecutionPolicy Bypass -File scripts\windows\run-tests.ps1 -Integration   # + Docker test stack
```

Or directly, inside the virtual environment:

```powershell
pytest                          # everything; integration tests skip without a configured server
pytest -m unit                  # pure logic and repository checks, no services
pytest -m smoke                 # runs the real CLI in a subprocess with a clean environment
pytest -m integration           # needs the PostgreSQL test servers
ruff check . ; ruff format --check .
```

## Integration tests

1. `scripts\windows\setup.ps1` (creates `.env.test`).
2. `scripts\windows\dev-env.ps1 -Action up -Profile test` starts two disposable PostgreSQL
   servers (database host on 54331, trust host on 54332) and bootstraps them.
3. Run with the server required to be present:

```powershell
$env:AA_REQUIRE_INTEGRATION = "1"; pytest -m integration -ra; Remove-Item Env:\AA_REQUIRE_INTEGRATION
```

`run-tests.ps1 -Integration` does steps 2-3 and then stops the stack (`-KeepRunning` leaves it up).
The session fixture bootstraps the **test** databases and then probes them.

| Situation | Result |
|-----------|--------|
| No `AA_TEST_*` variables | skipped, reason printed (`-ra`) |
| Variables present but invalid | **fails** |
| Server unreachable | skipped; **fails** with `AA_REQUIRE_INTEGRATION=1` |

Use `AA_REQUIRE_INTEGRATION=1` in CI so a missing database can never look like a pass.
`AA_TEST_SKIP_BOOTSTRAP=1` audits the servers *as they are*, without re-asserting the expected state
first; use it to detect privilege drift.

## What the suites cover

| Suite | Files | Covers |
|-------|-------|--------|
| unit | `test_config.py`, `test_redaction.py`, `test_bootstrap_sql.py` | validation rules, per-host administrators, secret masking, SQL templating safety |
| unit | `test_repo_hygiene.py` | templates hold only placeholders, Compose ports are loopback-only, no literal credentials, dev/test stacks do not collide, `.gitignore` protects secrets |
| smoke | `test_smoke.py` | CLI starts, exit codes, no secret in output, clean failure when DB unreachable |
| integration | `test_connectivity.py` | real logins, superuser refusal, wrong password leaks nothing |
| integration | `test_roles_least_privilege.py` | role attributes, SCRAM storage, schema/table privileges, host separation, idempotency |
| integration | `test_pg_assumptions.py` | proposal's `session_replication_role` claim (decision D-009) |

Not covered by automated tests: the PowerShell scripts' Docker interaction and Docker Compose
runtime behaviour (see `phase-1-report.md`).
