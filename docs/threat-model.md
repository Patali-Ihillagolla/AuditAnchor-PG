# AuditAnchor-PG Threat Model

Status: **Phase 1 draft, awaiting supervisor approval** (proposal milestone M1: "formal threat model
and attack list approved by supervisor").

This document is honest about what exists. **Phase 1 implements the privilege foundation only.
No tamper-evidence mechanism (capture, hash chain, checkpoint, reconciler) exists yet**, so
none of the detection outcomes below can be claimed as working today.

## 0. Reading guide

Status tags used throughout:

| Tag | Meaning |
|-----|---------|
| **IMPLEMENTED (P1)** | Exists in this repository and is exercised by a named automated test |
| **PARTIAL (P1)** | A necessary building block exists; the mechanism itself is a later phase |
| **PLANNED (Pn)** | Not implemented; scheduled for phase *n* (see `roadmap.md`) |
| **ACCEPTED RISK** | Known limitation that the design does not remove |
| **OUT OF SCOPE** | Excluded by the proposal |

Outcome vocabulary for attacks: **PREVENTED** (privileges stop it), **DETECTED** (a verifier reports
it), **DETECTED-LATE** (only after the next checkpoint/verification cycle), **NOT DETECTABLE**
(documented residual risk).

> **Provenance note.** The proposal states "14 automated attack scripts and 2 benign control tests"
> and "rules R1-R5", but does not enumerate them. The catalogue in section 5 (A1-A14, C1-C2) was
> designed in Phase 1 from the proposal's four attacker levels and mechanisms, and **must be
> confirmed by the supervisor**. Rules R1-R5 are not defined anywhere in the proposal and are
> **not invented here**; their definition is a Phase 4 task (decision-log D-011).

## 1. System under protection

A single-organisation PostgreSQL deployment (proposal section 1.2). Two environments:

```
 DATABASE HOST (assumed under attack)                 TRUST HOST (separate machine, separate admin)
 sessions -> audited tables -> capture triggers  -->  reconciler / verifier / trust store
              -> audit schema (chained, INSERT-only)  checkpoint service + Ed25519 signer
                                                       -> witness store (append-only) + RFC 3161 TSA
```

The trust host reads the database host through a read-only role; the signing key never exists on the
database host (proposal Figure 2).

## 2. Assets and security goals

| ID | Goal | Meaning |
|----|------|---------|
| G1 | Integrity of audit records | Changing, deleting or reordering a logged entry is noticed |
| G2 | Completeness of capture | A data change that bypassed logging is noticed |
| G3 | Authenticity of checkpoints | Checkpoints can only be produced by the holder of the signing key and cannot be back-dated |
| G4 | Bounded detection delay | Tampering is reported within a known, configurable time |
| G5 | Confidentiality of personal data in audit data | Sensitive columns are masked and not exposed outside the database boundary |
| G6 | Verifiable lifecycle | Archiving/partitioning/masking does not break verification |

**Non-goals** (proposal "out of scope"): real-time attack blocking, AI/ML anomaly detection, raw WAL
parsing, multi-node public blockchain / distributed HA, legal admissibility. The system is
**tamper-evident, not tamper-proof**: it detects attacks after they happen.

## 3. Trust assumptions

1. The **trust host is not compromised** at the same time as the database host, and its administrator
   does not collude with the database administrator. (If both fall, the design offers no protection.)
2. The **witness store** is append-only from the database host's point of view, and the RFC 3161
   authority is honest and its certificate chain is validated (Phase 4).
3. The **signing key** lives only on the trust host (proposal Figure 2). Phase 1 enforces this
   structurally: the database-host configuration has no signing-key setting, and
   `check-config --strict-separation` rejects a database host that has one (see SC-08).
4. The audit algorithm is public (Kerckhoffs); security rests on keys and on independent anchors, not
   on secrecy of the chain format.
5. Clocks: the trust host's clock is reasonably accurate; the RFC 3161 token provides the
   independent time reference.

## 4. Attacker privilege levels

Definitions follow the proposal (section 2.3). Concrete PostgreSQL meaning in this project:

| Level | Name | Capabilities (proposal) | PostgreSQL realisation in this project | Expected security outcome (proposal) |
|-------|------|--------------------------|----------------------------------------|--------------------------------------|
| 1 | App user | Modifies application tables through web/client software | Role `aa_app`: DML on schema `app`, **no access to schema `audit`** | Logged normally; completely barred from the audit schema |
| 2 | DBA | Edits or deletes audit rows; changes roles and permissions | Non-superuser administrator with write access to audit tables and `CREATEROLE`/grant ability (modelled in Phase 2) | Caught by broken hash-chain links or sequence gaps |
| 3 | Superuser | Bypasses/drops triggers; rebuilds entire audit hash chains | PostgreSQL superuser | Caught by anchor digest mismatches and metadata cross-checks |
| 4 | Root / server owner | Controls the host OS; stops services, restores old backups, steals signing keys | OS root on the database host (and, in A14, a leaked key) | Caught by anchor-state mismatches, missing-heartbeat alerts, key-rotation logs |

### 4.1 Points where the proposal's assumptions need validation

These are *not* disagreements with the proposal's goals; they are places where the stated outcome is
only true under an extra condition. Details are in the decision log.

| # | Issue | Why it matters | Where handled |
|---|-------|----------------|---------------|
| V1 | `session_replication_role = 'replica'` disables *ordinary* triggers, but triggers marked `ENABLE ALWAYS` still fire. A superuser can still `DISABLE TRIGGER` even those. | Changes the capture design: use `ENABLE ALWAYS` (closes A8) and keep the reconciler for A7/A9. **Verified on PostgreSQL 16 in Phase 1** (`test_pg_assumptions.py`). | D-009 |
| V2 | A Level-2 DBA who can `UPDATE` audit rows can also recompute an unkeyed SHA-256 chain. Hash links alone only catch *naive* edits. | The Level-2 outcome "caught by broken links" holds only for edits that do not rebuild the chain. A rebuilt chain is caught only by an anchor (A10), exactly like Level 3. | D-012 (Phase 2/3) |
| V3 | Tampering with entries newer than the last checkpoint, then rebuilding the chain, produces a state that a later checkpoint will simply anchor. | The "bounded detection delay" is really a bounded *vulnerability window*; see A11 and R-1. | D-014 (Phase 3) |
| V4 | `xmin` is a 32-bit transaction id that is frozen by `VACUUM` and wraps; it shows who last wrote a row version, not what was written. | The reconciler's row-metadata checks are heuristic; the proposal already schedules "xmin feasibility decided" at M2 and a "report R3 as a negative result" fallback. | D-011 (Phase 2/4) |

## 5. Attack scenarios and benign controls

"Phase" is when the executable attack script is delivered. "P1 status" is what exists **today**.

### 5.1 Level 1 - application user

| ID | Attack | Technique | Expected outcome | Phase | P1 status |
|----|--------|-----------|------------------|-------|-----------|
| A1 | Read or modify the audit trail through the application account | `SELECT/INSERT/UPDATE/DELETE/TRUNCATE/DROP` on `audit.*` as `aa_app` | **PREVENTED** (permission denied) | P2 | **IMPLEMENTED (P1)** for the privilege posture, tested on a probe table (`test_application_is_blocked_from_future_audit_tables`, `test_application_has_no_access_to_audit_schema`). Real audit tables and the attack script arrive in P2. |
| A2 | Disable capture from an ordinary session | `ALTER TABLE ... DISABLE TRIGGER`, `DROP TRIGGER`, `SET session_replication_role = replica` as `aa_app` | **PREVENTED** (not owner, not superuser) | P2 | **IMPLEMENTED (P1)** for `SET session_replication_role` and `DISABLE TRIGGER` / `DROP TABLE` denial (`test_unprivileged_roles_cannot_change_session_replication_role`, `test_application_can_use_app_schema_with_dml_only`). |

### 5.2 Level 2 - DBA

| ID | Attack | Technique | Expected outcome | Phase | P1 status |
|----|--------|-----------|------------------|-------|-----------|
| A3 | Alter the content of one audit entry (naive edit; hashes not recomputed) | `UPDATE audit.<stream> SET new_data = ...` | **DETECTED**: entry hash no longer matches its content / next entry's `prev_hash` breaks | P3 | PLANNED (P2 schema, P3 verifier) |
| A4 | Delete one audit entry from the middle of a stream | `DELETE FROM audit.<stream> WHERE seq = n` | **DETECTED**: sequence gap and broken link | P3 | PLANNED |
| A5 | Reorder entries (swap sequence numbers or timestamps) | `UPDATE ... SET seq = ...` | **DETECTED**: sequence/link verification fails | P3 | PLANNED |
| A6 | Wipe a stream or delete its most recent entries | `TRUNCATE`, `DROP TABLE`, or `DELETE` of a suffix | **DETECTED-LATE**: head sequence/hash regresses against the latest anchored checkpoint; missing stream vs. stream registry. A wipe before the first checkpoint is NOT DETECTABLE by anchors (see R-1). | P3 | PLANNED |

### 5.3 Level 3 - superuser

| ID | Attack | Technique | Expected outcome | Phase | P1 status |
|----|--------|-----------|------------------|-------|-----------|
| A7 | Change audited data with capture off, then restore capture | `ALTER TABLE ... DISABLE TRIGGER`, change rows, `ENABLE TRIGGER` | **DETECTED-LATE (heuristic)**: reconciler compares catalog trigger state and row metadata/counts against the log. A change whose trigger state is restored before the next reconciliation depends on row-metadata evidence only (V4). | P4 | **PARTIAL (P1)**: the disabled state is visible in `pg_trigger.tgenabled` (`test_superuser_can_still_disable_an_always_trigger`). |
| A8 | Bypass capture using replica mode | `SET session_replication_role = replica` then modify data | **PREVENTED for ENABLE ALWAYS triggers** (change is still logged). For any trigger not marked ALWAYS: DETECTED-LATE by the reconciler. | P2 | **PARTIAL (P1)**: behaviour verified on PG 16 (`test_replica_mode_suppresses_ordinary_triggers`, `test_enable_always_trigger_still_fires_in_replica_mode`). |
| A9 | Neutralise capture by replacing the trigger function with a no-op or dropping the trigger | `CREATE OR REPLACE FUNCTION ... RETURN NEW`, `DROP TRIGGER` | **DETECTED-LATE**: reconciler compares trigger/function definitions to a baseline stored on the trust host | P4 | PLANNED |
| A10 | Edit an already-checkpointed entry and recompute every later hash | rewrite `entry_hash`/`prev_hash` for the rest of the stream | **DETECTED**: the rebuilt chain is internally valid but its digest differs from the signed, externally anchored checkpoint | P3 | PLANNED |
| A11 | Tamper with entries newer than the last checkpoint and rebuild the chain | as A10, but only past the last checkpoint | **NOT DETECTABLE** if finished before the next checkpoint: the next checkpoint anchors the tampered state. Scenario exists to *measure* the vulnerability window (checkpoint interval + polling delay). | P3/P6 | PLANNED; ACCEPTED RISK R-1 |

### 5.4 Level 4 - root / server owner

| ID | Attack | Technique | Expected outcome | Phase | P1 status |
|----|--------|-----------|------------------|-------|-----------|
| A12 | Roll the whole database back to an older backup | restore a consistent older cluster copy (data and audit chain together) | **DETECTED**: internally consistent but *behind* the anchored/witnessed head ("anchor ahead of database") | P3 | PLANNED |
| A13 | Blind the trust host | stop PostgreSQL or the network path, revoke/rotate the reader credentials, edit `pg_hba.conf` | **DETECTED (absence)**: missing-heartbeat / verification-failed alert. Changes made during the blackout are only detectable once access is restored. | P4 | PLANNED |
| A14 | Use a stolen signing key to forge checkpoints | forge or fork checkpoints for earlier states | **DETECTED** while the witness store and the RFC 3161 authority are intact: a forged checkpoint conflicts with the witnessed copy (fork), cannot predate the trusted timestamp, and key changes appear in the rotation log. Not detectable if the trust host *and* witness store are also controlled (trust assumption 1). | P4 | PLANNED |

### 5.5 Benign controls (false-positive checks)

| ID | Scenario | Expected outcome | Phase | P1 status |
|----|----------|------------------|-------|-----------|
| C1 | Normal application workload: concurrent `INSERT/UPDATE/DELETE`, including rolled-back transactions | Every committed change captured exactly once, rolled-back changes leave no entry; verifier and reconciler report **zero findings** | P2/P3 | PLANNED |
| C2 | Legitimate maintenance: `VACUUM`/`VACUUM FREEZE`, `ANALYZE`, `REINDEX`, a read-only `pg_dump`, checkpoint-service restart, planned partition seal/archive and key rotation | **No findings** (or only informational events). Guards against the reconciler flagging normal `xmin` changes (V4). | P4/P5 | PLANNED |

## 6. Security controls

### 6.1 Implemented in Phase 1

| ID | Control | Mitigates | Evidence |
|----|---------|-----------|----------|
| SC-01 | Role separation: `NOLOGIN` owner, application role, read-only trust reader, none superuser/createdb/createrole/replication/bypassrls | A1, A2, A8 (non-superusers) | `test_roles_have_no_dangerous_attributes` |
| SC-02 | Application role has no `USAGE`/`CREATE` on schema `audit` and no default privileges there; explicit `REVOKE` on every bootstrap re-run | A1 | `test_application_has_no_access_to_audit_schema`, `test_no_default_privileges_for_application_in_audit_schema` |
| SC-03 | Trust reader: `default_transaction_read_only = on`, `SELECT` on `audit` only, nothing on `app` | Limits what a compromised trust reader can do | `test_trust_reader_*`, `test_real_trust_reader_session_rejects_writes` |
| SC-04 | `PUBLIC` revoked on the databases and the `public` schema; per-role `CONNECT` | Lateral movement | `test_roles_cannot_connect_to_each_others_databases`, `test_public_cannot_use_or_create_in_public_schema` |
| SC-05 | Client-side SCRAM-SHA-256 hashing of role passwords: plaintext never reaches the server or its logs | Credential exposure in server logs | `test_passwords_are_stored_as_scram_verifiers_never_plaintext` |
| SC-06 | Secrets only from environment/`.env` (git-ignored, mode-checked), `Secret` wrapper, log redaction | Secret leakage via repo, repr, logs | `tests/unit/test_redaction.py`, `test_config.py`, smoke tests |
| SC-07 | Config validation: TLS required off-loopback, distinct role names, test/dev isolation, trust store distinct from audited DB, no placeholder/short passwords | Misconfiguration | `tests/unit/test_config.py` |
| SC-08 | Signing key never on the database host *by construction*: no key setting in the database-host config; `--strict-separation` rejects foreign secrets; key path is validated but the key is never read | Key theft on database host | `test_database_host_config_has_no_trust_host_material`, `test_strict_separation_*`, `test_signing_key_content_is_never_read` |
| SC-09 | Session self-checks: `check-db` refuses superuser sessions for application/reader endpoints and verifies the reader is read-only | Silent over-privilege | `test_superuser_session_is_refused_unless_explicitly_allowed` |
| SC-10 | Executable validation of PostgreSQL behaviour the design depends on | Wrong design assumptions (V1) | `test_pg_assumptions.py` |
| SC-11 | Development servers: two separate PostgreSQL servers (one per host), `scram-sha-256` only, ports published on loopback, no credentials in Compose files, separate administrator per host | Credential reuse between hosts; accidental network exposure of dev databases | Static checks in `tests/unit/test_repo_hygiene.py`; separate-server behaviour in `test_roles_cannot_connect_to_each_others_databases` (run against two real servers). Container runtime itself not exercised, see `phase-1-report.md` |

### 6.2 Planned

| ID | Control | Phase | Addresses |
|----|---------|-------|-----------|
| SC-20 | Row-level capture triggers in the same transaction, marked `ENABLE ALWAYS` | P2 | G2, A8 |
| SC-21 | INSERT-only audit tables, per-table log streams, SHA-256 hash chain | P2 | A3-A5 |
| SC-22 | Full/incremental chain verifier on the trust host | P3 | A3-A6 |
| SC-23 | Ed25519-signed checkpoints, witness-file store anchor | P3 | A6, A10, A12 |
| SC-24 | Metadata reconciler (catalog baselines, row metadata, counts; rules R1-R5 to be defined) | P4 | A7, A9 |
| SC-25 | RFC 3161 timestamp anchor | P4 | A12, A14 |
| SC-26 | Heartbeat and verification-failure alerting | P4 | A13 |
| SC-27 | Monthly partition sealing, off-host archive, HMAC masking of sensitive columns | P5 | G5, G6, C2 |
| SC-28 | Key-rotation log | P3/P4 | A14 |

## 7. Residual risks (accepted, documented)

| ID | Risk | Notes |
|----|------|-------|
| R-1 | **Vulnerability window**: tampering with entries not yet covered by a checkpoint cannot be detected by anchors (A11, V3). | Mitigate by shortening the checkpoint/polling interval; measured in Phase 6. The window is the time from entry creation to the next anchoring. |
| R-2 | Compromise or collusion of the trust host (and witness store) defeats detection. | Trust assumption 1. Operational controls (separate administrator, hardening, backups of the key). |
| R-3 | Unlogged changes by root at file level (editing data files with the server stopped) bypass triggers entirely. | Only heuristic detection by the reconciler; data-page checksums (`initdb --data-checksums`) may help and are not part of Phase 1. |
| R-4 | Confidentiality of data from a root attacker on the database host is out of scope. | The design protects *integrity*, not secrecy. |
| R-5 | Denial of service on the database host or trust host. | Only detected (heartbeat), not prevented. |
| R-6 | Reconciler false negatives/positives (V4). | Quantified in experiments; R3 may be reported as a negative result as the proposal allows. |
| R-7 | Development setup colocates both "hosts" on one workstation (two Docker containers). | **Not a security boundary**: whoever controls the workstation or Docker controls both. Documented in `setup.md`. |
| R-8 | On Windows the loader does not verify NTFS ACLs of `.env` files (D-021). | `setup.ps1` restricts them at creation; manually created files are unchecked. |
