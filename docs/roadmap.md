# Implementation roadmap

Six phases mapped onto the proposal's 40-week plan and milestones M1-M7. Only Phase 1 is
implemented in this repository.

| Phase | Scope | Proposal milestone | Main deliverables |
|-------|-------|--------------------|-------------------|
| **1. Foundation and development environment** | Repo, threat model, secure config, roles, DB connectivity, test infrastructure | M1 (study, threat model, attack list) | **This repository** |
| 2. Schema, audit capture and hash chaining | INSERT-only audit schema, per-table streams, `ENABLE ALWAYS` triggers, SHA-256 chain, concurrency proofs, `xmin` feasibility | M2 (proofs of concept) | Schema, triggers, chain tests, attacks A1-A5 |
| 3. Verification engine, signed checkpoints, external anchors | Full/incremental verifier, Ed25519 checkpoints, witness-file anchor, walking skeleton | M3 | Verifier, checkpoint service, attacks A6, A10-A12 |
| 4. Metadata reconciliation and RFC 3161 | Reconciler (R1-R5 defined with supervisor), RFC 3161 backend, heartbeat alerts | M4 | Reconciler, TSA anchor, attacks A7, A9, A13, A14 |
| 5. Data lifecycle and privacy | Monthly partitions, sealed segments, off-host archive, HMAC masking | M5 (feature freeze) | Lifecycle jobs, control C2 |
| 6. Security evaluation, benchmarking, demo | Experiments E1-E8, detection matrix, overhead and time-to-detect, report, live demo | M6, M7 | Results, report, demo |

## Phase 1 exit criteria (met - see `phase-1-report.md`)

- [x] Repository structure, README, decision log
- [x] Threat model with levels, outcomes, A1-A14, C1-C2, implemented-vs-planned split
- [x] Secure configuration loader and safe templates
- [x] Least-privilege roles for database host and trust host, scripted and tested
- [x] Test infrastructure (unit, integration, smoke), lint and format
- [x] Setup documentation
- [ ] Supervisor approval of the threat model and attack catalogue (M1) - **outside this repository**

## Carried into Phase 2 (open questions)

D-010 trust-reader access to application data, D-011 definition of R1-R5 and `xmin` feasibility,
D-012 Level-2 chain recomputation, D-014 checkpoint cadence.
