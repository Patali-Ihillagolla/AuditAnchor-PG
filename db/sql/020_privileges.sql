-- AuditAnchor-PG Phase 1 - least-privilege grants.
--
-- Role model (details and rationale: docs/architecture.md, docs/decision-log.md D-005):
--   {{owner_role}}          NOLOGIN. Owns the schemas and, from Phase 2, every object in
--                           them. Nobody logs in as the owner; changes are applied by the
--                           bootstrap superuser with SET ROLE.
--   {{app_role}}            The application. Full DML on the "app" schema, NO access at
--                           all to the "audit" schema.
--   {{trust_reader_role}}   Used by the trust host. Read-only sessions, SELECT on the
--                           "audit" schema only.

-- ---- application role ------------------------------------------------------
GRANT USAGE ON SCHEMA app TO {{app_role}};
ALTER DEFAULT PRIVILEGES FOR ROLE {{owner_role}} IN SCHEMA app
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {{app_role}};
ALTER DEFAULT PRIVILEGES FOR ROLE {{owner_role}} IN SCHEMA app
    GRANT USAGE, SELECT ON SEQUENCES TO {{app_role}};

-- ---- trust reader role -----------------------------------------------------
-- Deliberately NO access to the "app" schema in Phase 1. Whether the reconciler
-- needs row-level access (xmin, counts) is an open decision (decision-log D-010).
GRANT USAGE ON SCHEMA audit TO {{trust_reader_role}};
ALTER DEFAULT PRIVILEGES FOR ROLE {{owner_role}} IN SCHEMA audit
    GRANT SELECT ON TABLES TO {{trust_reader_role}};

-- ---- explicit statement of what the roles must NOT have --------------------
-- Re-running bootstrap re-asserts these, so manual drift (for example a stray
-- GRANT by an administrator) is corrected rather than silently kept.
REVOKE ALL ON SCHEMA audit FROM {{app_role}};
ALTER DEFAULT PRIVILEGES FOR ROLE {{owner_role}} IN SCHEMA audit
    REVOKE ALL ON TABLES FROM {{app_role}};
REVOKE ALL ON SCHEMA public FROM {{app_role}}, {{trust_reader_role}};
