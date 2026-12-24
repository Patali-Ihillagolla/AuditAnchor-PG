-- AuditAnchor-PG Phase 1 - database, schemas and baseline privileges.
--
-- Executed by `python -m auditanchor bootstrap-db --component db-host` as the
-- bootstrap superuser, connected to the target database, in ONE transaction.
-- Every statement is idempotent so the script can be re-run safely.
--
-- Double-brace tokens such as the database and role names below are replaced by
-- auditanchor.bootstrap.render_sql() with identifiers that were validated
-- against ^[a-z_][a-z0-9_]{0,62}$ and quoted.

-- Nobody gets anything by default: closing the PUBLIC defaults is the first
-- least-privilege step. Roles are then granted exactly what they need.
REVOKE ALL ON DATABASE {{db_name}} FROM PUBLIC;
GRANT CONNECT ON DATABASE {{db_name}} TO {{app_role}}, {{trust_reader_role}};

REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- "app": the audited application's schema (the future audited tables live here).
CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION {{owner_role}};
COMMENT ON SCHEMA app IS 'AuditAnchor-PG: application data (audited tables).';

-- "audit": reserved for the INSERT-only audit streams (created in Phase 2).
CREATE SCHEMA IF NOT EXISTS audit AUTHORIZATION {{owner_role}};
COMMENT ON SCHEMA audit IS
    'AuditAnchor-PG: audit streams. Reserved in Phase 1; populated in Phase 2.';
