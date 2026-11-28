-- Authoritative PostgreSQL 16+ schema extracted from 07-events-realtime-sagas-migrations-sql-multitenancy-search.md

-- === SECTION BLOCK 1 ===
CREATE TABLE saga_instances (
    saga_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    saga_type VARCHAR(64) NOT NULL,
    status VARCHAR(40) NOT NULL CHECK (status IN (
        'RUNNING_FORWARD',
        'COMPENSATING_BACKWARD',
        'COMPLETED',
        'COMPENSATED_ROLLED_BACK',
        'RECONCILIATION_REQUIRED'
    )),
    fencing_token BIGINT NOT NULL DEFAULT 0,
    lease_owner VARCHAR(128) NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    context_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE saga_step_logs (
    saga_id UUID NOT NULL REFERENCES saga_instances(saga_id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL,
    step_index INT NOT NULL,
    step_name VARCHAR(64) NOT NULL,
    status VARCHAR(40) NOT NULL CHECK (status IN (
        'FORWARD_STARTED',
        'FORWARD_COMPLETED',
        'FORWARD_FAILED',
        'FORWARD_AMBIGUOUS_TIMEOUT',
        'COMPENSATING',
        'COMPENSATED',
        'COMPENSATION_FAILED_INTERVENTION_REQUIRED'
    )),
    fencing_token BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (saga_id, step_index)
);

ALTER TABLE saga_instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE saga_instances FORCE ROW LEVEL SECURITY;
CREATE POLICY saga_instances_tenant_isolation_policy ON saga_instances
  AS RESTRICTIVE
  FOR ALL
  TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));

ALTER TABLE saga_step_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE saga_step_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY saga_step_logs_tenant_isolation_policy ON saga_step_logs
  AS RESTRICTIVE
  FOR ALL
  TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));

-- === SECTION BLOCK 2 ===
SET lock_timeout = '3s';
SET statement_timeout = '10s';

CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- 1. Canonical 3-Role Architecture (ARGON-ROLE-004 — Idempotent & Order-Independent with Module 01)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_migrator') THEN
    CREATE ROLE db_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  ELSE
    IF EXISTS (
      SELECT 1 FROM pg_roles
      WHERE rolname = 'db_migrator'
        AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolcanlogin)
    ) THEN
      RAISE EXCEPTION 'ROLE_SECURITY_INVARIANT_VIOLATION: db_migrator has conflicting attributes (must be NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS)'
        USING ERRCODE = '28000';
    END IF;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_runtime') THEN
    CREATE ROLE app_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  ELSE
    IF EXISTS (
      SELECT 1 FROM pg_roles
      WHERE rolname = 'app_runtime'
        AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolcanlogin)
    ) OR pg_has_role('app_runtime', 'db_migrator', 'MEMBER') THEN
      RAISE EXCEPTION 'ROLE_SECURITY_INVARIANT_VIOLATION: app_runtime has conflicting attributes or inherits db_migrator'
        USING ERRCODE = '28000';
    END IF;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_login') THEN
    CREATE ROLE app_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE app_runtime;
  ELSE
    IF EXISTS (
      SELECT 1 FROM pg_roles
      WHERE rolname = 'app_login'
        AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR NOT rolcanlogin)
    ) OR pg_has_role('app_login', 'db_migrator', 'MEMBER') THEN
      RAISE EXCEPTION 'ROLE_SECURITY_INVARIANT_VIOLATION: app_login has conflicting attributes or inherits db_migrator'
        USING ERRCODE = '28000';
    END IF;
    IF NOT pg_has_role('app_login', 'app_runtime', 'MEMBER') THEN
      GRANT app_runtime TO app_login;
    END IF;
  END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO db_migrator, app_runtime;
GRANT USAGE ON SCHEMA extensions TO db_migrator, app_runtime;

-- 1b. Prerequisite Base Domain Tables & Tenant-Bounded Search Index
CREATE TABLE IF NOT EXISTS public.tenants (
    id UUID PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS public.tenant_members (
    tenant_id UUID NOT NULL REFERENCES public.tenants (id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    role VARCHAR(32) NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'BILLING_ADMIN', 'MEMBER', 'READONLY', 'READ_ONLY')),
    status VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.orders (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
    customer_user_id UUID NOT NULL,
    order_number VARCHAR(64) NOT NULL,
    tax_jurisdiction VARCHAR(32) NOT NULL DEFAULT 'US',
    total_minor BIGINT NOT NULL CHECK (total_minor >= 0),
    currency_code CHAR(3) NOT NULL DEFAULT 'USD',
    search_vector tsvector GENERATED ALWAYS AS (
      to_tsvector('simple', coalesce(order_number, '') || ' ' || coalesce(tax_jurisdiction, ''))
    ) STORED,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, order_number)
);

CREATE INDEX IF NOT EXISTS idx_orders_tenant_created_at
  ON public.orders (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_orders_tenant_search_gin
  ON public.orders USING GIN (search_vector);

ALTER TABLE public.tenants OWNER TO db_migrator;
ALTER TABLE public.tenant_members OWNER TO db_migrator;
ALTER TABLE public.orders OWNER TO db_migrator;

-- db_migrator owns full DML; app_runtime has NO DELETE on tenants/tenant_members and NO INSERT on tenants.
-- Note: PostgreSQL requires UPDATE privilege for SELECT ... FOR SHARE OF t, tm; actual writes on
-- public.tenants and unauthorized self-escalation on public.tenant_members are blocked by RLS + BEFORE triggers below.
GRANT SELECT, INSERT, UPDATE, DELETE ON public.tenants, public.tenant_members, public.orders TO db_migrator;
GRANT SELECT, UPDATE ON public.tenants TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON public.tenant_members TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.orders TO app_runtime;

-- 2. Restricted Security Schema & Protected HMAC Key Table (Inaccessible to app_runtime)
CREATE SCHEMA IF NOT EXISTS security AUTHORIZATION db_migrator;
REVOKE ALL ON SCHEMA security FROM PUBLIC;
GRANT USAGE ON SCHEMA security TO db_migrator, app_runtime;

CREATE TABLE IF NOT EXISTS security.guc_hmac_keys (
    key_id INT PRIMARY KEY DEFAULT 1 CHECK (key_id = 1),
    hmac_secret TEXT NOT NULL CHECK (char_length(hmac_secret) >= 32)
);
ALTER TABLE security.guc_hmac_keys OWNER TO db_migrator;
REVOKE ALL ON TABLE security.guc_hmac_keys FROM PUBLIC, app_runtime, app_login;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE security.guc_hmac_keys TO db_migrator;

CREATE OR REPLACE FUNCTION security.constant_time_hex_equal_32(expected_hex TEXT, actual_hex TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE
  v_expected BYTEA;
  v_actual BYTEA;
  v_diff INT := 0;
  v_i INT;
BEGIN
  IF expected_hex IS NULL OR actual_hex IS NULL THEN
    RETURN FALSE;
  END IF;
  IF pg_catalog.char_length(expected_hex) <> 64 OR pg_catalog.char_length(actual_hex) <> 64 THEN
    RETURN FALSE;
  END IF;
  IF expected_hex !~ '^[0-9a-fA-F]{64}$' OR actual_hex !~ '^[0-9a-fA-F]{64}$' THEN
    RETURN FALSE;
  END IF;
  v_expected := pg_catalog.decode(expected_hex, 'hex');
  v_actual := pg_catalog.decode(actual_hex, 'hex');
  IF pg_catalog.octet_length(v_expected) <> 32 OR pg_catalog.octet_length(v_actual) <> 32 THEN
    RETURN FALSE;
  END IF;
  FOR v_i IN 0..31 LOOP
    v_diff := v_diff | (pg_catalog.get_byte(v_expected, v_i) # pg_catalog.get_byte(v_actual, v_i));
  END LOOP;
  RETURN v_diff = 0;
END;
$$;

CREATE OR REPLACE FUNCTION security.verify_active_user_context(row_user_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_user_id TEXT;
  v_user_mac TEXT;
  v_secret TEXT;
  v_expected_mac TEXT;
BEGIN
  v_user_id := NULLIF(current_setting('app.current_user_id', true), '');
  v_user_mac := NULLIF(current_setting('app.current_user_mac', true), '');
  IF v_user_id IS NULL OR v_user_mac IS NULL OR row_user_id IS NULL THEN
    RETURN FALSE;
  END IF;
  IF v_user_id::uuid <> row_user_id THEN
    RETURN FALSE;
  END IF;
  SELECT hmac_secret INTO v_secret FROM security.guc_hmac_keys WHERE key_id = 1;
  IF v_secret IS NULL OR char_length(v_secret) < 32 THEN
    RETURN FALSE;
  END IF;
  v_expected_mac := encode(
    extensions.hmac(
      convert_to('user:' || v_user_id || ':' || txid_current()::text, 'UTF8'),
      convert_to(v_secret, 'UTF8'),
      'sha256'
    ),
    'hex'
  );
  RETURN security.constant_time_hex_equal_32(v_expected_mac, v_user_mac);
EXCEPTION
  WHEN OTHERS THEN
    RETURN FALSE;
END;
$$;

CREATE OR REPLACE FUNCTION security.verify_active_tenant_context(row_tenant_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_tenant_id TEXT;
  v_tenant_mac TEXT;
  v_user_id TEXT;
  v_secret TEXT;
  v_expected_mac TEXT;
BEGIN
  v_tenant_id := NULLIF(current_setting('app.current_tenant_id', true), '');
  v_tenant_mac := NULLIF(current_setting('app.current_tenant_mac', true), '');
  IF v_tenant_id IS NULL OR v_tenant_mac IS NULL OR row_tenant_id IS NULL THEN
    RETURN FALSE;
  END IF;
  IF v_tenant_id::uuid <> row_tenant_id THEN
    RETURN FALSE;
  END IF;
  v_user_id := NULLIF(current_setting('app.current_user_id', true), '');
  IF v_user_id IS NOT NULL THEN
    IF NOT security.verify_active_user_context(v_user_id::uuid) THEN
      RETURN FALSE;
    END IF;
  END IF;
  SELECT hmac_secret INTO v_secret FROM security.guc_hmac_keys WHERE key_id = 1;
  IF v_secret IS NULL OR char_length(v_secret) < 32 THEN
    RETURN FALSE;
  END IF;
  v_expected_mac := encode(
    extensions.hmac(
      convert_to(v_tenant_id || ':' || txid_current()::text, 'UTF8'),
      convert_to(v_secret, 'UTF8'),
      'sha256'
    ),
    'hex'
  );
  RETURN security.constant_time_hex_equal_32(v_expected_mac, v_tenant_mac);
EXCEPTION
  WHEN OTHERS THEN
    RETURN FALSE;
END;
$$;

ALTER FUNCTION security.constant_time_hex_equal_32(TEXT, TEXT) OWNER TO db_migrator;
ALTER FUNCTION security.verify_active_user_context(UUID) OWNER TO db_migrator;
ALTER FUNCTION security.verify_active_tenant_context(UUID) OWNER TO db_migrator;

REVOKE ALL ON FUNCTION security.constant_time_hex_equal_32(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION security.verify_active_user_context(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION security.verify_active_tenant_context(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security.constant_time_hex_equal_32(TEXT, TEXT) TO db_migrator;
GRANT EXECUTE ON FUNCTION security.verify_active_user_context(UUID) TO app_runtime, db_migrator;
GRANT EXECUTE ON FUNCTION security.verify_active_tenant_context(UUID) TO app_runtime, db_migrator;

-- 3. Solve the tenants & tenant_members Bootstrap Paradox Securely Without Self-Escalation or Tenant Enumeration:
-- During withTenantTransaction() bootstrap, ONLY app.current_user_id + app.current_user_mac are set
-- while app.current_tenant_id remains empty ('').
-- Split policies by command so SELECT / FOR SHARE permits verified self-membership lookup while
-- INSERT/UPDATE strictly require a verified active tenant context AND triggers block app_runtime
-- from mutating public.tenants or self-escalating / deleting public.tenant_members!
ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;

CREATE POLICY tenants_member_or_active_tenant_select_policy ON public.tenants
  AS PERMISSIVE
  FOR SELECT
  TO app_runtime, db_migrator
  USING (
    security.verify_active_tenant_context(id)
    OR EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = tenants.id
        AND security.verify_active_user_context(tm.user_id)
    )
  );

-- PostgreSQL evaluates FOR UPDATE USING policies on SELECT ... FOR SHARE OF t;
-- WITH CHECK (false) + trg_block_app_runtime_tenants_mutation double-block all actual UPDATEs by app_runtime!
CREATE POLICY tenants_app_runtime_for_share_lock_policy ON public.tenants
  AS PERMISSIVE
  FOR UPDATE
  TO app_runtime
  USING (
    security.verify_active_tenant_context(id)
    OR EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = tenants.id
        AND security.verify_active_user_context(tm.user_id)
    )
  )
  WITH CHECK (false);

CREATE POLICY tenants_db_migrator_write_policy ON public.tenants
  AS PERMISSIVE
  FOR ALL
  TO db_migrator
  USING (true)
  WITH CHECK (true);

CREATE OR REPLACE FUNCTION security.block_app_runtime_tenants_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF current_user <> 'db_migrator'
     AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = current_user AND rolsuper = true)
     AND pg_has_role(current_user, 'app_runtime', 'MEMBER') THEN
    RAISE EXCEPTION 'TENANT_GOVERNANCE_MUTATION_FORBIDDEN: app_runtime cannot mutate public.tenants directly'
      USING ERRCODE = '42501';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$;
ALTER FUNCTION security.block_app_runtime_tenants_mutation() OWNER TO db_migrator;
REVOKE ALL ON FUNCTION security.block_app_runtime_tenants_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security.block_app_runtime_tenants_mutation() TO app_runtime, db_migrator;

CREATE TRIGGER trg_block_app_runtime_tenants_mutation
  BEFORE INSERT OR UPDATE OR DELETE ON public.tenants
  FOR EACH ROW
  EXECUTE FUNCTION security.block_app_runtime_tenants_mutation();

ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_members_select_self_or_active_tenant_policy ON public.tenant_members
  AS PERMISSIVE
  FOR SELECT
  TO app_runtime, db_migrator
  USING (
    security.verify_active_user_context(user_id)
    OR security.verify_active_tenant_context(tenant_id)
  );

CREATE POLICY tenant_members_insert_active_tenant_policy ON public.tenant_members
  AS PERMISSIVE
  FOR INSERT
  TO app_runtime, db_migrator
  WITH CHECK (
    security.verify_active_tenant_context(tenant_id)
  );

CREATE POLICY tenant_members_update_active_tenant_policy ON public.tenant_members
  AS PERMISSIVE
  FOR UPDATE
  TO app_runtime, db_migrator
  USING (
    security.verify_active_user_context(user_id)
    OR security.verify_active_tenant_context(tenant_id)
  )
  WITH CHECK (
    security.verify_active_tenant_context(tenant_id)
  );

CREATE POLICY tenant_members_delete_migrator_only_policy ON public.tenant_members
  AS PERMISSIVE
  FOR DELETE
  TO db_migrator
  USING (security.verify_active_tenant_context(tenant_id));

CREATE OR REPLACE FUNCTION security.prevent_tenant_member_self_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_actor_user_id TEXT;
BEGIN
  IF current_user = 'db_migrator'
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = current_user AND rolsuper = true) THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'TENANT_MEMBER_DELETE_FORBIDDEN: Use revocation status updates instead of DELETE'
      USING ERRCODE = '42501';
  END IF;
  v_actor_user_id := NULLIF(current_setting('app.current_user_id', true), '');
  IF TG_OP = 'UPDATE' THEN
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.user_id <> OLD.user_id THEN
      RAISE EXCEPTION 'TENANT_MEMBER_IDENTITY_IMMUTABLE: Cannot reassign tenant_id or user_id'
        USING ERRCODE = '42501';
    END IF;
    IF v_actor_user_id IS NOT NULL
      AND OLD.user_id::text = v_actor_user_id
      AND (NEW.role IS DISTINCT FROM OLD.role OR NEW.status IS DISTINCT FROM OLD.status) THEN
      RAISE EXCEPTION 'TENANT_MEMBER_SELF_ESCALATION_FORBIDDEN: Actor cannot mutate own role or membership status'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION security.prevent_tenant_member_self_escalation() OWNER TO db_migrator;
REVOKE ALL ON FUNCTION security.prevent_tenant_member_self_escalation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security.prevent_tenant_member_self_escalation() TO app_runtime, db_migrator;

CREATE TRIGGER trg_prevent_tenant_member_self_escalation
  BEFORE UPDATE OR DELETE ON public.tenant_members
  FOR EACH ROW
  EXECUTE FUNCTION security.prevent_tenant_member_self_escalation();

-- 4. Strict Cryptographic Tenant Isolation Policy on Domain Tables (Fail-Closed on Missing/Forged MAC)
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;

CREATE POLICY orders_tenant_permissive_policy ON public.orders
  AS PERMISSIVE
  FOR ALL
  TO app_runtime, db_migrator
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));

CREATE POLICY tenant_isolation_policy ON public.orders
  AS RESTRICTIVE
  FOR ALL
  TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));
