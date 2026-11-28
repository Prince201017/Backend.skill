-- Authoritative PostgreSQL 16+ schema extracted from 11-baas-providers-supabase-firebase-amplified-security.md

-- === SECTION BLOCK 1 ===
SET lock_timeout = '3s';
SET statement_timeout = '10s';

-- 0. Idempotent Prerequisite Roles, Schemas & Base Tables for Clean Database Installation
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS auth;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS UUID LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid;
$$;

CREATE SCHEMA IF NOT EXISTS realtime;
CREATE OR REPLACE FUNCTION realtime.topic() RETURNS TEXT LANGUAGE sql STABLE AS $$
  SELECT COALESCE(current_setting('realtime.topic', true), '');
$$;
CREATE TABLE IF NOT EXISTS realtime.messages (
  id UUID PRIMARY KEY,
  topic TEXT NOT NULL,
  extension TEXT NOT NULL,
  payload JSONB NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE SCHEMA IF NOT EXISTS storage;
CREATE TABLE IF NOT EXISTS storage.objects (
  id UUID PRIMARY KEY,
  bucket_id TEXT NOT NULL,
  name TEXT NOT NULL,
  owner UUID NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS public.tenant_members (
  tenant_id UUID NOT NULL,
  user_id UUID NOT NULL,
  role VARCHAR(32) NOT NULL CHECK (role IN ('ADMIN', 'EDITOR', 'VIEWER')),
  status VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.projects (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  owner_id UUID NOT NULL,
  name VARCHAR(120) NOT NULL,
  status VARCHAR(16) NOT NULL CHECK (status IN ('DRAFT', 'ACTIVE', 'COMPLETED')),
  budget_cents BIGINT NOT NULL CHECK (budget_cents >= 0 AND budget_cents <= 1000000000),
  description VARCHAR(2000) NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS public.uploads (
  upload_id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  owner_user_id UUID NOT NULL,
  safe_storage_key TEXT NOT NULL UNIQUE,
  status VARCHAR(32) NOT NULL CHECK (status IN ('QUARANTINED', 'SCANNING', 'APPROVED', 'REJECTED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- 0b. Lock Down public.tenant_members and public.uploads (Never leave PostgREST-exposed tables without RLS!)
ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.tenant_members FROM anon;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.tenant_members FROM authenticated;

CREATE POLICY tenant_members_self_select_only
  ON public.tenant_members
  FOR SELECT
  TO authenticated
  USING (user_id = auth.uid());

ALTER TABLE public.uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.uploads FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.uploads FROM anon;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.uploads FROM authenticated;

CREATE POLICY uploads_approved_member_select_only
  ON public.uploads
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = uploads.tenant_id
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
        AND (uploads.owner_user_id = auth.uid() OR tm.role = 'ADMIN')
    )
  );

-- 1. Authoritative Supabase RLS Policies & Immutability Trigger on public.projects (DEVIL-15 Remediation)
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.projects FROM anon;
REVOKE DELETE ON TABLE public.projects FROM authenticated;

CREATE POLICY tenant_active_member_select_projects
  ON public.projects
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = projects.tenant_id
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
    )
  );

CREATE POLICY tenant_active_editor_insert_projects
  ON public.projects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    projects.owner_id = auth.uid()
    AND projects.status = 'DRAFT'
    AND projects.budget_cents >= 0
    AND projects.budget_cents <= 1000000000
    AND EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = projects.tenant_id
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
        AND tm.role IN ('ADMIN', 'EDITOR')
    )
  );

CREATE POLICY tenant_active_editor_update_projects
  ON public.projects
  FOR UPDATE
  TO authenticated
  USING (
    projects.status IN ('DRAFT', 'ACTIVE')
    AND EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = projects.tenant_id
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
        AND tm.role IN ('ADMIN', 'EDITOR')
        AND (projects.owner_id = auth.uid() OR tm.role = 'ADMIN')
    )
  )
  WITH CHECK (
    -- Clients can never transition a project directly to 'COMPLETED' via PostgREST,
    -- and demoted VIEWERs can never mutate previously owned projects.
    projects.status IN ('DRAFT', 'ACTIVE')
    AND EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = projects.tenant_id
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
        AND tm.role IN ('ADMIN', 'EDITOR')
        AND (projects.owner_id = auth.uid() OR tm.role = 'ADMIN')
    )
  );

-- Explicit deny policy for client DELETE on public.projects
CREATE POLICY tenant_projects_deny_client_delete
  ON public.projects
  FOR DELETE
  TO authenticated
  USING (false);

-- PostgreSQL RLS WITH CHECK only sees the NEW row and cannot compare NEW vs. OLD columns by itself!
-- Enforce column immutability (id, tenant_id, owner_id, created_at), terminal COMPLETED lock, and forbid ACTIVE -> DRAFT downgrade:
CREATE OR REPLACE FUNCTION public.enforce_project_immutable_columns_and_state()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.id <> OLD.id THEN
    RAISE EXCEPTION 'IMMUTABLE_COLUMN_VIOLATION: project.id is immutable';
  END IF;
  IF NEW.tenant_id <> OLD.tenant_id THEN
    RAISE EXCEPTION 'IMMUTABLE_COLUMN_VIOLATION: project.tenant_id cannot be reassigned across tenants';
  END IF;
  IF NEW.owner_id <> OLD.owner_id THEN
    RAISE EXCEPTION 'IMMUTABLE_COLUMN_VIOLATION: project.owner_id cannot be mutated by client update';
  END IF;
  IF NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'IMMUTABLE_COLUMN_VIOLATION: project.created_at is immutable';
  END IF;
  IF OLD.status = 'COMPLETED' THEN
    RAISE EXCEPTION 'IMMUTABLE_TERMINAL_STATE: COMPLETED projects cannot be modified';
  END IF;
  IF OLD.status = 'ACTIVE' AND NEW.status = 'DRAFT' THEN
    RAISE EXCEPTION 'INVALID_STATE_TRANSITION: Cannot downgrade project from ACTIVE to DRAFT';
  END IF;
  NEW.updated_at := pg_catalog.clock_timestamp();
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.enforce_project_immutable_columns_and_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.enforce_project_immutable_columns_and_state() TO authenticated;

CREATE TRIGGER trg_enforce_project_immutable_columns
  BEFORE UPDATE ON public.projects
  FOR EACH ROW
  EXECUTE FUNCTION public.enforce_project_immutable_columns_and_state();

-- 2. Supabase Realtime Channel Authorization (realtime.messages) — Both Subscribe (SELECT) & Publish (INSERT)
-- Blocks cross-tenant WebSocket channel snooping, topic-spoofing mismatch, invalid UUID DoS (planner-safe), AND unauthorized message injection
CREATE OR REPLACE FUNCTION public.safe_parse_uuid(raw_text TEXT)
RETURNS UUID
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
BEGIN
  IF raw_text IS NULL OR raw_text !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
    RETURN NULL;
  END IF;
  RETURN raw_text::uuid;
EXCEPTION
  WHEN invalid_text_representation THEN
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.safe_parse_uuid(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.safe_parse_uuid(TEXT) TO authenticated;

ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE realtime.messages FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE realtime.messages FROM anon;

CREATE POLICY tenant_realtime_channel_subscribe_isolation
  ON realtime.messages
  FOR SELECT
  TO authenticated
  USING (
    realtime.messages.topic = realtime.topic()
    AND realtime.topic() LIKE 'tenant:%'
    AND public.safe_parse_uuid(split_part(realtime.topic(), ':', 2)) IS NOT NULL
    AND EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = public.safe_parse_uuid(split_part(realtime.topic(), ':', 2))
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
    )
  );

CREATE POLICY tenant_realtime_channel_publish_isolation
  ON realtime.messages
  FOR INSERT
  TO authenticated
  WITH CHECK (
    realtime.messages.topic = realtime.topic()
    AND realtime.topic() LIKE 'tenant:%'
    AND public.safe_parse_uuid(split_part(realtime.topic(), ':', 2)) IS NOT NULL
    AND EXISTS (
      SELECT 1
      FROM public.tenant_members tm
      WHERE tm.tenant_id = public.safe_parse_uuid(split_part(realtime.topic(), ':', 2))
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
        AND tm.role IN ('ADMIN', 'EDITOR')
    )
  );

-- 3. Supabase Storage RLS (storage.objects)
-- Enable/Force RLS, revoke anon access, deny direct client writes, and never allow direct client downloads from 'quarantine'
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage.objects FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE storage.objects FROM anon;
REVOKE INSERT, UPDATE, DELETE ON TABLE storage.objects FROM authenticated;

CREATE POLICY storage_approved_objects_only
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'production'
    AND EXISTS (
      SELECT 1
      FROM public.uploads u
      INNER JOIN public.tenant_members tm
        ON tm.tenant_id = u.tenant_id
      WHERE u.safe_storage_key = storage.objects.name
        AND u.status = 'APPROVED'
        AND tm.user_id = auth.uid()
        AND tm.status = 'ACTIVE'
        AND (u.owner_user_id = auth.uid() OR tm.role = 'ADMIN')
    )
  );

CREATE POLICY storage_deny_client_insert ON storage.objects
  FOR INSERT TO authenticated WITH CHECK (false);
CREATE POLICY storage_deny_client_update ON storage.objects
  FOR UPDATE TO authenticated USING (false) WITH CHECK (false);
CREATE POLICY storage_deny_client_delete ON storage.objects
  FOR DELETE TO authenticated USING (false);
