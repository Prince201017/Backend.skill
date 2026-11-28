-- Authoritative PostgreSQL 16+ schema extracted from 03-databases-polyglot-storage-transactions.md

-- === SECTION BLOCK 1 ===
CREATE TABLE IF NOT EXISTS public.outbox_events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    aggregate_type VARCHAR(64) NOT NULL,
    aggregate_id UUID NOT NULL,
    event_type VARCHAR(128) NOT NULL,
    payload JSONB NOT NULL,
    event_hmac CHAR(64) NOT NULL,
    traceparent VARCHAR(128) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    leased_until TIMESTAMPTZ NULL,
    lock_owner VARCHAR(128) NULL,
    fencing_token BIGINT NOT NULL DEFAULT 0,
    processed_at TIMESTAMPTZ NULL,
    dead_lettered_at TIMESTAMPTZ NULL,
    relay_attempts INT NOT NULL DEFAULT 0,
    last_error TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_committed_unprocessed
ON public.outbox_events (created_at ASC)
WHERE processed_at IS NULL AND dead_lettered_at IS NULL;

CREATE TABLE IF NOT EXISTS public.inbox_processed_events (
    consumer_group VARCHAR(64) NOT NULL,
    event_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (consumer_group, event_id)
);

-- Multi-tenant Row Level Security (FORCE RLS) on both outbox & inbox tables
ALTER TABLE public.outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_events FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_events_tenant_isolation ON public.outbox_events
  AS PERMISSIVE FOR ALL TO app_runtime
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));
CREATE POLICY outbox_events_tenant_restrictive ON public.outbox_events
  AS RESTRICTIVE FOR ALL TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));

ALTER TABLE public.inbox_processed_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inbox_processed_events FORCE ROW LEVEL SECURITY;
CREATE POLICY inbox_processed_events_tenant_isolation ON public.inbox_processed_events
  AS PERMISSIVE FOR ALL TO app_runtime
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));
CREATE POLICY inbox_processed_events_tenant_restrictive ON public.inbox_processed_events
  AS RESTRICTIVE FOR ALL TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));
