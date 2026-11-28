-- Authoritative PostgreSQL 16+ schema extracted from 04-apis-payments-webhooks-resilience.md

-- === SECTION BLOCK 1 ===
CREATE TABLE idempotency_keys (
    tenant_id UUID NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    endpoint VARCHAR(128) NOT NULL,
    request_hash CHAR(64) NOT NULL,
    provider_idempotency_key CHAR(64) NOT NULL,
    status VARCHAR(40) NOT NULL CHECK (status IN (
        'PENDING',
        'SUCCEEDED',
        'FAILED_TERMINAL',
        'UNKNOWN_RECONCILIATION_REQUIRED'
    )),
    lock_owner VARCHAR(128) NULL,
    fencing_token BIGINT NOT NULL DEFAULT 1,
    locked_until TIMESTAMPTZ NOT NULL,
    response_status INT NULL,
    response_body JSONB NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, idempotency_key)
);

ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY idempotency_keys_tenant_isolation_policy ON idempotency_keys
  AS RESTRICTIVE
  FOR ALL
  TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));

-- Atomic Lock Acquisition & Stale-Lease Takeover Query (Increments fencing_token monotonically):
-- INSERT INTO idempotency_keys (tenant_id, idempotency_key, endpoint, request_hash, provider_idempotency_key, status, lock_owner, fencing_token, locked_until)
-- VALUES ($1, $2, $3, $4, $5, 'PENDING', $6, 1, clock_timestamp() + ($7::int * interval '1 second'))
-- ON CONFLICT (tenant_id, idempotency_key) DO UPDATE
-- SET status = CASE
--       WHEN idempotency_keys.status = 'UNKNOWN_RECONCILIATION_REQUIRED' THEN 'UNKNOWN_RECONCILIATION_REQUIRED'
--       ELSE 'PENDING'
--     END,
--     lock_owner = EXCLUDED.lock_owner,
--     fencing_token = idempotency_keys.fencing_token + 1,
--     locked_until = EXCLUDED.locked_until,
--     updated_at = clock_timestamp()
-- WHERE idempotency_keys.request_hash = EXCLUDED.request_hash
--   AND (
--     idempotency_keys.status = 'FAILED_TERMINAL'
--     OR (idempotency_keys.status IN ('PENDING', 'UNKNOWN_RECONCILIATION_REQUIRED') AND idempotency_keys.locked_until < clock_timestamp())
--   )
-- RETURNING fencing_token, status, provider_idempotency_key;

-- === SECTION BLOCK 2 ===
CREATE TABLE webhook_events (
    provider VARCHAR(32) NOT NULL,
    provider_event_id VARCHAR(128) NOT NULL,
    tenant_id UUID NOT NULL,
    event_type VARCHAR(128) NOT NULL,
    entity_id VARCHAR(128) NOT NULL,
    provider_created_at_sec BIGINT NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    status VARCHAR(24) NOT NULL CHECK (status IN ('PROCESSING', 'PROCESSED', 'FAILED_RETRYABLE')),
    lock_owner VARCHAR(128) NULL,
    fencing_token BIGINT NOT NULL DEFAULT 1,
    locked_until TIMESTAMPTZ NOT NULL,
    processed_at TIMESTAMPTZ NULL,
    PRIMARY KEY (provider, provider_event_id)
);

ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_events FORCE ROW LEVEL SECURITY;

CREATE POLICY webhook_events_tenant_isolation_policy ON webhook_events
  AS RESTRICTIVE
  FOR ALL
  TO PUBLIC
  USING (security.verify_active_tenant_context(tenant_id))
  WITH CHECK (security.verify_active_tenant_context(tenant_id));
