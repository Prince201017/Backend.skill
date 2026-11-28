-- Authoritative PostgreSQL 16+ schema extracted from 06-async-queues-observability-testing-devops.md

-- === SECTION BLOCK 1 ===
CREATE TABLE background_jobs (
    job_id UUID PRIMARY KEY,
    job_type VARCHAR(64) NOT NULL,
    tenant_id UUID NOT NULL,
    payload JSONB NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('QUEUED', 'IN_PROGRESS', 'COMPLETED', 'FAILED_RETRYABLE', 'DEAD_LETTER')),
    lease_owner VARCHAR(128) NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    fencing_token BIGINT NOT NULL DEFAULT 0,
    attempt INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_error TEXT NULL,
    result_summary JSONB NULL,
    traceparent VARCHAR(128) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_jobs_runnable
ON background_jobs (next_run_at ASC)
WHERE status IN ('QUEUED', 'FAILED_RETRYABLE', 'IN_PROGRESS');

ALTER TABLE background_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE background_jobs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS background_jobs_tenant_isolation_policy ON background_jobs;
CREATE POLICY background_jobs_tenant_isolation_policy
ON background_jobs
FOR ALL
TO app_runtime
USING (security.verify_active_tenant_context(tenant_id))
WITH CHECK (security.verify_active_tenant_context(tenant_id));

-- Atomic Lease Acquisition Query:
-- Enforces tenant isolation, due time (next_run_at <= clock_timestamp()), attempt ceiling (attempt < max_attempts),
-- and expired-lease crash recovery, incrementing fencing_token monotonically.
UPDATE background_jobs
SET status = 'IN_PROGRESS',
    lease_owner = $2,
    lease_expires_at = clock_timestamp() + ($3::bigint * interval '1 millisecond'),
    fencing_token = fencing_token + 1,
    attempt = attempt + 1
WHERE job_id = $1
  AND tenant_id = $4
  AND attempt < max_attempts
  AND (
    (status IN ('QUEUED', 'FAILED_RETRYABLE') AND next_run_at <= clock_timestamp())
    OR (status = 'IN_PROGRESS' AND lease_expires_at < clock_timestamp())
  )
RETURNING fencing_token, attempt, max_attempts, EXTRACT(EPOCH FROM lease_expires_at) * 1000 AS lease_expires_at_ms;
