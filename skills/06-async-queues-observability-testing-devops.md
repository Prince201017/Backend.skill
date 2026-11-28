# Module 06: Lease-Safe Asynchronous Job Queues,Fenced Heartbeats, Crash Recovery & Observability

This module provides production blueprints for lease-safe background job processing (validating due time and attempt limits during atomic acquisition, explicit heartbeat failure handling with lease-deadline fencing so stale workers never continue committing results, cooperative cancellation, and DLQ replay) alongside expanded recursive secret redaction in structured JSON logs.

---

## 1. Threat Model, Trust Boundaries & Failure Behavior

| Component | Threat / Failure Vector | Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **Job Acquisition (`acquireJobLease`)** | Acquiring a job without checking `next_run_at <= clock_timestamp()` or `attempt < max_attempts` runs backoff jobs prematurely or loops dead-letter jobs indefinitely. | PostgreSQL `UPDATE ... WHERE` acquisition query & `JobLeaseManager`. | Rejects acquisition if `next_run_at > now` or `attempt >= max_attempts`. |
| **Worker Lease Heartbeat (`executeQueueWorkerJob`)** | Swallowing heartbeat exceptions in `catch {}` allows a network-partitioned worker to keep executing past `lease_expires_at` while a second worker reclaims the job, resulting in duplicate side effects. | Worker heartbeat loop & `markJobCompleted` fencing check. | Tracks `leaseDeadlineMs`; aborts `AbortController` immediately if `renewJobLease` returns `false` OR if heartbeat errors prevent renewal within the safety window; blocks `markJobCompleted` when aborted or when `fencing_token` mismatches. |
| **Structured Logger (`redactSensitiveFields`)** | Exact-match key regex (`^password$`) misses `passwordHash`, `x-api-key`, `clientSecret`, or `refreshToken`. | Log serializer boundary. | Matches normalized substring patterns across keys and redacts JWTs, API keys, PEM keys, Basic Auth, and PANs in string values. |

---

## 2. Atomic Job Acquisition with Due-Time, Max-Attempt & Fencing Enforcement

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/06-job-queue-lease-schema.sql` (Block #1 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/06-job-queue-lease-schema.sql
CREATE TABLE background_jobs (
ALTER TABLE background_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE background_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY background_jobs_tenant_isolation_policy
```

---

## 3. Remediated Worker Harness with Explicit Heartbeat Failure Handling & Fencing

> **Authoritative Implementation**: `src/modules/mod06-queues-observability.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { executeQueueWorkerJob } from "../src/modules/mod06-queues-observability.ts";
import type { AsyncJobEnvelope, JobAcquisitionResult, JobLeaseManager } from "../src/modules/mod06-queues-observability.ts";
// Authoritative symbols exported from src/modules/mod06-queues-observability.ts
export { executeQueueWorkerJob };
```

---

## 4. Observability: Expanded Recursive Secret Redaction & Structured JSON Logger

> **Authoritative Implementation**: `src/modules/mod06-queues-observability.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { isSensitiveFieldName, passesLuhnCheck, redactSensitiveFields, StructuredLogger } from "../src/modules/mod06-queues-observability.ts";
// Authoritative symbols exported from src/modules/mod06-queues-observability.ts
export { isSensitiveFieldName, passesLuhnCheck, redactSensitiveFields, StructuredLogger };
```

---

## 5. Verification & Test Requirements

1. **Worker Lease Expiration & Stale Worker Completion Test (`TEST-22`, `TEST-23`)**:
   - Worker 1 acquires job (`fencingToken = 1`). Simulate lease loss (`renewJobLease` returns `{ renewed: false }`) while Worker 2 acquires the job (`fencingToken = 2`). Assert Worker 1's `AbortSignal` fires immediately and Worker 1's completion attempt is rejected with `JOB_LEASE_LOST_FENCING_REJECTED` / `FENCING_TOKEN_REJECTED_ON_COMPLETE` without overwriting Worker 2.
2. **Due-Time & Max-Attempts Acquisition Guard Test**:
   - Assert that a job with `next_run_at > now` returns `NOT_YET_DUE` and a job with `attempt >= max_attempts` returns `EXHAUSTED_MAX_ATTEMPTS`.

### Authoritative References
- **Martin Kleppmann — How to do distributed locking (Fencing Tokens)**: https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html
- **OpenTelemetry Log Data Model**: https://opentelemetry.io/docs/specs/otel/logs/data-model/
