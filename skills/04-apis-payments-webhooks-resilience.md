# Module 04: APIs, Versioning, Fenced Payment Idempotency, Persistent Webhook Anti-Replay & Resilience

This module provides production-grade implementations for RFC 9457 error boundaries, **fenced payment idempotency state machines with ambiguous timeout reconciliation**, **persistent database-backed webhook replay & out-of-order protection**, atomic Redis Lua token-bucket rate limiting, and half-open-gated circuit breakers.

---

## 1. Threat Model, Trust Boundaries & Failure Behavior

| Control | Threat / Failure Vector | Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **Payment Idempotency (`executeWithIdempotencyLock`)** | 1) TTL lock expires while Worker 1 is still running; Worker 2 acquires lock and charges a second time, or Worker 1 overwrites Worker 2's completed state.<br>2) Provider times out after receiving the charge request; naive retry issues a duplicate charge. | Application + PostgreSQL `idempotency_keys` table (`lock_owner`, monotonic `fencing_token`, lease heartbeat). | Rejects stale worker completion if `lock_owner` or `fencing_token` changed; transitions post-write timeouts to `UNKNOWN_RECONCILIATION_REQUIRED` and reconciles before any retry. |
| **Webhook Anti-Replay (`verifyAndProcessWebhookIdempotently`)** | HMAC signature + 300s timestamp window alone allows an attacker or retrying proxy to replay a valid signed webhook hundreds of times inside the 5-minute window, or deliver older events out of order. | Ingress raw-body verifier + PostgreSQL `webhook_events` & aggregate version check. | Atomically records `(provider, provider_event_id)` in DB; ignores duplicates (`DUPLICATE_ALREADY_PROCESSED`) and stale out-of-order events (`OUT_OF_ORDER_STALE_EVENT_IGNORED`). |
| **Error Boundary (`toSafeProblemDetailsResponse`)** | Returning raw `err.message` or `err.stack` leaks SQL table/constraint names and internal paths. | Global HTTP response boundary. | Exposes only `OperationalAppError` fields; masks unexpected errors as generic `500` correlated by `traceId`. |

---

## 2. API Versioning & Safe RFC 9457 Error Boundary Serializer

> **Authoritative Implementation**: `src/modules/mod04-apis-payments-webhooks.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { OperationalAppError, toSafeProblemDetailsResponse } from "../src/modules/mod04-apis-payments-webhooks.ts";
// Authoritative symbols exported from src/modules/mod04-apis-payments-webhooks.ts
export { OperationalAppError, toSafeProblemDetailsResponse };
```

---

## 3. Remediated Payment Idempotency Engine (Fencing Tokens, Lease Renewal & Ambiguous Outcome Reconciliation)

### Why TTL Locks Without Fencing & Reconciliation Are Unsafe
1. **Stale Worker Overwrite**: If Worker 1 pauses (GC pause or slow network) past `locked_until`, Worker 2 acquires the expired lock with `fencing_token = 2`. If Worker 1 wakes up and calls `completeLock` without checking `lock_owner` and `fencing_token`, Worker 1 overwrites Worker 2's state.
2. **Ambiguous Provider Timeout Double-Charge**: If a payment gateway times out *after* the HTTP request body was sent, the charge may have succeeded on the provider side. Releasing the lock as `FAILED_TERMINAL` and letting the client retry with a new provider call causes a duplicate charge.

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/04-idempotency-lock-schema.sql` (Block #1 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/04-idempotency-lock-schema.sql
CREATE TABLE idempotency_keys (
ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotency_keys_tenant_isolation_policy ON idempotency_keys
```

> **Authoritative Implementation**: `src/modules/mod04-apis-payments-webhooks.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { AmbiguousPaymentProviderTimeoutError, canonicalizeJsonDeep, executeWithIdempotencyLock } from "../src/modules/mod04-apis-payments-webhooks.ts";
import type { IdempotencyRecordStatus, IdempotencyRow, FencedIdempotencyDbPort } from "../src/modules/mod04-apis-payments-webhooks.ts";
// Authoritative symbols exported from src/modules/mod04-apis-payments-webhooks.ts
export { AmbiguousPaymentProviderTimeoutError, canonicalizeJsonDeep, executeWithIdempotencyLock };
```

---

## 4. Persistent Webhook Anti-Replay, Signature Verification & Out-of-Order Guard

### Why Signature + Timestamp Verification Alone Does Not Prevent Replay
Validating `t=<timestamp>,v1=<hmac>` within $\pm 300\text{s}$ proves only that the payload was signed by the provider within the last 5 minutes. If a webhook is delivered twice (or replayed by an attacker within that 300-second window), signature verification will succeed both times!
- **Mandatory Control**: Combine raw-body HMAC verification with **atomic persistent event deduplication** (`UNIQUE (provider, provider_event_id)` in PostgreSQL) AND **monotonic entity event timestamp/version ordering** so delayed out-of-order webhooks never overwrite newer state.

```sql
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
```

> **Authoritative Implementation**: `src/modules/mod04-apis-payments-webhooks.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { verifyWebhookSignature, verifyAndProcessWebhookIdempotently } from "../src/modules/mod04-apis-payments-webhooks.ts";
import type { PersistentWebhookStore } from "../src/modules/mod04-apis-payments-webhooks.ts";
// Authoritative symbols exported from src/modules/mod04-apis-payments-webhooks.ts
export { verifyWebhookSignature, verifyAndProcessWebhookIdempotently };
```

---

## 5. Distributed Rate Limiting (Atomic Redis Token Bucket Lua Script)

```lua
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local requested = tonumber(ARGV[4])

if not capacity or capacity <= 0 or not refill_rate or refill_rate <= 0 or not requested or requested <= 0 or not now_ms or now_ms < 0 then
  return redis.error_reply("ERR_INVALID_RATE_LIMIT_ARGUMENTS")
end

if requested > capacity then
  return redis.error_reply("ERR_REQUESTED_EXCEEDS_CAPACITY")
end

local data = redis.call("HMGET", key, "tokens", "last_refill")
local tokens = tonumber(data[1])
local last_refill = tonumber(data[2])

if tokens == nil or last_refill == nil then
  tokens = capacity
  last_refill = now_ms
else
  local elapsed = math.max(0, now_ms - last_refill)
  tokens = math.min(capacity, tokens + (elapsed * refill_rate))
  last_refill = math.max(last_refill, now_ms)
end

local allowed = 0
local retry_after_ms = 0

if tokens >= requested then
  tokens = tokens - requested
  allowed = 1
else
  retry_after_ms = math.ceil((requested - tokens) / refill_rate)
end

local ttl_ms = math.max(1000, math.ceil((capacity / refill_rate) * 2))
redis.call("HMSET", key, "tokens", tokens, "last_refill", last_refill)
redis.call("PEXPIRE", key, ttl_ms)

return { allowed, math.floor(tokens), retry_after_ms }
```

---

## 6. Circuit Breaker Pattern (With Half-Open Probe Concurrency Gate)

> **Authoritative Implementation**: `src/modules/mod04-apis-payments-webhooks.ts` (Section Implementation #4 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { CircuitBreaker } from "../src/modules/mod04-apis-payments-webhooks.ts";
import type { CircuitState, CircuitBreakerOptions } from "../src/modules/mod04-apis-payments-webhooks.ts";
// Authoritative symbols exported from src/modules/mod04-apis-payments-webhooks.ts
export { CircuitBreaker };
```

---

## 7. Verification & Test Requirements

1. **Concurrent Duplicate Payment Request & Stale Worker Fencing (`TEST-09`, `TEST-10`)**:
   - Worker 1 acquires lock (`fencingToken = 1`), its lease expires, and Worker 2 takes over the lock (`fencingToken = 2`) and completes. When Worker 1 subsequently calls `completeLockConditionally` with `fencingToken = 1`, it is rejected with `IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER`.
2. **Ambiguous Payment Provider Timeout & Reconciliation (`TEST-11`)**:
   - Handler throws `AmbiguousPaymentProviderTimeoutError`. Row transitions to `UNKNOWN_RECONCILIATION_REQUIRED` (not `FAILED_TERMINAL`). A subsequent retry after lease expiry invokes `reconcileAmbiguousPayment(providerIdempotencyKey)` and returns the reconciled `SUCCEEDED` charge without calling `handler` a second time.
3. **Webhook Replay Inside Timestamp Window, Concurrent Delivery & Out-of-Order Events (`TEST-12`, `TEST-13`)**:
   - Delivering the exact same valid signed webhook twice within the 300s tolerance window executes `applyDomainEffect` once (`PROCESSED`) and returns `DUPLICATE_ALREADY_PROCESSED` on the second delivery.
   - Delivering an older webhook (`providerCreatedAtSec: 1000`) after a newer webhook (`providerCreatedAtSec: 2000`) returns `OUT_OF_ORDER_STALE_EVENT_IGNORED`.

### Authoritative References
- **RFC 9457 — Problem Details for HTTP APIs**: https://datatracker.ietf.org/doc/html/rfc9457
- **IETF Draft — `Idempotency-Key` HTTP Header Field**: https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header
- **Stripe Webhook Signature & Replay Prevention Best Practices**: https://docs.stripe.com/webhooks/signatures
