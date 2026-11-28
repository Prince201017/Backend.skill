# Module 03: Polyglot Databases, Isolation Invariants, Committed Transactional Outbox & Authorized Caching

This module details how to select database engines, match transaction isolation levels to concurrency invariants, execute the **3-Phase Committed Transactional Outbox + Transactionally Bound Consumer Inbox** pattern without phantom/dirty reads or poison-pill head-of-line blocking, and enforce per-user authorization and invalidation on tenant-scoped Redis caches.

---

## 1. Threat Model, Trust Boundaries & Failure Behavior

| Component | Threat / Integrity Failure | Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **Consumer Inbox (`consumeEventIdempotently`)** | Executing `applySideEffectInTx()` on a separate DB connection from `INSERT INTO inbox_processed_events` allows the inbox row to commit while side effects fail (or vice versa), causing lost or duplicate financial/domain effects on crash. | Consumer DB transaction boundary (`txClient` passed directly into `applySideEffectInTx(txClient)`). | Atomic `ROLLBACK` of both the `inbox_processed_events` row and all domain side effects on any exception. |
| **Outbox Relay (`runCommittedOutboxRelayBatch`)** | 1) Holding `FOR UPDATE` locks across network broker publish starves DB pools.<br>2) A failing poison-pill event blocks `ORDER BY created_at ASC LIMIT 100` forever. | Producer DB relay worker (Phase 0 quarantine + Phase 1 short lease + Phase 2 network + Phase 3 mark). | Quarantines events with `relay_attempts >= maxRelayAttempts` (`dead_lettered_at`); retries transient failures after `leased_until`. |
| **Tenant-Scoped Cache (`getOrComputeAuthorizedCachedSingleFlight`)** | Naming a cache key `tenant:{tenantId}:{resourceKey}` prevents cross-tenant collisions in Redis, **NOT** intra-tenant per-user authorization (Member B in Tenant 1 could read Member A's cached private order!). | Application service layer (`verifyAccessBeforeCacheReturn`). | Executes mandatory authorization check before returning cached data or scopes private cache keys by `user:{userId}` + explicit version/invalidation. |

---

## 2. Database Isolation Level Selection by Concurrency Invariant

Never mandate `SERIALIZABLE` indiscriminately across all transactions. Select the isolation level and locking strategy that matches the exact domain invariant:

| Transaction Invariant | Phenomenon to Prevent | Required PostgreSQL Isolation & Pattern |
| :--- | :--- | :--- |
| **Single-row balance debit / inventory decrement / counter** | Lost Update (`W-W` conflict) | `READ COMMITTED` + single atomic `UPDATE ... SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`. |
| **Optimistic UI document edit** | Lost Update from concurrent editors | `READ COMMITTED` + Optimistic Concurrency Control (`UPDATE ... SET version = version + 1 WHERE id = $1 AND version = $2`). |
| **Multi-row funds transfer / multi-SKU checkout** | Lost Update + Circular Deadlock | `READ COMMITTED` or `REPEATABLE READ` + Pessimistic locking in deterministic sorted ID order (`SELECT ... WHERE id = ANY($1) ORDER BY id FOR UPDATE`). |
| **Multi-query financial statement / point-in-time reconciliation** | Non-Repeatable Read & Phantom Read across queries | `REPEATABLE READ READ ONLY` (consistent MVCC snapshot across multiple `SELECT` statements with zero writer blocking). |
| **Write-Skew / Intersecting predicate invariants (e.g., on-call minimum staffing, room capacity across concurrent inserts)** | Write Skew (`R-W` antidependency cycle) | `SERIALIZABLE` (Serializable Snapshot Isolation) with automatic retry loop on SQLSTATE `40001` (`serialization_failure`) or PostgreSQL Exclusion Constraints (`EXCLUDE USING gist`). |

---

## 3. Committed Transactional Outbox & Transactionally Bound Consumer Inbox

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/03-outbox-inbox-schema.sql` (Block #1 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/03-outbox-inbox-schema.sql
CREATE TABLE IF NOT EXISTS public.outbox_events (
CREATE TABLE IF NOT EXISTS public.inbox_processed_events (
ALTER TABLE public.outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_events FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_events_tenant_isolation ON public.outbox_events
CREATE POLICY outbox_events_tenant_restrictive ON public.outbox_events
ALTER TABLE public.inbox_processed_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inbox_processed_events FORCE ROW LEVEL SECURITY;
CREATE POLICY inbox_processed_events_tenant_isolation ON public.inbox_processed_events
CREATE POLICY inbox_processed_events_tenant_restrictive ON public.inbox_processed_events
```

### Committed Outbox Relay & Transactionally Consistent Consumer Inbox
**Critical Consumer Invariant**: `applySideEffectInTx(txClient)` **MUST** receive and use the exact same pinned `TransactionalDbClient` (`txClient`) that opened `BEGIN` and executed `INSERT INTO inbox_processed_events`. Never run `applySideEffectInTx()` against a separate connection pool!

> **Authoritative Implementation**: `src/modules/mod03-databases-transactions.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { computeOutboxEventHmac, runCommittedOutboxRelayBatch, consumeEventIdempotently } from "../src/modules/mod03-databases-transactions.ts";
import type { OutboxRecord, TransactionalDbClient, TransactionalDbPool } from "../src/modules/mod03-databases-transactions.ts";
// Authoritative symbols exported from src/modules/mod03-databases-transactions.ts
export { computeOutboxEventHmac, runCommittedOutboxRelayBatch, consumeEventIdempotently };
```

---

## 4. Authorized, Tenant-Scoped Redis Caching, `BigInt`-Safe Serialization & Deterministic Invalidation

### Critical Cache Security Rule
**Tenant Key Namespacing Is NOT Per-User Authorization!**
Constructing `tenant:${tenantId}:${resourceKey}` prevents Tenant B from reading Tenant A's cache keys, but it does **not** prevent a regular member in Tenant A from reading another user's private resource within Tenant A if the endpoint returns cached objects before checking authorization.
1. **Mandatory Pre-Write & Pre-Return Authorization (`authorizeResource`)**: Always verify that the calling subject is authorized before populating or returning the cached resource (or scope user-private projections with `tenant:${tenantId}:user:${actorUserId}:${resourceKey}`).
2. **`BigInt`-Safe JSON Serialization**: Financial domain models in Module 01 use `bigint` for minor units (`amountMinor`). Standard `JSON.stringify` throws `TypeError: Do not know how to serialize a BigInt`. Use `serializeCacheValueBigIntSafe` / `deserializeCacheValueBigIntSafe`.

> **Authoritative Implementation**: `src/modules/mod03-databases-transactions.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { serializeCacheValueBigIntSafe, deserializeCacheValueBigIntSafe, getOrComputeAuthorizedCachedSingleFlight } from "../src/modules/mod03-databases-transactions.ts";
// Authoritative symbols exported from src/modules/mod03-databases-transactions.ts
export { serializeCacheValueBigIntSafe, deserializeCacheValueBigIntSafe, getOrComputeAuthorizedCachedSingleFlight };
```

---

## 5. Verification & Test Requirements

1. **Consumer Inbox Atomic Rollback Test**: Simulate a failure inside `applySideEffectInTx(txClient)` and assert that the `inbox_processed_events` row is rolled back on the same connection so the redelivered message succeeds on retry.
2. **Consumer Duplicate Delivery Test**: Deliver the same `event_id` twice to `consumeEventIdempotently` and assert that `applySideEffectInTx` executes exactly once (`'PROCESSED'` then `'DUPLICATE_SKIPPED'`).
3. **Intra-Tenant Cache BOLA Test**: Cache an order under `TENANT_SHARED` for `user_A`, then call `getOrComputeAuthorizedCachedSingleFlight` as `user_B` (where `authorizeResource` returns `false`), and assert that `CACHE_AUTHZ_DENIED` is thrown even on a Redis cache hit.

### Authoritative References
- **PostgreSQL 16 Transaction Isolation (`READ COMMITTED`, `REPEATABLE READ`, `SERIALIZABLE`)**: https://www.postgresql.org/docs/current/transaction-iso.html
- **Microservices.io — Transactional Outbox & Idempotent Consumer Patterns**: https://microservices.io/patterns/data/transactional-outbox.html
