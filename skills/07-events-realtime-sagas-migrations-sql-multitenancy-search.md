# Module 07: Event-Driven Architecture, WebSockets, SSE, Durable Sagas, Zero-Downtime Migrations & Multi-Tenancy

This module covers event streaming, WebSocket/SSE framing, **crash-recoverable durable Saga orchestration** (replacing volatile in-memory `completedSteps` arrays with persistent step state), **Expand-and-Contract zero-downtime migrations** with compatibility checks, batched backfills, and rollback plans, plus PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`).

---

## 1. Threat Model, Trust Boundaries & Failure Behavior

| Component | Threat / Failure Vector | Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **Saga Orchestrator (`runOrResumeDurableSaga`)** | Tracking `completedSteps` only in a local JavaScript array loses all progress if the orchestrator pod crashes after Step 1 completes, leaving reserved funds/inventory stranded forever. | Persistent `saga_instances` & `saga_step_logs` tables (`DurableSagaStateStore`). | On restart/resume, loads persisted step history, skips already-completed forward steps, and compensates all completed steps in reverse order with idempotency keys. |
| **SSE Stream Formatter (`formatSseFrame`)** | Injecting `\r` or `\n` into `id` or `event` forges arbitrary SSE frames (`event: admin_override`). | Outbound SSE serializer. | Rejects `\r`, `\n`, and `\0` in `id`/`event` and splits `data` across all WHATWG line endings (`\r\n`, `\r`, `\n`). |
| **Zero-Downtime Migrations** | Running `ALTER TABLE ADD COLUMN ... NOT NULL` without a default or running `CREATE INDEX` without `CONCURRENTLY` acquires an `ACCESS EXCLUSIVE` / `SHARE` lock that blocks all production traffic. | CI migration linter & `SET lock_timeout = '2s'`. | Aborts DDL immediately after `2s` if lock cannot be acquired; enforces 4-phase Expand-and-Contract with batched backfill. |

---

## 2. Event-Driven Architecture & SSE Frame Injection Defense

> **Authoritative Implementation**: `src/modules/mod07-events-sagas-multitenancy.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { SSE_RESPONSE_HEADERS, formatSseFrame } from "../src/modules/mod07-events-sagas-multitenancy.ts";
// Authoritative symbols exported from src/modules/mod07-events-sagas-multitenancy.ts
export { SSE_RESPONSE_HEADERS, formatSseFrame };
```

---

## 3. Remediated Durable Saga Orchestrator (Crash Recovery, Resumability & Idempotent Compensation)

### Why In-Memory `completedSteps` Is Not Durable Saga State
If a saga executes Step 1 (`reserve_inventory`), commits it, and the Node.js process crashes while calling Step 2 (`charge_card`), an in-memory `completedSteps` array vanishes. When a recovery worker picks up the saga, it must read the durable step log from PostgreSQL to know which steps already succeeded and whether the saga is moving forward or compensating backward.

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/07-multitenant-rls-and-sagas-schema.sql` (Block #1 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/07-multitenant-rls-and-sagas-schema.sql
CREATE TABLE saga_instances (
CREATE TABLE saga_step_logs (
ALTER TABLE saga_instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE saga_instances FORCE ROW LEVEL SECURITY;
CREATE POLICY saga_instances_tenant_isolation_policy ON saga_instances
ALTER TABLE saga_step_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE saga_step_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY saga_step_logs_tenant_isolation_policy ON saga_step_logs
```

> **Authoritative Implementation**: `src/modules/mod07-events-sagas-multitenancy.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { SagaAmbiguousStepTimeoutError, runOrResumeDurableSaga } from "../src/modules/mod07-events-sagas-multitenancy.ts";
import type { DurableSagaStatus, DurableStepStatus, PriorStepExecutionStatus, SagaStepDefinition, PersistedSagaStepRecord, DurableSagaStateStore } from "../src/modules/mod07-events-sagas-multitenancy.ts";
// Authoritative symbols exported from src/modules/mod07-events-sagas-multitenancy.ts
export { SagaAmbiguousStepTimeoutError, runOrResumeDurableSaga };
```

---

## 4. Zero-Downtime Database Migrations (Compatibility Checks, Batched Backfill & Rollback)

### Pre-Migration Compatibility & Rollback Protocol
1. **N-1 Application Compatibility Rule**: Every schema migration deployed before a rolling code rollout MUST be 100% compatible with the currently running `N-1` application version (never drop or rename a column still referenced by running pods).
2. **Lock & Statement Timeouts**:
   ```sql
   SET lock_timeout = '2s';
   SET statement_timeout = '60s';
   ```
3. **4-Phase Expand-and-Contract with Explicit Rollback Plans**:
   - **Phase 1 (Expand)**: Add nullable column (`ALTER TABLE public.orders ADD COLUMN tax_jurisdiction VARCHAR(32) NULL;`) + `CREATE INDEX CONCURRENTLY`. *Rollback*: `DROP INDEX CONCURRENTLY` and `ALTER TABLE DROP COLUMN` (safe because no code writes to it yet).
   - **Phase 2 (Dual-Write & Checkpointed Batch Backfill — `DEVIL-62` Remediated)**: Deploy app code that writes to both old and new columns. Because standard PostgreSQL forbids `ORDER BY` and `LIMIT` directly on an `UPDATE` statement, execute the checkpointed batch backfill using a CTE with `ORDER BY id ASC LIMIT 2000 FOR UPDATE SKIP LOCKED`:
     ```sql
     WITH batch AS (
       SELECT id
       FROM public.orders
       WHERE id > $1
         AND tax_jurisdiction IS NULL
       ORDER BY id ASC
       LIMIT 2000
       FOR UPDATE SKIP LOCKED
     )
     UPDATE public.orders AS o
     SET tax_jurisdiction = 'US'
     FROM batch
     WHERE o.id = batch.id
     RETURNING o.id;
     ```
     *Rollback*: Revert app deployment to read old column; dual-written data remains intact.
   - **Phase 3 (Validate Constraint & Switch Reads)**: Add `NOT VALID` constraint (`SET lock_timeout = '2s'; ALTER TABLE public.orders ADD CONSTRAINT chk_tax_jur_not_null CHECK (tax_jurisdiction IS NOT NULL) NOT VALID; SET statement_timeout = '30min'; ALTER TABLE public.orders VALIDATE CONSTRAINT chk_tax_jur_not_null;`) and switch reads. *Rollback*: Revert app to read old column and drop constraint if needed.
   - **Phase 4 (Contract)**: Remove dual-write from code, verify zero queries reference old column, and drop old column in the next release.

---

## 5. Multi-Tenancy PostgreSQL RLS Architecture, Cryptographic MAC Verification & Bootstrap Isolation (`DEVIL-01` & `DEVIL-02` Remediated)

### Explicit Threat Model & Cryptographic GUC Binding
1. **Why Plain `current_setting('app.current_tenant_id')` Is Vulnerable (`DEVIL-01`)**:
   In PostgreSQL, any role can call `SELECT set_config('app.current_tenant_id', '<victim_uuid>', true)`. If an application query has a SQL injection flaw or an unvalidated helper sets `app.current_tenant_id` without a transaction-bound HMAC, an attacker can switch tenants mid-transaction.
2. **Database-Side Cryptographic Verification (`security.verify_active_tenant_context` & `security.verify_active_user_context`)**:
   - A restricted schema `security` owned by `db_migrator` holds the HMAC verification key in a protected table (`security.guc_hmac_keys`) inaccessible to `app_runtime`.
   - `security.verify_active_tenant_context(target_tenant_id uuid)` and `security.verify_active_user_context(target_user_id uuid)` are `SECURITY DEFINER` functions with `SET search_path = pg_catalog, public` that recompute `encode(extensions.hmac(target_id::text || ':' || txid_current()::text, secret_key, 'sha256'), 'hex')` and compare it in constant time (`security.constant_time_hex_equal_32`) to `current_setting('app.current_tenant_mac', true)` / `current_setting('app.current_user_mac', true)`.
   - Every RLS policy on `public.tenant_members` and tenant domain tables (`public.orders`, etc.) calls these verification functions so raw `set_config('app.current_tenant_id', ...)` without a matching `txid_current()`-bound HMAC is rejected fail-closed!

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/07-multitenant-rls-and-sagas-schema.sql` (Block #2 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/07-multitenant-rls-and-sagas-schema.sql
CREATE SCHEMA IF NOT EXISTS extensions;
    CREATE ROLE db_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    CREATE ROLE app_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    CREATE ROLE app_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE app_runtime;
CREATE TABLE IF NOT EXISTS public.tenants (
CREATE TABLE IF NOT EXISTS public.tenant_members (
CREATE TABLE IF NOT EXISTS public.orders (
ALTER TABLE public.tenants OWNER TO db_migrator;
ALTER TABLE public.tenant_members OWNER TO db_migrator;
ALTER TABLE public.orders OWNER TO db_migrator;
CREATE SCHEMA IF NOT EXISTS security AUTHORIZATION db_migrator;
CREATE TABLE IF NOT EXISTS security.guc_hmac_keys (
```

---

## 6. Verification & Test Requirements

1. **Saga Crash Recovery & Resumability Test (`TEST-24`)**:
   - Run a 3-step saga where Step 1 (`reserve_inventory`) completes and persists `'FORWARD_COMPLETED'`, then simulate an orchestrator crash before Step 2. Resume the saga using `runOrResumeDurableSaga` where Step 2 fails: assert Step 1 is **not** re-executed forward, and Step 1's `compensateBackward` is executed and marked `'COMPENSATED'`.
2. **SSE CRLF/CR Frame Injection Test**:
   - Assert `formatSseFrame({ id: '1\r\nevent: pwned', event: 'msg', data: {} })` throws `SSE_FRAME_INJECTION_BLOCKED`.

### Authoritative References
- **Chris Richardson — Saga Pattern & Countermeasures**: https://microservices.io/patterns/data/saga.html
- **PostgreSQL 16 Row Security Policies (`FORCE ROW LEVEL SECURITY`)**: https://www.postgresql.org/docs/current/ddl-rowsecurity.html
