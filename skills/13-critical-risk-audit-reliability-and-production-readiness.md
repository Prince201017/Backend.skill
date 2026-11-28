# Module 13: Critical Risk Audit, Tenant Transaction Security & Production Readiness

## 1. Scope & Threat Model

This module remediates **CRITICAL 2.A & DEVIL-01 (Tenant Transaction Security — `withTenantTransaction()`, `tenant_members` Bootstrap Paradox, Role Bypass Verification, and Transaction-Bound Context Signing)** and **HIGH Production Readiness (Secret Scanning & Coordinated Graceful Shutdown)**.

### Trust Boundaries & Failure Modes
1. **Tenant Transaction Security (`withTenantTransaction()`)**:
   - *Vulnerabilities Fixed*:
     1. **UUID validation is not authorization**: Validating `UUID_V4_OR_V7_REGEX.test(tenantId)` only checks string syntax; an attacker can pass any valid tenant UUID they do not belong to.
     2. **Caller-provided tenant IDs are untrusted**: A header (`X-Tenant-Id`), path param, or request body `tenantId` is a *target hint*, never proof of membership.
     3. **Pre-authorization `set_config` injection**: Calling `SELECT set_config('app.current_tenant_id', $1, true)` *before* verifying active membership sets the PostgreSQL RLS session GUC to the victim tenant's ID, allowing subsequent queries in the transaction to read victim rows!
     4. **`tenant_members` Bootstrap Paradox & `BYPASSRLS` / `SUPERUSER` Check (`DEVIL-01`)**:
        - If `tenant_members` has RLS enabled, querying `tenant_members` before setting `app.current_user_id` fails to return the user's membership row. Setting `app.current_user_id` **after** cryptographic server identity verification (while keeping `app.current_tenant_id` unset until membership + permission checks succeed!) cleanly allows `tenant_members` RLS (`user_id = current_setting('app.current_user_id', true)::uuid`) to read only the authenticated user's membership row.
        - If the database connection uses a role with `rolsuper = true` or `rolbypassrls = true`, PostgreSQL silently bypasses all RLS policies. `verifyDatabaseRoleRlsEnforcement()` verifies at startup that the runtime role cannot bypass RLS.
        - Additionally, `withTenantTransaction()` binds a transaction-local HMAC (`app.current_tenant_mac`) when `gucHmacSecret` is configured, preventing mid-transaction `set_config('app.current_tenant_id', ...)` tampering if an application query suffers from SQL injection.

---

## 2. Remediated `withTenantTransaction()` Implementation (CRITICAL 2.A + DEVIL-01)

> **Authoritative Implementation**: `src/modules/mod13-tenant-isolation-reliability.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { normalizeTenantTxRole, verifyServerIdentityAssertion, verifyServerIdentityAssertionAsync, verifyDatabaseRoleRlsEnforcement, withTenantTransaction } from "../src/modules/mod13-tenant-isolation-reliability.ts";
import type { TenantStatus, MembershipStatus, TenantRole, TenantPermission, VerifiedServerIdentity, VerifyServerIdentityOptions, VerifyServerIdentityAsyncOptions, PooledDbClient } from "../src/modules/mod13-tenant-isolation-reliability.ts";
// Authoritative symbols exported from src/modules/mod13-tenant-isolation-reliability.ts
export { normalizeTenantTxRole, verifyServerIdentityAssertion, verifyServerIdentityAssertionAsync, verifyDatabaseRoleRlsEnforcement, withTenantTransaction };
```

### Connection-Pool & Transaction-Context Behavior (PgBouncer / `node-postgres`)
- Because `set_config(setting_name, new_value, true)` sets `is_local = true`, PostgreSQL automatically resets `app.current_tenant_id` and `app.current_user_id` at the instant `COMMIT` or `ROLLBACK` completes.
- When using PgBouncer in `transaction` pooling mode, every call to `withTenantTransaction()` checks out a server connection for the entire `BEGIN ... COMMIT/ROLLBACK` block, preventing transaction multiplexing or GUC leakage between concurrent requests.
- **Defense-in-Depth RLS Policy**: PostgreSQL RLS policies must use `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid` so that if any query is accidentally executed outside `withTenantTransaction()`, `current_setting(..., true)` returns `''` -> `NULL`, and `tenant_id = NULL` evaluates to `FALSE` (fail-closed, zero rows returned).
- **Operational Note — Read-Only XID Consumption**: Calling `txid_current()` allocates a 32-bit PostgreSQL transaction ID (XID) even for read-only transactions. For high-QPS read-only endpoints (or streaming read replicas where `txid_current()` is forbidden), route read traffic through an authorized Redis cache (Module 03) or bind read-only transaction MACs to a transaction-local CSPRNG nonce (`app.current_tx_nonce` + `pg_backend_pid()`) alongside strict per-tenant rate limits (Module 04) and autovacuum freeze monitoring (`age(datfrozenxid)` alerting).

---

## 3. High-Precision Release Artifact, Bundle & Environment Secret Scanner

> **Authoritative Implementation**: `src/modules/mod13-tenant-isolation-reliability.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { scanReleaseArtifactsAndEnvForSecrets } from "../src/modules/mod13-tenant-isolation-reliability.ts";
import type { SecretLeakFinding } from "../src/modules/mod13-tenant-isolation-reliability.ts";
// Authoritative symbols exported from src/modules/mod13-tenant-isolation-reliability.ts
export { scanReleaseArtifactsAndEnvForSecrets };
```

---

## 4. Coordinated Graceful Shutdown Lifecycle (`ProductionLifecycleCoordinator`)

> **Important Operational Reality**: Graceful shutdown reduces dropped requests during rolling deployments, but **cannot guarantee unconditional zero dropped requests** if in-flight requests or stuck transactions exceed the orchestrator's `terminationGracePeriodSeconds` (after which Kubernetes sends `SIGKILL`).

> **Authoritative Implementation**: `src/modules/mod13-tenant-isolation-reliability.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { executeCoordinatedGracefulShutdown } from "../src/modules/mod13-tenant-isolation-reliability.ts";
import type { ShutdownSubsystemHooks, GracefulShutdownReport } from "../src/modules/mod13-tenant-isolation-reliability.ts";
// Authoritative symbols exported from src/modules/mod13-tenant-isolation-reliability.ts
export { executeCoordinatedGracefulShutdown };
```
