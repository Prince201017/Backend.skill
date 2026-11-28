# Module 01: Domain Modeling, Financial Engine, Timestamps, OTPs & Composable Business Logic

This module provides production-grade TypeScript implementations for domain validation, currency-aware financial engines (with PostgreSQL `BIGINT` bounds checking, jurisdiction-configurable tax rounding, exact Largest-Remainder proration, and partial refund credit notes), atomic one-time OTP verification with attempt throttling, deterministic state machines, and atomic tenant-verified double-entry accounting journals.

---

## 1. Threat Model, Trust Boundaries & Failure Behavior

| Boundary / Component | Threat / Exploit Vector | Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **Currency Registry (`CURRENCY_EXPONENTS_MAP`)** | Passing `"toString"`, `"constructor"`, or `"__proto__"` as `currencyCode` passes `code in CURRENCY_EXPONENTS` on plain objects via `Object.prototype` inheritance. | Domain boundary & schema validation (`Map.has()`). | Rejects immediately with `UNSUPPORTED_CURRENCY_CODE`. |
| **PostgreSQL `BIGINT` Arithmetic** | Unbounded JavaScript `BigInt` (`10n ** 30n`) passes JS math but overflows signed 64-bit PostgreSQL `BIGINT` (`-2^63 .. 2^63 - 1`) at DB write time. | Domain boundary & post-calculation invariant (`assertPgBigIntRange`). | Rejects with `PG_BIGINT_OVERFLOW_REJECTED` before touching DB. |
| **OTP Verification & Consumption** | 1) Passing `expiresAt = undefined` or `new Date('invalid')` (`Date.now() > NaN === false`) bypasses expiry forever.<br>2) Non-atomic verify-then-update allows concurrent replay of the same 6-digit OTP.<br>3) Missing attempt counter allows brute-forcing $10^6$ codes. | Server-side persistence transaction (`verifyAndConsumeOtpAtomically`). | Fails closed on missing/invalid `expiresAt`; locks OTP after `maxAttempts` (default 5); marks `CONSUMED` atomically on match. |
| **Double-Entry Journal Persistence** | 1) `if (dir === 'DEBIT') ... else` treats typos (`'DEBT'`) as `'CREDIT'`.<br>2) Posting to an `accountId` owned by another tenant corrupts cross-tenant balances.<br>3) Validating in memory without atomic persistence + `UNIQUE (tenant_id, idempotency_key)` allows duplicate postings. | Transactional persistence boundary (`persistBalancedJournalAtomically`). | Rolls back transaction on unknown direction, cross-tenant account, currency mismatch, or duplicate `idempotency_key`. |

---

## 2. Field Type Logic Design, `Map`-Backed Currency Registry & PostgreSQL `BIGINT` Bounds

> **Authoritative Implementation**: `src/modules/mod01-domain-modeling.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { PG_BIGINT_MIN, PG_BIGINT_MAX, PG_BIGINT_SAFE_INPUT_MAX, assertPgBigIntRange, CURRENCY_EXPONENTS_MAP, getCurrencyExponentStrict, FieldSchemas } from "../src/modules/mod01-domain-modeling.ts";
// Authoritative symbols exported from src/modules/mod01-domain-modeling.ts
export { PG_BIGINT_MIN, PG_BIGINT_MAX, PG_BIGINT_SAFE_INPUT_MAX, assertPgBigIntRange, CURRENCY_EXPONENTS_MAP, getCurrencyExponentStrict, FieldSchemas };
```

---

## 3. Deterministic Financial Engine (Jurisdiction Tax Rounding, Proration & Credit Notes)

### Jurisdiction-Specific Tax Rounding Rules
Tax authorities do **not** mandate a single universal rounding rule across all jurisdictions:
- **US Sales Tax / Standard GAAP & IFRS Ledgers**: Commonly use `HALF_EVEN` (Banker's rounding) or `HALF_UP` (round `0.5` away from zero).
- **EU VAT / UK HMRC / India GST**: Often allow or require `HALF_UP` at the invoice/line level, or `FLOOR` (truncation) on specific statutory withholdings.
Always pass an explicit `taxRoundingMode: TaxRoundingMode` (`'HALF_EVEN' | 'HALF_UP' | 'FLOOR'`) configured for the tenant's tax jurisdiction.

> **Authoritative Implementation**: `src/modules/mod01-domain-modeling.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { divRoundBigInt, divRoundHalfEven, calculateOrderTotals, allocateProratedAmountExact } from "../src/modules/mod01-domain-modeling.ts";
import type { TaxPricingPolicy, TaxRoundingMode, LineItemInput, CalculatedLineItem, OrderCalculationInput, OrderCalculationResult } from "../src/modules/mod01-domain-modeling.ts";
// Authoritative symbols exported from src/modules/mod01-domain-modeling.ts
export { divRoundBigInt, divRoundHalfEven, calculateOrderTotals, allocateProratedAmountExact };
```

### Partial Refunds & Credit Note Engine
> **Authoritative Implementation**: `src/modules/mod01-domain-modeling.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { calculatePartialRefundCreditNote } from "../src/modules/mod01-domain-modeling.ts";
import type { LineRefundState, CreditNoteLine } from "../src/modules/mod01-domain-modeling.ts";
// Authoritative symbols exported from src/modules/mod01-domain-modeling.ts
export { calculatePartialRefundCreditNote };
```

---

## 4. Cryptographic ID, Token, & Atomic One-Time OTP Engine (With Attempt Throttling)

> **Authoritative Implementation**: `src/modules/mod01-domain-modeling.ts` (Section Implementation #4 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { generateUuidV7, generateOtpCode, verifyOtpCodeConstantTime, verifyAndConsumeOtpAtomically } from "../src/modules/mod01-domain-modeling.ts";
import type { StoredOtpChallengeRecord, OtpChallengeStore } from "../src/modules/mod01-domain-modeling.ts";
// Authoritative symbols exported from src/modules/mod01-domain-modeling.ts
export { generateUuidV7, generateOtpCode, verifyOtpCodeConstantTime, verifyAndConsumeOtpAtomically };
```

---

## 5. Composable Business Logic Engine: State Machines & Atomic Double-Entry Ledgers

### A. Deterministic Finite State Machine with Server-Resolved Roles & Optimistic Concurrency
Never trust `actorRoles` supplied in a client payload; resolve roles from the authoritative server-side membership store before evaluating transition rules:

> **Authoritative Implementation**: `src/modules/mod01-domain-modeling.ts` (Section Implementation #5 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { executeDomainStateTransition } from "../src/modules/mod01-domain-modeling.ts";
import type { StateTransitionRule } from "../src/modules/mod01-domain-modeling.ts";
// Authoritative symbols exported from src/modules/mod01-domain-modeling.ts
export { executeDomainStateTransition };
```

### B. Strict Double-Entry Accounting Journal Validator & Atomic Persistence Engine
1. **Explicit Direction Validation**: Reject any posting whose `direction` is not strictly `'DEBIT'` or `'CREDIT'` (never use `if (dir === 'DEBIT') ... else` which silently treats invalid strings as `'CREDIT'`).
2. **PostgreSQL `BIGINT` Bounds**: Validate every line's `amountMinor` and the cumulative `totalDebitMinor`/`totalCreditMinor` against `assertPgBigIntRange`.
3. **Tenant-Account Ownership & Atomic Persistence**: Lock all referenced accounts in deterministic lexicographical order (`ORDER BY account_id FOR UPDATE`), verify that every account belongs to `params.tenantId`, uses `currencyCode`, and is `'ACTIVE'`, enforce idempotency uniqueness (`UNIQUE (tenant_id, idempotency_key)`), verify affected row counts on account updates (`updatedAccountCount === sortedAccountIds.length`), and commit the journal header, posting lines, and account balance updates in a single ACID transaction.

> **Authoritative Implementation**: `src/modules/mod01-domain-modeling.ts` (Section Implementation #6 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { validateBalancedDoubleEntryJournal, computeJournalRequestHash, persistBalancedJournalAtomically } from "../src/modules/mod01-domain-modeling.ts";
import type { JournalPostingLine, LedgerAccountRow, LedgerTransactionPort } from "../src/modules/mod01-domain-modeling.ts";
// Authoritative symbols exported from src/modules/mod01-domain-modeling.ts
export { validateBalancedDoubleEntryJournal, computeJournalRequestHash, persistBalancedJournalAtomically };
```

### C. Authoritative Database-Level Ledger Schema, Lifecycle, RLS & Canonical Role Architecture (`ARGON-LEDGER-001`, `ARGON-LEDGER-002`, `ARGON-LEDGER-003`, `ARGON-ROLE-004`)
Application validation alone cannot protect financial integrity if a bug, migration, or direct SQL statement attempts to post a journal line to an account owned by another tenant (`ARGON-LEDGER-001`), modify/delete postings on a finalized journal or move postings between journals (`ARGON-LEDGER-002`), read/write cross-tenant ledger accounts without cryptographic RLS MAC enforcement (`ARGON-LEDGER-003`), or use unsegregated database roles (`ARGON-ROLE-004`).

Enforce composite tenant-account-currency referential integrity, explicit journal lifecycle states (`POSTING` -> `FINALIZED`), OLD/NEW deferred commit-time posting triggers across `INSERT`, `UPDATE`, and `DELETE`, append-only finalized immutability, tenant-scoped Row Level Security (`FORCE ROW LEVEL SECURITY`), and a canonical least-privilege 3-role architecture (`db_migrator`, `app_runtime`, `app_login`):

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/01-ledger-double-entry-schema.sql` (Block #1 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/01-ledger-double-entry-schema.sql
    CREATE ROLE db_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    CREATE ROLE app_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    CREATE ROLE app_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE app_runtime;
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE SCHEMA IF NOT EXISTS security AUTHORIZATION db_migrator;
CREATE TABLE IF NOT EXISTS security.guc_hmac_keys (
ALTER TABLE security.guc_hmac_keys OWNER TO db_migrator;
ALTER FUNCTION security.constant_time_hex_equal_32(TEXT, TEXT) OWNER TO db_migrator;
ALTER FUNCTION security.verify_active_user_context(UUID) OWNER TO db_migrator;
ALTER FUNCTION security.verify_active_tenant_context(UUID) OWNER TO db_migrator;
CREATE TABLE IF NOT EXISTS public.ledger_accounts (
CREATE TABLE IF NOT EXISTS public.journal_entries (
```

---

### D. Read-Only Data Preflight Detection Queries (`ARGON-LEDGER-001` & `ARGON-LEDGER-005`)
Before adding composite unique keys, composite foreign keys, or `CHECK` constraints to an existing production database, run these read-only diagnostic queries on a read replica or under `SET TRANSACTION READ ONLY` to identify any historical anomalies **without modifying or deleting financial records**:

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/01-ledger-double-entry-schema.sql` (Block #2 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/01-ledger-double-entry-schema.sql
```

---

### E. Staged Production Migration, Lock-Duration Analysis & Failure Recovery Plan (`ARGON-LEDGER-001` & `ARGON-LEDGER-005`)

#### 1. Lock Duration & Table-Size Impact Analysis
| Migration Step | SQL Operation | PostgreSQL Lock Acquired | Concurrent Read/Write Impact | Table-Size Scaling Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **Step 1 (Concurrent Candidate Indexes)** | `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_ledger_accounts_tenant_account ...` | `SHARE UPDATE EXCLUSIVE` | **Non-blocking**: Concurrent `SELECT`, `INSERT`, `UPDATE` continue normally. | Two table scans in background; safe on $10^8+$ rows. |
| **Step 2 (Attach Unique Constraints)** | `ALTER TABLE ... ADD CONSTRAINT ... UNIQUE USING INDEX ...` | Brief `ACCESS EXCLUSIVE` (`< 50ms` metadata catalog update, guarded by `SET lock_timeout = '3s'`) | Instant metadata-only attachment because uniqueness is already proven by the concurrent index. | $O(1)$ constant time regardless of table size. |
| **Step 3 (Add `NOT VALID` Composite FKs & `CHECK`s)** | `ALTER TABLE public.journal_postings ADD CONSTRAINT fk_journal_postings_tenant_account FOREIGN KEY (tenant_id, account_id) REFERENCES public.ledger_accounts (tenant_id, account_id) ON UPDATE RESTRICT ON DELETE RESTRICT NOT VALID;` | Brief `SHARE ROW EXCLUSIVE` / `ACCESS EXCLUSIVE` (`< 50ms` catalog update) | Immediately enforces the constraint on all **new** `INSERT`/`UPDATE` writes without scanning historical rows. | $O(1)$ constant time regardless of table size. |
| **Step 4 (Online Constraint Validation)** | `ALTER TABLE public.journal_postings VALIDATE CONSTRAINT fk_journal_postings_tenant_account;` | `SHARE UPDATE EXCLUSIVE` | **Non-blocking**: Scans historical rows while allowing concurrent reads and writes. | Linear scan $O(N)$ with zero write downtime. |

#### 2. Staged Production Migration Script (Expand -> Validate -> Contract, Idempotent)
> **Authoritative PostgreSQL 16+ Schema**: `src/sql/01-ledger-double-entry-schema.sql` (Block #3 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/01-ledger-double-entry-schema.sql
ALTER TABLE public.journal_entries
    ALTER TABLE public.ledger_accounts
    ALTER TABLE public.ledger_accounts
    ALTER TABLE public.ledger_accounts
    ALTER TABLE public.ledger_accounts
    ALTER TABLE public.journal_entries
    ALTER TABLE public.journal_entries
    ALTER TABLE public.journal_entries
    ALTER TABLE public.journal_postings
    ALTER TABLE public.journal_postings
    ALTER TABLE public.journal_postings
    ALTER TABLE public.journal_postings
```

#### 3. Non-Destructive Exception Handling & Failed Migration Recovery Strategy
1. **Strict Prohibition on Silent Rewrites**: Never `DELETE` or `UPDATE` historical rows in `journal_entries` or `journal_postings` to force a constraint to validate. If `PREFLIGHT-01`..`PREFLIGHT-04` return rows:
   - Abort Phase 3 (`VALIDATE CONSTRAINT`) while keeping Phase 2 (`NOT VALID` constraints) active so **all new writes are immediately protected**.
   - Record detected historical anomalies in an immutable audit table `public.ledger_migration_exceptions` for Finance Controller + Security Architect review and formal **compensating journal entry** resolution.
2. **Recovering from Interrupted `CREATE UNIQUE INDEX CONCURRENTLY`**:
   - Inspect `SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;` and run `DROP INDEX CONCURRENTLY IF EXISTS public.idx_ledger_accounts_tenant_account;` before re-running Phase 1.
3. **Rolling Back Phase 2 `NOT VALID` Constraints Without Table Rewrite**:
   - Executing `ALTER TABLE public.journal_postings DROP CONSTRAINT IF EXISTS fk_journal_postings_tenant_account;` is a metadata-only operation requiring zero table rewrite.

---

## 6. Verification & Test Requirements

1. **Prototype Currency Bypass Test**: Assert that `getCurrencyExponentStrict('toString')`, `getCurrencyExponentStrict('constructor')`, and `FieldSchemas.currencyCode.safeParse('valueOf')` fail closed.
2. **PostgreSQL `BIGINT` Overflow Test**: Assert that `assertPgBigIntRange(9_223_372_036_854_775_808n, 'amount')` and `calculateOrderTotals` with overflowing quantities throw `PG_BIGINT_RANGE_ERROR`.
3. **OTP Replay, Invalid Date & Brute-Force Lockout Test (`TEST-05`, `TEST-06`)**:
   - Assert that `verifyOtpCodeConstantTime(..., new Date('invalid'))` returns `false`.
   - Assert that submitting a valid OTP twice to `verifyAndConsumeOtpAtomically` succeeds on the first call and returns `ALREADY_CONSUMED_REPLAY_BLOCKED` on the second call.
   - Assert that 5 failed OTP attempts transition the challenge to `LOCKED_MAX_ATTEMPTS`, rejecting a subsequent 6th attempt even with the correct OTP code.
4. **PostgreSQL Database-Layer Ledger Acceptance Suite (`ARGON-LEDGER-001` & `ARGON-LEDGER-005` — `VERIFY-22`)**:
   - Execute the complete ledger DDL, preflight queries, composite foreign keys, `CHECK` constraints, and deferred constraint triggers against PostgreSQL (`@electric-sql/pglite` / PostgreSQL 16+) and verify all 10 acceptance criteria:
     1. Cross-tenant account posting rejected (`23503` / `LEDGER_CROSS_TENANT_ACCOUNT_DENIED`).
     2. Valid same-tenant balanced posting accepted.
     3. Invalid historical records detected by `PREFLIGHT-01`..`PREFLIGHT-04` without mutating rows.
     4. Account tenant reassignment rejected when referenced (`LEDGER_ACCOUNT_IDENTITY_IMMUTABLE` / `ON UPDATE RESTRICT`).
     5. Mismatched journal/account currency rejected (`LEDGER_CURRENCY_MISMATCH` / `fk_journal_postings_tenant_journal_currency`).
     6. Unsupported account/journal currency rejected (`chk_ledger_accounts_supported_currency`).
     7. Incorrect stored header totals (`total_debit_minor <> SUM(DEBIT)` or `total_debit_minor <> total_credit_minor`) rejected at commit (`LEDGER_STORED_AGGREGATE_MISMATCH`).
     8. Floating-point monetary columns/arithmetic absent (`BIGINT` minor units verified via `information_schema.columns`).
     9. Valid multi-line balanced journal accepted at `COMMIT`.
     10. Out-of-band / concurrent posting appended to an existing journal rejected at `COMMIT` without corrupting aggregate integrity.
5. **PostgreSQL Database-Layer Deferred Enforcement, RLS & Canonical Roles (`ARGON-LEDGER-002`, `ARGON-LEDGER-003`, `ARGON-ROLE-004` — `VERIFY-23`)**:
   - Execute the complete canonical role setup, `security.verify_active_tenant_context()`, forced RLS policies, journal lifecycle state engine, and deferred commit triggers against PostgreSQL (`@electric-sql/pglite` / PostgreSQL 16+):
     1. Unbalanced postings deferred failure at transaction `COMMIT` (`LEDGER_DB_INVARIANT_VIOLATION` / `23514`).
     2. Balanced journal auto-finalizes to `FINALIZED` and stamps `finalized_at`.
     3. Appending postings to a `FINALIZED` journal blocked immediately (`LEDGER_POSTING_FINALIZED_CLOSED`).
     4. Modifying or deleting postings on a `FINALIZED` journal blocked (`LEDGER_POSTING_FINALIZED_IMMUTABLE`).
     5. Relocating a posting between journals evaluates both `OLD` and `NEW` parent journals at `COMMIT`.
     6. Restrictive tenant RLS isolation: `app_runtime` / `app_login` sees 0 rows from other tenants.
     7. Cross-tenant mutation blocked by RLS `WITH CHECK`.
     8. Missing or forged GUC HMAC (`app.current_tenant_mac`) fails closed (0 rows returned).
     9. Direct access to `security.guc_hmac_keys` denied to `app_runtime` (`42501`).
     10. Runtime roles verify `NOBYPASSRLS` and `NOSUPERUSER` in `pg_roles`.

### Authoritative References
- **ISO 4217 Currency Codes & Minor Unit Exponents**: https://www.iso.org/iso-4217-currency-codes.html
- **PostgreSQL 16 Numeric Types (`bigint` 8-byte signed range)**: https://www.postgresql.org/docs/current/datatype-numeric.html
- **PostgreSQL 16 `CREATE CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED`**: https://www.postgresql.org/docs/current/sql-createtrigger.html
- **RFC 9562 — Universally Unique IDentifiers (UUIDv7)**: https://datatracker.ietf.org/doc/html/rfc9562

