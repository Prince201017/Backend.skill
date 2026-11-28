# Backend.skill — Master Security Architecture & Progressive Disclosure Standard

> **Single Source of Truth Principle (P0.2 & P2.1)**
> Markdown specifications define threat models, invariants, architectural decision rules, and concise usage patterns.
> All authoritative runtime implementations live in statically imported TypeScript modules (`src/modules/mod00..mod16`) and PostgreSQL 16+ schemas (`src/sql/*.sql`).
> Markdown code examples are validated statically via non-executing TypeScript AST parsing (`src/verification/markdown-ast-validator.ts`) and are **never** evaluated at runtime.

---

## 1. Global Non-Negotiable Security Principles

1. **Zero Trust & Server-Side Identity**: Never trust client-supplied `tenantId`, `role`, `isAdmin`, or unverified gateway headers. Verify signed server identity assertions and load authorization facts from trusted stores (`src/modules/mod02-auth-authorization.ts`, `src/modules/mod13-tenant-isolation-reliability.ts`).
2. **Defense-in-Depth Multi-Tenant Isolation**: Enforce PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY`, `NOSUPERUSER`/`NOBYPASSRLS` runtime roles (`app_login` / `app_runtime`), transaction-local (`SET LOCAL`) GUC HMAC binding, and locked `SECURITY DEFINER` `search_path = pg_catalog` (`src/sql/07-multitenant-rls-and-sagas-schema.sql`).
3. **Deterministic Financial Integrity**: Represent all monetary values as integer minor units (`BigInt` / PostgreSQL `BIGINT`), enforce balanced double-entry journals per currency, prevent negative overdrafts, and guard external payment mutations with monotonic fencing tokens and Maker-Checker approvals (`src/modules/mod01-domain-modeling.ts`, `src/modules/mod04-apis-payments-webhooks.ts`, `src/modules/mod14-gateway-mcp-business-logic.ts`).
4. **Fail-Closed Network, File & AI Boundaries**: Pin validated public IPs directly into outbound socket dialers to defeat DNS rebinding (`src/modules/mod08-api-security-ssrf-crypto.ts`), enforce streaming magic-byte/pixel-flood/malware/CDR quarantine gates before promotion (`src/modules/mod05-file-uploads-malware.ts`), and lock MCP tools behind strict schemas and user+tenant-bound single-use confirmation tokens (`src/modules/mod14-gateway-mcp-business-logic.ts`).
5. **Commit-Bound Verification Evidence**: No security control (`SEC-*`), cross-module contract (`CONTRACT-*`), or ARGON DevilScanner finding (`ARGON-*`) may claim `VERIFIED_FIXED` without a statically resolved exported symbol, an existing bound adversarial test, and a passing CI execution tied to the exact Git commit SHA (`src/modules/mod15-security-evidence-engine.ts`, `src/verification/argon-devilscanner.ts`).

---

## 2. Architecture Decision Rules

- **Start with Requirements, Not Hype**: Derive storage, queue, and isolation topology from measured capacity and failure modes (`00-execution-intelligence-architecture-engine.md`).
- **One Authoritative Primitive Per Concern**: Never copy-paste crypto, GUC MAC, idempotency, or redaction helpers across services. Import the canonical module registered in `src/verification/contract-registry.ts`.
- **Ambiguous External Writes Halt — Never Blindly Retry or Compensate**: When an external payment, SMS, or saga pivot step times out ambiguously, transition to `UNKNOWN_RECONCILIATION_REQUIRED` / `RECONCILIATION_REQUIRED` and reconcile with provider idempotency keys.
- **Commit Revocations Before Throwing**: Security state transitions (`REVOKED` approvals, revoked refresh token families, dead-lettered jobs) must commit durably before throwing errors back to callers.

---

## 3. Progressive Disclosure — Module Selection Guide (`00`–`16`)

Load only the modules required for the subsystem you are designing, auditing, or implementing:

| Module | Specification File | Authoritative Implementation | Primary Domain |
|---|---|---|---|
| **00** | `00-execution-intelligence-architecture-engine.md` | `src/modules/mod00-architecture-engine.ts` | Requirements-driven topology & capacity selection |
| **01** | `01-domain-modeling-fields-timestamps-ids.md` | `src/modules/mod01-domain-modeling.ts`, `src/sql/01-ledger-double-entry-schema.sql` | Field schemas, UUIDv7, OTP, proration, double-entry ledger |
| **02** | `02-auth-authorization-fingerprinting-security.md` | `src/modules/mod02-auth-authorization.ts` | JWT pinning, refresh family revocation, scrypt, RBAC/ReBAC, gateway OIDC |
| **03** | `03-databases-polyglot-storage-transactions.md` | `src/modules/mod03-databases-transactions.ts`, `src/sql/03-outbox-inbox-schema.sql` | Isolation levels, HMAC outbox/inbox, authorized single-flight cache |
| **04** | `04-apis-payments-webhooks-resilience.md` | `src/modules/mod04-apis-payments-webhooks.ts`, `src/sql/04-idempotency-lock-schema.sql` | RFC 9457 errors, fenced payment idempotency, webhooks, circuit breaker |
| **05** | `05-file-uploads-multi-storage-malware-scanning.md` | `src/modules/mod05-file-uploads-malware.ts` | Streaming magic-byte/pixel-bomb gates, quarantine, malware scan, CDR |
| **06** | `06-async-queues-observability-testing-devops.md` | `src/modules/mod06-queues-observability.ts`, `src/sql/06-job-queue-lease-schema.sql` | Fenced job leases, heartbeat abort guard, fail-closed log redaction |
| **07** | `07-events-realtime-sagas-migrations-sql-multitenancy-search.md` | `src/modules/mod07-events-sagas-multitenancy.ts`, `src/sql/07-multitenant-rls-and-sagas-schema.sql` | SSE framing, durable sagas, zero-downtime CTE migrations, PG16 RLS |
| **08** | `08-api-security-secrets-dr-networking-microservices-ai-governance.md` | `src/modules/mod08-api-security-ssrf-crypto.ts` | DNS-pinned SSRF defense, CIDR proxy extraction, JSON sanitizer, audit chain |
| **09** | `09-adversarial-security-audit-and-verification-harness.md` | `src/verification/argon-devilscanner.ts` | ARGON DevilScanner 13-field ledger & adversarial test matrix |
| **10** | `10-omnichannel-notifications-email-messaging-security.md` | `src/modules/mod10-omnichannel-notifications.ts` | Atomic SMS budget reservation, safe failover, email header/HTML defense |
| **11** | `11-baas-providers-supabase-firebase-amplified-security.md` | `src/modules/mod11-baas-security.ts`, `src/sql/11-supabase-rls-schema.sql` | Firestore rule evaluator & Supabase RLS/Realtime/Storage policies |
| **12** | `12-request-io-tracing-service-visualization-and-log-correlation.md` | `src/modules/mod12-request-io-tracing.ts` | Immutable AsyncLocalStorage tracing, 32 KB bounded redacted envelopes |
| **13** | `13-critical-risk-audit-reliability-and-production-readiness.md` | `src/modules/mod13-tenant-isolation-reliability.ts` | `withTenantTransaction`, role RLS guard, secret scanner, graceful shutdown |
| **14** | `14-api-gateway-mcp-quotas-and-business-logic-engine.md` | `src/modules/mod14-gateway-mcp-business-logic.ts` | Maker-Checker ACID approvals, OpenAPI auditor, MCP confused-deputy guard |
| **15** | `15-security-hardening-checklist-and-markdown-parser.md` | `src/modules/mod15-security-evidence-engine.ts` | Section-scoped control & commit-bound evidence verification engine |
| **16** | `16-ai-codegen-failure-modes-and-glue-layer-guardrails.md` | `src/modules/mod16-ai-codegen-guardrails.ts` | WeakMap pinned tx guard, AES-256-GCM AAD envelopes, realtime revocation seal |

---

## 4. Central Cross-Module Contract Registry (`CONTRACT-01`–`CONTRACT-16`)

Authoritative executable registry: `src/verification/contract-registry.ts` (verified automatically in Stage 8 & Stage 10 of CI).

| Legacy ID | Canonical Contract ID | Owner | Participating Modules | Authoritative Module |
|---|---|---|---|---|
| `CONTRACT-01` | `CONTRACT-TENANT-GUC-MAC-01` | Mod 13 | 01, 03, 07, 13, 16 | `src/modules/mod13-tenant-isolation-reliability.ts` |
| `CONTRACT-02` | `CONTRACT-POSTGRES-RLS-DEFINER-02` | Mod 07 | 01, 03, 07, 11, 13 | `src/sql/07-multitenant-rls-and-sagas-schema.sql` |
| `CONTRACT-03` | `CONTRACT-DOUBLE-ENTRY-LEDGER-03` | Mod 01 | 01, 04, 07, 14 | `src/modules/mod01-domain-modeling.ts` |
| `CONTRACT-04` | `CONTRACT-AUTH-IDENTITY-ASSERTION-04` | Mod 02 | 02, 13, 14, 16 | `src/modules/mod02-auth-authorization.ts` |
| `CONTRACT-05` | `CONTRACT-OUTBOX-INBOX-HMAC-05` | Mod 03 | 03, 06, 07, 13 | `src/modules/mod03-databases-transactions.ts` |
| `CONTRACT-06` | `CONTRACT-PAYMENT-IDEMPOTENCY-FENCING-06` | Mod 04 | 01, 04, 10, 14 | `src/modules/mod04-apis-payments-webhooks.ts` |
| `CONTRACT-07` | `CONTRACT-UPLOAD-QUARANTINE-CDR-07` | Mod 05 | 02, 05, 11 | `src/modules/mod05-file-uploads-malware.ts` |
| `CONTRACT-08` | `CONTRACT-QUEUE-LEASE-HEARTBEAT-08` | Mod 06 | 03, 06, 07, 12 | `src/modules/mod06-queues-observability.ts` |
| `CONTRACT-09` | `CONTRACT-DURABLE-SAGA-COMPENSATION-09` | Mod 07 | 03, 04, 06, 07 | `src/modules/mod07-events-sagas-multitenancy.ts` |
| `CONTRACT-10` | `CONTRACT-SSRF-PINNED-DIAL-10` | Mod 08 | 04, 05, 08, 10, 14 | `src/modules/mod08-api-security-ssrf-crypto.ts` |
| `CONTRACT-11` | `CONTRACT-NOTIFICATION-BUDGET-FAILOVER-11` | Mod 10 | 04, 08, 10 | `src/modules/mod10-omnichannel-notifications.ts` |
| `CONTRACT-12` | `CONTRACT-BAAS-TENANT-STATE-LOCK-12` | Mod 11 | 02, 07, 11 | `src/modules/mod11-baas-security.ts` |
| `CONTRACT-13` | `CONTRACT-TRACE-REDACTION-ENVELOPE-13` | Mod 12 | 06, 12, 13 | `src/modules/mod12-request-io-tracing.ts` |
| `CONTRACT-14` | `CONTRACT-MAKER-CHECKER-MCP-14` | Mod 14 | 01, 02, 04, 14 | `src/modules/mod14-gateway-mcp-business-logic.ts` |
| `CONTRACT-15` | `CONTRACT-CRYPTO-ENVELOPE-GLUE-15` | Mod 16 | 02, 08, 13, 16 | `src/modules/mod16-ai-codegen-guardrails.ts` |
| `CONTRACT-16` | `CONTRACT-EVIDENCE-COMMIT-BINDING-16` | Mod 15 | 09, 15 | `src/modules/mod15-security-evidence-engine.ts` |

---

## 5. Mandatory 10-Stage Verification Standard (Bun + PostgreSQL 16)

Every change to `main` passes all 10 fail-closed stages in `.github/workflows/postgres16-verification.yml`:

1. **Static Analysis & Non-Executing Markdown AST Validation**: `bun run lint` + `bun run verify:markdown-ast`
2. **Supply-Chain, Lockfile & License Policy Audit**: `bun run verify:supply-chain` + `bun audit`
3. **Secret & Unsafe-Execution Pattern Scan**: `bun run verify:secrets` (zero `new Function()`, zero `eval()`, zero leaked credentials)
4. **Strict TypeScript Compilation**: `bun run typecheck` (`tsc --noEmit` with `strict: true`)
5. **Core Unit & Regression Suite**: `bun run test:core` (static imports only)
6. **Adversarial Security Suites**: `bun run test:adversarial` (P0 Markdown/Evidence, P1 Concurrency/Payments/Sagas/MCP, P1 SSRF/Files/Crypto)
7. **Live PostgreSQL 16 Multi-Tenant RLS & `SECURITY DEFINER` Audit**: `bun run test:postgres`
8. **Cross-Module Contract & ARGON 13-Field Verification**: `bun run test:contracts`
9. **Production Next.js Build**: `bun run build`
10. **Commit-Bound Verification Evidence Ledger**: `bun run verify:evidence` (uploads `artifacts/verification-evidence-report.json` & `artifacts/verification-evidence-summary.md`)
