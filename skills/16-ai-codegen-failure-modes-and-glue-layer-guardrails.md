# Module 16: AI Code-Generation Failure Modes, Glue-Layer Guardrails & Emerging 2026+ Threat Surface

## 1. Scope & Threat Model: Why AI Agents Introduce Critical Bugs Even When Given Secure Building Blocks

Modules `00` through `15` provide hardened, standalone primitives (`withTenantTransaction`, `authorizeActionFromTrustedStore`, `executeWithIdempotencyLock`, `verifyAndProcessWebhookIdempotently`, `executePinnedSafeHttpsRequest`, `StreamingMultiStorageOrchestrator`). However, **the highest-severity production vulnerabilities occur in the "Glue Layer"**—when an AI coding agent or developer wires those modules into framework routes (Next.js App Router, Express, Fastify), ORMs (Prisma, Drizzle), background queues, or cryptographic wrappers.

| AI Glue-Layer Failure Mode | Root Cause of AI Mistake | Impact | Mandatory Guardrail in This Module |
| :--- | :--- | :--- | :--- |
| **1. ORM / Global Pool Bypass Inside `withTenantTransaction` (`AI-MISTAKE-01`)** | AI wraps the route in `withTenantTransaction(pool, ..., async (txClient) => { await db.select().from(orders); })` using the **global ORM pool `db`** instead of `txClient`. | Queries run on a different pooled connection where `app.current_tenant_id` is unset or belongs to another transaction! | `createPinnedTransactionGuard()` & explicit Drizzle/Prisma `txClient` binding check. |
| **2. Webhook `JSON.stringify(req.body)` Re-Serialization Trap (`AI-MISTAKE-02`)** | AI parses JSON first (`await req.json()` or `express.json()`) and passes `Buffer.from(JSON.stringify(body))` to `verifyWebhookSignature`. | Whitespace/key-order differences break HMAC verification; AI then "fixes" failing tests by disabling signature verification in dev/prod! | `readRawRequestBodyBounded()` enforcing byte-exact raw stream ingestion with hard byte limit before JSON parsing. |
| **3. Next.js Server Action Closure & Unauthenticated Export (`AI-MISTAKE-03`)** | AI marks a file `'use server'`, creating a public HTTP POST endpoint for every exported function, and captures `tenantId` or `isAdmin` from client-passed arguments or outer closures without re-verifying session + RBAC inside the action. | Direct unauthenticated or cross-tenant invocation of internal mutations via forged Next.js Action IDs. | `createAuthenticatedServerMutation()` wrapper requiring fresh server-side session + Zod validation + `withTenantTransaction` on every call. |
| **4. AES-GCM Nonce/IV Reuse & Unauthenticated Cipher Modes (`AI-MISTAKE-04`)** | When implementing KMS envelope encryption (Module 08), AI reuses a static/env IV (`process.env.ENCRYPTION_IV`) or uses `aes-256-cbc` without an HMAC, or forgets `cipher.getAuthTag()` / `decipher.setAuthTag()`. | Catastrophic keystream recovery and plaintext forgery under AES-GCM nonce reuse. | `encryptEnvelopeAes256Gcm()` and `decryptEnvelopeAes256Gcm()` generating a fresh 96-bit (`12-byte`) CSPRNG IV per encryption and binding `AAD` (`tenantId + resourceId`). |
| **5. Long-Lived WebSocket / SSE Post-Revocation Zombie Sessions (`AI-MISTAKE-05`)** | AI verifies JWT/membership only once during the initial HTTP `Upgrade` / SSE connect handshake. After the user is fired (`membershipStatus = 'REVOKED'`) or token expires, the open WebSocket continues receiving tenant events for hours. | Persistent post-revocation data exfiltration over realtime channels. | `enforceRealtimeSessionRevalidation()` periodic re-verification of `expiresAtSec` and live `ACTIVE` tenant membership on active streams. |
| **6. GraphQL / Batch Endpoint Per-Item BOLA & Rate-Limit Amplification (`AI-MISTAKE-06`)** | AI checks rate limits once per HTTP request and checks `withTenantTransaction` once at the top of a batch endpoint (`POST /api/batch` or GraphQL alias array), then iterates over 500 `resourceIds` without calling `authorizeActionFromTrustedStore` per item. | 500x rate-limit amplification and intra-tenant BOLA across batched resource IDs. | `executeBoundedAuthorizedBatch()` enforcing `maxBatchSize <= 50`, per-item cost token deduction, and per-item `authorizeActionFromTrustedStore`. |

---

## 2. Guardrail 1: Preventing ORM / Global Pool Bypass Inside `withTenantTransaction` (`AI-MISTAKE-01` & `DEVIL-07` Remediated)

When an AI agent writes database queries inside `withTenantTransaction`, it frequently calls a module-imported `globalPool.query(...)` by mistake instead of `txClient.query(...)`.

**Why `Symbol.for('backend.skill.pinnedTenantTx')` Is Vulnerable (`DEVIL-07`)**:
`Symbol.for(...)` registers a symbol in the **global** JavaScript Symbol registry. Any caller or untrusted helper can call `Symbol.for('backend.skill.pinnedTenantTx')` and attach `{ [Symbol.for('backend.skill.pinnedTenantTx')]: true, boundTenantId }` to an un-scoped global pool or fake client, completely bypassing `assertPinnedTenantTransactionClient()`!

**Remediation**: Use an **unforgeable module-private `WeakMap` capability registry** (`activePinnedTxRegistry`) that never exposes any symbol or property on the object and automatically revokes the client capability in `finally` before the database connection is returned to the pool:

> **Authoritative Implementation**: `src/modules/mod16-ai-codegen-guardrails.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { wrapAsPinnedTenantClient, revokePinnedTenantClient, assertPinnedTenantTransactionClient, withPinnedTenantTransaction } from "../src/modules/mod16-ai-codegen-guardrails.ts";
import type { PinnedTenantDbClient } from "../src/modules/mod16-ai-codegen-guardrails.ts";
// Authoritative symbols exported from src/modules/mod16-ai-codegen-guardrails.ts
export { wrapAsPinnedTenantClient, revokePinnedTenantClient, assertPinnedTenantTransactionClient, withPinnedTenantTransaction };
```

---

## 3. Guardrail 2: Authenticated Next.js Server Action / RPC Mutation Wrapper (`AI-MISTAKE-03` & `DEVIL-08` Remediated)

AI agents frequently mark a file `'use server'` and trust closure variables or client-passed `tenantId`/`userId` without re-authenticating or wrapping the mutation in `withPinnedTenantTransaction`. `createAuthenticatedServerMutation` enforces server-side session verification **first** (with revocation forwarding and NO caller-controllable clock parameter!), recursive prototype-pollution defense, strict allow-listed input validation, and `withPinnedTenantTransaction` on every invocation:

> **Authoritative Implementation**: `src/modules/mod16-ai-codegen-guardrails.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { createAuthenticatedServerMutation } from "../src/modules/mod16-ai-codegen-guardrails.ts";
import type { ServerMutationRequestEnvelope } from "../src/modules/mod16-ai-codegen-guardrails.ts";
// Authoritative symbols exported from src/modules/mod16-ai-codegen-guardrails.ts
export { createAuthenticatedServerMutation };
```

---

## 4. Guardrail 3: Byte-Exact Bounded Raw Body Reader for Webhooks (`AI-MISTAKE-02`)

Never allow an AI agent to write `Buffer.from(JSON.stringify(await req.json()))` before calling `verifyAndProcessWebhookIdempotently`. Read the raw byte stream directly with a hard size ceiling (`maxBytes = 1_048_576`) and strict read timeout (`timeoutMs = 10_000`) to defeat slowloris body-drip attacks:

> **Authoritative Implementation**: `src/modules/mod16-ai-codegen-guardrails.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { readRawWebhookBodyBounded } from "../src/modules/mod16-ai-codegen-guardrails.ts";
// Authoritative symbols exported from src/modules/mod16-ai-codegen-guardrails.ts
export { readRawWebhookBodyBounded };
```

---

## 5. Guardrail 4: Authenticated Envelope Encryption (`AES-256-GCM` with CSPRNG IV, Canonical Base64 & Tenant `AAD` Binding — `AI-MISTAKE-04`)

When storing tenant third-party API keys, OAuth tokens, or erasable PII profiles (Module 08 & Module 09 §5.2), an AI agent must **never** reuse an IV or omit Additional Authenticated Data (`AAD`). Furthermore, `Buffer.from(str, 'base64')` in Node.js silently ignores non-alphabet characters and non-canonical padding unless canonical Base64 round-trip equality is enforced!

> **Authoritative Implementation**: `src/modules/mod16-ai-codegen-guardrails.ts` (Section Implementation #4 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { decodeStrictCanonicalBase64, encryptEnvelopeAes256Gcm, decryptEnvelopeAes256Gcm } from "../src/modules/mod16-ai-codegen-guardrails.ts";
import type { Aes256GcmEnvelope } from "../src/modules/mod16-ai-codegen-guardrails.ts";
// Authoritative symbols exported from src/modules/mod16-ai-codegen-guardrails.ts
export { decodeStrictCanonicalBase64, encryptEnvelopeAes256Gcm, decryptEnvelopeAes256Gcm };
```

---

## 6. Guardrail 5: Realtime WebSocket / SSE Active Stream Controller & Post-Revocation Seal (`AI-MISTAKE-05`, `DEVIL-16` & `DEVIL-65` Remediated)

> **Authoritative Implementation**: `src/modules/mod16-ai-codegen-guardrails.ts` (Section Implementation #5 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { verifyRealtimeStreamStillAuthorized, createRevocationSafeRealtimeStreamController } from "../src/modules/mod16-ai-codegen-guardrails.ts";
// Authoritative symbols exported from src/modules/mod16-ai-codegen-guardrails.ts
export { verifyRealtimeStreamStillAuthorized, createRevocationSafeRealtimeStreamController };
```

---

## 7. Guardrail 6: Bounded, Cost-Weighted & Transactionally Authorized Batch Executor (`AI-MISTAKE-06`, `DEVIL-09` & `DEVIL-64` Remediated)

> **Authoritative Implementation**: `src/modules/mod16-ai-codegen-guardrails.ts` (Section Implementation #6 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { HARD_MAX_BATCH_SIZE, HARD_MAX_BATCH_TOTAL_COST, executeBoundedAuthorizedBatch } from "../src/modules/mod16-ai-codegen-guardrails.ts";
// Authoritative symbols exported from src/modules/mod16-ai-codegen-guardrails.ts
export { HARD_MAX_BATCH_SIZE, HARD_MAX_BATCH_TOTAL_COST, executeBoundedAuthorizedBatch };
```
