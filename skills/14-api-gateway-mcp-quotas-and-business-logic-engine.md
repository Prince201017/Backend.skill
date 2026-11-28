# Module 14: API Gateway, MCP Security, Quotas & Enterprise Business Logic Engine

## 1. Scope & Threat Model

This module remediates **CRITICAL 2.G & DEVIL-03 (Enterprise Business Logic, Maker-Checker Approval & Single-Transaction Atomic Spend Enforcement)** and **HIGH OpenAPI & MCP Security (`auditOpenApiSecurityAlternatives` + `DEVIL-08` Confused-Deputy / Prompt-Injection Hardened Runtime MCP Tool Guard)**.

### Trust Boundaries & Failure Modes
1. **Enterprise Business Logic & Maker-Checker Approval (`CRITICAL 2.G` + `DEVIL-03`)**:
   - *Vulnerabilities Fixed*:
     1. **Never trust caller-supplied `actorRoles`, `dualApprovalConfirmed`, or `currentBalanceCents`**: Resolve both the **Maker** (initiating actor), **Checker** (approving actor), and **Executor** identities, active tenant memberships, and roles exclusively from the server-side database.
     2. **Maker-Checker Self-Approval & Payload Tampering**: Enforce `makerUserId !== checkerUserId` and bind every approval to `canonicalPayloadHash = SHA-256(canonicalJson(operation))` and an explicit `expiresAtMs`.
     3. **Revoked Maker Membership & Non-Transactional State vs. Balance Race (`DEVIL-03`)**:
        - Re-verify at execution time that **both** the `Maker` and `Checker` still hold `ACTIVE` memberships in the tenant (so an approval initiated by a since-terminated insider cannot be executed!).
        - Execute the approval row `FOR UPDATE` lock, `APPROVED -> EXECUTED` transition, atomic balance deduction (`available_balance_minor >= amountMinor`), and immutable HMAC audit record insertion **inside a single ACID database transaction (`runInAcidTransaction`)** so a mid-execution database error can never leave an approval stuck in `'EXECUTED'` without deducting balance or writing the audit log.

2. **OpenAPI Security Alternative Bypass & MCP Tool Confused-Deputy Defense (`HIGH` + `DEVIL-08`)**:
   - *Vulnerabilities Fixed*:
     1. **OpenAPI `security` Array Alternative Bypass**: Inspect **every** permitted security alternative (`effectiveSec.every(...)`) so an endpoint with `security: [ { oidc_jwt: [] }, {} ]` or an API-key-only alternative is rejected.
     2. **MCP Tool Confused-Deputy, Prompt-Injection Chaining & Mass-Assignment (`DEVIL-08`)**:
        - Validate tool arguments against a strict allowlist of keys (`allowedArgKeys`) and reject prototype-pollution or unexpected fields (`overrideRole`, `__proto__`).
        - When `tool.isMutating === true`, require a verified **Human-in-the-Loop Confirmation Token (`userConfirmationToken`)** cryptographically bound to `userId + tenantId + tool.name + canonicalArgs` so an indirect prompt injection inside retrieved data cannot silently chain into a mutating tool execution!
        - Sanitize and wrap tool outputs (`sanitizeMcpToolOutput`) to strip secrets and isolate untrusted external text.

---

## 2. Remediated Enterprise Maker-Checker Approval & Single-Transaction Spend Engine (CRITICAL 2.G + DEVIL-03)

> **Authoritative Implementation**: `src/modules/mod14-gateway-mcp-business-logic.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { computeCanonicalOperationHash, approvePendingFinancialOperation, executeVerifiedBusinessApprovalAndReservation } from "../src/modules/mod14-gateway-mcp-business-logic.ts";
import type { FinancialOperationType, ApprovalLifecycleState, CanonicalFinancialOperation, ServerActorMembershipRecord, StoredApprovalRecord, EnterpriseApprovalAndBalanceStore } from "../src/modules/mod14-gateway-mcp-business-logic.ts";
// Authoritative symbols exported from src/modules/mod14-gateway-mcp-business-logic.ts
export { computeCanonicalOperationHash, approvePendingFinancialOperation, executeVerifiedBusinessApprovalAndReservation };
```

---

## 3. OpenAPI All-Alternatives Security Auditor & Confused-Deputy-Hardened MCP Tool Guard (`DEVIL-03`, `DEVIL-04`, `DEVIL-20`)

> **Authoritative Implementation**: `src/modules/mod14-gateway-mcp-business-logic.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { auditOpenApiSecurityAlternatives, MAX_MCP_CONFIRMATION_TTL_MS, MAX_MCP_ARG_DEPTH, MAX_MCP_ARG_NODES, canonicalizeMcpArgValue, computeMcpUserConfirmationToken, executeMcpToolWithRuntimeAuthz, sanitizeMcpToolOutput } from "../src/modules/mod14-gateway-mcp-business-logic.ts";
import type { OpenApiOperationSpec, OpenApiSecuritySchemeSpec, OpenApiSpecDocument, McpToolDefinition } from "../src/modules/mod14-gateway-mcp-business-logic.ts";
// Authoritative symbols exported from src/modules/mod14-gateway-mcp-business-logic.ts
export { auditOpenApiSecurityAlternatives, MAX_MCP_CONFIRMATION_TTL_MS, MAX_MCP_ARG_DEPTH, MAX_MCP_ARG_NODES, canonicalizeMcpArgValue, computeMcpUserConfirmationToken, executeMcpToolWithRuntimeAuthz, sanitizeMcpToolOutput };
```
