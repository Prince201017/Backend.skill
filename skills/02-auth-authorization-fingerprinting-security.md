# Module 02: Identity Verification, Authentication, Session Management, ReBAC Authorization & Gateway Identity

This module defines the strict separation between **Identity Verification**, **Authentication**, **Session Management**, and **Authorization**, remediates ReBAC owner-escalation and caller-supplied relationship vulnerabilities, enforces absolute session lifetimes on refresh token rotation, and cryptographically verifies API Gateway OIDC assertions before reading forwarded `X-Apigateway-Api-Userinfo` headers.

---

## 1. Threat Model, Trust Boundaries & Failure Behavior

| Security Control | Threat / Exploit Vector | Trust Boundary & Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **RBAC + ReBAC Authorization (`authorizeActionFromTrustedStore`)** | 1) Caller supplies `relationship: "owner"` or `roles: ["admin"]` in request JSON.<br>2) A boolean `hasExplicitRebacRelation` (`relationship === 'owner'`) bypasses role checks, letting an order owner execute `ledger:export`, `order:refund`, or `member:invite`.<br>3) Revoked/expired sharing relationships remain cached. | Server-side policy engine querying authoritative `AuthorizationFactStore` (PostgreSQL). | Default-deny (`allowed: false`). Requires **both** role permission AND (tenant-wide scope role OR active action-specific ReBAC tuple). |
| **Refresh Token Rotation (`rotateRefreshTokenWithReuseDetection`)** | 1) Rolling 14-day TTL allows stolen or automated refresh loops to renew a session indefinitely forever.<br>2) Replay of a rotated token indicates token theft. | Auth token persistence boundary (`auth_refresh_tokens` table). | Rejects if `nowMs >= absoluteSessionExpiresAtMs`; revokes entire `familyId` on rotated token reuse or concurrent race. |
| **API Gateway Identity (`extractVerifiedApiGatewayUserInfo`)** | Passing a boolean `gatewayOidcVerified: true` or trusting `X-Apigateway-Api-Userinfo` without verifying the Gateway OIDC JWT allows attackers to spoof any user identity. | Backend ingress middleware (verifying TCP peer + `Authorization: Bearer <oidc_jwt>` signature). | Rejects with `GATEWAY_OIDC_VERIFICATION_FAILED` before reading `X-Apigateway-Api-Userinfo`. |

---

## 2. Separating Device Registration, Session Binding, Hardware Auth & Risk Evaluation

Browser characteristics, IP addresses, ASNs, and TLS fingerprints are **probabilistic risk signals, NOT deterministic device identities**.

### RFC-Compliant IPv4 (`/24`) & IPv6 (`/48`) Canonical Prefix Extractor
> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { extractCanonicalNetworkPrefix } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { extractCanonicalNetworkPrefix };
```

### Risk-Based Authentication (RBA) Engine
> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { evaluateSessionRisk } from "../src/modules/mod02-auth-authorization.ts";
import type { RiskDecision, SessionRiskContext } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { evaluateSessionRisk };
```

---

## 3. Remediated Authorization Engine: Action-Specific RBAC + Trusted Server-Side ReBAC (`authorizeActionFromTrustedStore`)

### Critical Security Rules for RBAC + ReBAC Composition
1. **Never Trust Caller-Provided Roles or Relationships**: `roles`, `ownerId`, and ReBAC `relationship` tuples MUST be loaded on the server from `AuthorizationFactStore` (PostgreSQL), never passed in from client request bodies or unverified headers.
2. **An `'owner'` Relationship Never Grants Universal Action Authority**:
   - Being the creator/`'owner'` of an `order` allows reading that order (`order:read`) or cancelling one's own draft (`order:cancel_own_draft`), **ONLY IF** the user's tenant role also grants that action.
   - An `'owner'` relationship on an `order` or `file` **NEVER** authorizes privileged financial or tenant-management actions such as `'order:refund'`, `'ledger:export'`, or `'member:invite'`.
3. **Conjunctive (AND) Evaluation**:
   - **Step 1 (Tenant Membership & Status)**: Subject must hold an `ACTIVE` membership in `targetTenantId` (suspended/revoked/missing memberships fail closed).
   - **Step 2 (Role Action Permission)**: Subject's verified tenant role(s) must grant `action` in `ROLE_PERMISSIONS`. (A ReBAC relationship can **never** grant an action that the subject's tenant role does not permit!)
   - **Step 3 (Resource Instance Scoping / BOLA)**: For resource-targeted actions, the subject must **either** hold a role listed in `TENANT_WIDE_ACTION_ROLES[action]` (e.g., `'finance'` for `'order:refund'` across the tenant) **or** hold an `ACTIVE`, non-revoked, non-expired ReBAC relationship on that exact `resourceId` that is explicitly mapped to `(resourceType, relation) -> action` in `REBAC_ACTION_POLICY`.

> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { normalizeCanonicalTenantRole, authorizeActionFromTrustedStore } from "../src/modules/mod02-auth-authorization.ts";
import type { TenantRole, Permission, ResourceType, RebacRelation, VerifiedSubjectFacts, VerifiedResourceFacts, VerifiedRebacTuple, AuthorizationFactStore } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { normalizeCanonicalTenantRole, authorizeActionFromTrustedStore };
```

---

## 4. Penetration-Hardened Credential, JWT, Refresh Token Family & Gateway Identity Verification

### A. Timing-Safe Login Verification with Threadpool Starvation Semaphore
> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #4 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { hashPasswordScrypt, verifyPasswordTimingSafe } from "../src/modules/mod02-auth-authorization.ts";
import type { PasswordHashRecord } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { hashPasswordScrypt, verifyPasswordTimingSafe };
```

### B. Penetration-Hardened JWT Verifier (`verifyJwtPenetrationSafe`)
> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #5 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { verifyJwtPenetrationSafe, verifyJwtPenetrationSafeAsync } from "../src/modules/mod02-auth-authorization.ts";
import type { HardenedJwtVerifyOptions, VerifiedJwtClaims } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { verifyJwtPenetrationSafe, verifyJwtPenetrationSafeAsync };
```

### C. Refresh Token Rotation with Absolute Session Lifetime, Family Reuse Detection & Device Binding
A rolling 14-day refresh expiry alone allows an active session (or an attacker who stole a session before MFA policy changes) to renew indefinitely forever.
- **Mandatory Fix**: Store `sessionCreatedAtMs` and `absoluteSessionExpiresAtMs` (e.g., 30 days from initial login) on the token family. Clamp every rotated child token's `expiresAtMs` to `Math.min(nowMs + rollingTtlMs, existing.absoluteSessionExpiresAtMs)` and reject rotation once `nowMs >= existing.absoluteSessionExpiresAtMs`.

> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #6 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { rotateRefreshTokenWithReuseDetection } from "../src/modules/mod02-auth-authorization.ts";
import type { RefreshTokenRecord } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { rotateRefreshTokenWithReuseDetection };
```

### D. Cryptographic API Gateway OIDC Verification & `X-Apigateway-Api-Userinfo` Claim Extractor
**Critical Vulnerability Remediated**: A caller-provided boolean (`gatewayOidcVerified: boolean`) is **NOT** proof of gateway identity. The backend must cryptographically verify the `Authorization: Bearer <gateway_oidc_jwt>` token attached by API Gateway against Google's signing keys (`RS256`), verify `iss === 'https://accounts.google.com'`, `aud === expectedBackendAudience`, `email === expectedGatewayServiceAccountEmail`, and `email_verified === true` **before** decoding `X-Apigateway-Api-Userinfo`.

> **Authoritative Implementation**: `src/modules/mod02-auth-authorization.ts` (Section Implementation #7 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { extractVerifiedApiGatewayUserInfo } from "../src/modules/mod02-auth-authorization.ts";
import type { ApiGatewayUserInfoClaims } from "../src/modules/mod02-auth-authorization.ts";
// Authoritative symbols exported from src/modules/mod02-auth-authorization.ts
export { extractVerifiedApiGatewayUserInfo };
```

---

## 5. Verification & Test Requirements

1. **ReBAC Owner Privilege Escalation Tests (`TEST-03`, `TEST-04`)**:
   - Resource `'owner'` with `'member'` role attempting `'ledger:export'` -> rejected with `ROLE_PERMISSION_DENIED`.
   - Resource `'owner'` with `'member'` role attempting `'member:invite'` -> rejected with `ROLE_PERMISSION_DENIED`.
   - Resource `'owner'` with `'member'` role attempting `'order:refund'` -> rejected with `ROLE_PERMISSION_DENIED`.
   - Member with revoked ReBAC tuple (`status: 'REVOKED'`) or expired ReBAC tuple attempting `'order:read'` on another user's order -> rejected with `BOLA_RELATIONSHIP_SCOPE_DENIED`.
2. **Refresh Token Reuse, Concurrent Race & Absolute Lifetime Tests (`TEST-07`, `TEST-08`)**:
   - Replaying an already-rotated token revokes the entire `familyId`.
   - Concurrent refresh calls on the same token trigger `CONCURRENT_REFRESH_RACE` family revocation.
   - Refresh attempt after `absoluteSessionExpiresAtMs` fails with `SESSION_ABSOLUTE_LIFETIME_EXCEEDED_REAUTH_REQUIRED`.
3. **Gateway Identity Spoofing Test (`TEST-26`)**:
   - Forged `X-Apigateway-Api-Userinfo` header sent with a missing, invalidly signed, or wrong-service-account `Authorization: Bearer` OIDC token is rejected before inspecting `X-Apigateway-Api-Userinfo`.

### Authoritative References
- **RFC 8725 — JSON Web Token Best Current Practices**: https://datatracker.ietf.org/doc/html/rfc8725
- **RFC 9700 — OAuth 2.0 Security Best Current Practice (Refresh Token Rotation)**: https://datatracker.ietf.org/doc/html/rfc9700
- **Google Cloud API Gateway — Authenticating Between Services (OIDC)**: https://cloud.google.com/api-gateway/docs/authenticating-service-to-service
