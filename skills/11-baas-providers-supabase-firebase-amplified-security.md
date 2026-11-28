# Module 11: BaaS Providers (Supabase, Firebase, Appwrite, Convex, Amplify) & Amplified Security

## 1. Scope & Threat Model

Backend-as-a-Service (BaaS) platforms expose database query engines (PostgREST, Firestore client SDKs), storage buckets, and Realtime WebSocket channels directly to browser and mobile clients. Any missing Row-Level Security (RLS) policy, unverified JWT claim, `service_role` confused-deputy usage, or overly permissive document rule allows immediate cross-tenant data exfiltration or unauthorized business state manipulation.

### Trust Boundaries & Failure Modes
1. **Firebase Firestore Rules Cross-Tenant & State-Machine Bypass**:
   - *Vulnerability*: A rule on `/projects/{projectId}` that checks `resource.data.ownerId == request.auth.uid` without verifying active tenant membership (`/tenants/$(tenantId)/members/$(request.auth.uid)`) allows a user removed from a tenant (or operating across tenants) to read/mutate tenant resources. Furthermore, allowing `request.resource.data.status in ['DRAFT', 'ACTIVE', 'COMPLETED']` on client updates lets a browser client directly mark a billing/compliance project as `'COMPLETED'`, bypassing server-side verification and invoicing.
   - *Enforcement*:
     - Every multi-tenant Firestore document MUST carry an immutable `tenantId`.
     - Rules MUST verify `isActiveTenantMember(tenantId)` by reading `/databases/$(database)/documents/tenants/$(tenantId)/members/$(request.auth.uid)` and checking `data.status == 'ACTIVE'`.
     - Restricted terminal/privileged states (`'COMPLETED'`, `'APPROVED'`, `'SETTLED'`) MUST only be written by the backend Firebase Admin SDK (which bypasses client rules inside server-side transactions) — client writes are strictly constrained to initial `'DRAFT'` creation and `'DRAFT' -> 'ACTIVE'` transitions.
2. **Supabase PostgREST, Storage, Realtime & Edge Function Hardening (`DEVIL-12`)**:
   - Revoke all default privileges from the `anon` role on private tables (`REVOKE ALL ON TABLE ... FROM anon`).
   - Never use `user_metadata` inside RLS policies (`auth.jwt() -> 'user_metadata'`), because authenticated users can mutate their own `user_metadata` via `supabase.auth.updateUser()`. Always join against an authoritative `public.tenant_members` table with `status = 'ACTIVE'`.
   - **Edge Function `SUPABASE_SERVICE_ROLE_KEY` Confused-Deputy Trap**: Never use a `SUPABASE_SERVICE_ROLE_KEY` client to execute user-parameterized queries in an Edge Function without explicit tenant/role checks; prefer forwarding the caller's `Authorization` header to an `ANON_KEY` client so PostgreSQL RLS policies remain enforced.
   - **Realtime & Storage RLS**: Enforce explicit RLS on `realtime.messages` and `storage.objects` so clients cannot snoop on another tenant's Realtime Broadcast/Presence channel or bypass Module 05's quarantine malware pipeline.

---

## 2. Production Firebase Firestore Security Rules (Tenant Membership + State Machine Lockdown)

```javascript
// firestore.rules — 8-Pillar Multi-Tenant & State-Machine Hardened Rules
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {

    // 1. Default Deny All
    match /{document=**} {
      allow read, write: if false;
    }

    // 2. Core Identity & Active Tenant Membership Helpers
    function isSignedIn() {
      return request.auth != null
        && request.auth.uid is string
        && request.auth.uid.size() > 0
        && request.auth.token.email_verified == true;
    }

    function memberDocPath(tenantId) {
      return /databases/$(database)/documents/tenants/$(tenantId)/members/$(request.auth.uid);
    }

    function isActiveTenantMember(tenantId) {
      return isSignedIn()
        && tenantId is string
        && tenantId.matches('^[a-zA-Z0-9_-]{3,64}$')
        && exists(memberDocPath(tenantId))
        && get(memberDocPath(tenantId)).data.status == 'ACTIVE';
    }

    function hasActiveTenantRole(tenantId, allowedRoles) {
      return isActiveTenantMember(tenantId)
        && get(memberDocPath(tenantId)).data.role in allowedRoles;
    }

    function hasExactKeys(data, requiredKeys, optionalKeys) {
      let allowedKeys = requiredKeys.concat(optionalKeys);
      return data.keys().hasAll(requiredKeys)
        && data.keys().hasOnly(allowedKeys);
    }

    // 3. Tenant Membership Roster (Read-only to active tenant members; mutated only via Admin SDK)
    match /tenants/{tenantId}/members/{memberUid} {
      allow get: if isSignedIn() && (request.auth.uid == memberUid || isActiveTenantMember(tenantId));
      allow list: if isActiveTenantMember(tenantId);
      allow create, update, delete: if false; // Managed exclusively by backend Admin SDK
    }

    // 4. Tenant Projects Collection — Enforces Active Tenant Membership & Blocks Client 'COMPLETED' Transition
    match /projects/{projectId} {
      function isValidProjectShape(data) {
        return hasExactKeys(
            data,
            ['tenantId', 'ownerId', 'name', 'status', 'budgetCents', 'createdAt', 'updatedAt'],
            ['description']
          )
          && data.tenantId is string && data.tenantId.matches('^[a-zA-Z0-9_-]{3,64}$')
          && data.ownerId is string && data.ownerId.size() > 0
          && data.name is string && data.name.size() >= 1 && data.name.size() <= 120
          && data.budgetCents is int && data.budgetCents >= 0 && data.budgetCents <= 1000000000
          && data.createdAt is timestamp
          && data.updatedAt is timestamp
          && (!('description' in data) || (data.description is string && data.description.size() <= 2000));
      }

      // Read: Caller must be an ACTIVE member of the project's tenant
      allow get, list: if isActiveTenantMember(resource.data.tenantId);

      // Create: Caller must be an ACTIVE member (ADMIN or EDITOR), ownerId must be caller,
      // and initial status MUST be 'DRAFT' (clients can never create directly in 'ACTIVE' or 'COMPLETED')
      allow create: if isValidProjectShape(request.resource.data)
        && hasActiveTenantRole(request.resource.data.tenantId, ['ADMIN', 'EDITOR'])
        && request.resource.data.ownerId == request.auth.uid
        && request.resource.data.status == 'DRAFT'
        && request.resource.data.createdAt == request.time
        && request.resource.data.updatedAt == request.time;

      // Update: Caller must hold ACTIVE ADMIN or EDITOR role (a demoted VIEWER who previously owned a
      // project can NO LONGER mutate budgetCents or status), immutable fields must not change,
      // and client-driven status transitions are strictly limited to 'DRAFT' -> 'DRAFT' or 'DRAFT' -> 'ACTIVE'.
      // Transitioning to 'COMPLETED' is FORBIDDEN from client SDKs and must be executed by the backend Admin SDK.
      allow update: if isValidProjectShape(request.resource.data)
        && hasActiveTenantRole(resource.data.tenantId, ['ADMIN', 'EDITOR'])
        && (resource.data.ownerId == request.auth.uid || hasActiveTenantRole(resource.data.tenantId, ['ADMIN']))
        && request.resource.data.tenantId == resource.data.tenantId
        && request.resource.data.ownerId == resource.data.ownerId
        && request.resource.data.createdAt == resource.data.createdAt
        && request.resource.data.updatedAt == request.time
        && resource.data.status in ['DRAFT', 'ACTIVE']
        && request.resource.data.status in ['DRAFT', 'ACTIVE']
        && !(resource.data.status == 'ACTIVE' && request.resource.data.status == 'DRAFT');

      // Delete: Never allowed from client SDK
      allow delete: if false;
    }
  }
}
```

---

## 3. Executable Firestore Rule Policy Evaluator & Negative Test Harness

> **Authoritative Implementation**: `src/modules/mod11-baas-security.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { evaluateFirestoreProjectRule } from "../src/modules/mod11-baas-security.ts";
import type { FirestoreAuthContext, TenantMemberDoc, ProjectDoc } from "../src/modules/mod11-baas-security.ts";
// Authoritative symbols exported from src/modules/mod11-baas-security.ts
export { evaluateFirestoreProjectRule };
```

---

## 4. Supabase RLS Policy Standard: Tables, Immutability Triggers, Realtime Channels & Storage (`DEVIL-15` Remediated)

> **Authoritative PostgreSQL 16+ Schema**: `src/sql/11-supabase-rls-schema.sql` (Block #1 — verified against live PostgreSQL 16 & PGlite, including FORCE RLS and locked `SECURITY DEFINER` `search_path = pg_catalog`).

```sql
-- Authoritative DDL, RLS policies, triggers, and role grants live in: src/sql/11-supabase-rls-schema.sql
    CREATE ROLE anon NOLOGIN;
    CREATE ROLE authenticated NOLOGIN;
CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS realtime;
CREATE TABLE IF NOT EXISTS realtime.messages (
CREATE SCHEMA IF NOT EXISTS storage;
CREATE TABLE IF NOT EXISTS storage.objects (
CREATE TABLE IF NOT EXISTS public.tenant_members (
CREATE TABLE IF NOT EXISTS public.projects (
CREATE TABLE IF NOT EXISTS public.uploads (
ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;
```
