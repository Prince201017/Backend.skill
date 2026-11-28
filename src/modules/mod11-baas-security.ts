/**
 * Authoritative TypeScript implementation for 11-baas-providers-supabase-firebase-amplified-security.md.
 * Single source of truth imported statically by verification suites and services.
 */

// Executable TypeScript — Deterministic Evaluator for /projects/{projectId} Security Policy
export interface FirestoreAuthContext {
  uid: string;
  emailVerified: boolean;
}

export interface TenantMemberDoc {
  tenantId: string;
  uid: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
  role: 'ADMIN' | 'EDITOR' | 'VIEWER';
}

export interface ProjectDoc {
  tenantId: string;
  ownerId: string;
  name: string;
  status: 'DRAFT' | 'ACTIVE' | 'COMPLETED';
  budgetCents: number;
  createdAtMs: number;
  updatedAtMs: number;
  description?: string;
}

export function evaluateFirestoreProjectRule(params: {
  operation: 'read' | 'create' | 'update' | 'delete';
  auth: FirestoreAuthContext | null;
  membership: TenantMemberDoc | null;
  existingDoc: ProjectDoc | null;
  incomingDoc: ProjectDoc | null;
  requestTimeMs: number;
}): { allowed: boolean; denialReason?: string } {
  const { operation, auth, membership, existingDoc, incomingDoc, requestTimeMs } = params;

  if (!auth || !auth.uid || !auth.emailVerified) {
    return { allowed: false, denialReason: 'UNAUTHENTICATED_OR_UNVERIFIED_EMAIL' };
  }

  const SAFE_TENANT_ID_REGEX = /^[a-zA-Z0-9_-]{3,64}$/;

  const isActiveMemberOf = (tenantId: string): boolean =>
    Boolean(
      SAFE_TENANT_ID_REGEX.test(tenantId) &&
        membership &&
        membership.uid === auth.uid &&
        membership.tenantId === tenantId &&
        membership.status === 'ACTIVE'
    );

  if (operation === 'read') {
    if (!existingDoc || !isActiveMemberOf(existingDoc.tenantId)) {
      return { allowed: false, denialReason: 'CROSS_TENANT_OR_INACTIVE_MEMBER_READ_DENIED' };
    }
    return { allowed: true };
  }

  if (operation === 'delete') {
    return { allowed: false, denialReason: 'CLIENT_DELETE_FORBIDDEN' };
  }

  const isValidShape = (doc: ProjectDoc | null): doc is ProjectDoc => {
    if (!doc) return false;
    if (typeof doc.tenantId !== 'string' || !SAFE_TENANT_ID_REGEX.test(doc.tenantId)) return false;
    if (typeof doc.ownerId !== 'string' || doc.ownerId.length === 0) return false;
    if (typeof doc.name !== 'string' || doc.name.length < 1 || doc.name.length > 120) return false;
    if (!Number.isInteger(doc.budgetCents) || doc.budgetCents < 0 || doc.budgetCents > 1_000_000_000) return false;
    return true;
  };

  if (operation === 'create') {
    if (!isValidShape(incomingDoc)) {
      return { allowed: false, denialReason: 'INVALID_PROJECT_SCHEMA' };
    }
    if (!isActiveMemberOf(incomingDoc.tenantId)) {
      return { allowed: false, denialReason: 'CROSS_TENANT_OR_INACTIVE_MEMBER_CREATE_DENIED' };
    }
    if (!membership || !['ADMIN', 'EDITOR'].includes(membership.role)) {
      return { allowed: false, denialReason: 'INSUFFICIENT_TENANT_ROLE_FOR_CREATE' };
    }
    if (incomingDoc.ownerId !== auth.uid) {
      return { allowed: false, denialReason: 'OWNER_ID_SPOOFING_DENIED' };
    }
    if (incomingDoc.status !== 'DRAFT') {
      return { allowed: false, denialReason: 'INITIAL_STATUS_MUST_BE_DRAFT' };
    }
    if (incomingDoc.createdAtMs !== requestTimeMs || incomingDoc.updatedAtMs !== requestTimeMs) {
      return { allowed: false, denialReason: 'TIMESTAMP_SPOOFING_DENIED' };
    }
    return { allowed: true };
  }

  // operation === 'update'
  if (!existingDoc || !isValidShape(incomingDoc)) {
    return { allowed: false, denialReason: 'INVALID_UPDATE_TARGET_OR_SCHEMA' };
  }
  if (!isActiveMemberOf(existingDoc.tenantId)) {
    return { allowed: false, denialReason: 'CROSS_TENANT_OR_INACTIVE_MEMBER_UPDATE_DENIED' };
  }
  if (!membership || !['ADMIN', 'EDITOR'].includes(membership.role)) {
    return { allowed: false, denialReason: 'INSUFFICIENT_TENANT_ROLE_FOR_UPDATE' };
  }
  const isOwnerOrAdmin =
    existingDoc.ownerId === auth.uid || membership.role === 'ADMIN';
  if (!isOwnerOrAdmin) {
    return { allowed: false, denialReason: 'NOT_OWNER_OR_TENANT_ADMIN' };
  }
  if (
    incomingDoc.tenantId !== existingDoc.tenantId ||
    incomingDoc.ownerId !== existingDoc.ownerId ||
    incomingDoc.createdAtMs !== existingDoc.createdAtMs
  ) {
    return { allowed: false, denialReason: 'IMMUTABLE_FIELD_MUTATION_DENIED' };
  }
  if (incomingDoc.updatedAtMs !== requestTimeMs) {
    return { allowed: false, denialReason: 'UPDATED_AT_MUST_EQUAL_REQUEST_TIME' };
  }
  if (
    !['DRAFT', 'ACTIVE'].includes(existingDoc.status) ||
    !['DRAFT', 'ACTIVE'].includes(incomingDoc.status) ||
    (existingDoc.status === 'ACTIVE' && incomingDoc.status === 'DRAFT')
  ) {
    return { allowed: false, denialReason: 'UNAUTHORIZED_CLIENT_STATUS_TRANSITION' };
  }

  return { allowed: true };
}
