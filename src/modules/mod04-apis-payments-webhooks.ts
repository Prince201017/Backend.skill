/**
 * Authoritative TypeScript implementation for 04-apis-payments-webhooks-resilience.md.
 * Single source of truth imported statically by verification suites and services.
 */

import crypto from 'node:crypto';

export class OperationalAppError extends Error {
  public readonly status: number;
  public readonly typeSlug: string;
  public readonly title: string;
  public readonly detail: string;
  public readonly fieldErrors?: Array<{ field: string; code: string; message: string }>;

  constructor(
    status: number,
    typeSlug: string,
    title: string,
    detail: string,
    fieldErrors?: Array<{ field: string; code: string; message: string }>
  ) {
    super(detail);
    this.status = status;
    this.typeSlug = typeSlug;
    this.title = title;
    this.detail = detail;
    this.fieldErrors = fieldErrors;
  }
}

export function toSafeProblemDetailsResponse(params: {
  error: unknown;
  instancePath: string;
  requestId: string;
  traceId: string;
  logInternalError: (err: unknown, meta: { requestId: string; traceId: string }) => void;
}): { status: number; headers: Record<string, string>; body: Record<string, unknown> } {
  const timestamp = new Date().toISOString();
  const headers = {
    'Content-Type': 'application/problem+json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    'X-Request-Id': params.requestId,
    'X-Trace-Id': params.traceId,
  };

  if (params.error instanceof OperationalAppError) {
    return {
      status: params.error.status,
      headers,
      body: {
        type: `https://api.example.com/errors/${params.error.typeSlug}`,
        title: params.error.title,
        status: params.error.status,
        detail: params.error.detail,
        instance: params.instancePath,
        requestId: params.requestId,
        traceId: params.traceId,
        timestamp,
        ...(params.error.fieldErrors ? { errors: params.error.fieldErrors } : {}),
      },
    };
  }

  params.logInternalError(params.error, {
    requestId: params.requestId,
    traceId: params.traceId,
  });

  return {
    status: 500,
    headers,
    body: {
      type: 'https://api.example.com/errors/internal-server-error',
      title: 'Internal Server Error',
      status: 500,
      detail: 'An unexpected internal error occurred. Reference traceId for support.',
      instance: params.instancePath,
      requestId: params.requestId,
      traceId: params.traceId,
      timestamp,
    },
  };
}

export type IdempotencyRecordStatus =
  | 'PENDING'
  | 'SUCCEEDED'
  | 'FAILED_TERMINAL'
  | 'UNKNOWN_RECONCILIATION_REQUIRED';

export interface IdempotencyRow {
  request_hash: string;
  provider_idempotency_key: string;
  status: IdempotencyRecordStatus;
  lock_owner: string | null;
  fencing_token: bigint;
  response_status: number | null;
  response_body: Record<string, unknown> | null;
  is_lock_expired: boolean;
}

export class AmbiguousPaymentProviderTimeoutError extends Error {
  public readonly isAmbiguousProviderOutcome = true;
  constructor(message: string) {
    super(message);
  }
}

export interface FencedIdempotencyDbPort {
  tryAcquireOrTakeoverExpiredLock(params: {
    tenantId: string;
    key: string;
    endpoint: string;
    reqHash: string;
    providerIdempotencyKey: string;
    lockOwnerToken: string;
    ttlSeconds: number;
  }): Promise<
    | {
        acquired: true;
        fencingToken: bigint;
        currentStatus: 'PENDING' | 'UNKNOWN_RECONCILIATION_REQUIRED';
        providerIdempotencyKey: string;
      }
    | { acquired: false; existing: IdempotencyRow | null }
  >;

  renewLockLease(params: {
    tenantId: string;
    key: string;
    lockOwnerToken: string;
    fencingToken: bigint;
    ttlSeconds: number;
  }): Promise<boolean>;

  completeLockConditionally(params: {
    tenantId: string;
    key: string;
    lockOwnerToken: string;
    fencingToken: bigint;
    status: 'SUCCEEDED' | 'FAILED_TERMINAL';
    responseStatus: number;
    responseBody: Record<string, unknown>;
  }): Promise<boolean>;

  markUnknownReconciliationRequiredConditionally(params: {
    tenantId: string;
    key: string;
    lockOwnerToken: string;
    fencingToken: bigint;
  }): Promise<boolean>;

  releaseTerminalFailedLockConditionally(params: {
    tenantId: string;
    key: string;
    lockOwnerToken: string;
    fencingToken: bigint;
  }): Promise<boolean>;
}

export function canonicalizeJsonDeep(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'bigint') return JSON.stringify(value.toString());
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJsonDeep(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj)
    .filter((k) => k !== '__proto__' && k !== 'constructor' && k !== 'prototype')
    .sort();
  const pairs = sortedKeys.map((k) => `${JSON.stringify(k)}:${canonicalizeJsonDeep(obj[k])}`);
  return `{${pairs.join(',')}}`;
}

export async function executeWithIdempotencyLock(params: {
  tenantId: string;
  idempotencyKey: string;
  endpoint: string;
  canonicalRequestBody: string | Record<string, unknown>;
  lockTtlSeconds?: number;
  db: FencedIdempotencyDbPort;
  reconcileAmbiguousPayment?: (
    providerIdempotencyKey: string,
    signal: AbortSignal
  ) => Promise<
    | { resolved: 'SUCCEEDED'; status: number; body: Record<string, unknown> }
    | { resolved: 'NOT_FOUND_SAFE_TO_EXECUTE' }
    | { resolved: 'STILL_UNKNOWN' }
  >;
  handler: (ctx: {
    providerIdempotencyKey: string;
    fencingToken: bigint;
    signal: AbortSignal;
  }) => Promise<{ status: number; body: Record<string, unknown> }>;
}): Promise<{ status: number; body: Record<string, unknown>; replayed: boolean; fencingToken?: bigint }> {
  if (!params.idempotencyKey || !/^[a-zA-Z0-9_.:-]{8,128}$/.test(params.idempotencyKey)) {
    throw new OperationalAppError(
      400,
      'invalid-idempotency-key',
      'Invalid Idempotency-Key Header',
      'Idempotency-Key must be 8..128 alphanumeric/safe characters.'
    );
  }

  const normalizedBody =
    typeof params.canonicalRequestBody === 'string'
      ? params.canonicalRequestBody
      : canonicalizeJsonDeep(params.canonicalRequestBody);

  const reqHash = crypto
    .createHash('sha256')
    .update(`${params.endpoint}:${normalizedBody}`, 'utf8')
    .digest('hex');

  // Stable deterministic provider-side idempotency key bound to tenant + endpoint + client key
  const providerIdempotencyKey = crypto
    .createHash('sha256')
    .update(`provider:${params.tenantId}:${params.endpoint}:${params.idempotencyKey}`, 'utf8')
    .digest('hex');

  const lockOwnerToken = crypto.randomUUID();
  const ttlSeconds = params.lockTtlSeconds ?? 30;

  const lockRes = await params.db.tryAcquireOrTakeoverExpiredLock({
    tenantId: params.tenantId,
    key: params.idempotencyKey,
    endpoint: params.endpoint,
    reqHash,
    providerIdempotencyKey,
    lockOwnerToken,
    ttlSeconds,
  });

  if (!lockRes.acquired) {
    const ex = lockRes.existing;
    if (!ex) {
      throw new OperationalAppError(
        409,
        'idempotency-lock-contention',
        'Idempotency Lock Contention',
        'Could not acquire idempotency lock due to a concurrent request.'
      );
    }
    if (ex.request_hash !== reqHash) {
      throw new OperationalAppError(
        422,
        'idempotency-payload-mismatch',
        'Idempotency Key Payload Mismatch',
        'The same Idempotency-Key was reused with different request parameters.'
      );
    }
    if (ex.status === 'SUCCEEDED' && ex.response_status !== null && ex.response_body !== null) {
      return {
        status: ex.response_status,
        body: ex.response_body,
        replayed: true,
        fencingToken: ex.fencing_token,
      };
    }
    if (ex.status === 'UNKNOWN_RECONCILIATION_REQUIRED') {
      throw new OperationalAppError(
        409,
        'payment-reconciliation-in-progress',
        'Payment Outcome Reconciliation Required',
        'Previous payment attempt experienced an ambiguous provider timeout and is being reconciled. Do not issue a new key.'
      );
    }
    throw new OperationalAppError(
      409,
      'request-in-flight',
      'Concurrent Request In Flight',
      'A request with this Idempotency-Key is currently being processed.'
    );
  }

  const { fencingToken, currentStatus } = lockRes;
  const abortController = new AbortController();
  const heartbeatIntervalMs = Math.max(250, Math.floor((ttlSeconds * 1000) / 3));
  let heartbeatInFlight = false;

  const heartbeatTimer = setInterval(async () => {
    if (heartbeatInFlight || abortController.signal.aborted) return;
    heartbeatInFlight = true;
    try {
      const renewed = await params.db.renewLockLease({
        tenantId: params.tenantId,
        key: params.idempotencyKey,
        lockOwnerToken,
        fencingToken,
        ttlSeconds,
      });
      if (!renewed) {
        abortController.abort(new Error('IDEMPOTENCY_LEASE_LOST'));
      }
    } catch {
      abortController.abort(new Error('IDEMPOTENCY_LEASE_RENEWAL_ERROR'));
    } finally {
      heartbeatInFlight = false;
    }
  }, heartbeatIntervalMs);

  // CRITICAL: Once a key is in UNKNOWN_RECONCILIATION_REQUIRED, NEVER transition it to
  // FAILED_TERMINAL until reconcileAmbiguousPayment explicitly confirms NOT_FOUND_SAFE_TO_EXECUTE.
  let lockPreservedAsUnknown = currentStatus === 'UNKNOWN_RECONCILIATION_REQUIRED';

  try {
    // If recovering an UNKNOWN_RECONCILIATION_REQUIRED lock after lease expiry, reconcile FIRST!
    if (currentStatus === 'UNKNOWN_RECONCILIATION_REQUIRED') {
      if (!params.reconcileAmbiguousPayment) {
        throw new OperationalAppError(
          409,
          'payment-reconciliation-required',
          'Ambiguous Payment Outcome Requires Reconciliation',
          'Cannot automatically re-run handler without reconciling prior ambiguous provider state.'
        );
      }
      const recon = await params.reconcileAmbiguousPayment(
        lockRes.providerIdempotencyKey,
        abortController.signal
      );
      if (abortController.signal.aborted) {
        throw new Error('IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER');
      }
      if (recon.resolved === 'SUCCEEDED') {
        const committed = await params.db.completeLockConditionally({
          tenantId: params.tenantId,
          key: params.idempotencyKey,
          lockOwnerToken,
          fencingToken,
          status: 'SUCCEEDED',
          responseStatus: recon.status,
          responseBody: recon.body,
        });
        if (!committed) {
          throw new Error('IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER');
        }
        return { status: recon.status, body: recon.body, replayed: true, fencingToken };
      }
      if (recon.resolved === 'STILL_UNKNOWN') {
        const markedStillUnknown = await params.db.markUnknownReconciliationRequiredConditionally({
          tenantId: params.tenantId,
          key: params.idempotencyKey,
          lockOwnerToken,
          fencingToken,
        });
        if (!markedStillUnknown) {
          throw new Error('IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER');
        }
        throw new OperationalAppError(
          503,
          'payment-reconciliation-pending',
          'Payment Reconciliation Still Pending',
          'Provider status is still indeterminate; please retry with the same Idempotency-Key shortly.'
        );
      }
      // resolved === 'NOT_FOUND_SAFE_TO_EXECUTE': provider confirmed prior call never arrived; safe to execute below
      lockPreservedAsUnknown = false;
    }

    const result = await params.handler({
      providerIdempotencyKey: lockRes.providerIdempotencyKey,
      fencingToken,
      signal: abortController.signal,
    });

    if (abortController.signal.aborted) {
      throw new Error('IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER');
    }

    const committed = await params.db.completeLockConditionally({
      tenantId: params.tenantId,
      key: params.idempotencyKey,
      lockOwnerToken,
      fencingToken,
      status: 'SUCCEEDED',
      responseStatus: result.status,
      responseBody: result.body,
    });

    if (!committed) {
      throw new Error('IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER');
    }

    return { ...result, replayed: false, fencingToken };
  } catch (err) {
    if (
      err instanceof AmbiguousPaymentProviderTimeoutError ||
      (err instanceof Error && 'isAmbiguousProviderOutcome' in err)
    ) {
      // CRITICAL: Never release lock as FAILED_TERMINAL when provider outcome is ambiguous!
      await params.db.markUnknownReconciliationRequiredConditionally({
        tenantId: params.tenantId,
        key: params.idempotencyKey,
        lockOwnerToken,
        fencingToken,
      });
      throw err;
    }

    if (lockPreservedAsUnknown) {
      // Preserve UNKNOWN_RECONCILIATION_REQUIRED state so subsequent retries cannot bypass reconciliation
      if (!(err instanceof Error && err.message === 'IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER')) {
        await params.db
          .markUnknownReconciliationRequiredConditionally({
            tenantId: params.tenantId,
            key: params.idempotencyKey,
            lockOwnerToken,
            fencingToken,
          })
          .catch(() => undefined);
      }
      throw err;
    }

    if (!(err instanceof Error && err.message === 'IDEMPOTENCY_FENCING_TOKEN_REJECTED_STALE_OWNER')) {
      await params.db.releaseTerminalFailedLockConditionally({
        tenantId: params.tenantId,
        key: params.idempotencyKey,
        lockOwnerToken,
        fencingToken,
      });
    }
    throw err;
  } finally {
    clearInterval(heartbeatTimer);
  }
}

export function verifyWebhookSignature(params: {
  rawBodyBuffer: Buffer;
  signatureHeader: string;
  webhookSecrets: string[];
  toleranceSeconds?: number;
  nowMs?: number;
}): { valid: boolean; reason?: string; timestampSec?: number } {
  const tolerance = params.toleranceSeconds ?? 300;
  if (!params.signatureHeader || params.webhookSecrets.length === 0) {
    return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  }
  // DEVIL-04 Guard: Cap signature header size and secret count to prevent O(N*M) HMAC CPU exhaustion
  if (params.signatureHeader.length > 1024 || params.webhookSecrets.length > 5) {
    return { valid: false, reason: 'SIGNATURE_HEADER_OR_KEYRING_OVERSIZED' };
  }

  let timestampStr: string | undefined;
  const v1Signatures: string[] = [];

  for (const token of params.signatureHeader.split(',')) {
    const eqIdx = token.indexOf('=');
    if (eqIdx <= 0) continue;
    const k = token.slice(0, eqIdx).trim();
    const v = token.slice(eqIdx + 1).trim();
    if (k === 't' && v) {
      if (timestampStr !== undefined) {
        return { valid: false, reason: 'DUPLICATE_TIMESTAMP_HEADER' };
      }
      timestampStr = v;
    }
    if (k === 'v1' && v && /^[0-9a-fA-F]{64}$/.test(v)) {
      if (v1Signatures.length >= 5) {
        return { valid: false, reason: 'TOO_MANY_V1_SIGNATURES_IN_HEADER' };
      }
      v1Signatures.push(v);
    }
  }

  const timestampSec = Number(timestampStr);
  if (!Number.isInteger(timestampSec) || v1Signatures.length === 0) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const nowSec = Math.floor((params.nowMs ?? Date.now()) / 1000);
  if (Math.abs(nowSec - timestampSec) > tolerance) {
    return { valid: false, reason: 'TIMESTAMP_OUTSIDE_TOLERANCE_WINDOW' };
  }

  const signedPayload = Buffer.concat([
    Buffer.from(`${timestampSec}.`, 'utf8'),
    params.rawBodyBuffer,
  ]);

  let matchedAny = false;
  for (const secret of params.webhookSecrets) {
    const expectedSig = crypto
      .createHmac('sha256', secret)
      .update(signedPayload)
      .digest();

    for (const sigHex of v1Signatures) {
      const providedSig = Buffer.from(sigHex, 'hex');
      if (
        expectedSig.length === providedSig.length &&
        crypto.timingSafeEqual(expectedSig, providedSig)
      ) {
        matchedAny = true;
      }
    }
  }

  if (!matchedAny) {
    return { valid: false, reason: 'SIGNATURE_MISMATCH' };
  }

  return { valid: true, timestampSec };
}

export interface PersistentWebhookStore {
  /**
   * Mandatory authoritative entity-to-tenant resolver (DEVIL-12):
   * Resolves the authoritative tenantId for entityId from the server database
   * (never trusting unverified metadata.tenantId inside the webhook payload!).
   */
  resolveAuthoritativeEntityTenant(entityId: string): Promise<{
    tenantId: string;
    providerIdempotencyKey?: string;
  } | null>;

  /**
   * Atomically claims (provider, providerEventId) in PostgreSQL with a monotonic fencingToken.
   * If (provider, providerEventId) already exists with a different payloadSha256, returns
   * 'PAYLOAD_HASH_MISMATCH_TAMPERED' to block duplicate ID tampering!
   */
  claimWebhookEvent(params: {
    provider: string;
    providerEventId: string;
    eventType: string;
    entityId: string;
    tenantId: string;
    providerCreatedAtSec: number;
    payloadSha256: string;
    lockOwner: string;
    leaseSeconds: number;
  }): Promise<
    | { claimStatus: 'CLAIMED'; fencingToken: bigint }
    | { claimStatus: 'DUPLICATE_ALREADY_PROCESSED' }
    | { claimStatus: 'IN_FLIGHT_CONCURRENT' }
    | { claimStatus: 'PAYLOAD_HASH_MISMATCH_TAMPERED' }
  >;

  /**
   * Executes inside a single DB transaction gated by (lockOwner, fencingToken):
   * checks whether providerCreatedAtSec >= entity's last_webhook_created_at_sec,
   * reconciles any UNKNOWN_RECONCILIATION_REQUIRED idempotency_keys row sharing resolvedProviderIdempotencyKey,
   * applies the domain mutation if newer, and marks the webhook PROCESSED.
   */
  applyOrderedDomainEffectAndMarkProcessed(params: {
    provider: string;
    providerEventId: string;
    entityId: string;
    tenantId: string;
    providerCreatedAtSec: number;
    lockOwner: string;
    fencingToken: bigint;
    resolvedProviderIdempotencyKey?: string;
    signal?: AbortSignal;
    applyEffect: () => Promise<void>;
  }): Promise<
    | 'APPLIED_AND_PROCESSED'
    | 'OUT_OF_ORDER_STALE_EVENT_IGNORED'
    | 'FENCING_TOKEN_REJECTED_STALE_WORKER'
  >;

  renewWebhookLease?(params: {
    provider: string;
    providerEventId: string;
    lockOwner: string;
    fencingToken: bigint;
    leaseSeconds: number;
  }): Promise<boolean>;

  markWebhookFailedRetryable(params: {
    provider: string;
    providerEventId: string;
    lockOwner: string;
    fencingToken: bigint;
  }): Promise<void>;
}

export async function verifyAndProcessWebhookIdempotently(params: {
  provider: string;
  rawBodyBuffer: Buffer;
  signatureHeader: string;
  webhookSecrets: string[];
  store: PersistentWebhookStore;
  parseEventEnvelope: (rawJson: string) => {
    providerEventId: string;
    eventType: string;
    entityId: string;
    claimedTenantId?: string;
    providerCreatedAtSec: number;
  };
  applyDomainEffect: () => Promise<void>;
  toleranceSeconds?: number;
  nowMs?: number;
}): Promise<{
  outcome:
    | 'PROCESSED'
    | 'DUPLICATE_ALREADY_PROCESSED'
    | 'OUT_OF_ORDER_STALE_EVENT_IGNORED'
    | 'IN_FLIGHT_CONCURRENT';
}> {
  if (!Buffer.isBuffer(params.rawBodyBuffer) || params.rawBodyBuffer.byteLength === 0) {
    throw new OperationalAppError(
      400,
      'webhook-raw-body-required',
      'Raw Webhook Body Buffer Required',
      'Webhook signature verification requires the exact unparsed rawBodyBuffer.'
    );
  }

  // 1. Cryptographic signature & timestamp verification against exact rawBodyBuffer
  const sigVerdict = verifyWebhookSignature({
    rawBodyBuffer: params.rawBodyBuffer,
    signatureHeader: params.signatureHeader,
    webhookSecrets: params.webhookSecrets,
    toleranceSeconds: params.toleranceSeconds,
    nowMs: params.nowMs,
  });

  if (!sigVerdict.valid) {
    throw new OperationalAppError(
      401,
      'webhook-signature-invalid',
      'Invalid Webhook Signature',
      `Webhook verification failed: ${sigVerdict.reason ?? 'UNKNOWN'}`
    );
  }

  let envelope: {
    providerEventId: string;
    eventType: string;
    entityId: string;
    claimedTenantId?: string;
    providerCreatedAtSec: number;
  };
  try {
    envelope = params.parseEventEnvelope(params.rawBodyBuffer.toString('utf8'));
  } catch {
    throw new OperationalAppError(
      400,
      'webhook-malformed-json',
      'Malformed Webhook Payload',
      'Webhook body could not be parsed as a valid event envelope.'
    );
  }
  if (
    !envelope ||
    !envelope.providerEventId ||
    !envelope.entityId ||
    !Number.isInteger(envelope.providerCreatedAtSec) ||
    envelope.providerCreatedAtSec <= 0
  ) {
    throw new OperationalAppError(
      400,
      'webhook-malformed-envelope',
      'Malformed Webhook Envelope',
      'Webhook payload is missing required id, entity identifier, or valid positive integer timestamp.'
    );
  }

  // 2. Mandatory Authoritative Entity-to-Tenant Attribution Verification (DEVIL-12)
  if (typeof params.store.resolveAuthoritativeEntityTenant !== 'function') {
    throw new Error('WEBHOOK_CONFIG_ERROR: store.resolveAuthoritativeEntityTenant is mandatory');
  }
  const authEntity = await params.store.resolveAuthoritativeEntityTenant(envelope.entityId);
  if (!authEntity) {
    throw new OperationalAppError(
      404,
      'webhook-entity-not-found',
      'Webhook Target Entity Not Found',
      'Referenced entityId does not exist in authoritative store.'
    );
  }
  if (envelope.claimedTenantId !== undefined && envelope.claimedTenantId !== authEntity.tenantId) {
    throw new OperationalAppError(
      403,
      'webhook-cross-tenant-attribution-mismatch',
      'Webhook Tenant Attribution Mismatch',
      'Webhook metadata tenantId does not match the authoritative tenant owner of entityId.'
    );
  }
  const resolvedProviderIdempotencyKey = authEntity.providerIdempotencyKey;

  const payloadSha256 = crypto.createHash('sha256').update(params.rawBodyBuffer).digest('hex');
  const lockOwner = crypto.randomUUID();

  // 3. Atomic persistent claim in PostgreSQL with payloadSha256 collision check & fencingToken
  const claim = await params.store.claimWebhookEvent({
    provider: params.provider,
    providerEventId: envelope.providerEventId,
    eventType: envelope.eventType,
    entityId: envelope.entityId,
    tenantId: authEntity.tenantId,
    providerCreatedAtSec: envelope.providerCreatedAtSec,
    payloadSha256,
    lockOwner,
    leaseSeconds: 30,
  });

  if (claim.claimStatus === 'PAYLOAD_HASH_MISMATCH_TAMPERED') {
    throw new OperationalAppError(
      409,
      'webhook-event-id-payload-mismatch',
      'Webhook Event ID Payload Hash Mismatch',
      'A webhook with this providerEventId was already recorded with a different payload SHA-256 digest.'
    );
  }
  if (claim.claimStatus === 'DUPLICATE_ALREADY_PROCESSED') {
    return { outcome: 'DUPLICATE_ALREADY_PROCESSED' };
  }
  if (claim.claimStatus === 'IN_FLIGHT_CONCURRENT') {
    return { outcome: 'IN_FLIGHT_CONCURRENT' };
  }

  const { fencingToken } = claim;
  const leaseSeconds = 30;
  const leaseAbortController = new AbortController();
  let webhookHeartbeatInFlight = false;
  const webhookHeartbeatTimer =
    typeof params.store.renewWebhookLease === 'function'
      ? setInterval(async () => {
          if (webhookHeartbeatInFlight || leaseAbortController.signal.aborted) return;
          webhookHeartbeatInFlight = true;
          try {
            const renewed = await params.store.renewWebhookLease!({
              provider: params.provider,
              providerEventId: envelope.providerEventId,
              lockOwner,
              fencingToken,
              leaseSeconds,
            });
            if (!renewed) {
              leaseAbortController.abort(new Error('WEBHOOK_FENCING_TOKEN_REJECTED_STALE_WORKER'));
            }
          } catch {
            leaseAbortController.abort(new Error('WEBHOOK_FENCING_TOKEN_REJECTED_STALE_WORKER'));
          } finally {
            webhookHeartbeatInFlight = false;
          }
        }, Math.max(250, Math.floor((leaseSeconds * 1000) / 3)))
      : undefined;

  // 4. Apply domain mutation with out-of-order protection, fencing token verification, and atomic mark PROCESSED
  try {
    const res = await params.store.applyOrderedDomainEffectAndMarkProcessed({
      provider: params.provider,
      providerEventId: envelope.providerEventId,
      entityId: envelope.entityId,
      tenantId: authEntity.tenantId,
      providerCreatedAtSec: envelope.providerCreatedAtSec,
      lockOwner,
      fencingToken,
      resolvedProviderIdempotencyKey,
      signal: leaseAbortController.signal,
      applyEffect: params.applyDomainEffect,
    });

    if (leaseAbortController.signal.aborted || res === 'FENCING_TOKEN_REJECTED_STALE_WORKER') {
      throw new Error('WEBHOOK_FENCING_TOKEN_REJECTED_STALE_WORKER');
    }
    if (res === 'OUT_OF_ORDER_STALE_EVENT_IGNORED') {
      return { outcome: 'OUT_OF_ORDER_STALE_EVENT_IGNORED' };
    }
    return { outcome: 'PROCESSED' };
  } catch (err) {
    if (!(err instanceof Error && err.message === 'WEBHOOK_FENCING_TOKEN_REJECTED_STALE_WORKER')) {
      await params.store.markWebhookFailedRetryable({
        provider: params.provider,
        providerEventId: envelope.providerEventId,
        lockOwner,
        fencingToken,
      });
    }
    throw err;
  } finally {
    if (webhookHeartbeatTimer) clearInterval(webhookHeartbeatTimer);
  }
}

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerOptions {
  name: string;
  failureThreshold: number;
  successThreshold: number;
  openCooldownMs: number;
  requestTimeoutMs: number;
  halfOpenMaxConcurrentProbes?: number;
}

export class CircuitBreaker {
  private state: CircuitState = 'CLOSED';
  private failureCount = 0;
  private halfOpenSuccessCount = 0;
  private halfOpenInFlightProbes = 0;
  private nextAttemptAtMs = 0;

  private readonly opts: CircuitBreakerOptions;

  constructor(opts: CircuitBreakerOptions) {
    this.opts = opts;
  }

  public getState(): CircuitState {
    if (this.state === 'OPEN' && Date.now() >= this.nextAttemptAtMs) {
      this.state = 'HALF_OPEN';
      this.halfOpenSuccessCount = 0;
      this.halfOpenInFlightProbes = 0;
    }
    return this.state;
  }

  public async execute<T>(operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const currentState = this.getState();
    if (currentState === 'OPEN') {
      throw new Error(
        `CIRCUIT_OPEN:${this.opts.name} (retry after ${Math.max(0, this.nextAttemptAtMs - Date.now())}ms)`
      );
    }

    const maxProbes = this.opts.halfOpenMaxConcurrentProbes ?? 1;
    const isHalfOpenProbe = currentState === 'HALF_OPEN';
    if (isHalfOpenProbe) {
      if (this.halfOpenInFlightProbes >= maxProbes) {
        throw new Error(`CIRCUIT_HALF_OPEN_PROBE_LIMIT_REACHED:${this.opts.name}`);
      }
      this.halfOpenInFlightProbes += 1;
    }

    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const timeoutErr = new Error(`CIRCUIT_REQUEST_TIMEOUT:${this.opts.name}`);
        controller.abort(timeoutErr);
        reject(timeoutErr);
      }, this.opts.requestTimeoutMs);
    });

    try {
      const result = await Promise.race([operation(controller.signal), timeoutPromise]);
      this.onSuccess();
      return result;
    } catch (error) {
      this.onFailure();
      throw error;
    } finally {
      if (timer) clearTimeout(timer);
      if (isHalfOpenProbe) {
        this.halfOpenInFlightProbes = Math.max(0, this.halfOpenInFlightProbes - 1);
      }
    }
  }

  private onSuccess(): void {
    this.failureCount = 0;
    if (this.state === 'HALF_OPEN') {
      this.halfOpenSuccessCount += 1;
      if (this.halfOpenSuccessCount >= this.opts.successThreshold) {
        this.state = 'CLOSED';
        this.halfOpenInFlightProbes = 0;
      }
    }
  }

  private onFailure(): void {
    this.failureCount += 1;
    if (this.state === 'HALF_OPEN' || this.failureCount >= this.opts.failureThreshold) {
      this.state = 'OPEN';
      this.halfOpenInFlightProbes = 0;
      this.nextAttemptAtMs = Date.now() + this.opts.openCooldownMs;
    }
  }
}
