/**
 * P1 Cross-Module Concurrency, Financial Operations, Queue/Webhook/Saga & MCP Security Suite.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as mod01 from '../src/modules/mod01-domain-modeling.ts';
import * as mod03 from '../src/modules/mod03-databases-transactions.ts';
import * as mod04 from '../src/modules/mod04-apis-payments-webhooks.ts';
import * as mod06 from '../src/modules/mod06-queues-observability.ts';
import * as mod07 from '../src/modules/mod07-events-sagas-multitenancy.ts';
import * as mod14 from '../src/modules/mod14-gateway-mcp-business-logic.ts';

test('P1-FIN-01 [Idempotency Concurrency, Payload Mismatch, Lease Expiry, Fencing & Ambiguous Reconciliation]', async () => {
  type Row = {
    requestHash: string;
    status: mod04.IdempotencyRecordStatus;
    fencingToken: bigint;
    lockOwnerToken: string;
    leaseExpiresAtMs: number;
    responseStatus: number | null;
    responseBody: Record<string, unknown> | null;
  };
  const table = new Map<string, Row>();
  let clockMs = 1_750_000_000_000;
  let handlerExecutions = 0;

  const db: mod04.FencedIdempotencyDbPort = {
    tryAcquireOrTakeoverExpiredLock: async (params) => {
      const k = `${params.tenantId}:${params.key}`;
      const existing = table.get(k);
      if (!existing) {
        const row: Row = {
          requestHash: params.reqHash,
          status: 'PENDING',
          fencingToken: BigInt(1),
          lockOwnerToken: params.lockOwnerToken,
          leaseExpiresAtMs: clockMs + params.ttlSeconds * 1000,
          responseStatus: null,
          responseBody: null,
        };
        table.set(k, row);
        return {
          acquired: true,
          fencingToken: row.fencingToken,
          currentStatus: 'PENDING',
          providerIdempotencyKey: params.providerIdempotencyKey,
        };
      }
      if (existing.status === 'SUCCEEDED' || existing.status === 'FAILED_TERMINAL') {
        return {
          acquired: false,
          existing: {
            request_hash: existing.requestHash,
            provider_idempotency_key: params.providerIdempotencyKey,
            status: existing.status,
            lock_owner: existing.lockOwnerToken,
            fencing_token: existing.fencingToken,
            response_status: existing.responseStatus,
            response_body: existing.responseBody,
            is_lock_expired: clockMs >= existing.leaseExpiresAtMs,
          },
        };
      }
      if (existing.requestHash !== params.reqHash) {
        return {
          acquired: false,
          existing: {
            request_hash: existing.requestHash,
            provider_idempotency_key: params.providerIdempotencyKey,
            status: existing.status,
            lock_owner: existing.lockOwnerToken,
            fencing_token: existing.fencingToken,
            response_status: existing.responseStatus,
            response_body: existing.responseBody,
            is_lock_expired: clockMs >= existing.leaseExpiresAtMs,
          },
        };
      }
      if (clockMs >= existing.leaseExpiresAtMs) {
        existing.fencingToken += BigInt(1);
        existing.lockOwnerToken = params.lockOwnerToken;
        existing.leaseExpiresAtMs = clockMs + params.ttlSeconds * 1000;
        return {
          acquired: true,
          fencingToken: existing.fencingToken,
          currentStatus:
            existing.status === 'UNKNOWN_RECONCILIATION_REQUIRED'
              ? 'UNKNOWN_RECONCILIATION_REQUIRED'
              : 'PENDING',
          providerIdempotencyKey: params.providerIdempotencyKey,
        };
      }
      return {
        acquired: false,
        existing: {
          request_hash: existing.requestHash,
          provider_idempotency_key: params.providerIdempotencyKey,
          status: existing.status,
          lock_owner: existing.lockOwnerToken,
          fencing_token: existing.fencingToken,
          response_status: existing.responseStatus,
          response_body: existing.responseBody,
          is_lock_expired: clockMs >= existing.leaseExpiresAtMs,
        },
      };
    },
    renewLockLease: async (params) => {
      const k = `${params.tenantId}:${params.key}`;
      const existing = table.get(k);
      if (!existing || existing.fencingToken !== params.fencingToken) return false;
      existing.leaseExpiresAtMs = clockMs + params.ttlSeconds * 1000;
      return true;
    },
    completeLockConditionally: async (params) => {
      const k = `${params.tenantId}:${params.key}`;
      const existing = table.get(k);
      if (!existing || existing.fencingToken !== params.fencingToken) return false;
      existing.status = params.status;
      existing.responseStatus = params.responseStatus;
      existing.responseBody = params.responseBody;
      return true;
    },
    markUnknownReconciliationRequiredConditionally: async (params) => {
      const k = `${params.tenantId}:${params.key}`;
      const existing = table.get(k);
      if (!existing || existing.fencingToken !== params.fencingToken) return false;
      existing.status = 'UNKNOWN_RECONCILIATION_REQUIRED';
      return true;
    },
    releaseTerminalFailedLockConditionally: async (params) => {
      const k = `${params.tenantId}:${params.key}`;
      const existing = table.get(k);
      if (!existing || existing.fencingToken !== params.fencingToken) return false;
      table.delete(k);
      return true;
    },
  };

  // 1. Concurrent same-key requests execute handler exactly once
  const [first, second] = await Promise.allSettled([
    mod04.executeWithIdempotencyLock({
      tenantId: 'tnt-1',
      idempotencyKey: 'idem_concurrent_001',
      endpoint: 'POST:/v1/charges',
      canonicalRequestBody: { amountMinor: 2500, currency: 'USD' },
      lockTtlSeconds: 10,
      db,
      handler: async () => {
        handlerExecutions += 1;
        await new Promise((r) => setTimeout(r, 20));
        return { status: 201, body: { chargeId: 'ch_001' } };
      },
    }),
    mod04.executeWithIdempotencyLock({
      tenantId: 'tnt-1',
      idempotencyKey: 'idem_concurrent_001',
      endpoint: 'POST:/v1/charges',
      canonicalRequestBody: { amountMinor: 2500, currency: 'USD' },
      lockTtlSeconds: 10,
      db,
      handler: async () => {
        handlerExecutions += 1;
        return { status: 201, body: { chargeId: 'ch_dup' } };
      },
    }),
  ]);
  assert.equal(handlerExecutions, 1);
  assert.equal(first.status, 'fulfilled');
  assert.equal(second.status, 'rejected');

  // 2. Payload mismatch on same idempotency key rejected
  await assert.rejects(
    () =>
      mod04.executeWithIdempotencyLock({
        tenantId: 'tnt-1',
        idempotencyKey: 'idem_concurrent_001',
        endpoint: 'POST:/v1/charges',
        canonicalRequestBody: { amountMinor: 9999, currency: 'USD' },
        lockTtlSeconds: 10,
        db,
        handler: async () => ({ status: 200, body: {} }),
      }),
    /IDEMPOTENCY|PAYLOAD|CONFLICT|MISMATCH/i
  );

  // 3. Ambiguous payment timeout transitions row to UNKNOWN_RECONCILIATION_REQUIRED; expired lease takes over with higher fencing token
  await assert.rejects(
    () =>
      mod04.executeWithIdempotencyLock({
        tenantId: 'tnt-1',
        idempotencyKey: 'idem_ambiguous_002',
        endpoint: 'POST:/v1/charges',
        canonicalRequestBody: { amountMinor: 5000 },
        lockTtlSeconds: 5,
        db,
        handler: async () => {
          throw new mod04.AmbiguousPaymentProviderTimeoutError('Gateway 504 after dispatch');
        },
      }),
    /Gateway 504|AMBIGUOUS|RECONCILIATION/i
  );

  clockMs += 10_000;
  const recovered = await mod04.executeWithIdempotencyLock({
    tenantId: 'tnt-1',
    idempotencyKey: 'idem_ambiguous_002',
    endpoint: 'POST:/v1/charges',
    canonicalRequestBody: { amountMinor: 5000 },
    lockTtlSeconds: 5,
    db,
    reconcileAmbiguousPayment: async () => ({
      resolved: 'SUCCEEDED',
      status: 200,
      body: { chargeId: 'ch_reconciled_002' },
    }),
    handler: async () => ({ status: 500, body: {} }),
  });
  assert.equal(recovered.status, 200);
  assert.deepEqual(recovered.body, { chargeId: 'ch_reconciled_002' });

  // 4. Stale worker with fencingToken 1n cannot overwrite fencingToken 2n row
  const staleAccepted = await db.completeLockConditionally({
    tenantId: 'tnt-1',
    key: 'idem_ambiguous_002',
    lockOwnerToken: 'stale-owner',
    fencingToken: BigInt(1),
    status: 'SUCCEEDED',
    responseStatus: 200,
    responseBody: { chargeId: 'stale_overwrite' },
  });
  assert.equal(staleAccepted, false);
});

test('P1-FIN-02 [Maker-Checker Self-Approval, Membership Revocation & Commit-Before-Throw Durability]', async () => {
  const auditSecret = 'maker-checker-audit-secret-minimum-32-bytes-long!!';
  const op: mod14.CanonicalFinancialOperation = {
    tenantId: 'tnt-fin-1',
    operationType: 'WIRE_PAYOUT',
    amountMinor: BigInt(500_000),
    currency: 'USD',
    destinationAccount: 'acct_vendor_001',
    idempotencyKey: 'idem-wire-9001',
  };
  const opHash = mod14.computeCanonicalOperationHash(op);
  let state: mod14.ApprovalLifecycleState = 'PENDING_APPROVAL';
  let checkerStatus: 'ACTIVE' | 'REVOKED' = 'ACTIVE';

  const store: mod14.EnterpriseApprovalAndBalanceStore = {
    runInAcidTransaction: async (fn) => fn(store),
    getActorMembership: async (_t, uid) => ({
      userId: uid,
      tenantId: 'tnt-fin-1',
      membershipStatus: uid === 'usr-checker' ? checkerStatus : 'ACTIVE',
      roles:
        uid === 'usr-checker'
          ? ['FINANCE_CHECKER']
          : ['FINANCE_INITIATOR', 'FINANCE_CHECKER'],
    }),
    getApprovalRecordForUpdate: async () => ({
      approvalId: 'appr-01',
      tenantId: 'tnt-fin-1',
      makerUserId: 'usr-maker',
      checkerUserId: state === 'APPROVED' ? 'usr-checker' : null,
      canonicalPayloadHash: opHash,
      state,
      expiresAtMs: Date.now() + 60_000,
    }),
    markApprovalState: async ({ nextState }) => {
      state = nextState;
      return true;
    },
    reserveTenantBalanceAtomically: async () => ({
      reserved: true,
      remainingBalanceMinor: BigInt(1_000_000),
    }),
    appendImmutableAuditRecord: async () => {},
  };

  // 1. Maker-Checker self-approval strictly rejected
  await assert.rejects(
    () =>
      mod14.approvePendingFinancialOperation({
        store,
        verifiedCheckerUserId: 'usr-maker',
        approvalId: 'appr-01',
        operationBeingApproved: op,
      }),
    /SELF_APPROVAL|MAKER_CHECKER/i
  );

  // 2. Membership revocation mid-approval rejected
  checkerStatus = 'REVOKED';
  await assert.rejects(
    () =>
      mod14.approvePendingFinancialOperation({
        store,
        verifiedCheckerUserId: 'usr-checker',
        approvalId: 'appr-01',
        operationBeingApproved: op,
      }),
    /MEMBERSHIP|REVOKED|NOT_ACTIVE|CHECKER/i
  );

  // 3. Valid checker approves -> tampered payload execution commits REVOKED before throwing
  checkerStatus = 'ACTIVE';
  await mod14.approvePendingFinancialOperation({
    store,
    verifiedCheckerUserId: 'usr-checker',
    approvalId: 'appr-01',
    operationBeingApproved: op,
  });
  assert.equal(state, 'APPROVED');

  await assert.rejects(
    () =>
      mod14.executeVerifiedBusinessApprovalAndReservation({
        store,
        verifiedExecutorUserId: 'usr-maker',
        approvalId: 'appr-01',
        operation: { ...op, destinationAccount: 'acct_attacker_999' },
        auditHmacSecret: auditSecret,
      }),
    /APPROVAL_PAYLOAD_TAMPERED_REVOKED/
  );
  assert.equal(state, 'REVOKED');
});

test('P1-FIN-03 [Atomic Double-Entry Ledger Invariants & Cross-Tenant Account Blocking]', async () => {
  // 1. Unbalanced journal rejected before touching DB
  assert.throws(
    () =>
      mod01.validateBalancedDoubleEntryJournal({
        journalId: 'jrn-unbal',
        tenantId: 'tnt-1',
        idempotencyKey: 'idem-unbal',
        postings: [
          { accountId: 'acc-1', direction: 'DEBIT', amountMinor: BigInt(1000), currencyCode: 'USD' },
          { accountId: 'acc-2', direction: 'CREDIT', amountMinor: BigInt(999), currencyCode: 'USD' },
        ],
      }),
    /UNBALANCED|LEDGER/i
  );

  // 2. Cross-tenant account injection rejected inside atomic ledger persistence
  const crossTenantPort: mod01.LedgerTransactionPort = {
    runInTransaction: async (fn) =>
      fn({
        findJournalByIdempotencyKey: async () => null,
        lockAccountsSortedForUpdate: async () => [
          {
            accountId: 'acc-a',
            tenantId: 'tnt-1',
            currencyCode: 'USD',
            status: 'ACTIVE',
            normalBalance: 'DEBIT',
            allowNegativeBalance: false,
            balanceMinor: BigInt(5000),
            version: 1,
          },
          {
            accountId: 'acc-b-foreign',
            tenantId: 'tnt-OTHER',
            currencyCode: 'USD',
            status: 'ACTIVE',
            normalBalance: 'CREDIT',
            allowNegativeBalance: false,
            balanceMinor: BigInt(5000),
            version: 1,
          },
        ],
        insertJournalAndUpdateBalances: async () => ({ updatedAccountCount: 2 }),
      }),
  };

  await assert.rejects(
    () =>
      mod01.persistBalancedJournalAtomically({
        journalId: 'jrn-cross-tenant',
        tenantId: 'tnt-1',
        idempotencyKey: 'idem-jrn-ct',
        postings: [
          { accountId: 'acc-a', direction: 'DEBIT', amountMinor: BigInt(100), currencyCode: 'USD' },
          { accountId: 'acc-b-foreign', direction: 'CREDIT', amountMinor: BigInt(100), currencyCode: 'USD' },
        ],
        ledgerPort: crossTenantPort,
      }),
    /CROSS_TENANT|TENANT/i
  );
});

test('P1-QWS-01 [Webhooks]: Duplicate suppression, invalid HMAC rejection & replay window enforcement', async () => {
  const secret = 'whsec_p1_test_secret_minimum_32_bytes_long!!';
  const nowSec = 1_750_000_000;
  const rawBody = Buffer.from(
    JSON.stringify({ id: 'evt_wh_01', type: 'invoice.paid', entityId: 'inv_01', created: nowSec }),
    'utf8'
  );
  const validSig = crypto
    .createHmac('sha256', secret)
    .update(`${nowSec}.`, 'utf8')
    .update(rawBody)
    .digest('hex');

  // 1. Invalid HMAC rejected
  const badSig = mod04.verifyWebhookSignature({
    rawBodyBuffer: rawBody,
    signatureHeader: `t=${nowSec},v1=${'0'.repeat(64)}`,
    webhookSecrets: [secret],
    toleranceSeconds: 300,
    nowMs: nowSec * 1000,
  });
  assert.equal(badSig.valid, false);

  // 2. Replay outside tolerance rejected
  const replayed = mod04.verifyWebhookSignature({
    rawBodyBuffer: rawBody,
    signatureHeader: `t=${nowSec - 600},v1=${validSig}`,
    webhookSecrets: [secret],
    toleranceSeconds: 300,
    nowMs: nowSec * 1000,
  });
  assert.equal(replayed.valid, false);

  // 3. Duplicate webhook delivery suppressed idempotently
  const processedEvents = new Set<string>();
  let sideEffectCount = 0;

  const store: mod04.PersistentWebhookStore = {
    resolveAuthoritativeEntityTenant: async () => ({ tenantId: 'tnt-wh-1' }),
    claimWebhookEvent: async ({ providerEventId }) => {
      if (processedEvents.has(providerEventId)) {
        return { claimStatus: 'DUPLICATE_ALREADY_PROCESSED' };
      }
      processedEvents.add(providerEventId);
      return { claimStatus: 'CLAIMED', fencingToken: BigInt(1) };
    },
    applyOrderedDomainEffectAndMarkProcessed: async ({ applyEffect }) => {
      await applyEffect();
      return 'APPLIED_AND_PROCESSED';
    },
    markWebhookFailedRetryable: async () => {},
  };

  const runDelivery = () =>
    mod04.verifyAndProcessWebhookIdempotently({
      provider: 'stripe',
      rawBodyBuffer: rawBody,
      signatureHeader: `t=${nowSec},v1=${validSig}`,
      webhookSecrets: [secret],
      nowMs: nowSec * 1000,
      store,
      parseEventEnvelope: (rawJson) => {
        const parsed = JSON.parse(rawJson) as { id: string; type: string; entityId: string; created: number };
        return {
          providerEventId: parsed.id,
          eventType: parsed.type,
          entityId: parsed.entityId,
          providerCreatedAtSec: parsed.created,
        };
      },
      applyDomainEffect: async () => {
        sideEffectCount += 1;
      },
    });

  const firstRes = await runDelivery();
  const secondRes = await runDelivery();
  assert.equal(firstRes.outcome, 'PROCESSED');
  assert.equal(secondRes.outcome, 'DUPLICATE_ALREADY_PROCESSED');
  assert.equal(sideEffectCount, 1);
});

test('P1-QWS-02 [Async Queue Workers]: Lease expiry, stale heartbeat abort isolation & DLQ exhaustion', async () => {
  let markFailedCalled = false;
  let completedCalled = false;
  const silentLogger = new mod06.StructuredLogger('p1-queue-test', 'test', '1.0.0');

  await assert.rejects(
    () =>
      mod06.executeQueueWorkerJob(
        {
          jobId: 'job-stale-01',
          jobType: 'LEDGER_SYNC',
          tenantId: 'tnt-1',
          actorUserId: 'usr-1',
          traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
          attempt: 1,
          maxAttempts: 3,
          createdAtUtc: '2026-11-25T00:00:00.000Z',
          payload: {},
        },
        'wrk-stale',
        300,
        {
          leaseManager: {
            acquireJobLease: async () => ({
              status: 'ACQUIRED',
              fencingToken: BigInt(5),
              leaseDeadlineMs: Date.now() + 300,
              attempt: 1,
              maxAttempts: 3,
            }),
            renewJobLease: async () => ({ renewed: false }),
            markJobCompleted: async () => {
              completedCalled = true;
              return false;
            },
            markJobFailedOrDeadLetter: async () => {
              markFailedCalled = true;
              return 'MOVED_TO_DLQ';
            },
            replayDeadLetterJob: async () => {},
          },
          logger: silentLogger,
        },
        async (_p, ctx) => {
          await new Promise((_, reject) => {
            ctx.signal.addEventListener('abort', () =>
              reject(ctx.signal.reason ?? new Error('JOB_LEASE_ABORTED'))
            );
          });
        }
      ),
    /JOB_LEASE_LOST_FENCING_REJECTED|JOB_LEASE_HEARTBEAT_FAILED/
  );
  assert.equal(markFailedCalled, false);
  assert.equal(completedCalled, false);

  let dlqStatus: string | null = null;
  await assert.rejects(
    () =>
      mod06.executeQueueWorkerJob(
        {
          jobId: 'job-dlq-02',
          jobType: 'LEDGER_SYNC',
          tenantId: 'tnt-1',
          actorUserId: 'usr-1',
          traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
          attempt: 3,
          maxAttempts: 3,
          createdAtUtc: '2026-11-25T00:00:00.000Z',
          payload: {},
        },
        'wrk-dlq',
        30_000,
        {
          leaseManager: {
            acquireJobLease: async () => ({
              status: 'ACQUIRED',
              fencingToken: BigInt(9),
              leaseDeadlineMs: Date.now() + 30_000,
              attempt: 3,
              maxAttempts: 3,
            }),
            renewJobLease: async () => ({ renewed: true, newLeaseDeadlineMs: Date.now() + 30_000 }),
            markJobCompleted: async () => true,
            markJobFailedOrDeadLetter: async () => {
              dlqStatus = 'MOVED_TO_DLQ';
              return 'MOVED_TO_DLQ';
            },
            replayDeadLetterJob: async () => {},
          },
          logger: silentLogger,
        },
        async () => {
          throw new Error('Deterministic permanent handler failure');
        }
      ),
    /Deterministic permanent handler failure/
  );
  assert.equal(dlqStatus, 'MOVED_TO_DLQ');
});

test('P1-QWS-03 [Durable Sagas]: Ambiguous timeout halts reconciliation & compensation failure quarantines safely', async () => {
  const statuses = new Map<number, string>();
  let finalSagaState = '';

  const res = await mod07.runOrResumeDurableSaga({
    sagaId: 'saga-comp-fail-01',
    tenantId: 'tnt-1',
    sagaType: 'SUBSCRIPTION_UPGRADE',
    initialContext: {},
    store: {
      acquireSagaLease: async ({ initialContext }) => ({
        acquired: true,
        fencingToken: BigInt(1),
        sagaStatus: 'RUNNING_FORWARD',
        context: initialContext,
        steps: [],
      }),
      recordStepStatus: async (_id, idx, _name, status) => {
        statuses.set(idx, status);
      },
      updateSagaStatus: async (_id, status) => {
        finalSagaState = status;
      },
    },
    steps: [
      {
        stepName: 'reserve_seats',
        stepTimeoutMs: 500,
        executeForward: async () => {},
        compensateBackward: async () => {
          throw new Error('Downstream inventory API unreachable during compensation');
        },
      },
      {
        stepName: 'capture_invoice',
        stepTimeoutMs: 500,
        executeForward: async () => {
          throw new Error('Card declined');
        },
      },
    ],
  });

  assert.equal(statuses.get(0), 'COMPENSATION_FAILED_INTERVENTION_REQUIRED');
  assert.equal(res.finalStatus, 'RECONCILIATION_REQUIRED');
  assert.equal(finalSagaState, 'RECONCILIATION_REQUIRED');
});

test('P1-QWS-04 [Outbox & Inbox Atomicity]: Rejects forged event HMAC and suppresses duplicate inbox deliveries', async () => {
  const outboxSecret = 'outbox-p1-hmac-secret-minimum-32-bytes-long!!';
  const gucSecret = 'guc-p1-hmac-secret-minimum-32-bytes-long-verified!';
  const event = {
    event_id: '0195f8a0-0000-7000-8000-000000008888',
    tenant_id: '0195f8a0-0000-7000-8000-0000000000a1',
    aggregate_type: 'invoice',
    aggregate_id: 'inv-1',
    event_type: 'invoice.settled',
    payload: { totalMinor: '12000' },
    traceparent: null,
  };
  const validHmac = mod03.computeOutboxEventHmac(event, outboxSecret);

  const inbox = new Map<string, { tenant_id: string; payload_sha256: string }>();
  const mockPool: mod03.TransactionalDbPool = {
    connect: async () => ({
      query: async <R = Record<string, unknown>>(sql: string, params?: readonly unknown[]) => {
        if (sql.includes('txid_current()')) {
          return { rows: [{ txid: '551122' } as unknown as R], rowCount: 1 };
        }
        if (sql.includes('INSERT INTO')) {
          const eventId = String(params?.[1] ?? event.event_id);
          const tenantId = String(params?.[2] ?? event.tenant_id);
          const payloadSha = String(params?.[3] ?? '');
          if (inbox.has(eventId)) return { rows: [] as R[], rowCount: 0 };
          inbox.set(eventId, { tenant_id: tenantId, payload_sha256: payloadSha });
          return { rows: [{ payload_sha256: payloadSha } as unknown as R], rowCount: 1 };
        }
        if (sql.includes('SELECT') && sql.includes('inbox_processed_events')) {
          const eventId = String(params?.[1] ?? event.event_id);
          const existingRow = inbox.get(eventId);
          return existingRow
            ? { rows: [existingRow as unknown as R], rowCount: 1 }
            : { rows: [] as R[], rowCount: 0 };
        }
        return { rows: [] as R[], rowCount: 0 };
      },
      release: () => {},
    }),
  };

  await assert.rejects(
    () =>
      mod03.consumeEventIdempotently({
        pool: mockPool,
        consumerGroup: 'billing-cg',
        event: { ...event, event_hmac: 'a'.repeat(64) },
        outboxHmacSecret: outboxSecret,
        gucHmacSecret: gucSecret,
        applySideEffectInTx: async () => {},
      }),
    /OUTBOX_EVENT_HMAC_INVALID|HMAC/i
  );

  let applied = 0;
  const r1 = await mod03.consumeEventIdempotently({
    pool: mockPool,
    consumerGroup: 'billing-cg',
    event: { ...event, event_hmac: validHmac },
    outboxHmacSecret: outboxSecret,
    gucHmacSecret: gucSecret,
    applySideEffectInTx: async () => {
      applied += 1;
    },
  });
  const r2 = await mod03.consumeEventIdempotently({
    pool: mockPool,
    consumerGroup: 'billing-cg',
    event: { ...event, event_hmac: validHmac },
    outboxHmacSecret: outboxSecret,
    gucHmacSecret: gucSecret,
    applySideEffectInTx: async () => {
      applied += 1;
    },
  });
  assert.equal(r1, 'PROCESSED');
  assert.equal(r2, 'DUPLICATE_SKIPPED');
  assert.equal(applied, 1);
});

test('P1-MCP-01 [MCP Security — Unauthorized, Extra Keys, Prototype Pollution, Circular & NaN/Infinity]', async () => {
  const readTool: mod14.McpToolDefinition<{ tenantId: string; query: string }, { ok: true }> = {
    name: 'search_orders',
    requiredPermission: 'orders:read',
    isMutating: false,
    allowedArgKeys: ['tenantId', 'query'],
    requiredArgKeys: ['tenantId', 'query'],
    execute: async () => ({ ok: true }),
  };

  const session = {
    userId: 'usr-mcp-1',
    tenantId: 'tnt-mcp-1',
    membershipStatus: 'ACTIVE' as const,
    permissions: ['orders:read'],
  };

  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: { ...readTool, requiredPermission: 'orders:admin_delete' },
        args: { tenantId: 'tnt-mcp-1', query: 'abc' },
        verifiedSession: session,
      }),
    /MCP_TOOL_PERMISSION_DENIED/
  );

  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: readTool,
        args: { tenantId: 'tnt-mcp-1', query: 'abc', injectedParam: true } as unknown as {
          tenantId: string;
          query: string;
        },
        verifiedSession: session,
      }),
    /MCP_ARG_UNEXPECTED_KEY|UNEXPECTED/i
  );

  const protoArgs = JSON.parse('{"tenantId":"tnt-mcp-1","query":{"__proto__":{"isAdmin":true}}}');
  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: readTool,
        args: protoArgs,
        verifiedSession: session,
      }),
    /PROTOTYPE_POLLUTION|FORBIDDEN_KEY|MCP_ARG/i
  );

  const circ: Record<string, unknown> = { tenantId: 'tnt-mcp-1' };
  circ.query = circ;
  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: readTool,
        args: circ as unknown as { tenantId: string; query: string },
        verifiedSession: session,
      }),
    /CIRCULAR|DEPTH|MCP_ARG/i
  );

  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    await assert.rejects(
      () =>
        mod14.executeMcpToolWithRuntimeAuthz({
          tool: readTool,
          args: { tenantId: 'tnt-mcp-1', query: badNum as unknown as string },
          verifiedSession: session,
        }),
      /NON_FINITE|FINITE|MCP_ARG/i
    );
  }
});

test('P1-MCP-02 [MCP Security — Confirmation Tokens, Expiry, Nonce Replay & Cross-User/Tenant Theft]', async () => {
  const secret = 'mcp-confirmation-hmac-secret-minimum-32-bytes!!';
  const nowMs = 1_750_000_000_000;
  const mutatingTool: mod14.McpToolDefinition<{ tenantId: string; invoiceId: string }, { refunded: boolean }> = {
    name: 'refund_invoice',
    requiredPermission: 'billing:refund',
    isMutating: true,
    allowedArgKeys: ['tenantId', 'invoiceId'],
    requiredArgKeys: ['tenantId', 'invoiceId'],
    execute: async () => ({ refunded: true }),
  };

  const sessionA = {
    userId: 'usr-alice',
    tenantId: 'tnt-alpha',
    membershipStatus: 'ACTIVE' as const,
    permissions: ['billing:refund'],
  };

  const usedNonces = new Set<string>();
  const consumeNonce = async (t: string, u: string, n: string) => {
    const key = `${t}:${u}:${n}`;
    if (usedNonces.has(key)) return false;
    usedNonces.add(key);
    return true;
  };

  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: mutatingTool,
        args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
        verifiedSession: sessionA,
        confirmationSecret: secret,
        nowMs,
        consumeConfirmationNonceAtomically: consumeNonce,
      }),
    /CONFIRMATION/i
  );

  const expiredAt = nowMs - 1000;
  const expiredToken = mod14.computeMcpUserConfirmationToken({
    confirmationSecret: secret,
    tenantId: 'tnt-alpha',
    userId: 'usr-alice',
    toolName: 'refund_invoice',
    args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
    confirmationNonce: 'nonce-exp-1',
    confirmationExpiresAtMs: expiredAt,
  });
  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: mutatingTool,
        args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
        verifiedSession: sessionA,
        confirmationSecret: secret,
        userConfirmationToken: expiredToken,
        confirmationNonce: 'nonce-exp-1',
        confirmationExpiresAtMs: expiredAt,
        nowMs,
        consumeConfirmationNonceAtomically: consumeNonce,
      }),
    /EXPIRED|CONFIRMATION/i
  );

  const validExp = nowMs + 60_000;
  const validToken = mod14.computeMcpUserConfirmationToken({
    confirmationSecret: secret,
    tenantId: 'tnt-alpha',
    userId: 'usr-alice',
    toolName: 'refund_invoice',
    args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
    confirmationNonce: 'nonce-ok-1',
    confirmationExpiresAtMs: validExp,
  });

  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: mutatingTool,
        args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
        verifiedSession: { ...sessionA, userId: 'usr-mallory' },
        confirmationSecret: secret,
        userConfirmationToken: validToken,
        confirmationNonce: 'nonce-ok-1',
        confirmationExpiresAtMs: validExp,
        nowMs,
        consumeConfirmationNonceAtomically: consumeNonce,
      }),
    /CONFIRMATION|INVALID/i
  );

  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: mutatingTool,
        args: { tenantId: 'tnt-beta', invoiceId: 'inv-1' },
        verifiedSession: { ...sessionA, tenantId: 'tnt-beta' },
        confirmationSecret: secret,
        userConfirmationToken: validToken,
        confirmationNonce: 'nonce-ok-1',
        confirmationExpiresAtMs: validExp,
        nowMs,
        consumeConfirmationNonceAtomically: consumeNonce,
      }),
    /CONFIRMATION|INVALID/i
  );

  const okRes = await mod14.executeMcpToolWithRuntimeAuthz({
    tool: mutatingTool,
    args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
    verifiedSession: sessionA,
    confirmationSecret: secret,
    userConfirmationToken: validToken,
    confirmationNonce: 'nonce-ok-1',
    confirmationExpiresAtMs: validExp,
    nowMs,
    consumeConfirmationNonceAtomically: consumeNonce,
  });
  assert.deepEqual(okRes, { refunded: true });

  await assert.rejects(
    () =>
      mod14.executeMcpToolWithRuntimeAuthz({
        tool: mutatingTool,
        args: { tenantId: 'tnt-alpha', invoiceId: 'inv-1' },
        verifiedSession: sessionA,
        confirmationSecret: secret,
        userConfirmationToken: validToken,
        confirmationNonce: 'nonce-ok-1',
        confirmationExpiresAtMs: validExp,
        nowMs,
        consumeConfirmationNonceAtomically: consumeNonce,
      }),
    /REPLAY|NONCE/i
  );
});
