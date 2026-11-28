/**
 * Authoritative TypeScript implementation for 07-events-realtime-sagas-migrations-sql-multitenancy-search.md.
 * Single source of truth imported statically by verification suites and services.
 */

export const SSE_RESPONSE_HEADERS: Record<string, string> = {
  'Content-Type': 'text/event-stream; charset=utf-8',
  'Cache-Control': 'no-cache, no-transform',
  Connection: 'keep-alive',
  'X-Accel-Buffering': 'no',
};

export function formatSseFrame(params: {
  id: string;
  event: string;
  data: unknown;
  retryMs?: number;
}): string {
  if (/[\r\n\0]/.test(params.id) || /[\r\n\0]/.test(params.event)) {
    throw new Error('SSE_FRAME_INJECTION_BLOCKED: CR, LF, and Null characters are forbidden in id/event');
  }
  const lines: string[] = [];
  lines.push(`id: ${params.id}`);
  lines.push(`event: ${params.event}`);
  if (params.retryMs !== undefined) {
    if (!Number.isInteger(params.retryMs) || params.retryMs < 0) {
      throw new Error('SSE_INVALID_RETRY_MS');
    }
    lines.push(`retry: ${params.retryMs}`);
  }
  const serialized = JSON.stringify(params.data) ?? 'null';
  for (const line of serialized.split(/\r\n|\r|\n/)) {
    lines.push(`data: ${line}`);
  }
  return lines.join('\n') + '\n\n';
}

export type DurableSagaStatus =
  | 'RUNNING_FORWARD'
  | 'COMPENSATING_BACKWARD'
  | 'COMPLETED'
  | 'COMPENSATED_ROLLED_BACK'
  | 'RECONCILIATION_REQUIRED';

export type DurableStepStatus =
  | 'FORWARD_STARTED'
  | 'FORWARD_COMPLETED'
  | 'FORWARD_FAILED'
  | 'FORWARD_AMBIGUOUS_TIMEOUT'
  | 'COMPENSATING'
  | 'COMPENSATED'
  | 'COMPENSATION_FAILED_INTERVENTION_REQUIRED';

export type PriorStepExecutionStatus =
  | 'CONFIRMED_COMPLETED_DOWNSTREAM'
  | 'CONFIRMED_NEVER_EXECUTED_DOWNSTREAM'
  | 'INDETERMINATE_REQUIRES_RECONCILIATION';

export interface SagaStepDefinition<TContext> {
  stepName: string;
  stepTimeoutMs?: number;
  executeForward: (ctx: TContext, idempotencyKey: string, signal: AbortSignal) => Promise<void>;
  compensateBackward?: (ctx: TContext, idempotencyKey: string, signal: AbortSignal) => Promise<void>;
  /**
   * DEVIL-13 Remediation: When a recovery worker finds a step in 'FORWARD_STARTED' or
   * 'FORWARD_AMBIGUOUS_TIMEOUT', it MUST reconcile downstream side-effect status before
   * deciding whether to mark completed, re-run forward, or halt for reconciliation.
   */
  reconcilePriorExecution?: (
    ctx: TContext,
    idempotencyKey: string,
    signal: AbortSignal
  ) => Promise<PriorStepExecutionStatus>;
}

export interface PersistedSagaStepRecord {
  stepIndex: number;
  stepName: string;
  status: DurableStepStatus;
}

export interface DurableSagaStateStore<TContext> {
  acquireSagaLease(params: {
    sagaId: string;
    tenantId: string;
    sagaType: string;
    workerId: string;
    leaseDurationMs: number;
    initialContext: TContext;
  }): Promise<
    | {
        acquired: true;
        fencingToken: bigint;
        sagaStatus: DurableSagaStatus;
        context: TContext;
        steps: ReadonlyArray<PersistedSagaStepRecord>;
      }
    | {
        acquired: false;
        reason: 'ACTIVE_LEASE_HELD_BY_ANOTHER_WORKER';
      }
  >;

  renewSagaLease?(params: {
    sagaId: string;
    workerId: string;
    fencingToken: bigint;
    leaseDurationMs: number;
  }): Promise<boolean>;

  recordStepStatus(
    sagaId: string,
    stepIndex: number,
    stepName: string,
    status: DurableStepStatus,
    fencingToken: bigint
  ): Promise<void>;

  updateSagaStatus(sagaId: string, status: DurableSagaStatus, fencingToken: bigint): Promise<void>;
}

export class SagaAmbiguousStepTimeoutError extends Error {
  public readonly isAmbiguousTimeout = true;
  constructor(message: string) {
    super(message);
  }
}

/**
 * Durable, Crash-Recoverable Saga Orchestrator (`DEVIL-13` Hardened):
 * - Acquires an exclusive worker lease with a monotonic `fencingToken: bigint` to prevent concurrent recovery split-brain.
 * - Persists every step state transition fenced by `fencingToken`.
 * - If a step is found in `'FORWARD_STARTED'` or `'FORWARD_AMBIGUOUS_TIMEOUT'` during recovery, calls
 *   `step.reconcilePriorExecution()` (if provided) before re-executing; if no reconciler exists or the state
 *   is indeterminate, halts in `'RECONCILIATION_REQUIRED'` instead of blindly re-running or compensating.
 */
export async function runOrResumeDurableSaga<TContext>(params: {
  sagaId: string;
  tenantId: string;
  sagaType: string;
  workerId?: string;
  leaseDurationMs?: number;
  initialContext: TContext;
  steps: readonly SagaStepDefinition<TContext>[];
  store: DurableSagaStateStore<TContext>;
  maxCompensationAttempts?: number;
}): Promise<{ finalStatus: DurableSagaStatus }> {
  const maxCompAttempts = params.maxCompensationAttempts ?? 3;
  const workerId = params.workerId ?? 'default-saga-worker';
  const leaseDurationMs = params.leaseDurationMs ?? 30_000;
  const lease = await params.store.acquireSagaLease({
    sagaId: params.sagaId,
    tenantId: params.tenantId,
    sagaType: params.sagaType,
    workerId,
    leaseDurationMs,
    initialContext: params.initialContext,
  });

  if (!lease.acquired) {
    throw new Error(`SAGA_LEASE_CONFLICT: ${lease.reason}`);
  }

  const { fencingToken } = lease;

  if (lease.sagaStatus === 'COMPLETED' || lease.sagaStatus === 'COMPENSATED_ROLLED_BACK') {
    return { finalStatus: lease.sagaStatus };
  }
  if (lease.sagaStatus === 'RECONCILIATION_REQUIRED') {
    return { finalStatus: 'RECONCILIATION_REQUIRED' };
  }

  const leaseAbortController = new AbortController();
  let leaseHeartbeatInFlight = false;
  const leaseHeartbeatTimer =
    typeof params.store.renewSagaLease === 'function'
      ? setInterval(async () => {
          if (leaseHeartbeatInFlight || leaseAbortController.signal.aborted) return;
          leaseHeartbeatInFlight = true;
          try {
            const renewed = await params.store.renewSagaLease!({
              sagaId: params.sagaId,
              workerId,
              fencingToken,
              leaseDurationMs,
            });
            if (!renewed) {
              leaseAbortController.abort(new Error('SAGA_FENCING_LEASE_LOST'));
            }
          } catch {
            leaseAbortController.abort(new Error('SAGA_FENCING_LEASE_LOST'));
          } finally {
            leaseHeartbeatInFlight = false;
          }
        }, Math.max(250, Math.floor(leaseDurationMs / 3)))
      : undefined;

  const assertLeaseActive = (): void => {
    if (leaseAbortController.signal.aborted) {
      throw new Error('SAGA_FENCING_LEASE_LOST');
    }
  };

  try {
  const stepMap = new Map<number, PersistedSagaStepRecord>();
  for (const s of lease.steps) {
    stepMap.set(s.stepIndex, s);
  }

  let shouldCompensate = lease.sagaStatus === 'COMPENSATING_BACKWARD';

  // Phase 1: Forward execution (resumes from the first non-completed step)
  if (!shouldCompensate) {
    for (let i = 0; i < params.steps.length; i++) {
      const step = params.steps[i];
      const existing = stepMap.get(i);
      const forwardIdempotencyKey = `${params.sagaId}:step:${i}:${step.stepName}:forward`;

      if (existing?.status === 'FORWARD_COMPLETED') {
        continue; // Already completed before crash; skip!
      }

      // DEVIL-13 Fix: If a prior run crashed after recording 'FORWARD_STARTED' or 'FORWARD_AMBIGUOUS_TIMEOUT',
      // never blindly re-run or compensate without reconciling downstream execution status first!
      if (existing?.status === 'FORWARD_STARTED' || existing?.status === 'FORWARD_AMBIGUOUS_TIMEOUT') {
        if (!step.reconcilePriorExecution) {
          await params.store.recordStepStatus(
            params.sagaId,
            i,
            step.stepName,
            'FORWARD_AMBIGUOUS_TIMEOUT',
            fencingToken
          );
          await params.store.updateSagaStatus(params.sagaId, 'RECONCILIATION_REQUIRED', fencingToken);
          return { finalStatus: 'RECONCILIATION_REQUIRED' };
        }

        const reconcileController = new AbortController();
        const reconcileTimer = setTimeout(() => reconcileController.abort(), step.stepTimeoutMs ?? 10_000);
        let priorOutcome: PriorStepExecutionStatus;
        try {
          priorOutcome = await step.reconcilePriorExecution(
            lease.context,
            forwardIdempotencyKey,
            reconcileController.signal
          );
          clearTimeout(reconcileTimer);
        } catch {
          clearTimeout(reconcileTimer);
          priorOutcome = 'INDETERMINATE_REQUIRES_RECONCILIATION';
        }

        if (priorOutcome === 'CONFIRMED_COMPLETED_DOWNSTREAM') {
          await params.store.recordStepStatus(
            params.sagaId,
            i,
            step.stepName,
            'FORWARD_COMPLETED',
            fencingToken
          );
          stepMap.set(i, { stepIndex: i, stepName: step.stepName, status: 'FORWARD_COMPLETED' });
          continue;
        }

        if (priorOutcome === 'INDETERMINATE_REQUIRES_RECONCILIATION') {
          await params.store.recordStepStatus(
            params.sagaId,
            i,
            step.stepName,
            'FORWARD_AMBIGUOUS_TIMEOUT',
            fencingToken
          );
          await params.store.updateSagaStatus(params.sagaId, 'RECONCILIATION_REQUIRED', fencingToken);
          return { finalStatus: 'RECONCILIATION_REQUIRED' };
        }
        // priorOutcome === 'CONFIRMED_NEVER_EXECUTED_DOWNSTREAM': safe to proceed with forward execution below
      }

      assertLeaseActive();
      await params.store.recordStepStatus(params.sagaId, i, step.stepName, 'FORWARD_STARTED', fencingToken);
      const timeoutMs = step.stepTimeoutMs ?? 10_000;
      const controller = new AbortController();
      const onLeaseLost = () => controller.abort(new Error('SAGA_FENCING_LEASE_LOST'));
      leaseAbortController.signal.addEventListener('abort', onLeaseLost, { once: true });
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const timeoutErr = new SagaAmbiguousStepTimeoutError(`Step ${step.stepName} timed out`);
          controller.abort(timeoutErr);
          reject(timeoutErr);
        }, timeoutMs);
      });

      try {
        await Promise.race([
          step.executeForward(lease.context, forwardIdempotencyKey, controller.signal),
          timeoutPromise,
        ]);
        if (timer) clearTimeout(timer);
        leaseAbortController.signal.removeEventListener('abort', onLeaseLost);
        assertLeaseActive();
        await params.store.recordStepStatus(params.sagaId, i, step.stepName, 'FORWARD_COMPLETED', fencingToken);
        stepMap.set(i, { stepIndex: i, stepName: step.stepName, status: 'FORWARD_COMPLETED' });
      } catch (err) {
        if (timer) clearTimeout(timer);
        leaseAbortController.signal.removeEventListener('abort', onLeaseLost);
        if (leaseAbortController.signal.aborted || (err instanceof Error && err.message === 'SAGA_FENCING_LEASE_LOST')) {
          throw new Error('SAGA_FENCING_LEASE_LOST');
        }
        const isTimeoutAbort =
          controller.signal.aborted ||
          err instanceof SagaAmbiguousStepTimeoutError ||
          (err instanceof Error && ('isAmbiguousTimeout' in err || err.name === 'AbortError'));
        if (isTimeoutAbort) {
          // Ambiguous pivot timeout: halt and mark for reconciliation rather than blind compensation/retry
          await params.store.recordStepStatus(
            params.sagaId,
            i,
            step.stepName,
            'FORWARD_AMBIGUOUS_TIMEOUT',
            fencingToken
          );
          await params.store.updateSagaStatus(params.sagaId, 'RECONCILIATION_REQUIRED', fencingToken);
          return { finalStatus: 'RECONCILIATION_REQUIRED' };
        }
        await params.store.recordStepStatus(params.sagaId, i, step.stepName, 'FORWARD_FAILED', fencingToken);
        stepMap.set(i, { stepIndex: i, stepName: step.stepName, status: 'FORWARD_FAILED' });
        shouldCompensate = true;
        await params.store.updateSagaStatus(params.sagaId, 'COMPENSATING_BACKWARD', fencingToken);
        break;
      }
    }
  }

  if (!shouldCompensate) {
    await params.store.updateSagaStatus(params.sagaId, 'COMPLETED', fencingToken);
    return { finalStatus: 'COMPLETED' };
  }

  // Phase 2: Backward compensation in reverse order across all durable steps that completed forward
  let anyCompensationFailed = false;
  for (let i = params.steps.length - 1; i >= 0; i--) {
    const step = params.steps[i];
    const recorded = stepMap.get(i);
    if (!recorded) continue;
    if (recorded.status === 'COMPENSATED') continue;
    if (recorded.status === 'FORWARD_STARTED' || recorded.status === 'FORWARD_AMBIGUOUS_TIMEOUT') {
      // Never blindly compensate an unconfirmed step without reconciling first
      anyCompensationFailed = true;
      continue;
    }
    if (recorded.status !== 'FORWARD_COMPLETED' && recorded.status !== 'COMPENSATING') {
      continue;
    }
    if (!step.compensateBackward) {
      await params.store.recordStepStatus(params.sagaId, i, step.stepName, 'COMPENSATED', fencingToken);
      continue;
    }

    assertLeaseActive();
    await params.store.recordStepStatus(params.sagaId, i, step.stepName, 'COMPENSATING', fencingToken);
    let compensated = false;

    for (let attempt = 1; attempt <= maxCompAttempts; attempt++) {
      assertLeaseActive();
      const controller = new AbortController();
      const onLeaseLost = () => controller.abort(new Error('SAGA_FENCING_LEASE_LOST'));
      leaseAbortController.signal.addEventListener('abort', onLeaseLost, { once: true });
      let timer: ReturnType<typeof setTimeout> | undefined;
      const compTimeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const timeoutErr = new Error(`SAGA_COMPENSATION_TIMEOUT:${step.stepName}`);
          controller.abort(timeoutErr);
          reject(timeoutErr);
        }, step.stepTimeoutMs ?? 10_000);
      });
      try {
        await Promise.race([
          step.compensateBackward(
            lease.context,
            `${params.sagaId}:step:${i}:${step.stepName}:compensate`,
            controller.signal
          ),
          compTimeoutPromise,
        ]);
        compensated = true;
        break;
      } catch (compErr) {
        if (
          leaseAbortController.signal.aborted ||
          (compErr instanceof Error && compErr.message === 'SAGA_FENCING_LEASE_LOST')
        ) {
          throw new Error('SAGA_FENCING_LEASE_LOST');
        }
      } finally {
        if (timer) clearTimeout(timer);
        leaseAbortController.signal.removeEventListener('abort', onLeaseLost);
      }
    }

    if (compensated) {
      // Persist COMPENSATED outside the compensation retry loop so a fencing-token rejection
      // NEVER re-runs step.compensateBackward()!
      assertLeaseActive();
      await params.store.recordStepStatus(params.sagaId, i, step.stepName, 'COMPENSATED', fencingToken);
    } else {
      anyCompensationFailed = true;
      assertLeaseActive();
      await params.store.recordStepStatus(
        params.sagaId,
        i,
        step.stepName,
        'COMPENSATION_FAILED_INTERVENTION_REQUIRED',
        fencingToken
      );
    }
  }

  const finalStatus: DurableSagaStatus = anyCompensationFailed
    ? 'RECONCILIATION_REQUIRED'
    : 'COMPENSATED_ROLLED_BACK';
  assertLeaseActive();
  await params.store.updateSagaStatus(params.sagaId, finalStatus, fencingToken);
  return { finalStatus };
  } finally {
    if (leaseHeartbeatTimer) clearInterval(leaseHeartbeatTimer);
  }
}
