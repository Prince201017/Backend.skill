/**
 * Authoritative TypeScript implementation for 06-async-queues-observability-testing-devops.md.
 * Single source of truth imported statically by verification suites and services.
 */

export interface AsyncJobEnvelope<TPayload> {
  jobId: string;
  jobType: string;
  tenantId: string;
  actorUserId: string;
  traceparent: string;
  attempt: number;
  maxAttempts: number;
  createdAtUtc: string;
  payload: TPayload;
}

export type JobAcquisitionResult =
  | { status: 'ALREADY_COMPLETED' }
  | { status: 'NOT_YET_DUE'; nextRunAtMs: number }
  | { status: 'EXHAUSTED_MAX_ATTEMPTS' }
  | { status: 'IN_PROGRESS'; currentLeaseOwner: string; leaseExpiresAt: string }
  | {
      status: 'ACQUIRED';
      fencingToken: bigint;
      attempt: number;
      maxAttempts: number;
      leaseDeadlineMs: number;
    };

export interface JobLeaseManager {
  acquireJobLease(
    jobId: string,
    workerInstanceId: string,
    leaseDurationMs: number,
    nowMs?: number,
    tenantId?: string
  ): Promise<JobAcquisitionResult>;

  renewJobLease(
    jobId: string,
    workerInstanceId: string,
    fencingToken: bigint,
    leaseDurationMs: number,
    nowMs?: number,
    tenantId?: string
  ): Promise<{ renewed: boolean; newLeaseDeadlineMs?: number }>;

  markJobCompleted(params: {
    jobId: string;
    tenantId?: string;
    workerInstanceId: string;
    fencingToken: bigint;
    durationMs: number;
  }): Promise<boolean>;

  markJobFailedOrDeadLetter(params: {
    jobId: string;
    tenantId?: string;
    workerInstanceId: string;
    fencingToken: bigint;
    attempt: number;
    maxAttempts: number;
    errorReason: string;
    nextRunDelayMs: number;
  }): Promise<'SCHEDULED_RETRY' | 'MOVED_TO_DLQ' | 'STALE_WORKER_IGNORED'>;

  replayDeadLetterJob(jobId: string, operatorUserId: string, tenantId?: string): Promise<void>;
}

export async function executeQueueWorkerJob<TPayload>(
  envelope: AsyncJobEnvelope<TPayload>,
  workerInstanceId: string,
  leaseDurationMs: number,
  deps: {
    leaseManager: JobLeaseManager;
    logger: StructuredLogger;
  },
  handler: (
    payload: TPayload,
    ctx: { signal: AbortSignal; fencingToken: bigint; assertLeaseValid: () => void }
  ) => Promise<void>
): Promise<
  | 'COMPLETED'
  | 'SKIPPED_COMPLETED'
  | 'SKIPPED_IN_PROGRESS'
  | 'SKIPPED_NOT_YET_DUE'
  | 'SKIPPED_EXHAUSTED'
> {
  const startNs = process.hrtime.bigint();
  const acquisition = await deps.leaseManager.acquireJobLease(
    envelope.jobId,
    workerInstanceId,
    leaseDurationMs,
    undefined,
    envelope.tenantId
  );

  if (acquisition.status === 'ALREADY_COMPLETED') {
    return 'SKIPPED_COMPLETED';
  }
  if (acquisition.status === 'IN_PROGRESS') {
    return 'SKIPPED_IN_PROGRESS';
  }
  if (acquisition.status === 'NOT_YET_DUE') {
    return 'SKIPPED_NOT_YET_DUE';
  }
  if (acquisition.status === 'EXHAUSTED_MAX_ATTEMPTS') {
    return 'SKIPPED_EXHAUSTED';
  }

  const { fencingToken, attempt, maxAttempts } = acquisition;
  let currentLeaseDeadlineMs = acquisition.leaseDeadlineMs;
  let consecutiveHeartbeatFailures = 0;
  let heartbeatInFlight = false;

  const abortController = new AbortController();
  const heartbeatIntervalMs = Math.max(100, Math.floor(leaseDurationMs / 3));

  const assertLeaseValid = () => {
    if (abortController.signal.aborted) {
      throw abortController.signal.reason instanceof Error
        ? abortController.signal.reason
        : new Error('JOB_LEASE_ABORTED');
    }
    if (Date.now() >= currentLeaseDeadlineMs) {
      const err = new Error('JOB_LEASE_DEADLINE_EXPIRED');
      abortController.abort(err);
      throw err;
    }
  };

  const heartbeatTimer = setInterval(async () => {
    if (heartbeatInFlight || abortController.signal.aborted) return;
    heartbeatInFlight = true;
    try {
      const res = await deps.leaseManager.renewJobLease(
        envelope.jobId,
        workerInstanceId,
        fencingToken,
        leaseDurationMs,
        undefined,
        envelope.tenantId
      );
      if (!res.renewed) {
        const lostErr = new Error('JOB_LEASE_LOST_FENCING_REJECTED');
        deps.logger.error('Worker lost job lease ownership; aborting handler', {
          jobId: envelope.jobId,
          tenantId: envelope.tenantId,
          workerInstanceId,
          fencingToken: fencingToken.toString(),
        });
        abortController.abort(lostErr);
        return;
      }
      consecutiveHeartbeatFailures = 0;
      if (res.newLeaseDeadlineMs !== undefined) {
        currentLeaseDeadlineMs = res.newLeaseDeadlineMs;
      } else {
        currentLeaseDeadlineMs = Date.now() + leaseDurationMs;
      }
    } catch (hbErr) {
      consecutiveHeartbeatFailures += 1;
      const safetyCutoffMs = currentLeaseDeadlineMs - Math.floor(heartbeatIntervalMs / 2);
      // CRITICAL: Never ignore persistent heartbeat failures! Abort before the lease expires so a stale worker stops.
      if (consecutiveHeartbeatFailures >= 2 || Date.now() >= safetyCutoffMs) {
        const failErr = new Error(
          `JOB_LEASE_HEARTBEAT_FAILED: ${hbErr instanceof Error ? hbErr.message : String(hbErr)}`
        );
        deps.logger.error('Worker heartbeat renewal failed past safety threshold; aborting handler', {
          jobId: envelope.jobId,
          tenantId: envelope.tenantId,
          workerInstanceId,
          fencingToken: fencingToken.toString(),
          consecutiveHeartbeatFailures,
        });
        abortController.abort(failErr);
      }
    } finally {
      heartbeatInFlight = false;
    }
  }, heartbeatIntervalMs);

  try {
    await handler(envelope.payload, {
      signal: abortController.signal,
      fencingToken,
      assertLeaseValid,
    });

    // Verify lease is still valid and unaborted BEFORE attempting to commit completion!
    assertLeaseValid();

    const durationMs = Number((process.hrtime.bigint() - startNs) / BigInt(1000000));
    const committed = await deps.leaseManager.markJobCompleted({
      jobId: envelope.jobId,
      tenantId: envelope.tenantId,
      workerInstanceId,
      fencingToken,
      durationMs,
    });

    if (!committed) {
      throw new Error('FENCING_TOKEN_REJECTED_ON_COMPLETE');
    }

    return 'COMPLETED';
  } catch (err) {
    const errorReason = err instanceof Error ? err.message : String(err);

    // If the worker lost its lease or fencing token, do NOT overwrite the new lease owner's state!
    if (
      errorReason === 'FENCING_TOKEN_REJECTED_ON_COMPLETE' ||
      errorReason === 'JOB_LEASE_LOST_FENCING_REJECTED' ||
      errorReason === 'JOB_LEASE_DEADLINE_EXPIRED'
    ) {
      throw err;
    }
    if (abortController.signal.aborted) {
      throw new Error(`JOB_LEASE_HEARTBEAT_FAILED: Worker ${workerInstanceId} aborted before status transition (${errorReason})`);
    }

    const capMs = 300_000;
    const baseDelayMs = Math.min(capMs, 1000 * 2 ** attempt);
    const jitteredDelayMs = Math.floor(Math.random() * baseDelayMs);

    await deps.leaseManager.markJobFailedOrDeadLetter({
      jobId: envelope.jobId,
      tenantId: envelope.tenantId,
      workerInstanceId,
      fencingToken,
      attempt,
      maxAttempts,
      errorReason,
      nextRunDelayMs: jitteredDelayMs,
    });

    throw err;
  } finally {
    clearInterval(heartbeatTimer);
  }
}

/**
 * Matches sensitive field names across camelCase, snake_case, kebab-case, and HTTP headers
 * (e.g., passwordHash, x-api-key, clientSecret, refreshToken, authorization, cvvCode, otpCode).
 */
export function isSensitiveFieldName(rawKey: string): boolean {
  const normalized = rawKey.toLowerCase().replace(/[^a-z0-9]/g, '');
  const sensitiveSubstrings = [
    'password',
    'passcode',
    'passwd',
    'secret',
    'token',
    'apikey',
    'authorization',
    'cookie',
    'sessionid',
    'privatekey',
    'cvv',
    'cvc',
    'cardnumber',
    'pan',
    'ssn',
    'taxid',
    'otp',
    'pin',
    'pepper',
    'signature',
  ];
  return sensitiveSubstrings.some((sub) => normalized.includes(sub));
}

export function passesLuhnCheck(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let digit = digitsOnly.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function redactSensitiveFields(
  obj: unknown,
  depth = 0,
  seen: WeakSet<object> = new WeakSet()
): unknown {
  // Fail-closed depth ceiling: NEVER return unredacted deep objects past max depth!
  if (depth > 8) return '[MAX_DEPTH_TRUNCATED]';
  if (obj === null || obj === undefined) return obj;
  if (typeof obj === 'bigint') return obj.toString();
  if (typeof obj === 'string') {
    return obj
      // Strip ANSI CSI & OSC terminal escape sequences and control chars to block log/terminal injection
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
      .replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '')
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
      .replace(
        /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/)[^/\s:@]+:[^/\s@]+@/gi,
        '$1[REDACTED_URI_CREDENTIALS]@'
      )
      .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED_JWT]')
      .replace(/Basic\s+[A-Za-z0-9+/=]{8,}/gi, 'Basic [REDACTED_BASIC_AUTH]')
      .replace(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[REDACTED_JWT]')
      .replace(
        /\b(?:sk_live_|sk_test_|rk_live_|whsec_|sk-proj-|sk-ant-|ghp_|xoxb-|xoxp-)[A-Za-z0-9_\-]+\b/g,
        '[REDACTED_KEY]'
      )
      .replace(/\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})\b/g, '[REDACTED_KEY]')
      .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_PEM_KEY]')
      .replace(/\b(?:\d[ -]?){13,19}\b/g, (candidate) => {
        const digitsOnly = candidate.replace(/\D/g, '');
        return passesLuhnCheck(digitsOnly) ? '[REDACTED_PAN]' : candidate;
      });
  }
  if (typeof obj !== 'object') return obj;
  if (seen.has(obj)) return '[CIRCULAR_REF]';
  seen.add(obj);

  if (obj instanceof Error) {
    return {
      name: redactSensitiveFields(obj.name, depth + 1, seen),
      message: redactSensitiveFields(obj.message, depth + 1, seen),
      ...(obj.stack ? { stack: redactSensitiveFields(obj.stack, depth + 1, seen) } : {}),
    };
  }

  if (Array.isArray(obj)) {
    return obj.slice(0, 100).map((item) => redactSensitiveFields(item, depth + 1, seen));
  }

  const sanitized: Record<string, unknown> = Object.create(null);
  for (const [key, value] of Object.entries(obj as Record<string, unknown>)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    sanitized[key] = isSensitiveFieldName(key)
      ? '[REDACTED_SECRET]'
      : redactSensitiveFields(value, depth + 1, seen);
  }
  return { ...sanitized };
}

export class StructuredLogger {
  private readonly serviceName: string;
  private readonly environment: string;
  private readonly version: string;

  constructor(serviceName: string, environment: string, version: string) {
    this.serviceName = serviceName;
    this.environment = environment;
    this.version = version;
  }

  private write(level: 'INFO' | 'WARN' | 'ERROR', message: string, context: Record<string, unknown>) {
    const cleanMessage = String(redactSensitiveFields(message));
    const entry = {
      timestamp: new Date().toISOString(),
      level,
      service: this.serviceName,
      env: this.environment,
      version: this.version,
      message: cleanMessage,
      ...(redactSensitiveFields(context) as Record<string, unknown>),
    };
    const serialized = JSON.stringify(entry, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
    process.stdout.write(serialized + '\n');
  }

  public info(message: string, context: Record<string, unknown> = {}) {
    this.write('INFO', message, context);
  }
  public warn(message: string, context: Record<string, unknown> = {}) {
    this.write('WARN', message, context);
  }
  public error(message: string, context: Record<string, unknown> = {}) {
    this.write('ERROR', message, context);
  }
}
