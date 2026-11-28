/**
 * Authoritative TypeScript implementation for 03-databases-polyglot-storage-transactions.md.
 * Single source of truth imported statically by verification suites and services.
 */

import crypto from 'node:crypto';

export interface OutboxRecord {
  event_id: string;
  tenant_id: string;
  aggregate_type: string;
  aggregate_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  traceparent: string | null;
  event_hmac: string; // Mandatory HMAC-SHA256 authenticity tag
  fencing_token?: string | number;
}

export interface TransactionalDbClient {
  query<T = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ): Promise<{ rows: T[]; rowCount: number }>;
  release: () => void;
}

export interface TransactionalDbPool {
  connect(): Promise<TransactionalDbClient>;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function canonicalizeOutboxPayload(val: unknown): string {
  if (val === null || val === undefined) return 'null';
  if (typeof val === 'bigint') return JSON.stringify(val.toString());
  if (typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map((v) => canonicalizeOutboxPayload(v)).join(',')}]`;
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => k !== '__proto__' && k !== 'constructor' && k !== 'prototype')
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeOutboxPayload(obj[k])}`).join(',')}}`;
}

export function computeOutboxEventHmac(
  event: Pick<OutboxRecord, 'event_id' | 'tenant_id' | 'aggregate_type' | 'aggregate_id' | 'event_type' | 'payload'>,
  outboxHmacSecret: string
): string {
  if (!outboxHmacSecret || outboxHmacSecret.length < 32) {
    throw new Error('OUTBOX_CONFIG_ERROR: outboxHmacSecret must be at least 32 characters');
  }
  const canonical = `${event.event_id}|${event.tenant_id}|${event.aggregate_type}|${event.aggregate_id}|${event.event_type}|${canonicalizeOutboxPayload(event.payload)}`;
  return crypto.createHmac('sha256', outboxHmacSecret).update(canonical, 'utf8').digest('hex');
}

export async function runCommittedOutboxRelayBatch(
  dbClient: { query: (sql: string, params?: unknown[]) => Promise<{ rows: OutboxRecord[]; rowCount: number }> },
  brokerPublish: (record: OutboxRecord) => Promise<void>,
  batchSize = 100,
  maxRelayAttempts = 10,
  workerId = `relay-${crypto.randomUUID()}`
): Promise<{ publishedCount: number; quarantinedCount: number }> {
  // Phase 0: Quarantine poison-pill rows that have exhausted maxRelayAttempts
  const quarantineRes = await dbClient.query(
    `UPDATE outbox_events
     SET dead_lettered_at = clock_timestamp(),
         leased_until = NULL,
         lock_owner = NULL
     WHERE processed_at IS NULL
       AND dead_lettered_at IS NULL
       AND relay_attempts >= $1`,
    [maxRelayAttempts]
  );

  // Phase 1: Claim committed rows atomically with a short 30s lease, lock_owner, and monotonic fencing_token
  const { rows } = await dbClient.query(
    `UPDATE outbox_events
     SET leased_until = clock_timestamp() + interval '30 seconds',
         lock_owner = $3,
         fencing_token = fencing_token + 1,
         relay_attempts = relay_attempts + 1
     WHERE event_id IN (
       SELECT event_id
       FROM outbox_events
       WHERE processed_at IS NULL
         AND dead_lettered_at IS NULL
         AND relay_attempts < $2
         AND (leased_until IS NULL OR leased_until < clock_timestamp())
       ORDER BY created_at ASC
       LIMIT $1
       FOR UPDATE SKIP LOCKED
     )
     RETURNING event_id, tenant_id, aggregate_type, aggregate_id, event_type, payload, event_hmac, traceparent, fencing_token`,
    [batchSize, maxRelayAttempts, workerId]
  );

  if (rows.length === 0) {
    return { publishedCount: 0, quarantinedCount: quarantineRes.rowCount };
  }

  // Phase 2: Publish outside the DB transaction so network latency never holds DB locks
  const publishedEntries: Array<{ eventId: string; fencingToken: string | number | null }> = [];
  for (const record of rows) {
    try {
      await brokerPublish(record);
      publishedEntries.push({
        eventId: record.event_id,
        fencingToken: record.fencing_token ?? null,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message.slice(0, 500) : 'BROKER_PUBLISH_ERROR';
      await dbClient
        .query(
          `UPDATE outbox_events
           SET last_error = $2
           WHERE event_id = $1 AND lock_owner = $3 AND ($4::bigint IS NULL OR fencing_token = $4::bigint)`,
          [record.event_id, errMsg, workerId, record.fencing_token ?? null]
        )
        .catch(() => undefined);
    }
  }

  // Phase 3: Mark only rows still owned by this worker + fencing_token as processed (prevents stale relay overwrite!)
  let confirmedPublishedCount = 0;
  for (const entry of publishedEntries) {
    const res = await dbClient.query(
      `UPDATE outbox_events
       SET processed_at = clock_timestamp(),
           leased_until = NULL,
           lock_owner = NULL
       WHERE event_id = $1
         AND lock_owner = $2
         AND ($3::bigint IS NULL OR fencing_token = $3::bigint)
         AND processed_at IS NULL`,
      [entry.eventId, workerId, entry.fencingToken]
    );
    if (res.rowCount > 0) {
      confirmedPublishedCount += 1;
    }
  }

  return { publishedCount: confirmedPublishedCount, quarantinedCount: quarantineRes.rowCount };
}

/**
 * Consumer Inbox Pattern with Strict Single-Connection Transaction Consistency,
 * Mandatory Broker Event HMAC Verification, and Mandatory Transaction-Bound Tenant GUC MAC (DEVIL-01 & DEVIL-12).
 */
export async function consumeEventIdempotently(params: {
  pool: TransactionalDbPool;
  consumerGroup: string;
  event: OutboxRecord;
  outboxHmacSecret: string; // Mandatory (>= 32 chars)
  gucHmacSecret: string;    // Mandatory (>= 32 chars) for DB-verified app.current_tenant_mac
  applySideEffectInTx: (txClient: TransactionalDbClient) => Promise<void>;
}): Promise<'PROCESSED' | 'DUPLICATE_SKIPPED'> {
  if (!params.outboxHmacSecret || params.outboxHmacSecret.length < 32) {
    throw new Error('INBOX_CONFIG_ERROR: outboxHmacSecret (>= 32 chars) is mandatory');
  }
  if (!params.gucHmacSecret || params.gucHmacSecret.length < 32) {
    throw new Error('INBOX_CONFIG_ERROR: gucHmacSecret (>= 32 chars) is mandatory');
  }
  if (!UUID_REGEX.test(params.event.tenant_id) || !UUID_REGEX.test(params.event.event_id)) {
    throw new Error('INBOX_EVENT_REJECTED: Invalid tenant_id or event_id UUID format');
  }
  if (!params.event.event_hmac || !/^[0-9a-fA-F]{64}$/.test(params.event.event_hmac)) {
    throw new Error('INBOX_EVENT_REJECTED: Missing or malformed event_hmac signature');
  }

  const expectedHmac = Buffer.from(
    computeOutboxEventHmac(params.event, params.outboxHmacSecret),
    'hex'
  );
  const actualHmac = Buffer.from(params.event.event_hmac, 'hex');
  if (
    expectedHmac.length !== actualHmac.length ||
    !crypto.timingSafeEqual(expectedHmac, actualHmac)
  ) {
    throw new Error('INBOX_EVENT_REJECTED: Broker event HMAC signature mismatch (tenant spoofing blocked)');
  }

  const payloadSha256 = crypto
    .createHash('sha256')
    .update(canonicalizeOutboxPayload(params.event.payload), 'utf8')
    .digest('hex');

  const txClient = await params.pool.connect();
  try {
    await txClient.query('BEGIN ISOLATION LEVEL READ COMMITTED');

    // Bind tenant + user context and transaction-local HMACs BEFORE any RLS-protected table queries!
    // Fail closed if txid_current() is unavailable (never fall back to '0'!).
    const SYSTEM_INBOX_USER_UUID = '00000000-0000-7000-8000-000000000000';
    const txidRes = await txClient.query<{ txid: string }>(`SELECT txid_current()::text AS txid`);
    const txid = txidRes.rows[0]?.txid;
    if (!txid || !/^\d+$/.test(txid)) {
      throw new Error('INBOX_TXID_UNAVAILABLE: PostgreSQL txid_current() returned no valid transaction ID');
    }
    const userMac = crypto
      .createHmac('sha256', params.gucHmacSecret)
      .update(`user:${SYSTEM_INBOX_USER_UUID}:${txid}`, 'utf8')
      .digest('hex');
    const tenantMac = crypto
      .createHmac('sha256', params.gucHmacSecret)
      .update(`${params.event.tenant_id}:${txid}`, 'utf8')
      .digest('hex');

    await txClient.query(`SELECT set_config('app.current_user_id', $1, true)`, [
      SYSTEM_INBOX_USER_UUID,
    ]);
    await txClient.query(`SELECT set_config('app.current_user_mac', $1, true)`, [userMac]);
    await txClient.query(`SELECT set_config('app.current_tenant_id', $1, true)`, [
      params.event.tenant_id,
    ]);
    await txClient.query(`SELECT set_config('app.current_tenant_mac', $1, true)`, [tenantMac]);

    const insertInbox = await txClient.query<{ payload_sha256: string }>(
      `INSERT INTO inbox_processed_events (consumer_group, event_id, tenant_id, payload_sha256)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (consumer_group, event_id) DO NOTHING
       RETURNING payload_sha256`,
      [params.consumerGroup, params.event.event_id, params.event.tenant_id, payloadSha256]
    );

    if (insertInbox.rowCount === 0) {
      const existingRes = await txClient.query<{ tenant_id: string; payload_sha256: string }>(
        `SELECT tenant_id, payload_sha256 FROM inbox_processed_events WHERE consumer_group = $1 AND event_id = $2`,
        [params.consumerGroup, params.event.event_id]
      );
      const existingRow = existingRes.rows[0];
      if (!existingRow) {
        throw new Error('INBOX_EVENT_CROSS_TENANT_COLLISION: Duplicate event_id belongs to another tenant');
      }
      if (existingRow.tenant_id !== params.event.tenant_id) {
        throw new Error('INBOX_EVENT_CROSS_TENANT_COLLISION: Duplicate event_id tenant_id mismatch');
      }
      if (existingRow.payload_sha256 !== payloadSha256) {
        throw new Error('INBOX_EVENT_TAMPERED: Duplicate event_id received with different payload hash');
      }
      await txClient.query('COMMIT');
      return 'DUPLICATE_SKIPPED';
    }

    // Execute business side effects on the EXACT SAME txClient connection!
    await params.applySideEffectInTx(txClient);
    await txClient.query('COMMIT');
    return 'PROCESSED';
  } catch (err) {
    await txClient.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    txClient.release();
  }
}

const inFlightLocalPromises = new Map<string, Promise<string | null>>();
const MAX_INFLIGHT_LOCAL_KEYS = 4096;

export function serializeCacheValueBigIntSafe(value: unknown): string {
  return JSON.stringify(value, (_key, val) =>
    typeof val === 'bigint' ? { __bigint_val__: val.toString() } : val
  );
}

export function deserializeCacheValueBigIntSafe<T>(raw: string): T {
  return JSON.parse(raw, (_key, val) => {
    if (
      val !== null &&
      typeof val === 'object' &&
      !Array.isArray(val) &&
      Object.prototype.hasOwnProperty.call(val, '__bigint_val__')
    ) {
      const keys = Object.keys(val);
      // Only revive exact single-key BigInt wrapper envelopes; leave multi-key user objects intact
      if (keys.length === 1) {
        const rawBigInt = (val as { __bigint_val__: unknown }).__bigint_val__;
        if (typeof rawBigInt !== 'string' || !/^-?\d{1,40}$/.test(rawBigInt)) {
          throw new Error('CACHE_DESERIALIZE_INVALID_BIGINT: Corrupt __bigint_val__ envelope in cache payload');
        }
        return BigInt(rawBigInt);
      }
    }
    return val;
  }) as T;
}

export async function getOrComputeAuthorizedCachedSingleFlight<T>(
  redis: {
    get: (k: string) => Promise<string | null>;
    set: (k: string, v: string, mode: 'EX', ttlSec: number) => Promise<unknown>;
    del?: (k: string) => Promise<unknown>;
  },
  params: {
    tenantId: string;
    actorUserId: string;
    visibilityScope: 'TENANT_SHARED' | 'USER_PRIVATE';
    resourceKey: string;
    ttlSeconds: number;
    maxInFlightKeys?: number;
    authorizeBeforeFetch?: (ctx: {
      tenantId: string;
      actorUserId: string;
      resourceKey: string;
    }) => Promise<boolean>;
  },
  fetcher: () => Promise<T | null>,
  authorizeResource: (resource: T, ctx: { tenantId: string; actorUserId: string }) => Promise<boolean>
): Promise<T | null> {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(params.tenantId)) {
    throw new Error('CACHE_REJECTED: Invalid tenantId format');
  }
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(params.actorUserId)) {
    throw new Error('CACHE_REJECTED: Invalid actorUserId format');
  }
  if (!/^[a-zA-Z0-9_.:-]{1,128}$/.test(params.resourceKey)) {
    throw new Error('CACHE_REJECTED: Invalid resourceKey format');
  }
  if (!Number.isFinite(params.ttlSeconds) || params.ttlSeconds < 1 || params.ttlSeconds > 86_400) {
    throw new Error('CACHE_REJECTED: ttlSeconds must be a finite number between 1 and 86400');
  }

  if (params.authorizeBeforeFetch) {
    const preAllowed = await params.authorizeBeforeFetch({
      tenantId: params.tenantId,
      actorUserId: params.actorUserId,
      resourceKey: params.resourceKey,
    });
    if (!preAllowed) {
      throw new Error('CACHE_AUTHZ_DENIED: Caller is not authorized to fetch or read resource');
    }
  }

  const scopedCacheKey =
    params.visibilityScope === 'USER_PRIVATE'
      ? `tenant:${params.tenantId}:user:${params.actorUserId}:${params.resourceKey}`
      : `tenant:${params.tenantId}:shared:${params.resourceKey}`;

  const cached = await redis.get(scopedCacheKey);
  if (cached !== null) {
    if (cached === '__NULL__') return null;
    const parsed = deserializeCacheValueBigIntSafe<T>(cached);
    // CRITICAL: Verify per-user authorization even on a cache hit!
    const allowed = await authorizeResource(parsed, {
      tenantId: params.tenantId,
      actorUserId: params.actorUserId,
    });
    if (!allowed) {
      throw new Error('CACHE_AUTHZ_DENIED: Caller is not authorized to read cached resource');
    }
    return parsed;
  }

  let computePromise = inFlightLocalPromises.get(scopedCacheKey);
  if (!computePromise) {
    const capacityLimit = params.maxInFlightKeys ?? MAX_INFLIGHT_LOCAL_KEYS;
    if (inFlightLocalPromises.size >= capacityLimit) {
      throw new Error('CACHE_INFLIGHT_CAPACITY_EXCEEDED: Single-flight coalescing map reached safety limit');
    }
    computePromise = (async (): Promise<string | null> => {
      try {
        const fresh = await fetcher();
        if (fresh === null) {
          return null;
        }
        // DEVIL-53 Fix: Verify caller authorization BEFORE writing to Redis so an unauthorized
        // caller can never populate or warm restricted cache keys!
        const callerAllowed = await authorizeResource(fresh, {
          tenantId: params.tenantId,
          actorUserId: params.actorUserId,
        });
        const serialized = serializeCacheValueBigIntSafe(fresh);
        if (callerAllowed) {
          const jitteredTtl = Math.max(1, Math.floor(params.ttlSeconds * (0.9 + Math.random() * 0.2)));
          await redis.set(scopedCacheKey, serialized, 'EX', jitteredTtl);
        }
        return serialized;
      } finally {
        inFlightLocalPromises.delete(scopedCacheKey);
      }
    })();
    inFlightLocalPromises.set(scopedCacheKey, computePromise);
  }

  const serializedValue = await computePromise;
  if (serializedValue === null) {
    // Prevent existence oracle when authorizeBeforeFetch was omitted by returning uniform denial/null
    return null;
  }

  // Deserialize a fresh copy per caller so concurrent single-flight callers never share mutable references
  const value = deserializeCacheValueBigIntSafe<T>(serializedValue);
  const allowed = await authorizeResource(value, {
    tenantId: params.tenantId,
    actorUserId: params.actorUserId,
  });
  if (!allowed) {
    throw new Error('CACHE_AUTHZ_DENIED: Caller is not authorized to read resource');
  }
  return value;
}
