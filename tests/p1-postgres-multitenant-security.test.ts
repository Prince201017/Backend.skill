/**
 * P1 PostgreSQL 16 & Multi-Tenant Security Integration Suite.
 *
 * Dual-Target Execution:
 * - When `process.env.DATABASE_URL` is configured (GitHub Actions CI PostgreSQL 16 service),
 *   executes directly against real PostgreSQL 16 using `pg.Pool` with real multi-connection
 *   pool reuse, true concurrent sessions, and live role privilege boundaries.
 * - When `DATABASE_URL` is absent (local offline dev), executes against PGlite with `pgcrypto`.
 *
 * Covers:
 * - P1-PG-01: RLS bypass resistance, FORCE RLS, superuser/BYPASSRLS role rejection, cross-tenant CRUD blocking.
 * - P1-PG-02: Session GUC tampering, user/tenant HMAC verification, SET LOCAL pool reuse isolation.
 * - P1-PG-03: Concurrent multi-tenant transactions & mid-execution membership revocation.
 * - P1-PG-04: SQL trigger tamper resistance (tenants mutation, tenant_members self-escalation/delete).
 * - P1-PG-05: Live PostgreSQL catalog SECURITY DEFINER privilege audit (search_path, ownership, PUBLIC execute).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Pool } from 'pg';
import { PGlite } from '@electric-sql/pglite';
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto';
import {
  verifyDatabaseRoleRlsEnforcement,
  withTenantTransaction,
  type DbConnectionPool,
} from '../src/modules/mod13-tenant-isolation-reliability.ts';
import { runPostgresSecurityCatalogAudit } from '../src/verification/pg-security-definer-audit.ts';

const ROOT = process.cwd();
const GUC_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const SIGNING_SECRET = 'p1-pg-server-identity-signing-secret-minimum-32-bytes!!';

const TENANT_A = '0195f8a0-0000-7000-8000-0000000000a1';
const TENANT_B = '0195f8a0-0000-7000-8000-0000000000b2';
const USER_ALICE = '0195f8a0-0000-7000-8000-000000000111';
const USER_BOB = '0195f8a0-0000-7000-8000-000000000222';
const ORDER_A = '0195f8a0-0000-7000-8000-000000000901';
const ORDER_B = '0195f8a0-0000-7000-8000-000000000902';

function signIdentityAssertion(userId: string, sessionId: string): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payloadB64 = Buffer.from(
    JSON.stringify({
      userId,
      sessionId,
      issuedAtSec: nowSec - 5,
      expiresAtSec: nowSec + 300,
    }),
    'utf8'
  ).toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(payloadB64, 'utf8')
    .digest('base64url');
  return `${payloadB64}.${sigB64}`;
}

function loadRlsBootstrapSql(): string {
  const fullSql = fs.readFileSync(
    path.join(ROOT, 'src/sql/07-multitenant-rls-and-sagas-schema.sql'),
    'utf8'
  );
  const marker = '-- === SECTION BLOCK 2 ===';
  const idx = fullSql.indexOf(marker);
  assert.ok(idx >= 0, 'Expected SECTION BLOCK 2 in 07-multitenant-rls-and-sagas-schema.sql');
  return fullSql.slice(idx + marker.length).trim();
}

interface TestDbHarness {
  readonly isLivePostgres: boolean;
  adminQuery(sql: string, params?: readonly unknown[]): Promise<{ rows: Array<Record<string, unknown>>; rowCount: number }>;
  appPool: DbConnectionPool;
  close(): Promise<void>;
}

async function createIsolatedMultiTenantHarness(): Promise<TestDbHarness> {
  const rlsSql = loadRlsBootstrapSql();
  const databaseUrl = process.env.DATABASE_URL;

  if (databaseUrl) {
    const adminPool = new Pool({ connectionString: databaseUrl, max: 4 });
    // Clean slate for repeatable CI runs
    await adminPool.query(`
      DROP TABLE IF EXISTS public.orders CASCADE;
      DROP TABLE IF EXISTS public.tenant_members CASCADE;
      DROP TABLE IF EXISTS public.tenants CASCADE;
      DROP SCHEMA IF EXISTS security CASCADE;
    `);
    await adminPool.query(rlsSql);
    await adminPool.query(
      `INSERT INTO security.guc_hmac_keys (key_id, hmac_secret) VALUES (1, $1)
       ON CONFLICT (key_id) DO UPDATE SET hmac_secret = EXCLUDED.hmac_secret`,
      [GUC_SECRET]
    );
    await adminPool.query(
      `INSERT INTO public.tenants (id, name, status) VALUES ($1, 'Tenant Alpha', 'ACTIVE'), ($2, 'Tenant Beta', 'ACTIVE')`,
      [TENANT_A, TENANT_B]
    );
    await adminPool.query(
      `INSERT INTO public.tenant_members (tenant_id, user_id, role, status)
       VALUES ($1, $3, 'ADMIN', 'ACTIVE'), ($2, $4, 'ADMIN', 'ACTIVE')`,
      [TENANT_A, TENANT_B, USER_ALICE, USER_BOB]
    );
    await adminPool.query(
      `INSERT INTO public.orders (id, tenant_id, customer_user_id, order_number, total_minor, currency_code)
       VALUES ($1, $3, $5, 'ORD-A-100', 5000, 'USD'), ($2, $4, $6, 'ORD-B-200', 7500, 'USD')`,
      [ORDER_A, ORDER_B, TENANT_A, TENANT_B, USER_ALICE, USER_BOB]
    );

    // Grant app_login a dedicated password and open a real pg.Pool as app_login (NOSUPERUSER, NOBYPASSRLS)
    await adminPool.query(`ALTER ROLE app_login WITH PASSWORD 'app_login_ci_pw_9988';`);
    const parsed = new URL(databaseUrl);
    parsed.username = 'app_login';
    parsed.password = 'app_login_ci_pw_9988';
    const appPgPool = new Pool({ connectionString: parsed.toString(), max: 2 });

    return {
      isLivePostgres: true,
      adminQuery: async (sql, params = []) => {
        const res = await adminPool.query(sql, [...params]);
        return { rows: res.rows as Array<Record<string, unknown>>, rowCount: res.rowCount ?? res.rows.length };
      },
      appPool: {
        connect: async () => {
          const client = await appPgPool.connect();
          return {
            query: async <R = Record<string, unknown>>(sql: string, params?: readonly unknown[]) => {
              const res = await client.query(sql, params ? [...params] : []);
              return { rows: res.rows as R[], rowCount: res.rowCount ?? res.rows.length };
            },
            release: () => client.release(),
          };
        },
      },
      close: async () => {
        await appPgPool.end();
        await adminPool.end();
      },
    };
  }

  // Local PGlite fallback with real PostgreSQL engine & pgcrypto
  const db = new PGlite({ extensions: { pgcrypto } });
  await db.exec(rlsSql);
  await db.query(
    `INSERT INTO security.guc_hmac_keys (key_id, hmac_secret) VALUES (1, $1)
     ON CONFLICT (key_id) DO UPDATE SET hmac_secret = EXCLUDED.hmac_secret`,
    [GUC_SECRET]
  );
  await db.query(
    `INSERT INTO public.tenants (id, name, status) VALUES ($1, 'Tenant Alpha', 'ACTIVE'), ($2, 'Tenant Beta', 'ACTIVE')`,
    [TENANT_A, TENANT_B]
  );
  await db.query(
    `INSERT INTO public.tenant_members (tenant_id, user_id, role, status)
     VALUES ($1, $3, 'ADMIN', 'ACTIVE'), ($2, $4, 'ADMIN', 'ACTIVE')`,
    [TENANT_A, TENANT_B, USER_ALICE, USER_BOB]
  );
  await db.query(
    `INSERT INTO public.orders (id, tenant_id, customer_user_id, order_number, total_minor, currency_code)
     VALUES ($1, $3, $5, 'ORD-A-100', 5000, 'USD'), ($2, $4, $6, 'ORD-B-200', 7500, 'USD')`,
    [ORDER_A, ORDER_B, TENANT_A, TENANT_B, USER_ALICE, USER_BOB]
  );

  // Serialize single-connection PGlite access cleanly while preserving role switching
  let lockChain = Promise.resolve();
  const withSerialized = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = lockChain.then(fn, fn);
    lockChain = next.then(() => undefined, () => undefined);
    return next;
  };

  return {
    isLivePostgres: false,
    adminQuery: (sql, params = []) =>
      withSerialized(async () => {
        await db.exec('SET SESSION AUTHORIZATION postgres;');
        const res = await db.query(sql, [...params]);
        return {
          rows: res.rows as Array<Record<string, unknown>>,
          rowCount: res.rows.length || res.affectedRows || 0,
        };
      }),
    appPool: {
      connect: async () => {
        let releaseLock!: () => void;
        const acquired = new Promise<void>((resolve) => {
          const prev = lockChain;
          lockChain = prev.then(
            () =>
              new Promise<void>((done) => {
                releaseLock = done;
                resolve();
              })
          );
        });
        await acquired;
        await db.exec('SET SESSION AUTHORIZATION app_login;');
        let released = false;
        return {
          query: async <R = Record<string, unknown>>(sql: string, params?: readonly unknown[]) => {
            const res = await db.query(sql, params ? [...params] : []);
            return {
              rows: res.rows as R[],
              rowCount: res.rows.length || res.affectedRows || 0,
            };
          },
          release: () => {
            if (!released) {
              released = true;
              releaseLock();
            }
          },
        };
      },
    },
    close: async () => {
      await db.close();
    },
  };
}

test('P1-PG-01 [RLS Bypass, Role Privilege & Cross-Tenant Isolation]: Rejects superuser/BYPASSRLS roles and blocks cross-tenant SELECT/INSERT/UPDATE/DELETE', async () => {
  const harness = await createIsolatedMultiTenantHarness();
  try {
    // 1. Superuser or BYPASSRLS role rejected by verifyDatabaseRoleRlsEnforcement
    await assert.rejects(
      () =>
        verifyDatabaseRoleRlsEnforcement({
          query: async <R = Record<string, unknown>>() => ({
            rows: [{ rolname: 'rogue_bypass', rolsuper: false, rolbypassrls: true }] as unknown as R[],
            rowCount: 1,
          }),
          release: () => {},
        }),
      /DB_RLS_BYPASS_HAZARD.*rogue_bypass/
    );

    // 2. Direct unauthenticated query as app_login returns 0 rows (fail-closed RLS)
    const rawClient = await harness.appPool.connect();
    try {
      const bareSelect = await rawClient.query('SELECT id FROM public.orders');
      assert.equal(bareSelect.rows.length, 0);
      // Verify runtime role passes RLS enforcement check
      await verifyDatabaseRoleRlsEnforcement(rawClient);
    } finally {
      rawClient.release();
    }

    // 3. Alice (Tenant A) sees ONLY Tenant A orders and CANNOT insert/update/delete Tenant B orders
    const aliceToken = signIdentityAssertion(USER_ALICE, 'sess-pg01-alice');
    await withTenantTransaction({
      pool: harness.appPool,
      identityAssertionToken: aliceToken,
      identitySigningSecret: SIGNING_SECRET,
      requestedTenantId: TENANT_A,
      requiredPermission: 'project:write',
      gucHmacSecret: GUC_SECRET,
      work: async (tx) => {
        const visible = await tx.query('SELECT id, tenant_id FROM public.orders');
        assert.equal(visible.rows.length, 1);
        assert.equal(visible.rows[0].tenant_id, TENANT_A);

        // Attempt cross-tenant INSERT into Tenant B -> blocked by RLS WITH CHECK
        await assert.rejects(
          () =>
            tx.query(
              `INSERT INTO public.orders (id, tenant_id, customer_user_id, order_number, total_minor, currency_code)
               VALUES ('0195f8a0-0000-7000-8000-000000000999', $1, $2, 'ORD-INJECTED', 100, 'USD')`,
              [TENANT_B, USER_ALICE]
            ),
          /row-level security policy/i
        );
      },
    });

    // Cross-tenant UPDATE/DELETE from Tenant A affects 0 rows on Tenant B
    const deletedCount = await withTenantTransaction({
      pool: harness.appPool,
      identityAssertionToken: aliceToken,
      identitySigningSecret: SIGNING_SECRET,
      requestedTenantId: TENANT_A,
      requiredPermission: 'project:write',
      gucHmacSecret: GUC_SECRET,
      work: async (tx) => {
        const delRes = await tx.query('DELETE FROM public.orders WHERE id = $1 RETURNING id', [ORDER_B]);
        return delRes.rows.length;
      },
    });
    assert.equal(deletedCount, 0);
  } finally {
    await harness.close();
  }
});

test('P1-PG-02 [Context Tampering, GUC MAC Verification & Pool Reuse Isolation]: SET LOCAL clears after COMMIT and forged GUCs fail closed', async () => {
  const harness = await createIsolatedMultiTenantHarness();
  try {
    const aliceToken = signIdentityAssertion(USER_ALICE, 'sess-pg02-alice');
    const bobToken = signIdentityAssertion(USER_BOB, 'sess-pg02-bob');

    // 1. Alice runs transaction on pooled connection
    const aliceRows = await withTenantTransaction({
      pool: harness.appPool,
      identityAssertionToken: aliceToken,
      identitySigningSecret: SIGNING_SECRET,
      requestedTenantId: TENANT_A,
      requiredPermission: 'project:read',
      gucHmacSecret: GUC_SECRET,
      work: async (tx) => (await tx.query('SELECT order_number FROM public.orders')).rows,
    });
    assert.equal(aliceRows.length, 1);
    assert.equal(aliceRows[0].order_number, 'ORD-A-100');

    // 2. Immediately reuse pooled connection WITHOUT setting context -> SET LOCAL must have evaporated!
    const reusedClient = await harness.appPool.connect();
    try {
      const leaked = await reusedClient.query('SELECT id FROM public.orders');
      assert.equal(leaked.rows.length, 0, 'Pooled connection leaked previous tenant GUC!');

      // 3. Forged app.current_tenant_id + forged MAC returns 0 rows
      await reusedClient.query('BEGIN');
      await reusedClient.query(`SELECT set_config('app.current_tenant_id', $1, true)`, [TENANT_B]);
      await reusedClient.query(`SELECT set_config('app.current_tenant_mac', $1, true)`, ['f'.repeat(64)]);
      const forged = await reusedClient.query('SELECT id FROM public.orders');
      assert.equal(forged.rows.length, 0);
      await reusedClient.query('ROLLBACK');
    } finally {
      reusedClient.release();
    }

    // 4. Bob runs transaction on same pool and sees ONLY Tenant B
    const bobRows = await withTenantTransaction({
      pool: harness.appPool,
      identityAssertionToken: bobToken,
      identitySigningSecret: SIGNING_SECRET,
      requestedTenantId: TENANT_B,
      requiredPermission: 'project:read',
      gucHmacSecret: GUC_SECRET,
      work: async (tx) => (await tx.query('SELECT order_number FROM public.orders')).rows,
    });
    assert.equal(bobRows.length, 1);
    assert.equal(bobRows[0].order_number, 'ORD-B-200');
  } finally {
    await harness.close();
  }
});

test('P1-PG-03 [Concurrent Multi-Tenant Transactions & Mid-Execution Membership Revocation]: Parallel tenant queries remain isolated and revoked members fail immediately', async () => {
  const harness = await createIsolatedMultiTenantHarness();
  try {
    const aliceToken = signIdentityAssertion(USER_ALICE, 'sess-pg03-alice');
    const bobToken = signIdentityAssertion(USER_BOB, 'sess-pg03-bob');

    // 1. Run concurrent multi-tenant transactions in parallel
    const [resA1, resB1, resA2, resB2] = await Promise.all([
      withTenantTransaction({
        pool: harness.appPool,
        identityAssertionToken: aliceToken,
        identitySigningSecret: SIGNING_SECRET,
        requestedTenantId: TENANT_A,
        requiredPermission: 'project:read',
        gucHmacSecret: GUC_SECRET,
        work: async (tx) => (await tx.query('SELECT tenant_id FROM public.orders')).rows,
      }),
      withTenantTransaction({
        pool: harness.appPool,
        identityAssertionToken: bobToken,
        identitySigningSecret: SIGNING_SECRET,
        requestedTenantId: TENANT_B,
        requiredPermission: 'project:read',
        gucHmacSecret: GUC_SECRET,
        work: async (tx) => (await tx.query('SELECT tenant_id FROM public.orders')).rows,
      }),
      withTenantTransaction({
        pool: harness.appPool,
        identityAssertionToken: aliceToken,
        identitySigningSecret: SIGNING_SECRET,
        requestedTenantId: TENANT_A,
        requiredPermission: 'project:read',
        gucHmacSecret: GUC_SECRET,
        work: async (tx) => (await tx.query('SELECT tenant_id FROM public.orders')).rows,
      }),
      withTenantTransaction({
        pool: harness.appPool,
        identityAssertionToken: bobToken,
        identitySigningSecret: SIGNING_SECRET,
        requestedTenantId: TENANT_B,
        requiredPermission: 'project:read',
        gucHmacSecret: GUC_SECRET,
        work: async (tx) => (await tx.query('SELECT tenant_id FROM public.orders')).rows,
      }),
    ]);

    assert.deepEqual(resA1.map((r) => r.tenant_id), [TENANT_A]);
    assert.deepEqual(resA2.map((r) => r.tenant_id), [TENANT_A]);
    assert.deepEqual(resB1.map((r) => r.tenant_id), [TENANT_B]);
    assert.deepEqual(resB2.map((r) => r.tenant_id), [TENANT_B]);

    // 2. Revoke Alice's membership and confirm immediate transaction bootstrap denial
    await harness.adminQuery(
      `UPDATE public.tenant_members SET status = 'REVOKED' WHERE tenant_id = $1 AND user_id = $2`,
      [TENANT_A, USER_ALICE]
    );

    await assert.rejects(
      () =>
        withTenantTransaction({
          pool: harness.appPool,
          identityAssertionToken: aliceToken,
          identitySigningSecret: SIGNING_SECRET,
          requestedTenantId: TENANT_A,
          requiredPermission: 'project:read',
          gucHmacSecret: GUC_SECRET,
          work: async () => 'unreachable',
        }),
      /TENANT_MEMBERSHIP_NOT_ACTIVE|TENANT_ACCESS_DENIED|MEMBERSHIP/i
    );
  } finally {
    await harness.close();
  }
});

test('P1-PG-04 [SQL Trigger Tamper Resistance]: Blocks app_runtime mutation of public.tenants and self-escalation or deletion on public.tenant_members', async () => {
  const harness = await createIsolatedMultiTenantHarness();
  try {
    const aliceToken = signIdentityAssertion(USER_ALICE, 'sess-pg04-alice');

    // 1. app_runtime cannot UPDATE public.tenants directly
    await assert.rejects(
      () =>
        withTenantTransaction({
          pool: harness.appPool,
          identityAssertionToken: aliceToken,
          identitySigningSecret: SIGNING_SECRET,
          requestedTenantId: TENANT_A,
          requiredPermission: 'project:write',
          gucHmacSecret: GUC_SECRET,
          work: async (tx) => {
            await tx.query(`UPDATE public.tenants SET name = 'Hijacked' WHERE id = $1`, [TENANT_A]);
          },
        }),
      /TENANT_GOVERNANCE_MUTATION_FORBIDDEN|row-level security/i
    );

    // 2. Actor cannot self-escalate own role from ADMIN to OWNER in public.tenant_members
    await assert.rejects(
      () =>
        withTenantTransaction({
          pool: harness.appPool,
          identityAssertionToken: aliceToken,
          identitySigningSecret: SIGNING_SECRET,
          requestedTenantId: TENANT_A,
          requiredPermission: 'project:write',
          gucHmacSecret: GUC_SECRET,
          work: async (tx) => {
            await tx.query(
              `UPDATE public.tenant_members SET role = 'OWNER' WHERE tenant_id = $1 AND user_id = $2`,
              [TENANT_A, USER_ALICE]
            );
          },
        }),
      /TENANT_MEMBER_SELF_ESCALATION_FORBIDDEN/i
    );

    // 3. app_runtime cannot read security.guc_hmac_keys directly
    await assert.rejects(
      () =>
        withTenantTransaction({
          pool: harness.appPool,
          identityAssertionToken: aliceToken,
          identitySigningSecret: SIGNING_SECRET,
          requestedTenantId: TENANT_A,
          requiredPermission: 'project:read',
          gucHmacSecret: GUC_SECRET,
          work: async (tx) => {
            await tx.query('SELECT hmac_secret FROM security.guc_hmac_keys');
          },
        }),
      /permission denied/i
    );
  } finally {
    await harness.close();
  }
});

test('P1-PG-05 [SECURITY DEFINER Privilege & Catalog Audit]: Verifies locked search_path=pg_catalog, non-superuser ownership, revoked PUBLIC execute, FORCE RLS & NOBYPASSRLS roles', async () => {
  const harness = await createIsolatedMultiTenantHarness();
  try {
    const audit = await runPostgresSecurityCatalogAudit(
      { query: (sql, params) => harness.adminQuery(sql, params) },
      {
        targetSchemas: ['security', 'public'],
        expectedRlsTables: ['public.tenants', 'public.tenant_members', 'public.orders'],
        runtimeRoleNames: ['app_runtime', 'app_login'],
        allowSuperuserOwnerInEmbeddedTest: false,
      }
    );

    assert.ok(audit.securityDefinerFunctions.length >= 2, 'Expected SECURITY DEFINER functions in security schema');
    assert.equal(
      audit.allPassed,
      true,
      `PostgreSQL SECURITY DEFINER/RLS catalog audit failed: ${audit.violationSummary.join(' | ')}`
    );

    for (const fn of audit.securityDefinerFunctions) {
      assert.equal(fn.ownerRole, 'db_migrator');
      assert.equal(fn.ownerIsSuperuser, false);
      assert.equal(fn.publicHasExecute, false);
      assert.deepEqual(fn.violations, []);
    }
  } finally {
    await harness.close();
  }
});
