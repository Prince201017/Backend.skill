/**
 * P1 PostgreSQL Security Definer, RLS & Role Privilege Auditor.
 *
 * Queries live PostgreSQL system catalogs (`pg_proc`, `pg_namespace`, `pg_roles`,
 * `pg_class`, `has_function_privilege`) to verify:
 * 1. Every SECURITY DEFINER function pins `search_path` explicitly without `public` or empty path.
 * 2. Every SECURITY DEFINER function revokes `EXECUTE` from `PUBLIC`.
 * 3. SECURITY DEFINER functions are owned by a non-superuser role (`db_migrator`).
 * 4. Every tenant-scoped table enables AND forces Row-Level Security (`relrowsecurity && relforcerowsecurity`).
 * 5. Runtime roles (`app_runtime`, `app_login`) have `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`
 *    and do not inherit `db_migrator`.
 */

export interface PgAuditQueryClient {
  query(sql: string, params?: readonly unknown[]): Promise<{ rows: Array<Record<string, unknown>> }>;
}

export interface SecurityDefinerAuditFinding {
  readonly schema: string;
  readonly functionName: string;
  readonly ownerRole: string;
  readonly ownerIsSuperuser: boolean;
  readonly proconfig: readonly string[];
  readonly publicHasExecute: boolean;
  readonly violations: readonly string[];
}

export interface TableRlsAuditFinding {
  readonly schema: string;
  readonly tableName: string;
  readonly rlsEnabled: boolean;
  readonly rlsForced: boolean;
  readonly policyCount: number;
  readonly passed: boolean;
}

export interface RolePrivilegeAuditFinding {
  readonly roleName: string;
  readonly rolsuper: boolean;
  readonly rolbypassrls: boolean;
  readonly rolcreatedb: boolean;
  readonly rolcreaterole: boolean;
  readonly inheritsMigrator: boolean;
  readonly passed: boolean;
}

export interface PostgresSecurityCatalogAuditReport {
  readonly securityDefinerFunctions: readonly SecurityDefinerAuditFinding[];
  readonly tenantTables: readonly TableRlsAuditFinding[];
  readonly runtimeRoles: readonly RolePrivilegeAuditFinding[];
  readonly allPassed: boolean;
  readonly violationSummary: readonly string[];
}

export async function runPostgresSecurityCatalogAudit(
  client: PgAuditQueryClient,
  options: {
    targetSchemas?: readonly string[];
    expectedRlsTables?: readonly string[];
    runtimeRoleNames?: readonly string[];
    allowSuperuserOwnerInEmbeddedTest?: boolean;
  } = {}
): Promise<PostgresSecurityCatalogAuditReport> {
  const targetSchemas = options.targetSchemas ?? ['security', 'public'];
  const expectedRlsTables = options.expectedRlsTables ?? [
    'public.tenants',
    'public.tenant_members',
    'public.orders',
  ];
  const runtimeRoleNames = options.runtimeRoleNames ?? ['app_runtime', 'app_login'];
  const violationSummary: string[] = [];

  // 1. Audit all SECURITY DEFINER functions in target schemas
  const secDefRes = await client.query(
    `SELECT
       n.nspname AS schema_name,
       p.proname AS function_name,
       pg_catalog.pg_get_userbyid(p.proowner) AS owner_role,
       r.rolsuper AS owner_is_superuser,
       COALESCE(p.proconfig, ARRAY[]::text[]) AS proconfig,
       pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE') AS public_has_execute
     FROM pg_catalog.pg_proc p
     JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
     JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
     WHERE p.prosecdef = true
       AND n.nspname = ANY($1::text[])
     ORDER BY n.nspname, p.proname`,
    [targetSchemas]
  );

  const securityDefinerFunctions: SecurityDefinerAuditFinding[] = [];
  for (const row of secDefRes.rows) {
    const schema = String(row.schema_name);
    const functionName = String(row.function_name);
    const ownerRole = String(row.owner_role);
    const ownerIsSuperuser = Boolean(row.owner_is_superuser);
    const proconfig = Array.isArray(row.proconfig) ? row.proconfig.map(String) : [];
    const publicHasExecute = Boolean(row.public_has_execute);
    const violations: string[] = [];

    const searchPathEntry = proconfig.find((cfg) => cfg.toLowerCase().startsWith('search_path='));
    if (!searchPathEntry) {
      violations.push('MISSING_EXPLICIT_SEARCH_PATH');
    } else {
      const value = searchPathEntry.slice('search_path='.length).trim();
      const parts = value
        .split(',')
        .map((s) => s.trim().replace(/^"|"$/g, '').toLowerCase());
      if (parts.length === 0 || parts.some((p) => p === '' || p === 'public')) {
        violations.push(`UNSAFE_SEARCH_PATH:${searchPathEntry}`);
      }
      if (!parts.includes('pg_catalog')) {
        violations.push(`SEARCH_PATH_MISSING_PG_CATALOG:${searchPathEntry}`);
      }
    }

    if (publicHasExecute) {
      violations.push('PUBLIC_HAS_EXECUTE_PRIVILEGE');
    }

    if (ownerIsSuperuser && !options.allowSuperuserOwnerInEmbeddedTest) {
      violations.push(`SUPERUSER_OWNED_SECURITY_DEFINER:${ownerRole}`);
    }

    if (violations.length > 0) {
      violationSummary.push(
        `SECURITY_DEFINER ${schema}.${functionName}: ${violations.join(', ')}`
      );
    }

    securityDefinerFunctions.push({
      schema,
      functionName,
      ownerRole,
      ownerIsSuperuser,
      proconfig,
      publicHasExecute,
      violations,
    });
  }

  // 2. Audit RLS enablement & FORCE RLS on expected tenant tables
  const tenantTables: TableRlsAuditFinding[] = [];
  for (const fqTable of expectedRlsTables) {
    const [schema, tableName] = fqTable.includes('.') ? fqTable.split('.') : ['public', fqTable];
    const tblRes = await client.query(
      `SELECT
         c.relrowsecurity AS rls_enabled,
         c.relforcerowsecurity AS rls_forced,
         (SELECT count(*)::int FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid) AS policy_count
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'r'`,
      [schema, tableName]
    );
    if (tblRes.rows.length === 0) {
      violationSummary.push(`MISSING_EXPECTED_TENANT_TABLE:${fqTable}`);
      tenantTables.push({
        schema,
        tableName,
        rlsEnabled: false,
        rlsForced: false,
        policyCount: 0,
        passed: false,
      });
      continue;
    }
    const row = tblRes.rows[0];
    const rlsEnabled = Boolean(row.rls_enabled);
    const rlsForced = Boolean(row.rls_forced);
    const policyCount = Number(row.policy_count ?? 0);
    const passed = rlsEnabled && rlsForced && policyCount > 0;
    if (!passed) {
      violationSummary.push(
        `TABLE_RLS_INCOMPLETE:${fqTable} (enabled=${rlsEnabled}, forced=${rlsForced}, policies=${policyCount})`
      );
    }
    tenantTables.push({
      schema,
      tableName,
      rlsEnabled,
      rlsForced,
      policyCount,
      passed,
    });
  }

  // 3. Audit runtime role privileges
  const roleRes = await client.query(
    `SELECT
       r.rolname,
       r.rolsuper,
       r.rolbypassrls,
       r.rolcreatedb,
       r.rolcreaterole,
       CASE
         WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles m WHERE m.rolname = 'db_migrator')
         THEN pg_catalog.pg_has_role(r.rolname, 'db_migrator', 'MEMBER')
         ELSE false
       END AS inherits_migrator
     FROM pg_catalog.pg_roles r
     WHERE r.rolname = ANY($1::text[])
     ORDER BY r.rolname`,
    [runtimeRoleNames]
  );

  const runtimeRoles: RolePrivilegeAuditFinding[] = [];
  for (const row of roleRes.rows) {
    const roleName = String(row.rolname);
    const rolsuper = Boolean(row.rolsuper);
    const rolbypassrls = Boolean(row.rolbypassrls);
    const rolcreatedb = Boolean(row.rolcreatedb);
    const rolcreaterole = Boolean(row.rolcreaterole);
    const inheritsMigrator = Boolean(row.inherits_migrator);
    const passed =
      !rolsuper && !rolbypassrls && !rolcreatedb && !rolcreaterole && !inheritsMigrator;
    if (!passed) {
      violationSummary.push(
        `RUNTIME_ROLE_PRIVILEGE_VIOLATION:${roleName} (super=${rolsuper}, bypassrls=${rolbypassrls}, createdb=${rolcreatedb}, createrole=${rolcreaterole}, inheritsMigrator=${inheritsMigrator})`
      );
    }
    runtimeRoles.push({
      roleName,
      rolsuper,
      rolbypassrls,
      rolcreatedb,
      rolcreaterole,
      inheritsMigrator,
      passed,
    });
  }

  return {
    securityDefinerFunctions,
    tenantTables,
    runtimeRoles,
    allPassed: violationSummary.length === 0,
    violationSummary,
  };
}
