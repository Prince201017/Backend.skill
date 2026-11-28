/**
 * P2.1 Central Cross-Module Contract Registry.
 *
 * Single authoritative registry defining every security boundary shared across
 * Backend.skill Modules 00–16. Each contract declares:
 * - Contract ID
 * - Owning module
 * - Participating modules
 * - Authoritative implementation file & exported symbols
 * - Required contract/adversarial tests
 * - Dynamically computed verification status bound to commit SHA
 */

import path from 'node:path';
import {
  extractExportedSymbolsStatically,
  verifyTestIdsExistInTestFile,
} from '../modules/mod15-security-evidence-engine.ts';

export type ContractVerificationStatus = 'VERIFIED' | 'UNVERIFIED' | 'BROKEN';

export interface CrossModuleContractSpec {
  readonly contractId: string;
  readonly name: string;
  readonly owningModule: string;
  readonly participatingModules: readonly string[];
  readonly authoritativeImplementation: {
    readonly file: string;
    readonly exportedSymbols: readonly string[];
  };
  readonly requiredTestFile: string;
  readonly requiredTestIds: readonly string[];
  readonly invariantSummary: string;
}

export interface VerifiedCrossModuleContract extends CrossModuleContractSpec {
  readonly symbolsVerified: boolean;
  readonly missingSymbols: readonly string[];
  readonly testsPresentInSource: boolean;
  readonly missingTestIds: readonly string[];
  readonly passedTestIds: readonly string[];
  readonly commitSha: string;
  readonly verificationStatus: ContractVerificationStatus;
}

export const CROSS_MODULE_CONTRACT_REGISTRY: readonly CrossModuleContractSpec[] = [
  {
    contractId: 'CONTRACT-TENANT-GUC-MAC-01',
    name: 'Transaction-Scoped Tenant & User GUC HMAC Context Contract',
    owningModule: '13',
    participatingModules: ['01', '03', '07', '13', '16'],
    authoritativeImplementation: {
      file: 'src/modules/mod13-tenant-isolation-reliability.ts',
      exportedSymbols: ['withTenantTransaction', 'verifyDatabaseRoleRlsEnforcement'],
    },
    requiredTestFile: 'tests/p1-postgres-multitenant-security.test.ts',
    requiredTestIds: ['P1-PG-01', 'P1-PG-02', 'P1-PG-03'],
    invariantSummary:
      'GUC MAC formulas `user:<uuid>:<txid>` and `<tenant_uuid>:<txid>` are bound via SET LOCAL and verified identically by SQL RLS functions and application transaction wrappers.',
  },
  {
    contractId: 'CONTRACT-POSTGRES-RLS-DEFINER-02',
    name: 'PostgreSQL 16 RLS, Canonical 3-Role & SECURITY DEFINER Hardening Contract',
    owningModule: '07',
    participatingModules: ['01', '03', '07', '11', '13'],
    authoritativeImplementation: {
      file: 'src/sql/07-multitenant-rls-and-sagas-schema.sql',
      exportedSymbols: [
        'security.verify_active_user_context',
        'security.verify_active_tenant_context',
        'security.constant_time_hex_equal_32',
      ],
    },
    requiredTestFile: 'tests/p1-postgres-multitenant-security.test.ts',
    requiredTestIds: ['P1-PG-04', 'P1-PG-05'],
    invariantSummary:
      'All tenant tables enforce FORCE ROW LEVEL SECURITY, runtime roles have NOSUPERUSER/NOBYPASSRLS, and SECURITY DEFINER functions pin search_path=pg_catalog with PUBLIC execute revoked.',
  },
  {
    contractId: 'CONTRACT-DOUBLE-ENTRY-LEDGER-03',
    name: 'Atomic Double-Entry Ledger & BigInt Financial Invariant Contract',
    owningModule: '01',
    participatingModules: ['01', '04', '07', '14'],
    authoritativeImplementation: {
      file: 'src/modules/mod01-domain-modeling.ts',
      exportedSymbols: [
        'persistBalancedJournalAtomically',
        'computeJournalRequestHash',
        'allocateProratedAmountExact',
        'calculatePartialRefundCreditNote',
      ],
    },
    requiredTestFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    requiredTestIds: ['P1-FIN-03'],
    invariantSummary:
      'Every journal balances to zero per currency, prevents negative balance overdrafts, and hashes requests canonically without delimiter ambiguity.',
  },
  {
    contractId: 'CONTRACT-AUTH-IDENTITY-ASSERTION-04',
    name: 'Server Identity Assertion & JWT/Refresh Family Lifecycle Contract',
    owningModule: '02',
    participatingModules: ['02', '13', '14', '16'],
    authoritativeImplementation: {
      file: 'src/modules/mod02-auth-authorization.ts',
      exportedSymbols: [
        'verifyJwtPenetrationSafe',
        'rotateRefreshTokenWithReuseDetection',
        'extractVerifiedApiGatewayUserInfo',
        'authorizeActionFromTrustedStore',
      ],
    },
    requiredTestFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    requiredTestIds: ['P1-CRYPTO-01', 'P1-CRYPTO-02'],
    invariantSummary:
      'JWT verification enforces algorithm pinning, iss/aud/exp/nbf/crit validation, refresh reuse revokes entire token family, and ReBAC loads facts exclusively from trusted server stores.',
  },
  {
    contractId: 'CONTRACT-OUTBOX-INBOX-HMAC-05',
    name: 'Transactional Outbox Relay & Idempotent Inbox HMAC Contract',
    owningModule: '03',
    participatingModules: ['03', '06', '07', '13'],
    authoritativeImplementation: {
      file: 'src/modules/mod03-databases-transactions.ts',
      exportedSymbols: [
        'computeOutboxEventHmac',
        'runCommittedOutboxRelayBatch',
        'consumeEventIdempotently',
      ],
    },
    requiredTestFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    requiredTestIds: ['P1-QWS-04'],
    invariantSummary:
      'Events are signed with domain-separated HMAC-SHA256 and consumed inside a tenant-pinned transaction with unique inbox deduplication.',
  },
  {
    contractId: 'CONTRACT-PAYMENT-IDEMPOTENCY-FENCING-06',
    name: 'Payment Idempotency Lease, Monotonic Fencing & Ambiguous Outcome Contract',
    owningModule: '04',
    participatingModules: ['01', '04', '10', '14'],
    authoritativeImplementation: {
      file: 'src/modules/mod04-apis-payments-webhooks.ts',
      exportedSymbols: [
        'executeWithIdempotencyLock',
        'canonicalizeJsonDeep',
        'verifyWebhookSignature',
        'verifyAndProcessWebhookIdempotently',
      ],
    },
    requiredTestFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    requiredTestIds: ['P1-FIN-01', 'P1-QWS-01'],
    invariantSummary:
      'Concurrent duplicate keys execute once, payload mismatches reject with 409/conflict, expired leases transfer with strictly monotonic fencing tokens, and stale workers cannot commit.',
  },
  {
    contractId: 'CONTRACT-UPLOAD-QUARANTINE-CDR-07',
    name: 'Streaming Upload Security Gate, Malware Scan & CDR Promotion Contract',
    owningModule: '05',
    participatingModules: ['02', '05', '11'],
    authoritativeImplementation: {
      file: 'src/modules/mod05-file-uploads-malware.ts',
      exportedSymbols: [
        'STREAM_FILE_WHITELIST',
        'SecurityGateTransformStream',
        'StreamingMultiStorageOrchestrator',
      ],
    },
    requiredTestFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    requiredTestIds: ['P1-FILE-01', 'P1-FILE-02', 'P1-FILE-03'],
    invariantSummary:
      'Uploads are validated on magic bytes, image dimensions, active payload tokens, malware scan pass, and CDR reconstruction before version-pinned promotion; cross-tenant downloads are blocked.',
  },
  {
    contractId: 'CONTRACT-QUEUE-LEASE-HEARTBEAT-08',
    name: 'Async Queue Lease Heartbeat Fencing & Log Redaction Contract',
    owningModule: '06',
    participatingModules: ['03', '06', '07', '12'],
    authoritativeImplementation: {
      file: 'src/modules/mod06-queues-observability.ts',
      exportedSymbols: ['executeQueueWorkerJob', 'redactSensitiveFields', 'StructuredLogger'],
    },
    requiredTestFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    requiredTestIds: ['P1-QWS-02'],
    invariantSummary:
      'Failed worker lease heartbeats abort execution immediately without marking the job failed or overwriting a newer worker’s fenced lease.',
  },
  {
    contractId: 'CONTRACT-DURABLE-SAGA-COMPENSATION-09',
    name: 'Durable Saga Timeout Reconciliation & Compensation Quarantine Contract',
    owningModule: '07',
    participatingModules: ['03', '04', '06', '07'],
    authoritativeImplementation: {
      file: 'src/modules/mod07-events-sagas-multitenancy.ts',
      exportedSymbols: ['runOrResumeDurableSaga', 'SagaAmbiguousStepTimeoutError'],
    },
    requiredTestFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    requiredTestIds: ['P1-QWS-03'],
    invariantSummary:
      'Ambiguous step timeouts halt in RECONCILIATION_REQUIRED instead of blindly compensating, and failed compensations quarantine safely for operator resolution.',
  },
  {
    contractId: 'CONTRACT-SSRF-PINNED-DIAL-10',
    name: 'SSRF IP Classification, DNS-Pinning & Redirect Re-Validation Contract',
    owningModule: '08',
    participatingModules: ['04', '05', '08', '10', '14'],
    authoritativeImplementation: {
      file: 'src/modules/mod08-api-security-ssrf-crypto.ts',
      exportedSymbols: [
        'isPrivateOrReservedIp',
        'isAmbiguousIpv4Hostname',
        'resolveAndPinSafeTarget',
        'executePinnedSafeHttpsRequest',
        'computeAuditChainHash',
      ],
    },
    requiredTestFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    requiredTestIds: ['P1-SSRF-01', 'P1-SSRF-02', 'P1-SSRF-03'],
    invariantSummary:
      'Outbound connections pin the exact validated public IP into the socket dialer, strip sensitive headers on cross-origin redirects, enforce wall-clock deadlines, and reject all private/transition/ambiguous encodings.',
  },
  {
    contractId: 'CONTRACT-NOTIFICATION-BUDGET-FAILOVER-11',
    name: 'Omnichannel Notification Budget Reservation & Safe Failover Contract',
    owningModule: '10',
    participatingModules: ['04', '08', '10'],
    authoritativeImplementation: {
      file: 'src/modules/mod10-omnichannel-notifications.ts',
      exportedSymbols: [
        'dispatchSmsWithBudgetAndFailover',
        'validateRecipientAndConsent',
        'validateSafeEmailHeaderValue',
      ],
    },
    requiredTestFile: 'tests/argon-segment2-verification.test.mjs',
    requiredTestIds: ['VERIFY-13'],
    invariantSummary:
      'Post-acceptance DB commit errors never fail over to secondary SMS providers (avoiding duplicate sends) and mark reservations ambiguous for reconciliation.',
  },
  {
    contractId: 'CONTRACT-BAAS-TENANT-STATE-LOCK-12',
    name: 'BaaS Firestore & Supabase Client State-Machine Lockdown Contract',
    owningModule: '11',
    participatingModules: ['02', '07', '11'],
    authoritativeImplementation: {
      file: 'src/modules/mod11-baas-security.ts',
      exportedSymbols: ['evaluateFirestoreProjectRule'],
    },
    requiredTestFile: 'tests/argon-segment2-verification.test.mjs',
    requiredTestIds: ['VERIFY-12', 'VERIFY-31'],
    invariantSummary:
      'Client SDKs cannot bypass tenant membership, mutate immutable identity columns, or transition server-controlled terminal states.',
  },
  {
    contractId: 'CONTRACT-TRACE-REDACTION-ENVELOPE-13',
    name: 'Bounded Immutable Trace Context & Secret Redaction Envelope Contract',
    owningModule: '12',
    participatingModules: ['06', '12', '13'],
    authoritativeImplementation: {
      file: 'src/modules/mod12-request-io-tracing.ts',
      exportedSymbols: ['runInRootTraceContext', 'executeTracedHop', 'exportCorrelatedTraceEnvelope'],
    },
    requiredTestFile: 'tests/argon-segment2-verification.test.mjs',
    requiredTestIds: ['VERIFY-32'],
    invariantSummary:
      'Trace hops stay strictly bounded to 32 KB with fail-closed redaction and AsyncLocalStorage correlation across async boundaries.',
  },
  {
    contractId: 'CONTRACT-MAKER-CHECKER-MCP-14',
    name: 'Maker-Checker ACID Commit-Before-Throw & MCP Tool Confused-Deputy Contract',
    owningModule: '14',
    participatingModules: ['01', '02', '04', '14'],
    authoritativeImplementation: {
      file: 'src/modules/mod14-gateway-mcp-business-logic.ts',
      exportedSymbols: [
        'computeCanonicalOperationHash',
        'approvePendingFinancialOperation',
        'executeVerifiedBusinessApprovalAndReservation',
        'computeMcpUserConfirmationToken',
        'executeMcpToolWithRuntimeAuthz',
      ],
    },
    requiredTestFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    requiredTestIds: ['P1-FIN-02', 'P1-MCP-01', 'P1-MCP-02'],
    invariantSummary:
      'Maker-Checker rejects self-approval and commits REVOKED state before throwing on tamper; MCP enforces strict argument schemas, prototype-pollution immunity, and user/tenant-bound single-use confirmation tokens.',
  },
  {
    contractId: 'CONTRACT-CRYPTO-ENVELOPE-GLUE-15',
    name: 'WeakMap Pinned Transaction Client, AES-256-GCM AAD Envelope & Realtime Revocation Contract',
    owningModule: '16',
    participatingModules: ['02', '08', '13', '16'],
    authoritativeImplementation: {
      file: 'src/modules/mod16-ai-codegen-guardrails.ts',
      exportedSymbols: [
        'withPinnedTenantTransaction',
        'assertPinnedTenantTransactionClient',
        'encryptEnvelopeAes256Gcm',
        'decryptEnvelopeAes256Gcm',
        'decodeStrictCanonicalBase64',
        'createRevocationSafeRealtimeStreamController',
      ],
    },
    requiredTestFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    requiredTestIds: ['P1-CRYPTO-03'],
    invariantSummary:
      'Unforgeable WeakMap pinning prevents global pool leakage; AES-256-GCM enforces canonical Base64, random IVs, and tenant+keyId AAD binding; realtime streams terminate immediately on revocation.',
  },
  {
    contractId: 'CONTRACT-EVIDENCE-COMMIT-BINDING-16',
    name: 'Module 15 Section-Specific Control & Commit-Bound Evidence Contract',
    owningModule: '15',
    participatingModules: ['09', '15'],
    authoritativeImplementation: {
      file: 'src/modules/mod15-security-evidence-engine.ts',
      exportedSymbols: ['verifySecurityControlsWithEvidence', 'parseMarkdownSecurityChecklist'],
    },
    requiredTestFile: 'tests/p0-markdown-safety-and-evidence.test.ts',
    requiredTestIds: ['P0-EVIDENCE-01', 'P0-EVIDENCE-02'],
    invariantSummary:
      'Security controls require explicit implementation symbols, existing bound test cases, and passing results tied to the exact commit SHA; unrelated tests never verify a control.',
  },
];

export function verifyCrossModuleContracts(input: {
  readonly repoRoot: string;
  readonly executedTestResults: ReadonlyMap<string, 'PASS' | 'FAIL' | 'SKIPPED'>;
  readonly commitSha: string;
  readonly targetCommitSha: string;
}): {
  contracts: VerifiedCrossModuleContract[];
  allVerified: boolean;
} {
  const commitMatched =
    /^[0-9a-f]{40}$/i.test(input.commitSha) &&
    input.commitSha.toLowerCase() === input.targetCommitSha.toLowerCase();

  const contracts: VerifiedCrossModuleContract[] = CROSS_MODULE_CONTRACT_REGISTRY.map((spec) => {
    const implAbs = path.resolve(input.repoRoot, spec.authoritativeImplementation.file);
    const symInfo = extractExportedSymbolsStatically(implAbs);
    const missingSymbols = spec.authoritativeImplementation.exportedSymbols.filter(
      (s) => !symInfo.symbols.has(s)
    );
    const symbolsVerified = symInfo.exists && symInfo.parseErrorCount === 0 && missingSymbols.length === 0;

    const testAbs = path.resolve(input.repoRoot, spec.requiredTestFile);
    const testPresence = verifyTestIdsExistInTestFile(testAbs, spec.requiredTestIds);
    const testsPresentInSource = testPresence.fileExists && testPresence.missingIds.length === 0;

    const passedTestIds = spec.requiredTestIds.filter(
      (id) => input.executedTestResults.get(id) === 'PASS'
    );
    const anyFailed = spec.requiredTestIds.some(
      (id) => input.executedTestResults.get(id) === 'FAIL'
    );

    let verificationStatus: ContractVerificationStatus;
    if (!symbolsVerified || !testsPresentInSource || anyFailed) {
      verificationStatus = 'BROKEN';
    } else if (commitMatched && passedTestIds.length === spec.requiredTestIds.length) {
      verificationStatus = 'VERIFIED';
    } else {
      verificationStatus = 'UNVERIFIED';
    }

    return {
      ...spec,
      symbolsVerified,
      missingSymbols,
      testsPresentInSource,
      missingTestIds: testPresence.missingIds,
      passedTestIds,
      commitSha: input.commitSha,
      verificationStatus,
    };
  });

  return {
    contracts,
    allVerified: contracts.every((c) => c.verificationStatus === 'VERIFIED'),
  };
}
