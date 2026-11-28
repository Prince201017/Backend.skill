/**
 * ARGON DevilScanner — 13-Field Structured Evidence Verification Engine.
 *
 * Enforces the required structured evidence schema for every finding:
 *  1. findingId
 *  2. severity
 *  3. affectedModule
 *  4. affectedFile
 *  5. implementation (exported symbol reference)
 *  6. attackScenario
 *  7. expectedBehavior
 *  8. testId
 *  9. testResult ('PASS' | 'FAIL' | 'NOT_RUN')
 * 10. commitSha
 * 11. verificationDate
 * 12. reviewer
 * 13. status ('DETECTED' | 'UNVERIFIED' | 'VERIFIED_FIXED' | 'ACCEPTED_RISK')
 *
 * Hard Gate: `status` can ONLY become `VERIFIED_FIXED` when the bound implementation
 * symbol resolves statically in `affectedFile`, the bound adversarial `testId` exists
 * in `testFile`, `testResult === 'PASS'`, and `commitSha === targetCommitSha`.
 */

import path from 'node:path';
import {
  extractExportedSymbolsStatically,
  verifyTestIdsExistInTestFile,
  isValidAcceptedRiskApproval,
  type AcceptedRiskApproval,
  type SecurityControlVerificationStatus,
} from '../modules/mod15-security-evidence-engine.ts';

export type ArgonSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type ArgonTestResult = 'PASS' | 'FAIL' | 'NOT_RUN';

export interface ArgonFindingSpec {
  readonly findingId: string;
  readonly severity: ArgonSeverity;
  readonly affectedModule: string;
  readonly affectedFile: string;
  readonly implementation: string;
  readonly attackScenario: string;
  readonly expectedBehavior: string;
  readonly testFile: string;
  readonly testId: string;
}

export interface ArgonFindingEvidenceRecord {
  readonly findingId: string;
  readonly severity: ArgonSeverity;
  readonly affectedModule: string;
  readonly affectedFile: string;
  readonly implementation: string;
  readonly attackScenario: string;
  readonly expectedBehavior: string;
  readonly testId: string;
  readonly testResult: ArgonTestResult;
  readonly commitSha: string;
  readonly verificationDate: string;
  readonly reviewer: string;
  readonly status: SecurityControlVerificationStatus;
  readonly failureReasons: readonly string[];
}

export const ARGON_FINDING_SPECS: readonly ArgonFindingSpec[] = [
  {
    findingId: 'ARGON-AUDIT-001',
    severity: 'CRITICAL',
    affectedModule: 'CI/CD',
    affectedFile: 'src/verification/supply-chain-audit.ts',
    implementation: 'runSupplyChainAndGovernanceAudit',
    attackScenario: 'CI workflow uses npm caching without package-lock.json and unpinned GitHub Action tags, skipping all security checks.',
    expectedBehavior: 'CI uses pinned Bun + bun.lock + SHA-pinned actions and fails closed when any workflow or lockfile check breaks.',
    testFile: 'tests/p2-contracts-argon-supply-chain.test.ts',
    testId: 'P2-SUPPLY-01',
  },
  {
    findingId: 'ARGON-AUDIT-002',
    severity: 'CRITICAL',
    affectedModule: '15',
    affectedFile: 'src/verification/markdown-ast-validator.ts',
    implementation: 'validateMarkdownTypeScriptSyntaxStatic',
    attackScenario: 'Untrusted Markdown PR injects executable JavaScript inside fenced code blocks evaluated via new Function() in test harness.',
    expectedBehavior: 'Markdown examples are validated strictly by non-executing TypeScript AST parsing; malicious payloads never execute.',
    testFile: 'tests/p0-markdown-safety-and-evidence.test.ts',
    testId: 'P0-MD-01',
  },
  {
    findingId: 'ARGON-AUDIT-003',
    severity: 'CRITICAL',
    affectedModule: '15',
    affectedFile: 'src/modules/mod15-security-evidence-engine.ts',
    implementation: 'verifySecurityControlsWithEvidence',
    attackScenario: 'Unrelated code block in same Markdown file or unrelated passing test ID certifies a security control as VERIFIED_FIXED.',
    expectedBehavior: 'Control verification requires section-specific symbol resolution, explicit 1:1 test binding, and exact commit SHA match.',
    testFile: 'tests/p0-markdown-safety-and-evidence.test.ts',
    testId: 'P0-EVIDENCE-01',
  },
  {
    findingId: 'ARGON-AUDIT-004',
    severity: 'CRITICAL',
    affectedModule: '07',
    affectedFile: 'src/sql/07-multitenant-rls-and-sagas-schema.sql',
    implementation: 'security.verify_active_tenant_context',
    attackScenario: 'Pooled connection reuse leaks tenant GUC, superuser/BYPASSRLS bypasses RLS, or SECURITY DEFINER search_path allows shadowing.',
    expectedBehavior: 'FORCE RLS, SET LOCAL GUC MAC isolation, NOBYPASSRLS enforcement, and search_path=pg_catalog with PUBLIC execute revoked.',
    testFile: 'tests/p1-postgres-multitenant-security.test.ts',
    testId: 'P1-PG-05',
  },
  {
    findingId: 'ARGON-AUDIT-005',
    severity: 'CRITICAL',
    affectedModule: '04',
    affectedFile: 'src/modules/mod04-apis-payments-webhooks.ts',
    implementation: 'executeWithIdempotencyLock',
    attackScenario: 'Concurrent payment retries, payload tampering on same idempotency key, expired lease race, or stale worker overwrite.',
    expectedBehavior: 'Single execution per key, payload mismatch rejection, monotonic fencing token takeover, and stale worker commit denial.',
    testFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    testId: 'P1-FIN-01',
  },
  {
    findingId: 'ARGON-AUDIT-006',
    severity: 'CRITICAL',
    affectedModule: '14',
    affectedFile: 'src/modules/mod14-gateway-mcp-business-logic.ts',
    implementation: 'executeVerifiedBusinessApprovalAndReservation',
    attackScenario: 'Maker attempts self-approval, revoked member executes approval, or payload is tampered post-approval.',
    expectedBehavior: 'Self-approval and revoked members are blocked; tampered approval commits REVOKED state atomically before throwing.',
    testFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    testId: 'P1-FIN-02',
  },
  {
    findingId: 'ARGON-AUDIT-007',
    severity: 'CRITICAL',
    affectedModule: '01',
    affectedFile: 'src/modules/mod01-domain-modeling.ts',
    implementation: 'persistBalancedJournalAtomically',
    attackScenario: 'Unbalanced ledger journal, negative balance overdraft, or cross-tenant account posting injection.',
    expectedBehavior: 'Ledger rejects unbalanced postings, enforces non-negative balances, and binds postings strictly to tenant accounts.',
    testFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    testId: 'P1-FIN-03',
  },
  {
    findingId: 'ARGON-AUDIT-008',
    severity: 'HIGH',
    affectedModule: '06',
    affectedFile: 'src/modules/mod06-queues-observability.ts',
    implementation: 'executeQueueWorkerJob',
    attackScenario: 'Worker loses lease heartbeat under GC pause and attempts to fail or complete a job already leased to another worker.',
    expectedBehavior: 'Lost heartbeat aborts signal immediately and prevents stale worker from mutating job failure/completion state.',
    testFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    testId: 'P1-QWS-02',
  },
  {
    findingId: 'ARGON-AUDIT-009',
    severity: 'CRITICAL',
    affectedModule: '14',
    affectedFile: 'src/modules/mod14-gateway-mcp-business-logic.ts',
    implementation: 'executeMcpToolWithRuntimeAuthz',
    attackScenario: 'Prompt-injected MCP tool executes unauthorized mutation, pollutes __proto__, passes NaN/circular args, or replays cross-tenant confirmation token.',
    expectedBehavior: 'Strict schema validation rejects prototype pollution/extra keys/non-finite args and requires user+tenant-bound single-use confirmation token.',
    testFile: 'tests/p1-concurrency-payments-sagas-mcp.test.ts',
    testId: 'P1-MCP-01',
  },
  {
    findingId: 'ARGON-AUDIT-010',
    severity: 'CRITICAL',
    affectedModule: '08',
    affectedFile: 'src/modules/mod08-api-security-ssrf-crypto.ts',
    implementation: 'executePinnedSafeHttpsRequest',
    attackScenario: 'DNS rebinding flips target to 169.254.169.254 between lookup and dial, or redirect chain leaks Authorization header into private CIDR.',
    expectedBehavior: 'Dialer connects exclusively to validated pinned IP, blocks all private/transition/ambiguous IPs, re-validates redirects, and strips cross-origin auth headers.',
    testFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    testId: 'P1-SSRF-02',
  },
  {
    findingId: 'ARGON-AUDIT-011',
    severity: 'CRITICAL',
    affectedModule: '05',
    affectedFile: 'src/modules/mod05-file-uploads-malware.ts',
    implementation: 'StreamingMultiStorageOrchestrator',
    attackScenario: 'Attacker uploads polyglot/pixel-bomb file, triggers malware scan or CDR failure, or accesses unapproved/cross-tenant quarantine object.',
    expectedBehavior: 'Upload gate aborts polyglots and pixel bombs, fails closed on scanner/CDR errors, never promotes before approval, and blocks cross-tenant access.',
    testFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    testId: 'P1-FILE-02',
  },
  {
    findingId: 'ARGON-AUDIT-012',
    severity: 'CRITICAL',
    affectedModule: '16',
    affectedFile: 'src/modules/mod16-ai-codegen-guardrails.ts',
    implementation: 'decryptEnvelopeAes256Gcm',
    attackScenario: 'Attacker tampers AES-GCM tag/AAD, supplies non-canonical Base64, replays expired JWT/refresh token, or breaks audit hash chain.',
    expectedBehavior: 'AES-GCM enforces canonical Base64, auth tag, and tenant+keyId AAD binding; JWT/refresh/audit chain fail closed on tampering or replay.',
    testFile: 'tests/p1-network-ssrf-files-crypto.test.ts',
    testId: 'P1-CRYPTO-03',
  },
];

export function evaluateArgonFindings(input: {
  readonly repoRoot: string;
  readonly specs?: readonly ArgonFindingSpec[];
  readonly executedTestResults: ReadonlyMap<string, 'PASS' | 'FAIL' | 'SKIPPED'>;
  readonly commitSha: string;
  readonly targetCommitSha: string;
  readonly verificationDateIso: string;
  readonly reviewer: string;
  readonly acceptedRisks?: ReadonlyMap<string, AcceptedRiskApproval>;
  readonly nowMs?: number;
}): {
  records: ArgonFindingEvidenceRecord[];
  allVerifiedOrAccepted: boolean;
  verifiedCount: number;
  detectedCount: number;
  unverifiedCount: number;
} {
  const specs = input.specs ?? ARGON_FINDING_SPECS;
  const nowMs = input.nowMs ?? Date.now();
  const commitMatched =
    /^[0-9a-f]{40}$/i.test(input.commitSha) &&
    /^[0-9a-f]{40}$/i.test(input.targetCommitSha) &&
    input.commitSha.toLowerCase() === input.targetCommitSha.toLowerCase();

  const records: ArgonFindingEvidenceRecord[] = [];
  let verifiedCount = 0;
  let detectedCount = 0;
  let unverifiedCount = 0;

  for (const spec of specs) {
    const failureReasons: string[] = [];

    const implAbs = path.resolve(input.repoRoot, spec.affectedFile);
    const symInfo = extractExportedSymbolsStatically(implAbs);
    const implResolved =
      symInfo.exists && symInfo.parseErrorCount === 0 && symInfo.symbols.has(spec.implementation);
    if (!implResolved) {
      failureReasons.push(`IMPLEMENTATION_UNRESOLVED:${spec.affectedFile}#${spec.implementation}`);
    }

    const testAbs = path.resolve(input.repoRoot, spec.testFile);
    const testPresence = verifyTestIdsExistInTestFile(testAbs, [spec.testId]);
    const testExists = testPresence.fileExists && testPresence.missingIds.length === 0;
    if (!testExists) {
      failureReasons.push(`TEST_CASE_MISSING:${spec.testFile}#${spec.testId}`);
    }

    const rawOutcome = input.executedTestResults.get(spec.testId);
    const testResult: ArgonTestResult =
      rawOutcome === 'PASS' ? 'PASS' : rawOutcome === 'FAIL' ? 'FAIL' : 'NOT_RUN';

    if (testResult === 'FAIL') {
      failureReasons.push(`ADVERSARIAL_TEST_FAILED:${spec.testId}`);
    }
    if (!commitMatched) {
      failureReasons.push(`COMMIT_SHA_MISMATCH:${input.commitSha}!=${input.targetCommitSha}`);
    }

    const accepted = input.acceptedRisks?.get(spec.findingId);
    const acceptedValid = accepted
      ? isValidAcceptedRiskApproval(accepted, spec.findingId, nowMs).valid
      : false;

    let status: SecurityControlVerificationStatus;
    if (!implResolved || !testExists || testResult === 'FAIL') {
      status = 'DETECTED';
      detectedCount += 1;
    } else if (accepted && acceptedValid) {
      status = 'ACCEPTED_RISK';
    } else if (testResult === 'PASS' && commitMatched) {
      status = 'VERIFIED_FIXED';
      verifiedCount += 1;
    } else {
      if (testResult === 'NOT_RUN') {
        failureReasons.push(`ADVERSARIAL_TEST_NOT_RUN:${spec.testId}`);
      }
      status = 'UNVERIFIED';
      unverifiedCount += 1;
    }

    records.push({
      findingId: spec.findingId,
      severity: spec.severity,
      affectedModule: spec.affectedModule,
      affectedFile: spec.affectedFile,
      implementation: spec.implementation,
      attackScenario: spec.attackScenario,
      expectedBehavior: spec.expectedBehavior,
      testId: spec.testId,
      testResult,
      commitSha: input.commitSha,
      verificationDate: input.verificationDateIso,
      reviewer: input.reviewer,
      status,
      failureReasons,
    });
  }

  return {
    records,
    allVerifiedOrAccepted: records.every(
      (r) => r.status === 'VERIFIED_FIXED' || r.status === 'ACCEPTED_RISK'
    ),
    verifiedCount,
    detectedCount,
    unverifiedCount,
  };
}
