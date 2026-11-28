/**
 * P0.2 & P0.3 Regression Verification Suite:
 * - P0-MD-01: Malicious Markdown code blocks CANNOT execute during validation (zero new Function / eval).
 * - P0-EVIDENCE-01: Module 15 rejects global code-block attribution, unrelated passing tests,
 *   missing symbols, missing test cases, and stale commit SHAs.
 * - P0-EVIDENCE-02: Strict 4-state lifecycle (DETECTED, UNVERIFIED, VERIFIED_FIXED, ACCEPTED_RISK)
 *   with mandatory reviewer, rationale, compensating controls, and unexpired TTL for ACCEPTED_RISK.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { validateMarkdownTypeScriptSyntaxStatic } from '../src/verification/markdown-ast-validator.ts';
import {
  parseMarkdownSecurityChecklist,
  verifySecurityControlsWithEvidence,
  type AcceptedRiskApproval,
  type CanonicalSecurityControlSpec,
} from '../src/modules/mod15-security-evidence-engine.ts';
import { runSecretAndUnsafePatternScan } from '../src/verification/supply-chain-audit.ts';

const ROOT = process.cwd();
const COMMIT_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const COMMIT_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

test('P0-MD-01 [P0.2 Anti-RCE Regression]: Malicious Markdown payloads NEVER execute during AST validation & zero new Function() exists in codebase', () => {
  // Sentinel property on globalThis — if Markdown code ever executed, this flag would flip or process would exit
  const sentinelKey = '__BACKEND_SKILL_P0_MALICIOUS_MD_EXECUTED__';
  (globalThis as Record<string, unknown>)[sentinelKey] = false;

  const maliciousMarkdown = [
    '# Malicious Contributor PR Example',
    '',
    '## Poisoned Block',
    '```typescript',
    `globalThis["${sentinelKey}"] = true;`,
    'process.exit(99);',
    'throw new Error("RCE_EXECUTED");',
    '```',
    '',
    '## Broken Syntax Block',
    '```typescript',
    'export function broken( { return ;;;',
    '```',
  ].join('\n');

  const result = validateMarkdownTypeScriptSyntaxStatic('untrusted-pr.md', maliciousMarkdown);

  // 1. Zero execution occurred
  assert.equal((globalThis as Record<string, unknown>)[sentinelKey], false);
  delete (globalThis as Record<string, unknown>)[sentinelKey];

  // 2. AST validator accurately parsed both blocks and caught syntax error on block #2
  assert.equal(result.validatedTsBlocks, 2);
  assert.equal(result.passed, false);
  assert.ok(result.syntaxDiagnostics.length > 0);
  assert.equal(result.syntaxDiagnostics[0].blockIndex, 1);

  // 3. Static scan confirms zero `new Function()` or `eval()` in src/ or tests/
  const scan = runSecretAndUnsafePatternScan(ROOT);
  const evalFindings = scan.findings.filter((f) => f.category === 'UNSAFE_EVAL');
  assert.deepEqual(evalFindings, [], `Found forbidden dynamic evaluation: ${JSON.stringify(evalFindings)}`);
});

test('P0-EVIDENCE-01 [P0.3 Section-Specific & Control-Bound Verification]: Global code blocks, unrelated passing tests, missing symbols, and commit SHA drift cannot certify VERIFIED_FIXED', () => {
  // 1. Section without its own code block or authoritative module ref MUST NOT inherit implementation evidence from another section
  const md = [
    '# Sample Module',
    '## Section A: Implemented Security Control',
    'References `src/modules/mod08-api-security-ssrf-crypto.ts` and VERIFY-11.',
    '```typescript',
    'export const ok = true;',
    '```',
    '',
    '## Section B: Prose-Only Unimplemented Security Control',
    'CRITICAL security control mentioning VERIFY-11 without any code block or authoritative module path.',
  ].join('\n');

  const parsed = parseMarkdownSecurityChecklist([{ fileName: 'skills/sample.md', content: md }], {
    executedPassingTestIds: new Set(['VERIFY-11']),
    commitSha: COMMIT_A,
    expectedCommitSha: COMMIT_A,
  });

  const secA = parsed.items.find((i) => i.sectionTitle.includes('Section A'));
  const secB = parsed.items.find((i) => i.sectionTitle.includes('Section B'));
  assert.ok(secA && secB);
  assert.equal(secA.hasCodeImplementation, true);
  assert.equal(secA.status, 'VERIFIED_FIXED');

  // Section B must NOT borrow Section A's code block!
  assert.equal(secB.hasCodeImplementation, false);
  assert.equal(secB.status, 'UNVERIFIED');

  // 2. Canonical control verifier rejects unrelated passing tests (anti-cross-contamination)
  const validSpec: CanonicalSecurityControlSpec = {
    controlId: 'SEC-SSRF-901',
    moduleId: '08',
    moduleDocFile: 'skills/08-api-security-secrets-dr-networking-microservices-ai-governance.md',
    sectionHeading: 'Remediated SSRF',
    severity: 'CRITICAL',
    summary: 'SSRF pinned dialer verification',
    implementationFile: 'src/modules/mod08-api-security-ssrf-crypto.ts',
    exportedSymbols: ['executePinnedSafeHttpsRequest'],
    testFile: 'tests/p0-markdown-safety-and-evidence.test.ts',
    requiredTestIds: ['P0-EVIDENCE-01'],
  };

  // Passing an UNRELATED test ID (`P0-MD-01`) must leave `SEC-SSRF-901` UNVERIFIED
  const unrelatedRun = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [validSpec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_A,
    executedTestResults: new Map([['P0-MD-01', 'PASS']]),
  });
  assert.equal(unrelatedRun.results[0].status, 'UNVERIFIED');
  assert.equal(unrelatedRun.allControlsVerifiedOrAccepted, false);

  // 3. Passing the bound test on a DIFFERENT commit SHA must remain UNVERIFIED
  const staleCommitRun = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [validSpec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_B,
    executedTestResults: new Map([['P0-EVIDENCE-01', 'PASS']]),
  });
  assert.equal(staleCommitRun.commitShaMatched, false);
  assert.equal(staleCommitRun.results[0].status, 'UNVERIFIED');

  // 4. Missing exported symbol forces DETECTED even when test passed on exact commit SHA
  const missingSymSpec: CanonicalSecurityControlSpec = {
    ...validSpec,
    controlId: 'SEC-SSRF-902',
    exportedSymbols: ['nonExistentSymbolName'],
  };
  const missingSymRun = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [missingSymSpec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_A,
    executedTestResults: new Map([['P0-EVIDENCE-01', 'PASS']]),
  });
  assert.equal(missingSymRun.results[0].status, 'DETECTED');
  assert.deepEqual(missingSymRun.results[0].missingSymbols, ['nonExistentSymbolName']);

  // 5. Missing test case in declared test file forces DETECTED
  const missingTestSpec: CanonicalSecurityControlSpec = {
    ...validSpec,
    controlId: 'SEC-SSRF-903',
    requiredTestIds: ['P0-GHOST-TEST-999'],
  };
  const missingTestRun = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [missingTestSpec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_A,
    executedTestResults: new Map([['P0-GHOST-TEST-999', 'PASS']]),
  });
  assert.equal(missingTestRun.results[0].status, 'DETECTED');
  assert.deepEqual(missingTestRun.results[0].missingTestIdsInSource, ['P0-GHOST-TEST-999']);

  // 6. All evidence valid on matching commit SHA -> VERIFIED_FIXED
  const passingRun = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [validSpec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_A,
    executedTestResults: new Map([['P0-EVIDENCE-01', 'PASS']]),
  });
  assert.equal(passingRun.results[0].status, 'VERIFIED_FIXED');
  assert.equal(passingRun.allControlsVerifiedOrAccepted, true);
});

test('P0-EVIDENCE-02 [P0.3 ACCEPTED_RISK Governance]: Requires valid reviewer, rationale, compensating controls & non-expired TTL', () => {
  const nowMs = Date.parse('2026-11-25T12:00:00.000Z');
  const spec: CanonicalSecurityControlSpec = {
    controlId: 'SEC-RISK-001',
    moduleId: '08',
    moduleDocFile: 'skills/08-api-security-secrets-dr-networking-microservices-ai-governance.md',
    sectionHeading: 'Remediated SSRF',
    severity: 'HIGH',
    summary: 'Temporarily waived control test',
    implementationFile: 'src/modules/mod08-api-security-ssrf-crypto.ts',
    exportedSymbols: ['isPrivateOrReservedIp'],
    testFile: 'tests/p0-markdown-safety-and-evidence.test.ts',
    requiredTestIds: ['P0-EVIDENCE-02'],
  };

  // Expired approval must NOT grant ACCEPTED_RISK
  const expiredApproval = new Map<string, AcceptedRiskApproval>([
    [
      'SEC-RISK-001',
      {
        controlId: 'SEC-RISK-001',
        reviewer: 'sec-lead@example.com',
        approvedAtIso: '2026-01-01T00:00:00.000Z',
        expiresAtIso: '2026-06-01T00:00:00.000Z',
        rationale: 'Legacy partner proxy migration pending Q2 cutover.',
        compensatingControls: ['WAF egress allowlist', 'Daily audit alert'],
      },
    ],
  ]);

  const expiredRes = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [spec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_A,
    executedTestResults: new Map(),
    acceptedRisks: expiredApproval,
    nowMs,
  });
  assert.equal(expiredRes.results[0].status, 'UNVERIFIED');
  assert.ok(expiredRes.results[0].failureReasons.some((r) => r.includes('ACCEPTED_RISK_EXPIRED')));

  // Valid unexpired approval with reviewer & compensating controls grants ACCEPTED_RISK
  const validApproval = new Map<string, AcceptedRiskApproval>([
    [
      'SEC-RISK-001',
      {
        controlId: 'SEC-RISK-001',
        reviewer: 'sec-lead@example.com',
        approvedAtIso: '2026-11-01T00:00:00.000Z',
        expiresAtIso: '2027-02-01T00:00:00.000Z',
        rationale: 'Legacy partner proxy migration tracked under SEC-TICKET-441.',
        compensatingControls: ['WAF egress allowlist', 'Daily audit alert'],
      },
    ],
  ]);

  const acceptedRes = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: [spec],
    targetCommitSha: COMMIT_A,
    evidenceCommitSha: COMMIT_A,
    executedTestResults: new Map(),
    acceptedRisks: validApproval,
    nowMs,
  });
  assert.equal(acceptedRes.results[0].status, 'ACCEPTED_RISK');
  assert.equal(acceptedRes.results[0].acceptedRisk?.reviewer, 'sec-lead@example.com');
});
