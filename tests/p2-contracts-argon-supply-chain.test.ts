/**
 * P2 Verification Suite:
 * - P2-CONTRACT-01: Central Cross-Module Contract Registry verifies every contract's
 *   authoritative implementation file, exported symbols, and required test cases.
 * - P2-ARGON-01: ARGON DevilScanner 13-field structured evidence schema blocks unverified
 *   VERIFIED_FIXED claims when test is NOT_RUN, FAIL, or commit SHA mismatches.
 * - P2-MD-AST-01: Non-executing static TypeScript AST validation passes across all 18 skill docs.
 * - P2-SUPPLY-01: Supply-chain & repository governance audit (bun.lock, license policy,
 *   SHA-pinned workflows, minimal permissions, CODEOWNERS, dependabot, branch protection spec, zero secrets).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  CROSS_MODULE_CONTRACT_REGISTRY,
  verifyCrossModuleContracts,
} from '../src/verification/contract-registry.ts';
import {
  ARGON_FINDING_SPECS,
  evaluateArgonFindings,
} from '../src/verification/argon-devilscanner.ts';
import { validateAllSkillMarkdownDocs } from '../src/verification/markdown-ast-validator.ts';
import { runSupplyChainAndGovernanceAudit } from '../src/verification/supply-chain-audit.ts';
import { CANONICAL_SECURITY_CONTROLS } from '../src/verification/control-registry.ts';
import { verifySecurityControlsWithEvidence } from '../src/modules/mod15-security-evidence-engine.ts';

const ROOT = process.cwd();
const COMMIT_SHA = '1111111111111111111111111111111111111111';
const OTHER_SHA = '2222222222222222222222222222222222222222';

test('P2-CONTRACT-01 [P2.1 Cross-Module Contract Registry]: Every registered contract resolves authoritative exported symbols & bound tests', () => {
  assert.ok(CROSS_MODULE_CONTRACT_REGISTRY.length >= 16);

  // Build synthetic passing map for all bound contract test IDs to test static structural binding
  const allContractTestIds = new Map<string, 'PASS'>();
  for (const c of CROSS_MODULE_CONTRACT_REGISTRY) {
    for (const tid of c.requiredTestIds) {
      allContractTestIds.set(tid, 'PASS');
    }
  }

  const verified = verifyCrossModuleContracts({
    repoRoot: ROOT,
    executedTestResults: allContractTestIds,
    commitSha: COMMIT_SHA,
    targetCommitSha: COMMIT_SHA,
  });

  for (const c of verified.contracts) {
    assert.equal(
      c.symbolsVerified,
      true,
      `Contract ${c.contractId} missing symbols: ${c.missingSymbols.join(', ')}`
    );
    assert.equal(
      c.testsPresentInSource,
      true,
      `Contract ${c.contractId} missing test IDs in ${c.requiredTestFile}: ${c.missingTestIds.join(', ')}`
    );
    assert.equal(c.verificationStatus, 'VERIFIED', `Contract ${c.contractId} expected VERIFIED`);
  }
  assert.equal(verified.allVerified, true);

  // Also verify Canonical Security Control Registry has valid symbols, doc sections, and test bindings
  const allControlTests = new Map<string, 'PASS'>();
  for (const ctrl of CANONICAL_SECURITY_CONTROLS) {
    for (const tid of ctrl.requiredTestIds) {
      allControlTests.set(tid, 'PASS');
    }
  }
  const ctrlRes = verifySecurityControlsWithEvidence({
    repoRoot: ROOT,
    controls: CANONICAL_SECURITY_CONTROLS,
    targetCommitSha: COMMIT_SHA,
    evidenceCommitSha: COMMIT_SHA,
    executedTestResults: allControlTests,
  });
  for (const r of ctrlRes.results) {
    assert.equal(
      r.status,
      'VERIFIED_FIXED',
      `Control ${r.controlId} failed structural check: ${r.failureReasons.join('; ')}`
    );
  }
});

test('P2-ARGON-01 [ARGON 13-Field Evidence Redesign]: Enforces all 13 fields and blocks VERIFIED_FIXED without passing test on exact commit SHA', () => {
  assert.ok(ARGON_FINDING_SPECS.length >= 12);

  // 1. With NO executed tests, ZERO findings may be marked VERIFIED_FIXED
  const unrun = evaluateArgonFindings({
    repoRoot: ROOT,
    executedTestResults: new Map(),
    commitSha: COMMIT_SHA,
    targetCommitSha: COMMIT_SHA,
    verificationDateIso: '2026-11-25T12:00:00.000Z',
    reviewer: 'sec-reviewer',
  });
  assert.equal(unrun.verifiedCount, 0);
  assert.equal(unrun.allVerifiedOrAccepted, false);
  for (const rec of unrun.records) {
    // Assert all 13 structured fields exist
    for (const field of [
      'findingId',
      'severity',
      'affectedModule',
      'affectedFile',
      'implementation',
      'attackScenario',
      'expectedBehavior',
      'testId',
      'testResult',
      'commitSha',
      'verificationDate',
      'reviewer',
      'status',
    ] as const) {
      assert.ok(rec[field] !== undefined && String(rec[field]).length > 0, `Missing field ${field}`);
    }
    assert.equal(rec.testResult, 'NOT_RUN');
    assert.equal(rec.status, 'UNVERIFIED');
  }

  // 2. With a FAIL test result, finding MUST become DETECTED
  const failMap = new Map<string, 'PASS' | 'FAIL'>([[ARGON_FINDING_SPECS[0].testId, 'FAIL']]);
  const failed = evaluateArgonFindings({
    repoRoot: ROOT,
    executedTestResults: failMap,
    commitSha: COMMIT_SHA,
    targetCommitSha: COMMIT_SHA,
    verificationDateIso: '2026-11-25T12:00:00.000Z',
    reviewer: 'sec-reviewer',
  });
  assert.equal(failed.records[0].status, 'DETECTED');

  // 3. With ALL tests PASS on WRONG commit SHA, ZERO findings may become VERIFIED_FIXED
  const allPass = new Map<string, 'PASS'>(ARGON_FINDING_SPECS.map((s) => [s.testId, 'PASS']));
  const staleSha = evaluateArgonFindings({
    repoRoot: ROOT,
    executedTestResults: allPass,
    commitSha: OTHER_SHA,
    targetCommitSha: COMMIT_SHA,
    verificationDateIso: '2026-11-25T12:00:00.000Z',
    reviewer: 'sec-reviewer',
  });
  assert.equal(staleSha.verifiedCount, 0);

  // 4. With ALL tests PASS on EXACT commit SHA, all findings verify cleanly
  const exactSha = evaluateArgonFindings({
    repoRoot: ROOT,
    executedTestResults: allPass,
    commitSha: COMMIT_SHA,
    targetCommitSha: COMMIT_SHA,
    verificationDateIso: '2026-11-25T12:00:00.000Z',
    reviewer: 'sec-reviewer',
  });
  assert.equal(exactSha.allVerifiedOrAccepted, true);
  assert.equal(exactSha.verifiedCount, ARGON_FINDING_SPECS.length);
});

test('P2-MD-AST-01 [P0.2 Static Documentation Validation]: All 18 skill Markdown specifications pass non-executing TypeScript AST validation', () => {
  const report = validateAllSkillMarkdownDocs(ROOT);
  assert.equal(report.files.length, 18);
  assert.equal(
    report.allPassed,
    true,
    `Markdown AST validation failed: ${JSON.stringify(report.files.filter((f) => !f.passed), null, 2)}`
  );
});

test('P2-SUPPLY-01 [P0.1/P1/P2.3 Supply-Chain & Governance]: Bun lockfile, SHA-pinned workflows, minimal permissions, license allowlist, CODEOWNERS, Dependabot & branch protection spec', () => {
  const audit = runSupplyChainAndGovernanceAudit(ROOT);
  assert.equal(
    audit.passed,
    true,
    `Supply-chain audit findings: ${JSON.stringify(audit.findings, null, 2)}`
  );

  // Verify repository governance artifacts exist and are well-formed
  assert.ok(fs.existsSync(path.join(ROOT, '.github/CODEOWNERS')));
  assert.ok(fs.existsSync(path.join(ROOT, '.github/dependabot.yml')));
  const rulesetRaw = fs.readFileSync(path.join(ROOT, '.github/branch-protection-main.json'), 'utf8');
  const ruleset = JSON.parse(rulesetRaw) as { rules: Array<{ type: string }> };
  const ruleTypes = new Set(ruleset.rules.map((r) => r.type));
  assert.ok(ruleTypes.has('deletion'));
  assert.ok(ruleTypes.has('non_fast_forward'));
  assert.ok(ruleTypes.has('pull_request'));
  assert.ok(ruleTypes.has('required_status_checks'));
});
