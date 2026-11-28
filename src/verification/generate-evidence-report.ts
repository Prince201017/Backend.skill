/**
 * Stage 10: Commit-Bound Security Evidence Report Generator & Fail-Closed Gate.
 *
 * Executes all verification suites via Node's native test runner (`node --test --test-reporter=tap`),
 * extracts real per-test PASS/FAIL outcomes for every canonical test ID, binds them to the exact
 * Git commit SHA, and validates:
 * - All Canonical Security Controls (Module 15)
 * - All Cross-Module Contracts (P2.1 Registry)
 * - All 13-Field ARGON DevilScanner Findings
 * - Non-Executing Markdown AST Validation (P0.2)
 * - Supply-Chain, Secret Scan & Workflow Hardening Audit (P2.3)
 *
 * Emits:
 * - `artifacts/verification-evidence-report.json`
 * - `artifacts/verification-evidence-summary.md`
 *
 * Exits non-zero if ANY control, contract, ARGON finding, AST check, or supply-chain check fails.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { verifySecurityControlsWithEvidence } from '../modules/mod15-security-evidence-engine.ts';
import { CANONICAL_SECURITY_CONTROLS } from './control-registry.ts';
import { verifyCrossModuleContracts } from './contract-registry.ts';
import { evaluateArgonFindings } from './argon-devilscanner.ts';
import { validateAllSkillMarkdownDocs } from './markdown-ast-validator.ts';
import { runSupplyChainAndGovernanceAudit } from './supply-chain-audit.ts';

const TEST_FILES = [
  'tests/argon-segment2-verification.test.mjs',
  'tests/p0-markdown-safety-and-evidence.test.ts',
  'tests/p1-postgres-multitenant-security.test.ts',
  'tests/p1-concurrency-payments-sagas-mcp.test.ts',
  'tests/p1-network-ssrf-files-crypto.test.ts',
  'tests/p2-contracts-argon-supply-chain.test.ts',
];

function resolveCommitSha(repoRoot: string): string {
  const envSha = process.env.EVIDENCE_COMMIT_SHA ?? process.env.GITHUB_SHA;
  if (envSha && /^[0-9a-f]{40}$/i.test(envSha.trim())) {
    return envSha.trim().toLowerCase();
  }
  try {
    const gitSha = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (/^[0-9a-f]{40}$/i.test(gitSha)) {
      return gitSha.toLowerCase();
    }
  } catch {
    // Non-git workspace fallback: deterministic SHA-1 digest over authoritative module & test tree
  }
  const hash = crypto.createHash('sha1');
  for (const rel of [...TEST_FILES, 'package.json', 'bun.lock']) {
    const abs = path.join(repoRoot, rel);
    if (fs.existsSync(abs)) {
      hash.update(rel);
      hash.update(fs.readFileSync(abs));
    }
  }
  return hash.digest('hex');
}

function runAllTestSuitesAndParseTap(repoRoot: string): {
  executedTestResults: Map<string, 'PASS' | 'FAIL' | 'SKIPPED'>;
  totalPassed: number;
  totalFailed: number;
  rawTap: string;
} {
  let rawTap = '';
  let exitFailed = false;

  try {
    rawTap = execFileSync(
      'node',
      ['--test', '--test-reporter=tap', ...TEST_FILES],
      {
        cwd: repoRoot,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        env: { ...process.env },
      }
    );
  } catch (err: unknown) {
    exitFailed = true;
    const execErr = err as { stdout?: string; stderr?: string };
    rawTap = `${execErr.stdout ?? ''}\n${execErr.stderr ?? ''}`;
  }

  const executedTestResults = new Map<string, 'PASS' | 'FAIL' | 'SKIPPED'>();
  let totalPassed = 0;
  let totalFailed = 0;

  const idRegex = /\b(?:VERIFY-\d{2,3}(?:-[A-Z0-9-]+)?|P[0-2]-[A-Z]+-\d{2,3}|DEVIL-\d{2,3}|ARGON-[A-Z]+-\d{3})\b/g;

  for (const line of rawTap.split(/\r?\n/)) {
    const okMatch = /^(ok|not ok)\s+\d+\s+-\s+(.+)$/.exec(line.trim());
    if (!okMatch) continue;
    const passed = okMatch[1] === 'ok';
    const title = okMatch[2];
    const isSkipped = /#\s*SKIP\b/i.test(title);
    const outcome: 'PASS' | 'FAIL' | 'SKIPPED' = isSkipped ? 'SKIPPED' : passed ? 'PASS' : 'FAIL';

    if (outcome === 'PASS') totalPassed += 1;
    if (outcome === 'FAIL') totalFailed += 1;

    const ids = title.match(idRegex) ?? [];
    for (const id of ids) {
      const prev = executedTestResults.get(id);
      if (prev === 'FAIL' || outcome === 'FAIL') {
        executedTestResults.set(id, 'FAIL');
      } else if (outcome === 'PASS') {
        executedTestResults.set(id, 'PASS');
      } else if (!prev) {
        executedTestResults.set(id, 'SKIPPED');
      }
    }
  }

  if (exitFailed && totalFailed === 0) {
    totalFailed = 1;
  }

  return { executedTestResults, totalPassed, totalFailed, rawTap };
}

export function generateCommitBoundEvidenceReport(repoRoot: string = process.cwd()): {
  passed: boolean;
  reportPath: string;
  summaryPath: string;
} {
  const commitSha = resolveCommitSha(repoRoot);
  const generatedAtIso = new Date().toISOString();
  const reviewer = process.env.EVIDENCE_REVIEWER ?? 'ci-automated-verifier';

  const testRun = runAllTestSuitesAndParseTap(repoRoot);
  const markdownAst = validateAllSkillMarkdownDocs(repoRoot);
  const supplyChain = runSupplyChainAndGovernanceAudit(repoRoot);

  const controls = verifySecurityControlsWithEvidence({
    repoRoot,
    controls: CANONICAL_SECURITY_CONTROLS,
    targetCommitSha: commitSha,
    evidenceCommitSha: commitSha,
    executedTestResults: testRun.executedTestResults,
  });

  const contracts = verifyCrossModuleContracts({
    repoRoot,
    executedTestResults: testRun.executedTestResults,
    commitSha,
    targetCommitSha: commitSha,
  });

  const argon = evaluateArgonFindings({
    repoRoot,
    executedTestResults: testRun.executedTestResults,
    commitSha,
    targetCommitSha: commitSha,
    verificationDateIso: generatedAtIso,
    reviewer,
  });

  const allPassed =
    testRun.totalFailed === 0 &&
    markdownAst.allPassed &&
    supplyChain.passed &&
    controls.allControlsVerifiedOrAccepted &&
    contracts.allVerified &&
    argon.allVerifiedOrAccepted;

  const artifactsDir = path.join(repoRoot, 'artifacts');
  fs.mkdirSync(artifactsDir, { recursive: true });

  const reportPayload = {
    schemaVersion: '2.0.0',
    commitSha,
    generatedAtIso,
    reviewer,
    overallStatus: allPassed ? 'VERIFIED_PASS' : 'FAILED',
    summary: {
      testsPassed: testRun.totalPassed,
      testsFailed: testRun.totalFailed,
      markdownAstPassed: markdownAst.allPassed,
      markdownBlocksValidated: markdownAst.totalValidatedBlocks,
      supplyChainPassed: supplyChain.passed,
      controlsTotal: controls.results.length,
      controlsVerified: controls.results.filter((r) => r.status === 'VERIFIED_FIXED').length,
      contractsTotal: contracts.contracts.length,
      contractsVerified: contracts.contracts.filter((c) => c.verificationStatus === 'VERIFIED').length,
      argonFindingsTotal: argon.records.length,
      argonFindingsVerified: argon.verifiedCount,
    },
    supplyChain,
    markdownAst: {
      allPassed: markdownAst.allPassed,
      totalValidatedBlocks: markdownAst.totalValidatedBlocks,
      totalDiagnostics: markdownAst.totalDiagnostics,
    },
    controls: controls.results,
    contracts: contracts.contracts,
    argonFindings: argon.records,
  };

  const reportPath = path.join(artifactsDir, 'verification-evidence-report.json');
  fs.writeFileSync(reportPath, JSON.stringify(reportPayload, null, 2) + '\n', 'utf8');

  const summaryLines = [
    '# Backend.skill Commit-Bound Verification Evidence Summary',
    '',
    `- **Commit SHA**: \`${commitSha}\``,
    `- **Generated At**: \`${generatedAtIso}\``,
    `- **Overall Status**: **${allPassed ? 'VERIFIED_PASS' : 'FAILED'}**`,
    `- **Executed Tests**: ${testRun.totalPassed} passed, ${testRun.totalFailed} failed`,
    `- **Markdown AST Validation (Non-Executing)**: ${markdownAst.allPassed ? 'PASS' : 'FAIL'} (${markdownAst.totalValidatedBlocks} blocks)`,
    `- **Supply-Chain & Secret Audit**: ${supplyChain.passed ? 'PASS' : 'FAIL'} (${supplyChain.findings.length} findings)`,
    `- **Canonical Security Controls**: ${controls.results.filter((r) => r.status === 'VERIFIED_FIXED').length}/${controls.results.length} VERIFIED_FIXED`,
    `- **Cross-Module Contracts**: ${contracts.contracts.filter((c) => c.verificationStatus === 'VERIFIED').length}/${contracts.contracts.length} VERIFIED`,
    `- **ARGON DevilScanner 13-Field Findings**: ${argon.verifiedCount}/${argon.records.length} VERIFIED_FIXED`,
    '',
    '## ARGON DevilScanner 13-Field Verification Table',
    '',
    '| Finding ID | Severity | Module | Implementation | Test ID | Result | Status | Commit SHA |',
    '|---|---|---|---|---|---|---|---|',
    ...argon.records.map(
      (r) =>
        `| ${r.findingId} | ${r.severity} | ${r.affectedModule} | \`${r.implementation}\` | ${r.testId} | ${r.testResult} | ${r.status} | \`${r.commitSha.slice(0, 10)}\` |`
    ),
    '',
  ];

  const summaryPath = path.join(artifactsDir, 'verification-evidence-summary.md');
  fs.writeFileSync(summaryPath, summaryLines.join('\n'), 'utf8');

  return { passed: allPassed, reportPath, summaryPath };
}

const isDirectEntrypoint =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectEntrypoint) {
  const res = generateCommitBoundEvidenceReport(process.cwd());
  if (!res.passed) {
    console.error(`[EVIDENCE-REPORT] FAILED — Inspect ${res.reportPath}`);
    process.exit(1);
  }
  console.log(`[EVIDENCE-REPORT] PASS — Wrote commit-bound ledger to ${res.reportPath}`);
}
