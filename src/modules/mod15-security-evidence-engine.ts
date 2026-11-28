/**
 * Authoritative TypeScript implementation for 15-security-hardening-checklist-and-markdown-parser.md.
 * Single source of truth imported statically by verification suites and services.
 *
 * P0.3 Remediations:
 * - Eliminates global code-block counting (strictly section-scoped evidence only).
 * - Introduces canonical security control verification bound to explicit implementation
 *   file paths, exported symbols, existing test files/cases, and exact Git commit SHA.
 * - Prevents unrelated passing tests from certifying a security control.
 * - Enforces authorized reviewer approval & expiration metadata for ACCEPTED_RISK.
 */

import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

export type SecurityControlVerificationStatus =
  | 'DETECTED'
  | 'UNVERIFIED'
  | 'VERIFIED_FIXED'
  | 'ACCEPTED_RISK';

export interface AcceptedRiskApproval {
  readonly controlId: string;
  readonly reviewer: string;
  readonly approvedAtIso: string;
  readonly expiresAtIso: string;
  readonly rationale: string;
  readonly compensatingControls: readonly string[];
}

export interface SecurityChecklistItem {
  readonly id: string;
  readonly moduleFile: string;
  readonly sectionTitle: string;
  readonly severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  readonly controlSummary: string;
  readonly hasCodeImplementation: boolean;
  readonly referencedImplementationPaths: readonly string[];
  readonly status: SecurityControlVerificationStatus;
  readonly verifiedByTestIds: readonly string[];
}

export interface MarkdownSkillFileInput {
  readonly fileName: string;
  readonly content: string;
}

export interface ParseSecurityChecklistOptions {
  /**
   * Executable test evidence supplied by the verifier.
   * For strict section-level verification, prefer `controlTestBindings` or
   * `verifySecurityControlsWithEvidence()` so unrelated test IDs cannot certify a section.
   */
  readonly executedPassingTestIds?: ReadonlySet<string>;
  readonly acceptedRiskIds?: ReadonlySet<string>;
  readonly acceptedRiskApprovals?: ReadonlyMap<string, AcceptedRiskApproval>;
  /**
   * Optional explicit mapping from section itemId (or canonical control ID) -> allowed test IDs.
   * When provided, ONLY test IDs explicitly bound to that item can verify it.
   */
  readonly sectionAllowedTestIds?: ReadonlyMap<string, ReadonlySet<string>>;
  readonly commitSha?: string;
  readonly expectedCommitSha?: string;
  readonly nowMs?: number;
}

export interface CanonicalSecurityControlSpec {
  readonly controlId: string;
  readonly moduleId: string;
  readonly moduleDocFile: string;
  readonly sectionHeading: string;
  readonly severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  readonly summary: string;
  readonly implementationFile: string;
  readonly exportedSymbols: readonly string[];
  readonly testFile: string;
  readonly requiredTestIds: readonly string[];
}

export interface ControlVerificationInput {
  readonly repoRoot: string;
  readonly controls: readonly CanonicalSecurityControlSpec[];
  readonly targetCommitSha: string;
  readonly evidenceCommitSha: string;
  readonly executedTestResults: ReadonlyMap<string, 'PASS' | 'FAIL' | 'SKIPPED'>;
  readonly acceptedRisks?: ReadonlyMap<string, AcceptedRiskApproval>;
  readonly nowMs?: number;
}

export interface VerifiedSecurityControlResult {
  readonly controlId: string;
  readonly moduleId: string;
  readonly implementationFile: string;
  readonly exportedSymbolsVerified: boolean;
  readonly missingSymbols: readonly string[];
  readonly sectionHeadingVerified: boolean;
  readonly testFileExists: boolean;
  readonly missingTestIdsInSource: readonly string[];
  readonly passedTestIds: readonly string[];
  readonly failedTestIds: readonly string[];
  readonly unrunTestIds: readonly string[];
  readonly commitShaMatched: boolean;
  readonly commitSha: string;
  readonly status: SecurityControlVerificationStatus;
  readonly failureReasons: readonly string[];
  readonly acceptedRisk?: AcceptedRiskApproval;
}

const FORBIDDEN_CODE_BLOCK_ANTI_PATTERNS: ReadonlyArray<{
  id: string;
  description: string;
  regex: RegExp;
}> = [
  {
    id: 'UNSAFE_OBJECT_IN_OPERATOR_CURRENCY',
    description: 'Prototype-pollutable `code in CURRENCY_EXPONENTS` check inside executable code',
    regex: /if\s*\(\s*!\s*\(\s*code\s+in\s+CURRENCY_EXPONENTS\s*\)\s*\)/,
  },
  {
    id: 'TRUSTED_GATEWAY_BOOLEAN_FLAG',
    description: 'Caller-supplied `gatewayOidcVerified: boolean` parameter in executable function signature',
    regex: /gatewayOidcVerified\s*:\s*boolean/,
  },
  {
    id: 'FIRESTORE_CLIENT_COMPLETED_BYPASS',
    description: 'Firestore client update rule allowing direct transition to COMPLETED',
    regex: /request\.resource\.data\.status\s+in\s+\['DRAFT',\s*'ACTIVE',\s*'COMPLETED'\]/,
  },
  {
    id: 'UNDICI_FETCH_IGNORED_HTTPS_AGENT',
    description: 'Passing Node https.Agent into globalThis.fetch(url, { agent }) which Undici silently ignores',
    regex: /\bfetch\s*\([^)]*,\s*\{[^}]*\bagent\s*:/,
  },
  {
    id: 'SESSION_SCOPED_TENANT_GUC_LEAK',
    description: 'Session-scoped SET app.current_tenant_id (or set_config with false) leaking across pooled connections',
    regex: /set_config\s*\(\s*'app\.current_tenant_id'\s*,\s*[^,]+,\s*false\s*\)/,
  },
  {
    id: 'FORGEABLE_GLOBAL_SYMBOL_FOR_PINNED_TX',
    description: 'Forgeable Symbol.for("backend.skill.pinnedTenantTx") used for transaction client verification',
    regex: /Symbol\.for\s*\(\s*['"]backend\.skill\.pinnedTenantTx['"]\s*\)/,
  },
  {
    id: 'INVALID_PG_UPDATE_ORDER_BY_LIMIT',
    description: 'Invalid PostgreSQL syntax: direct ORDER BY / LIMIT on an UPDATE statement without a CTE or subquery',
    regex: /\bUPDATE\s+[a-zA-Z0-9_.]+\s+SET\s+[^;()]*?\bORDER\s+BY\b[^;()]*?\bLIMIT\b/i,
  },
  {
    id: 'NON_COMPOSITE_LEDGER_ACCOUNT_FK',
    description: 'Single-column foreign key to ledger_accounts(account_id) without composite (tenant_id, account_id) binding (ARGON-LEDGER-001)',
    regex: /\baccount_id\s+UUID\s+NOT\s+NULL\s+REFERENCES\s+(?:public\.)?ledger_accounts\s*\(\s*account_id\s*\)/i,
  },
  {
    id: 'FAIL_OPEN_REDACTION_DEPTH_GUARD',
    description: 'Recursive secret redactor returning unredacted object when exceeding max depth instead of truncating fail-closed',
    regex: /if\s*\(\s*depth\s*>\s*\d+\s*(?:\|\|[^)]*)?\)\s*return\s+obj\b/,
  },
  {
    id: 'ZERO_TXID_FALLBACK_GUC_FORGERY',
    description: 'Falling back to constant "0" when txid_current() is unavailable, enabling cross-transaction GUC MAC replay',
    regex: /txid\s*[^;\n]*\?\?\s*['"]0['"]/,
  },
  {
    id: 'PUBLIC_SERVER_ACTION_CALLER_CLOCK',
    description: 'Exposing caller-controlled nowSec parameter on public server-action mutation boundary',
    regex: /export\s+function\s+createAuthenticatedServerMutation[\s\S]{0,400}\bnowSec\s*\?\s*:\s*number/,
  },
  {
    id: 'UNSAFE_DYNAMIC_FUNCTION_EXECUTION',
    description: 'Dynamic code execution via new Function() in test harness or verification code (P0.2)',
    regex: /\bnew\s+Function\s*\(/,
  },
];

export interface ExtractedCodeBlock {
  readonly language: string;
  readonly code: string;
  readonly fenceLength: number;
  readonly startLine: number;
}

export function extractFencedCodeBlocksDetailed(
  markdown: string,
  options: {
    allowedLanguages?: ReadonlySet<string>;
    includeMalformedUnclosed?: boolean;
  } = {}
): {
  blocks: ExtractedCodeBlock[];
  malformedUnclosedCount: number;
} {
  const allowedLanguages =
    options.allowedLanguages ??
    new Set(['typescript', 'ts', 'javascript', 'js', 'sql', '']);
  const lines = markdown.split(/\r?\n/);
  const blocks: ExtractedCodeBlock[] = [];

  let inFence = false;
  let fenceChar = '';
  let fenceLength = 0;
  let fenceLang = '';
  let fenceStartLine = 0;
  let buffer: string[] = [];
  let malformedUnclosedCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!inFence) {
      const openMatch = /^\s*(\x60{3,}|~{3,})\s*([a-zA-Z0-9_-]*)\s*$/.exec(line);
      if (openMatch) {
        inFence = true;
        fenceChar = openMatch[1][0];
        fenceLength = openMatch[1].length;
        fenceLang = openMatch[2].toLowerCase();
        fenceStartLine = i + 1;
        buffer = [];
      }
    } else {
      const closeMatch = /^\s*(\x60{3,}|~{3,})\s*$/.exec(line);
      if (
        closeMatch &&
        closeMatch[1][0] === fenceChar &&
        closeMatch[1].length >= fenceLength
      ) {
        if (allowedLanguages.has(fenceLang)) {
          blocks.push({
            language: fenceLang,
            code: buffer.join('\n'),
            fenceLength,
            startLine: fenceStartLine,
          });
        } else if (fenceLang === 'markdown' || fenceLang === 'md') {
          const nested = extractFencedCodeBlocksDetailed(buffer.join('\n'), options);
          blocks.push(...nested.blocks);
          malformedUnclosedCount += nested.malformedUnclosedCount;
        }
        inFence = false;
        fenceChar = '';
        fenceLength = 0;
        fenceLang = '';
        buffer = [];
      } else {
        buffer.push(line);
      }
    }
  }

  if (inFence) {
    malformedUnclosedCount += 1;
    if (options.includeMalformedUnclosed && allowedLanguages.has(fenceLang)) {
      blocks.push({
        language: fenceLang,
        code: buffer.join('\n'),
        fenceLength,
        startLine: fenceStartLine,
      });
    }
  }

  return { blocks, malformedUnclosedCount };
}

export function extractFencedCodeBlocks(markdown: string): string[] {
  return extractFencedCodeBlocksDetailed(markdown).blocks.map((b) => b.code);
}

const CANONICAL_EVIDENCE_ID_REGEX =
  /^(?:TEST-\d{2,3}|DEVIL-\d{2,3}|VERIFY-\d{2,3}|ARGON-[A-Z]+-\d{3}|SEC-[A-Z]+-\d{3}|CONTRACT-[A-Z0-9-]+-\d{2,3})$/;

const CANONICAL_CONTROL_ID_REGEX = /^SEC-[A-Z0-9]+-\d{3}$/;
const COMMIT_SHA_REGEX = /^[0-9a-f]{40}$/i;

export function validateEvidenceIdentifiers(ids: Iterable<string>): {
  validIds: string[];
  invalidIds: string[];
  duplicateIds: string[];
} {
  const validIds: string[] = [];
  const invalidIds: string[] = [];
  const duplicateIds: string[] = [];
  const seenValid = new Set<string>();
  for (const rawId of ids) {
    if (typeof rawId === 'string' && CANONICAL_EVIDENCE_ID_REGEX.test(rawId.trim())) {
      const normalized = rawId.trim();
      if (seenValid.has(normalized)) {
        duplicateIds.push(normalized);
      } else {
        seenValid.add(normalized);
        validIds.push(normalized);
      }
    } else {
      invalidIds.push(String(rawId));
    }
  }
  return { validIds, invalidIds, duplicateIds };
}

export function isValidAcceptedRiskApproval(
  approval: AcceptedRiskApproval | undefined,
  expectedControlId: string,
  nowMs: number = Date.now()
): { valid: boolean; reason?: string } {
  if (!approval) return { valid: false, reason: 'MISSING_APPROVAL_RECORD' };
  if (approval.controlId !== expectedControlId) {
    return { valid: false, reason: 'CONTROL_ID_MISMATCH' };
  }
  if (!approval.reviewer || approval.reviewer.trim().length < 3) {
    return { valid: false, reason: 'MISSING_REVIEWER_IDENTITY' };
  }
  if (!approval.rationale || approval.rationale.trim().length < 15) {
    return { valid: false, reason: 'INSUFFICIENT_RATIONALE' };
  }
  if (!Array.isArray(approval.compensatingControls) || approval.compensatingControls.length === 0) {
    return { valid: false, reason: 'MISSING_COMPENSATING_CONTROLS' };
  }
  const approvedMs = Date.parse(approval.approvedAtIso);
  const expiresMs = Date.parse(approval.expiresAtIso);
  if (!Number.isFinite(approvedMs) || !Number.isFinite(expiresMs)) {
    return { valid: false, reason: 'INVALID_APPROVAL_TIMESTAMPS' };
  }
  if (expiresMs <= approvedMs) {
    return { valid: false, reason: 'EXPIRY_NOT_AFTER_APPROVAL' };
  }
  if (expiresMs <= nowMs) {
    return { valid: false, reason: 'ACCEPTED_RISK_EXPIRED' };
  }
  return { valid: true };
}

/**
 * Statically inspects a TypeScript (or SQL) authoritative implementation file via AST
 * (NEVER executes code) to collect exported symbol names.
 */
export function extractExportedSymbolsStatically(
  filePath: string
): { exists: boolean; symbols: Set<string>; parseErrorCount: number } {
  if (!fs.existsSync(filePath)) {
    return { exists: false, symbols: new Set(), parseErrorCount: 0 };
  }
  const content = fs.readFileSync(filePath, 'utf8');
  const symbols = new Set<string>();

  if (filePath.endsWith('.sql')) {
    const fnRegex = /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."]+)\s*\(/gi;
    const tableRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s*\(/gi;
    const policyRegex = /CREATE\s+POLICY\s+([a-zA-Z0-9_"]+)\s+ON/gi;
    for (const re of [fnRegex, tableRegex, policyRegex]) {
      let m: RegExpExecArray | null;
      while ((m = re.exec(content)) !== null) {
        symbols.add(m[1].replace(/"/g, ''));
      }
    }
    return { exists: true, symbols, parseErrorCount: 0 };
  }

  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const parseDiagnostics = (sf as unknown as { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? [];

  const hasExportModifier = (node: ts.Node): boolean => {
    const modifiers = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
    return Boolean(modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
  };

  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt) || ts.isEnumDeclaration(stmt)) {
      if (hasExportModifier(stmt) && stmt.name) {
        symbols.add(stmt.name.text);
      }
    } else if (ts.isVariableStatement(stmt) && hasExportModifier(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) {
          symbols.add(decl.name.text);
        }
      }
    } else if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const elem of stmt.exportClause.elements) {
        symbols.add(elem.name.text);
      }
    }
  }

  return { exists: true, symbols, parseErrorCount: parseDiagnostics.length };
}

/**
 * Verifies that every referenced test ID actually appears as a declared test case
 * inside the referenced test file (static scan; never executes the file).
 */
export function verifyTestIdsExistInTestFile(
  testFilePath: string,
  requiredTestIds: readonly string[]
): { fileExists: boolean; presentIds: string[]; missingIds: string[] } {
  if (!fs.existsSync(testFilePath)) {
    return { fileExists: false, presentIds: [], missingIds: [...requiredTestIds] };
  }
  const source = fs.readFileSync(testFilePath, 'utf8');
  // Collect all test(...) or it(...) title strings from the test file
  const testTitles: string[] = [];
  const callRegex = /\b(?:test|it)\s*\(\s*(['"`])([\s\S]*?)\1/g;
  let match: RegExpExecArray | null;
  while ((match = callRegex.exec(source)) !== null) {
    testTitles.push(match[2]);
  }
  const joinedTitles = testTitles.join('\n');

  const presentIds: string[] = [];
  const missingIds: string[] = [];
  for (const id of requiredTestIds) {
    const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const idRegex = new RegExp(`(?:^|[^A-Za-z0-9_-])${escaped}(?:$|[^A-Za-z0-9_-])`);
    if (idRegex.test(joinedTitles)) {
      presentIds.push(id);
    } else {
      missingIds.push(id);
    }
  }
  return { fileExists: true, presentIds, missingIds };
}

/**
 * P0.3 Authoritative Control-Bound Evidence Verifier.
 * - Requires canonical control IDs.
 * - Verifies exact Markdown section heading presence in the owning module doc.
 * - Verifies authoritative implementation file exists & exports every listed symbol.
 * - Verifies test file exists & declares every bound test ID.
 * - Binds passing test evidence strictly to targetCommitSha.
 * - Prevents unrelated passing tests from certifying a control.
 * - Enforces authorized reviewer metadata & non-expired TTL for ACCEPTED_RISK.
 */
export function verifySecurityControlsWithEvidence(
  input: ControlVerificationInput
): {
  results: VerifiedSecurityControlResult[];
  allControlsVerifiedOrAccepted: boolean;
  commitShaMatched: boolean;
  duplicateControlIds: string[];
} {
  const nowMs = input.nowMs ?? Date.now();
  const commitShaMatched =
    COMMIT_SHA_REGEX.test(input.targetCommitSha) &&
    COMMIT_SHA_REGEX.test(input.evidenceCommitSha) &&
    input.targetCommitSha.toLowerCase() === input.evidenceCommitSha.toLowerCase();

  const seenControlIds = new Set<string>();
  const duplicateControlIds: string[] = [];
  const symbolCache = new Map<string, ReturnType<typeof extractExportedSymbolsStatically>>();
  const docCache = new Map<string, string>();
  const results: VerifiedSecurityControlResult[] = [];

  for (const ctrl of input.controls) {
    if (seenControlIds.has(ctrl.controlId)) {
      duplicateControlIds.push(ctrl.controlId);
    }
    seenControlIds.add(ctrl.controlId);

    const failureReasons: string[] = [];

    if (!CANONICAL_CONTROL_ID_REGEX.test(ctrl.controlId)) {
      failureReasons.push(`INVALID_CANONICAL_CONTROL_ID:${ctrl.controlId}`);
    }

    // 1. Verify Markdown section heading exists in owning module doc
    const docAbs = path.resolve(input.repoRoot, ctrl.moduleDocFile);
    let docContent = docCache.get(docAbs);
    if (docContent === undefined) {
      docContent = fs.existsSync(docAbs) ? fs.readFileSync(docAbs, 'utf8') : '';
      docCache.set(docAbs, docContent);
    }
    const escapedHeading = ctrl.sectionHeading.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const sectionHeadingVerified =
      docContent.length > 0 &&
      new RegExp(`^#{1,4}\\s+.*${escapedHeading}`, 'mi').test(docContent);
    if (!sectionHeadingVerified) {
      failureReasons.push(`MISSING_DOC_SECTION:${ctrl.moduleDocFile}#${ctrl.sectionHeading}`);
    }

    // 2. Verify authoritative implementation file & exported symbols statically
    const implAbs = path.resolve(input.repoRoot, ctrl.implementationFile);
    let symInfo = symbolCache.get(implAbs);
    if (!symInfo) {
      symInfo = extractExportedSymbolsStatically(implAbs);
      symbolCache.set(implAbs, symInfo);
    }
    const missingSymbols: string[] = [];
    if (!symInfo.exists) {
      failureReasons.push(`MISSING_IMPLEMENTATION_FILE:${ctrl.implementationFile}`);
      missingSymbols.push(...ctrl.exportedSymbols);
    } else {
      if (symInfo.parseErrorCount > 0) {
        failureReasons.push(`IMPLEMENTATION_PARSE_ERRORS:${ctrl.implementationFile}`);
      }
      if (ctrl.exportedSymbols.length === 0) {
        failureReasons.push('NO_EXPORTED_SYMBOLS_DECLARED');
      }
      for (const sym of ctrl.exportedSymbols) {
        if (!symInfo.symbols.has(sym)) {
          missingSymbols.push(sym);
        }
      }
      if (missingSymbols.length > 0) {
        failureReasons.push(`MISSING_EXPORTED_SYMBOLS:${missingSymbols.join(',')}`);
      }
    }
    const exportedSymbolsVerified = symInfo.exists && symInfo.parseErrorCount === 0 && ctrl.exportedSymbols.length > 0 && missingSymbols.length === 0;

    // 3. Verify bound test file & test IDs exist in test source
    const testAbs = path.resolve(input.repoRoot, ctrl.testFile);
    const testPresence = verifyTestIdsExistInTestFile(testAbs, ctrl.requiredTestIds);
    if (!testPresence.fileExists) {
      failureReasons.push(`MISSING_TEST_FILE:${ctrl.testFile}`);
    }
    if (ctrl.requiredTestIds.length === 0) {
      failureReasons.push('NO_REQUIRED_TEST_IDS_DECLARED');
    }
    if (testPresence.missingIds.length > 0) {
      failureReasons.push(`MISSING_TEST_CASES_IN_SOURCE:${testPresence.missingIds.join(',')}`);
    }

    // 4. Evaluate ONLY the control's bound requiredTestIds (unrelated passing tests are ignored!)
    const passedTestIds: string[] = [];
    const failedTestIds: string[] = [];
    const unrunTestIds: string[] = [];
    for (const reqId of ctrl.requiredTestIds) {
      const outcome = input.executedTestResults.get(reqId);
      if (outcome === 'PASS') {
        passedTestIds.push(reqId);
      } else if (outcome === 'FAIL') {
        failedTestIds.push(reqId);
      } else {
        unrunTestIds.push(reqId);
      }
    }

    if (failedTestIds.length > 0) {
      failureReasons.push(`BOUND_TESTS_FAILED:${failedTestIds.join(',')}`);
    }
    if (!commitShaMatched) {
      failureReasons.push(`COMMIT_SHA_MISMATCH:expected=${input.targetCommitSha},got=${input.evidenceCommitSha}`);
    }

    // 5. Strict 4-state status resolution
    const approval = input.acceptedRisks?.get(ctrl.controlId);
    const approvalCheck = approval ? isValidAcceptedRiskApproval(approval, ctrl.controlId, nowMs) : { valid: false };

    let status: SecurityControlVerificationStatus;
    if (
      !exportedSymbolsVerified ||
      !testPresence.fileExists ||
      testPresence.missingIds.length > 0 ||
      failedTestIds.length > 0
    ) {
      status = 'DETECTED';
    } else if (approval && approvalCheck.valid) {
      status = 'ACCEPTED_RISK';
    } else if (
      sectionHeadingVerified &&
      commitShaMatched &&
      ctrl.requiredTestIds.length > 0 &&
      passedTestIds.length === ctrl.requiredTestIds.length &&
      unrunTestIds.length === 0
    ) {
      status = 'VERIFIED_FIXED';
    } else {
      if (approval && !approvalCheck.valid) {
        failureReasons.push(`INVALID_ACCEPTED_RISK:${approvalCheck.reason}`);
      }
      if (unrunTestIds.length > 0) {
        failureReasons.push(`BOUND_TESTS_NOT_EXECUTED:${unrunTestIds.join(',')}`);
      }
      status = 'UNVERIFIED';
    }

    results.push({
      controlId: ctrl.controlId,
      moduleId: ctrl.moduleId,
      implementationFile: ctrl.implementationFile,
      exportedSymbolsVerified,
      missingSymbols,
      sectionHeadingVerified,
      testFileExists: testPresence.fileExists,
      missingTestIdsInSource: testPresence.missingIds,
      passedTestIds,
      failedTestIds,
      unrunTestIds,
      commitShaMatched,
      commitSha: input.evidenceCommitSha,
      status,
      failureReasons,
      ...(status === 'ACCEPTED_RISK' && approval ? { acceptedRisk: approval } : {}),
    });
  }

  const allControlsVerifiedOrAccepted =
    duplicateControlIds.length === 0 &&
    results.length > 0 &&
    results.every((r) => r.status === 'VERIFIED_FIXED' || r.status === 'ACCEPTED_RISK');

  return {
    results,
    allControlsVerifiedOrAccepted,
    commitShaMatched,
    duplicateControlIds,
  };
}

/**
 * Section-Specific Markdown Security Checklist Parser (P0.3 Repaired):
 * - NEVER attributes code blocks from unrelated sections in the same file.
 * - Requires either an inline code block within that specific section OR an explicit
 *   authoritative implementation file reference (`src/modules/...` or `src/sql/...`)
 *   within that specific section.
 * - Supports strict per-section test-ID bindings (`sectionAllowedTestIds`), commit SHA
 *   verification, and reviewer-backed `acceptedRiskApprovals`.
 */
export function parseMarkdownSecurityChecklist(
  files: readonly MarkdownSkillFileInput[],
  options: ParseSecurityChecklistOptions = {}
): {
  items: SecurityChecklistItem[];
  antiPatternViolations: Array<{ fileName: string; ruleId: string; description: string }>;
  malformedFenceFiles: Array<{ fileName: string; malformedUnclosedCount: number }>;
} {
  const items: SecurityChecklistItem[] = [];
  const antiPatternViolations: Array<{ fileName: string; ruleId: string; description: string }> = [];
  const malformedFenceFiles: Array<{ fileName: string; malformedUnclosedCount: number }> = [];
  const passingTests = options.executedPassingTestIds ?? new Set<string>();
  const acceptedRisks = options.acceptedRiskIds ?? new Set<string>();
  const acceptedRiskApprovals = options.acceptedRiskApprovals;
  const nowMs = options.nowMs ?? Date.now();

  const commitShaMismatch =
    options.expectedCommitSha !== undefined &&
    (!options.commitSha ||
      options.commitSha.toLowerCase() !== options.expectedCommitSha.toLowerCase());

  for (const file of files) {
    const fileViolations: string[] = [];
    const extracted = extractFencedCodeBlocksDetailed(file.content);
    if (extracted.malformedUnclosedCount > 0) {
      malformedFenceFiles.push({
        fileName: file.fileName,
        malformedUnclosedCount: extracted.malformedUnclosedCount,
      });
    }

    if (!/(?:^|[\\/])15-/.test(file.fileName)) {
      const codeBlocks = extracted.blocks.map((b) => b.code).join('\n');
      for (const rule of FORBIDDEN_CODE_BLOCK_ANTI_PATTERNS) {
        if (rule.regex.test(codeBlocks)) {
          fileViolations.push(rule.id);
          antiPatternViolations.push({
            fileName: file.fileName,
            ruleId: rule.id,
            description: rule.description,
          });
        }
      }
    }

    const lines = file.content.split(/\r?\n/);
    let currentSection = 'Root';
    let sectionHasCodeBlock = false;
    let sectionLines: string[] = [];
    let inSectionFence = false;
    let sectionFenceChar = '';
    let sectionFenceLen = 0;

    const flushSection = (sectionTitle: string, bodyLines: string[], hasCodeInSection: boolean) => {
      const joined = bodyLines.join('\n');
      const isSecurityRelevant =
        /Trust Boundaries|Threat Model|CRITICAL|Remediated|Security|Idempotency|SSRF|ReBAC|Quarantine|Maker-Checker|Guardrail/i.test(
          sectionTitle + '\n' + joined
        );
      if (!isSecurityRelevant) return;

      const severity: SecurityChecklistItem['severity'] = /CRITICAL/i.test(sectionTitle + joined)
        ? 'CRITICAL'
        : /HIGH|SSRF|Quarantine|Webhook|ReBAC|Tenant|Guardrail/i.test(sectionTitle + joined)
        ? 'HIGH'
        : 'MEDIUM';

      const itemId = `${file.fileName}::${sectionTitle.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;

      // Section-specific authoritative implementation path references (e.g., `src/modules/mod08-*.ts`)
      const referencedImplementationPaths = Array.from(
        new Set(joined.match(/\bsrc\/(?:modules|sql|verification)\/[a-zA-Z0-9_./-]+\.(?:ts|sql)\b/g) ?? [])
      );

      // P0.3 Fix: Strictly section-specific implementation evidence (NO global file-wide fallback!)
      const hasImplementation = hasCodeInSection || referencedImplementationPaths.length > 0;

      const rawMatches =
        (sectionTitle + '\n' + joined).match(
          /\b(?:TEST-\d{2,3}|DEVIL-\d{2,3}|VERIFY-\d{2,3}|ARGON-[A-Z]+-\d{3}|SEC-[A-Z]+-\d{3})\b/g
        ) ?? [];
      const { validIds: sectionTestMatches } = validateEvidenceIdentifiers(new Set(rawMatches));

      // If strict per-section bindings are configured, disallow unrelated tests from certifying this section
      const allowedForSection = options.sectionAllowedTestIds?.get(itemId);
      const eligibleTestIds = allowedForSection
        ? sectionTestMatches.filter((tid) => allowedForSection.has(tid))
        : sectionTestMatches;

      const matchedPassingTests = commitShaMismatch
        ? []
        : eligibleTestIds.filter((tid) => passingTests.has(tid));

      if (!commitShaMismatch && passingTests.has(itemId) && (!allowedForSection || allowedForSection.has(itemId))) {
        matchedPassingTests.push(itemId);
      }

      const approvalRecord = acceptedRiskApprovals?.get(itemId);
      const isApprovedAcceptedRisk = acceptedRiskApprovals
        ? isValidAcceptedRiskApproval(approvalRecord, itemId, nowMs).valid
        : acceptedRisks.has(itemId);

      let status: SecurityControlVerificationStatus;
      if (fileViolations.length > 0 || extracted.malformedUnclosedCount > 0) {
        status = 'DETECTED';
      } else if (isApprovedAcceptedRisk) {
        status = 'ACCEPTED_RISK';
      } else if (hasImplementation && matchedPassingTests.length > 0 && !commitShaMismatch) {
        status = 'VERIFIED_FIXED';
      } else {
        status = 'UNVERIFIED';
      }

      items.push({
        id: itemId,
        moduleFile: file.fileName,
        sectionTitle,
        severity,
        controlSummary: `Enforces hardened controls in "${sectionTitle}" within ${file.fileName}`,
        hasCodeImplementation: hasImplementation,
        referencedImplementationPaths,
        status,
        verifiedByTestIds: matchedPassingTests,
      });
    };

    for (const line of lines) {
      const fenceOpenOrClose = /^\s*(\x60{3,}|~{3,})/.exec(line);
      if (fenceOpenOrClose) {
        const ch = fenceOpenOrClose[1][0];
        const len = fenceOpenOrClose[1].length;
        if (!inSectionFence) {
          inSectionFence = true;
          sectionFenceChar = ch;
          sectionFenceLen = len;
          sectionHasCodeBlock = true;
        } else if (ch === sectionFenceChar && len >= sectionFenceLen && /^\s*(\x60{3,}|~{3,})\s*$/.test(line)) {
          inSectionFence = false;
          sectionFenceChar = '';
          sectionFenceLen = 0;
        }
        sectionLines.push(line);
        continue;
      }

      if (!inSectionFence) {
        const headingMatch = /^#{2,3}\s+(.+)$/.exec(line.trim());
        if (headingMatch) {
          if (sectionLines.length > 0) {
            flushSection(currentSection, sectionLines, sectionHasCodeBlock);
          }
          currentSection = headingMatch[1].trim();
          sectionLines = [];
          sectionHasCodeBlock = false;
          continue;
        }
      }

      sectionLines.push(line);
    }
    if (sectionLines.length > 0) {
      flushSection(currentSection, sectionLines, sectionHasCodeBlock);
    }
  }

  return { items, antiPatternViolations, malformedFenceFiles };
}
