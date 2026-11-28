/**
 * P0.2 Non-Executing Static TypeScript AST Validator for Markdown Documentation.
 *
 * Security Invariant:
 * - Parses fenced TypeScript/JavaScript documentation examples strictly into a
 *   TypeScript AST via `ts.createSourceFile` and inspects syntax diagnostics.
 * - NEVER transpiles to executable JavaScript, NEVER calls `new Function()`,
 *   NEVER invokes `eval()`, `vm.runIn*`, or child processes.
 * - Untrusted or malicious Markdown payloads (e.g., `process.exit(1)`, `fs.rmSync`,
 *   global mutations) are treated strictly as inert text tokens.
 */

import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { extractFencedCodeBlocksDetailed } from '../modules/mod15-security-evidence-engine.ts';

export interface MarkdownBlockSyntaxDiagnostic {
  readonly fileName: string;
  readonly blockIndex: number;
  readonly startLine: number;
  readonly language: string;
  readonly message: string;
  readonly code: number;
}

export interface MarkdownAstValidationResult {
  readonly fileName: string;
  readonly totalCodeBlocks: number;
  readonly validatedTsBlocks: number;
  readonly malformedUnclosedCount: number;
  readonly syntaxDiagnostics: readonly MarkdownBlockSyntaxDiagnostic[];
  readonly passed: boolean;
}

/**
 * Statically validates all fenced TypeScript blocks in a Markdown document
 * without executing a single byte of code.
 */
export function validateMarkdownTypeScriptSyntaxStatic(
  fileName: string,
  markdownContent: string
): MarkdownAstValidationResult {
  const extracted = extractFencedCodeBlocksDetailed(markdownContent, {
    allowedLanguages: new Set(['typescript', 'ts', 'tsx', 'javascript', 'js']),
  });

  const syntaxDiagnostics: MarkdownBlockSyntaxDiagnostic[] = [];
  let validatedTsBlocks = 0;

  extracted.blocks.forEach((block, blockIndex) => {
    const lang = block.language.toLowerCase();
    const isTs = lang === 'typescript' || lang === 'ts' || lang === 'tsx';
    if (!isTs) return;

    validatedTsBlocks += 1;
    const scriptKind = lang === 'tsx' ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    const virtualFileName = `${fileName}#block-${blockIndex + 1}.${lang === 'tsx' ? 'tsx' : 'ts'}`;

    // Parse AST only — zero execution, zero code emit
    const sourceFile = ts.createSourceFile(
      virtualFileName,
      block.code,
      ts.ScriptTarget.Latest,
      true,
      scriptKind
    );

    const parseDiagnostics =
      (sourceFile as unknown as { parseDiagnostics?: readonly ts.Diagnostic[] })
        .parseDiagnostics ?? [];

    for (const diag of parseDiagnostics) {
      const msg = ts.flattenDiagnosticMessageText(diag.messageText, ' ');
      syntaxDiagnostics.push({
        fileName,
        blockIndex,
        startLine: block.startLine,
        language: lang,
        message: msg,
        code: diag.code,
      });
    }
  });

  const passed =
    extracted.malformedUnclosedCount === 0 && syntaxDiagnostics.length === 0;

  return {
    fileName,
    totalCodeBlocks: extracted.blocks.length,
    validatedTsBlocks,
    malformedUnclosedCount: extracted.malformedUnclosedCount,
    syntaxDiagnostics,
    passed,
  };
}

export function validateAllSkillMarkdownDocs(repoRoot: string): {
  files: MarkdownAstValidationResult[];
  allPassed: boolean;
  totalValidatedBlocks: number;
  totalDiagnostics: number;
} {
  const skillsDir = path.join(repoRoot, 'skills');
  const mdFiles = fs
    .readdirSync(skillsDir)
    .filter((f) => f.endsWith('.md'))
    .sort();

  const files: MarkdownAstValidationResult[] = [];
  let totalValidatedBlocks = 0;
  let totalDiagnostics = 0;

  for (const fileName of mdFiles) {
    const content = fs.readFileSync(path.join(skillsDir, fileName), 'utf8');
    const result = validateMarkdownTypeScriptSyntaxStatic(`skills/${fileName}`, content);
    files.push(result);
    totalValidatedBlocks += result.validatedTsBlocks;
    totalDiagnostics += result.syntaxDiagnostics.length + result.malformedUnclosedCount;
  }

  return {
    files,
    allPassed: files.every((f) => f.passed),
    totalValidatedBlocks,
    totalDiagnostics,
  };
}

const isDirectEntrypoint =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectEntrypoint) {
  const report = validateAllSkillMarkdownDocs(process.cwd());
  if (!report.allPassed) {
    console.error('[MARKDOWN-AST-VALIDATOR] FAILED:');
    for (const f of report.files.filter((x) => !x.passed)) {
      console.error(`  ${f.fileName}: unclosed=${f.malformedUnclosedCount}, diagnostics=${f.syntaxDiagnostics.length}`);
      for (const d of f.syntaxDiagnostics) {
        console.error(`    line ${d.startLine} (TS${d.code}): ${d.message}`);
      }
    }
    process.exit(1);
  }
  console.log(
    `[MARKDOWN-AST-VALIDATOR] PASS: Validated ${report.totalValidatedBlocks} TypeScript documentation blocks across ${report.files.length} skill files statically (zero code execution).`
  );
}
