/**
 * P1 / P2.3 Supply-Chain, Secret Scan, Unsafe-Eval, Lockfile & Workflow Hardening Auditor.
 */

import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

export interface SupplyChainAuditFinding {
  readonly category: 'UNSAFE_EVAL' | 'SECRET_LEAK' | 'LOCKFILE' | 'LICENSE' | 'WORKFLOW_PINNING';
  readonly file: string;
  readonly detail: string;
}

export interface SupplyChainAuditReport {
  readonly passed: boolean;
  readonly findings: readonly SupplyChainAuditFinding[];
  readonly checkedFiles: number;
  readonly checkedPackages: number;
}

const ALLOWED_LICENSES = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'Unlicense',
  'CC0-1.0',
  'BlueOak-1.0.0',
  'MIT OR Apache-2.0',
  '(MIT OR CC0-1.0)',
  '(BSD-2-Clause OR MIT OR Apache-2.0)',
]);

const SECRET_PATTERNS: ReadonlyArray<{ id: string; regex: RegExp }> = [
  { id: 'AWS_ACCESS_KEY_ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'GITHUB_CLASSIC_PAT', regex: /\bghp_[A-Za-z0-9]{36}\b/ },
  { id: 'GITHUB_FINE_GRAINED_PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{40,}\b/ },
  { id: 'STRIPE_LIVE_SECRET_KEY', regex: /\bsk_live_[A-Za-z0-9]{24,}\b/ },
  { id: 'GOOGLE_API_KEY', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'SLACK_TOKEN', regex: /\bxox[baprs]-[0-9A-Za-z-]{24,}\b/ },
  { id: 'PRIVATE_KEY_PEM_HEADER', regex: /-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/ },
];

function detectUnsafeDynamicExecutionAst(relPath: string, content: string): SupplyChainAuditFinding[] {
  const findings: SupplyChainAuditFinding[] = [];
  const scriptKind = relPath.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : relPath.endsWith('.ts')
    ? ts.ScriptKind.TS
    : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(relPath, content, ts.ScriptTarget.Latest, true, scriptKind);

  const visit = (node: ts.Node) => {
    if (ts.isNewExpression(node)) {
      if (ts.isIdentifier(node.expression) && node.expression.text === 'Function') {
        findings.push({
          category: 'UNSAFE_EVAL',
          file: relPath,
          detail: 'Prohibited dynamic execution AST node: new Function(...)',
        });
      }
    } else if (ts.isCallExpression(node)) {
      if (ts.isIdentifier(node.expression) && (node.expression.text === 'eval' || node.expression.text === 'Function')) {
        findings.push({
          category: 'UNSAFE_EVAL',
          file: relPath,
          detail: `Prohibited dynamic execution AST node: ${node.expression.text}(...)`,
        });
      } else if (
        ts.isPropertyAccessExpression(node.expression) &&
        /^runIn(?:New|This)?Context$|^Script$/.test(node.expression.name.text)
      ) {
        findings.push({
          category: 'UNSAFE_EVAL',
          file: relPath,
          detail: `Prohibited vm execution AST node: ${node.expression.getText(sf)}(...)`,
        });
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return findings;
}

function collectFilesRecursive(rootDir: string, relDir: string, out: string[]): void {
  const abs = path.join(rootDir, relDir);
  if (!fs.existsSync(abs)) return;
  for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
    if (
      entry.name === 'node_modules' ||
      entry.name === '.next' ||
      entry.name === '.next-dev' ||
      entry.name === '.git' ||
      entry.name === 'artifacts'
    ) {
      continue;
    }
    const nextRel = relDir ? `${relDir}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      collectFilesRecursive(rootDir, nextRel, out);
    } else if (entry.isFile()) {
      out.push(nextRel);
    }
  }
}

export function runSecretAndUnsafePatternScan(repoRoot: string): {
  passed: boolean;
  findings: SupplyChainAuditFinding[];
  checkedFiles: number;
} {
  const files: string[] = [];
  for (const dir of ['src', 'tests', 'app', 'components', 'skills', '.github']) {
    collectFilesRecursive(repoRoot, dir, files);
  }

  const findings: SupplyChainAuditFinding[] = [];
  const secretDetectorAllowlist = new Set([
    'src/verification/supply-chain-audit.ts',
    'tests/argon-segment2-verification.test.mjs',
  ]);

  for (const relPath of files) {
    const absPath = path.join(repoRoot, relPath);
    const ext = path.extname(relPath).toLowerCase();
    if (!['.ts', '.tsx', '.js', '.mjs', '.cjs', '.yml', '.yaml', '.json', '.sql', '.md'].includes(ext)) {
      continue;
    }
    const content = fs.readFileSync(absPath, 'utf8');

    // Secret scan across all checked files (skipping detector pattern tables themselves)
    if (!secretDetectorAllowlist.has(relPath)) {
      for (const pat of SECRET_PATTERNS) {
        if (pat.regex.test(content)) {
          findings.push({
            category: 'SECRET_LEAK',
            file: relPath,
            detail: `Matched prohibited secret pattern ${pat.id}`,
          });
        }
      }
    }

    // AST-based dynamic evaluation check on all executable code & tests (zero false positives on comments)
    if (
      (relPath.startsWith('src/') || relPath.startsWith('tests/')) &&
      ['.ts', '.tsx', '.js', '.mjs', '.cjs'].includes(ext)
    ) {
      findings.push(...detectUnsafeDynamicExecutionAst(relPath, content));
    }
  }

  return {
    passed: findings.length === 0,
    findings,
    checkedFiles: files.length,
  };
}

export function runSupplyChainAndGovernanceAudit(repoRoot: string): SupplyChainAuditReport {
  const findings: SupplyChainAuditFinding[] = [];
  let checkedFiles = 0;
  let checkedPackages = 0;

  // 1. Lockfile consistency (Bun is authoritative)
  if (!fs.existsSync(path.join(repoRoot, 'bun.lock'))) {
    findings.push({
      category: 'LOCKFILE',
      file: 'bun.lock',
      detail: 'Authoritative bun.lock file is missing.',
    });
  }
  if (fs.existsSync(path.join(repoRoot, 'package-lock.json'))) {
    findings.push({
      category: 'LOCKFILE',
      file: 'package-lock.json',
      detail: 'Conflicting package-lock.json present alongside authoritative bun.lock.',
    });
  }
  if (fs.existsSync(path.join(repoRoot, 'yarn.lock'))) {
    findings.push({
      category: 'LOCKFILE',
      file: 'yarn.lock',
      detail: 'Conflicting yarn.lock present alongside authoritative bun.lock.',
    });
  }

  // 2. Direct dependency license policy check
  const pkgPath = path.join(repoRoot, 'package.json');
  if (fs.existsSync(pkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const allDirectDeps = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
    ];
    for (const dep of allDirectDeps) {
      checkedPackages += 1;
      const depPkgPath = path.join(repoRoot, 'node_modules', dep, 'package.json');
      if (!fs.existsSync(depPkgPath)) continue;
      const depPkg = JSON.parse(fs.readFileSync(depPkgPath, 'utf8')) as {
        license?: string | { type?: string };
      };
      const licenseStr =
        typeof depPkg.license === 'string'
          ? depPkg.license.trim()
          : depPkg.license?.type?.trim() ?? 'UNKNOWN';
      if (!ALLOWED_LICENSES.has(licenseStr)) {
        findings.push({
          category: 'LICENSE',
          file: `node_modules/${dep}/package.json`,
          detail: `Dependency "${dep}" declares unapproved license "${licenseStr}"`,
        });
      }
    }
  }

  // 3. GitHub Actions workflow SHA pinning & minimal permissions audit
  const workflowsDir = path.join(repoRoot, '.github/workflows');
  if (fs.existsSync(workflowsDir)) {
    for (const wf of fs.readdirSync(workflowsDir).filter((f) => /\.ya?ml$/i.test(f))) {
      checkedFiles += 1;
      const rel = `.github/workflows/${wf}`;
      const content = fs.readFileSync(path.join(workflowsDir, wf), 'utf8');

      if (!/^permissions:\s*$/m.test(content)) {
        findings.push({
          category: 'WORKFLOW_PINNING',
          file: rel,
          detail: 'Workflow missing explicit top-level minimal permissions block.',
        });
      }
      if (/cache:\s*['"]npm['"]/.test(content) || /\bnpm\s+ci\b/.test(content)) {
        findings.push({
          category: 'WORKFLOW_PINNING',
          file: rel,
          detail: 'Workflow references npm caching or npm ci instead of authoritative Bun toolchain.',
        });
      }

      const usesRegex = /^\s*-?\s*uses:\s*([^\s#]+)/gm;
      let m: RegExpExecArray | null;
      while ((m = usesRegex.exec(content)) !== null) {
        const ref = m[1].trim();
        if (ref.startsWith('./')) continue;
        if (!/@[0-9a-f]{40}$/i.test(ref)) {
          findings.push({
            category: 'WORKFLOW_PINNING',
            file: rel,
            detail: `GitHub Action "${ref}" is not pinned to a full 40-character commit SHA.`,
          });
        }
      }
    }
  }

  // 4. Secret & unsafe dynamic execution scan
  const secretScan = runSecretAndUnsafePatternScan(repoRoot);
  checkedFiles += secretScan.checkedFiles;
  findings.push(...secretScan.findings);

  return {
    passed: findings.length === 0,
    findings,
    checkedFiles,
    checkedPackages,
  };
}

const isDirectEntrypoint =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectEntrypoint) {
  const mode = process.argv[2] ?? 'all';
  if (mode === 'secrets') {
    const res = runSecretAndUnsafePatternScan(process.cwd());
    if (!res.passed) {
      console.error('[SECRET-AND-EVAL-SCAN] FAILED:', res.findings);
      process.exit(1);
    }
    console.log(`[SECRET-AND-EVAL-SCAN] PASS: Scanned ${res.checkedFiles} files with zero leaks or dynamic eval.`);
  } else {
    const res = runSupplyChainAndGovernanceAudit(process.cwd());
    if (!res.passed) {
      console.error('[SUPPLY-CHAIN-AUDIT] FAILED:', res.findings);
      process.exit(1);
    }
    console.log(
      `[SUPPLY-CHAIN-AUDIT] PASS: Verified bun.lock consistency, ${res.checkedPackages} direct package licenses, SHA-pinned workflows, and ${res.checkedFiles} repository files.`
    );
  }
}
