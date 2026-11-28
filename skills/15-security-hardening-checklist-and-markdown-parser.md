# Module 15: Security Hardening Checklist & Markdown Specification Parser

## 1. Scope & Threat Model

This module provides a deterministic parser and auditor (`parseMarkdownSecurityChecklist`) that scans the loaded Markdown skill modules (`00`–`15` and `SKILL.md`) to extract security controls, verify that every control documents its **Trust Boundary**, **Threat Model**, **Enforcement Location**, and **Failure Behavior**, and scan fenced code blocks (` ```typescript `, ` ```javascript `, ` ```sql `) for forbidden implementation anti-patterns.

---

## 2. Deterministic Markdown Security Hardening Parser & Code-Block Anti-Pattern Scanner

> **Authoritative Implementation**: `src/modules/mod15-security-evidence-engine.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { extractFencedCodeBlocksDetailed, extractFencedCodeBlocks, validateEvidenceIdentifiers, parseMarkdownSecurityChecklist } from "../src/modules/mod15-security-evidence-engine.ts";
import type { SecurityControlVerificationStatus, SecurityChecklistItem, MarkdownSkillFileInput, ParseSecurityChecklistOptions, ExtractedCodeBlock } from "../src/modules/mod15-security-evidence-engine.ts";
// Authoritative symbols exported from src/modules/mod15-security-evidence-engine.ts
export { extractFencedCodeBlocksDetailed, extractFencedCodeBlocks, validateEvidenceIdentifiers, parseMarkdownSecurityChecklist };
```

---

## 3. Scanner Limitations: False-Positive & False-Negative Boundaries

1. **Why Static Markdown & Regex Scanning Cannot Certify Runtime Security (False Negatives)**:
   - `parseMarkdownSecurityChecklist` and `FORBIDDEN_CODE_BLOCK_ANTI_PATTERNS` inspect static AST/regex patterns inside fenced code blocks. They **cannot** detect semantic logic bugs, missing transaction boundaries across separate function calls, race conditions, or live PostgreSQL RLS misconfigurations unless paired with executable runtime tests (`executedPassingTestIds`).
   - Consequently, `parseMarkdownSecurityChecklist` **never** emits `'VERIFIED_FIXED'` from static parsing alone: any control without matching `executedPassingTestIds` remains `'UNVERIFIED'`.
2. **False-Positive Considerations**:
   - Documentation blocks that intentionally illustrate vulnerable code inside a ` ```typescript ` fence will trigger `FORBIDDEN_CODE_BLOCK_ANTI_PATTERNS` (`status: 'DETECTED'`). Counter-examples in specification files should be described in prose or Threat Model tables rather than executable code fences so that all fenced code blocks remain production-safe and compilable.

