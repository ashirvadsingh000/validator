import type { ValidationIssue } from './types';

/**
 * Contract for lightweight control-flow reachability, async safety, and null-deref checks.
 */
export interface IFlowSafetyAnalyzer {
  /**
   * Scans source lines for unreachable statements after terminal exits (`return`/`throw`),
   * `forEach(async ...)` traps, floating un-awaited async calls, and unguarded nullable chains.
   *
   * @param sourceText - File contents.
   * @param languageId - Language identifier.
   * @returns Array of {@link ValidationIssue} control-flow/async safety findings.
   */
  analyze(sourceText: string, languageId: string): ValidationIssue[];
}

const JS_TS_LANGS: ReadonlySet<string> = new Set([
  'typescript',
  'typescriptreact',
  'javascript',
  'javascriptreact',
]);

const TERMINAL_STATEMENT_REGEX = /^\s*(?:return(?:\s+[^;]*)?|throw\s+[^;]+);\s*$/;
const IGNORE_PRAGMA_REGEX = /(?:\/\/|#)\s*validator-ignore:\s*([a-z0-9_,\s-]+)/i;

/**
 * Lightweight control-flow and async/null safety analyzer catching subtle production bugs
 * missed by simple regex rules: unreachable statements, `forEach(async ...)`, un-awaited
 * promises, and unguarded nullable lookups like `.find(...).prop`.
 */
export class FlowSafetyAnalyzer implements IFlowSafetyAnalyzer {
  /**
   * {@inheritDoc IFlowSafetyAnalyzer.analyze}
   */
  public analyze(sourceText: string, languageId: string): ValidationIssue[] {
    if (!JS_TS_LANGS.has(languageId)) {
      return [];
    }

    const lines = sourceText.split(/\r?\n/);
    const issues: ValidationIssue[] = [];
    let afterTerminal = false;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }
      const trimmed = line.trim();
      if (trimmed.length === 0 || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
        continue;
      }

      const suppressed = this.collectSuppressed(lines, i);

      // Reset unreachable tracking when exiting a block or starting a new case/label/declaration.
      if (
        trimmed.startsWith('}') ||
        /^(?:case\b|default:|catch\b|finally\b|else\b|function\b|export\b|class\b)/.test(trimmed)
      ) {
        afterTerminal = false;
      } else if (afterTerminal && !suppressed.has('flow-unreachable-code')) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'control-flow',
          ruleId: 'flow-unreachable-code',
          source: 'flow',
          message: 'Unreachable statement detected immediately after a `return` or `throw`.',
        });
        afterTerminal = false;
      }

      if (TERMINAL_STATEMENT_REGEX.test(line) && !trimmed.includes('{')) {
        afterTerminal = true;
      }

      // Async trap: `.forEach(async ...)` discards returned promises and swallows ordering/errors.
      if (/\.forEach\s*\(\s*async\b/.test(line) && !suppressed.has('flow-async-foreach')) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'async',
          ruleId: 'flow-async-foreach',
          source: 'flow',
          message: '`.forEach(async ...)` ignores returned promises. Use `for...of` with `await` or `Promise.all(arr.map(...))`.',
        });
      }

      // Unguarded property access directly on nullable `.find(...)` or `.match(...)` result
      // (supports one level of nested parens such as `.find((i) => i.id === 1).name`).
      if (
        /\.(?:find|match)\s*\((?:\([^)]*\)|[^()])*\)\.[A-Za-z_$]/.test(line) &&
        !suppressed.has('flow-unsafe-nullable-access')
      ) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'null-safety',
          ruleId: 'flow-unsafe-nullable-access',
          source: 'flow',
          message: 'Direct property access on `.find()`/`.match()` result can throw when undefined/null. Use optional chaining (`?.`).',
        });
      }

      // Floating promise check on bare `fetch(...)` / `fs.promises.*(...)` statements.
      if (
        /^\s*(?:fetch|fs\.promises\.[A-Za-z]+)\s*\(/.test(line) &&
        !/\bawait\b|\bvoid\b|\.then\s*\(|\.catch\s*\(/.test(line) &&
        !suppressed.has('flow-floating-promise')
      ) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'async',
          ruleId: 'flow-floating-promise',
          source: 'flow',
          message: 'Un-awaited Promise call (floating promise). Add `await`, handle `.catch()`, or mark explicitly with `void`.',
        });
      }
    }

    return issues;
  }

  /**
   * Reads inline `validator-ignore:` suppressions on the current or previous line.
   */
  private collectSuppressed(lines: readonly string[], lineIdx: number): Set<string> {
    const out = new Set<string>();
    const candidates = [lines[lineIdx], lineIdx > 0 ? lines[lineIdx - 1] : undefined];
    for (const c of candidates) {
      if (!c) {
        continue;
      }
      const m = IGNORE_PRAGMA_REGEX.exec(c);
      if (!m?.[1]) {
        continue;
      }
      for (const raw of m[1].split(',')) {
        const cleaned = raw.trim().toLowerCase();
        if (cleaned.length > 0) {
          out.add(cleaned);
        }
      }
    }
    return out;
  }
}
