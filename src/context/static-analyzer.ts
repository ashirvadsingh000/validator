import type { ApiReference, ValidationIssue } from './types';

/**
 * Rule definition executed locally during instant zero-latency static validation.
 */
interface StaticRule {
  readonly ruleId: string;
  readonly category: 'security' | 'logic';
  readonly severity: ValidationIssue['severity'];
  readonly languages?: ReadonlySet<string>;
  readonly pattern: RegExp;
  readonly message: string;
}

/**
 * Contract for instant offline security, logic, and full-stack API contract analysis.
 */
export interface IStaticAnalyzer {
  /**
   * Scans source code synchronously for known security flaws, reliability bugs, and
   * cross-file HTTP contract mismatches against indexed backend routes.
   *
   * @param sourceText - Current textual content of the file.
   * @param languageId - Language identifier (e.g., `typescript`, `python`).
   * @param apiReferences - API references extracted from this file.
   * @param providedRoutes - Map of normalized backend route paths to supported HTTP methods.
   * @returns Deduplicated array of {@link ValidationIssue} findings.
   */
  analyze(
    sourceText: string,
    languageId: string,
    apiReferences?: readonly ApiReference[],
    providedRoutes?: ReadonlyMap<string, ReadonlySet<string>>,
  ): ValidationIssue[];
}

const JS_TS_LANGS: ReadonlySet<string> = new Set([
  'typescript',
  'typescriptreact',
  'javascript',
  'javascriptreact',
]);

const PYTHON_LANGS: ReadonlySet<string> = new Set(['python']);

const IGNORE_PRAGMA_REGEX = /(?:\/\/|#)\s*validator-ignore:\s*([a-z0-9_,\s-]+)/i;

/**
 * Deterministic local rule table catching high-signal security and logic flaws offline.
 */
const STATIC_RULES: readonly StaticRule[] = [
  {
    ruleId: 'sec-eval',
    category: 'security',
    severity: 'error',
    languages: JS_TS_LANGS,
    pattern: /\b(?:eval|Function)\s*\(/,
    message: 'Dynamic code execution (`eval` / `Function`) enables code injection.',
  },
  {
    ruleId: 'sec-cmd-injection',
    category: 'security',
    severity: 'error',
    languages: JS_TS_LANGS,
    pattern: /\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/,
    message: 'Shell command built via interpolation/concatenation risks command injection. Use `execFile` with an argument array.',
  },
  {
    ruleId: 'sec-xss-html',
    category: 'security',
    severity: 'error',
    languages: JS_TS_LANGS,
    pattern: /(?:\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML)/,
    message: 'Unsafe HTML sink detected. Sanitize untrusted data or use `textContent`.',
  },
  {
    ruleId: 'sec-sql-interpolation',
    category: 'security',
    severity: 'error',
    pattern:
      /(?:`(?:[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*)\$\{|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
    message: 'SQL query appears dynamically concatenated or interpolated. Use parameterized queries.',
  },
  {
    ruleId: 'sec-weak-hash',
    category: 'security',
    severity: 'warning',
    languages: JS_TS_LANGS,
    pattern: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/i,
    message: 'Weak hash algorithm (`md5`/`sha1`) detected. Prefer `sha256` or stronger.',
  },
  {
    ruleId: 'sec-tls-disabled',
    category: 'security',
    severity: 'error',
    languages: JS_TS_LANGS,
    pattern: /rejectUnauthorized\s*:\s*false/,
    message: 'TLS certificate verification is disabled (`rejectUnauthorized: false`).',
  },
  {
    ruleId: 'sec-hardcoded-secret',
    category: 'security',
    severity: 'error',
    pattern:
      /\b(?:api[_-]?key|client[_-]?secret|jwt[_-]?secret|password|passwd|private[_-]?key|auth[_-]?token)\b\s*[:=]\s*['"][A-Za-z0-9_\-./+=]{12,}['"]/i,
    message: 'Possible hardcoded credential detected. Load secrets from environment variables or a secure vault.',
  },
  {
    ruleId: 'sec-py-pickle',
    category: 'security',
    severity: 'error',
    languages: PYTHON_LANGS,
    pattern: /\bpickle\.loads?\s*\(/,
    message: 'Unsafe `pickle` deserialization can execute arbitrary code on untrusted input.',
  },
  {
    ruleId: 'sec-py-shell-true',
    category: 'security',
    severity: 'error',
    languages: PYTHON_LANGS,
    pattern: /\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True/,
    message: '`subprocess` with `shell=True` risks command injection. Pass an argument list with `shell=False`.',
  },
  {
    ruleId: 'sec-py-yaml-load',
    category: 'security',
    severity: 'warning',
    languages: PYTHON_LANGS,
    pattern: /\byaml\.load\s*\((?![^)]*SafeLoader)/,
    message: 'Use `yaml.safe_load()` instead of `yaml.load()` to prevent arbitrary object construction.',
  },
  {
    ruleId: 'logic-debugger',
    category: 'logic',
    severity: 'warning',
    languages: JS_TS_LANGS,
    pattern: /^\s*debugger\s*;?\s*$/,
    message: 'Leftover `debugger` statement should be removed before committing.',
  },
  {
    ruleId: 'logic-cond-assign',
    category: 'logic',
    severity: 'warning',
    languages: JS_TS_LANGS,
    pattern: /\bif\s*\(\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*(?!=)/,
    message: 'Assignment inside `if (...)` condition. Did you mean `===`?',
  },
];

const EMPTY_CATCH_MULTILINE_REGEX = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g;

/**
 * Zero-latency, strictly offline static analyzer detecting security vulnerabilities,
 * common logic flaws, swallowed errors, and frontend↔backend API contract mismatches.
 */
export class StaticAnalyzer implements IStaticAnalyzer {
  /**
   * {@inheritDoc IStaticAnalyzer.analyze}
   */
  public analyze(
    sourceText: string,
    languageId: string,
    apiReferences: readonly ApiReference[] = [],
    providedRoutes?: ReadonlyMap<string, ReadonlySet<string>>,
  ): ValidationIssue[] {
    const issues: ValidationIssue[] = [];
    const lines = sourceText.split(/\r?\n/);
    let inBlockComment = false;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }

      const trimmed = line.trim();
      if (inBlockComment) {
        if (trimmed.includes('*/')) {
          inBlockComment = false;
        }
        continue;
      }
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) {
          inBlockComment = true;
        }
        continue;
      }
      if (trimmed.startsWith('//') || (languageId === 'python' && trimmed.startsWith('#'))) {
        continue;
      }

      const suppressed = this.collectSuppressedRules(lines, i);
      const codeWithoutLineComment = this.stripTrailingLineComment(line, languageId);

      for (const rule of STATIC_RULES) {
        if (rule.languages && !rule.languages.has(languageId)) {
          continue;
        }
        if (suppressed.has(rule.ruleId)) {
          continue;
        }
        if (rule.pattern.test(codeWithoutLineComment)) {
          issues.push({
            severity: rule.severity,
            line: i + 1,
            category: rule.category,
            ruleId: rule.ruleId,
            source: 'static',
            message: rule.message,
          });
        }
      }
    }

    if (JS_TS_LANGS.has(languageId)) {
      this.detectEmptyCatchBlocks(sourceText, lines, issues);
    }

    if (providedRoutes && providedRoutes.size > 0 && apiReferences.length > 0) {
      this.detectContractMismatches(lines, apiReferences, providedRoutes, issues);
    }

    return issues;
  }

  /**
   * Detects empty `catch {}` blocks that silently swallow runtime errors.
   *
   * @param sourceText - Full document text.
   * @param lines - Lines array for suppression pragma checks.
   * @param issues - Output issue collector.
   */
  private detectEmptyCatchBlocks(
    sourceText: string,
    lines: readonly string[],
    issues: ValidationIssue[],
  ): void {
    EMPTY_CATCH_MULTILINE_REGEX.lastIndex = 0;
    let match: RegExpExecArray | null = EMPTY_CATCH_MULTILINE_REGEX.exec(sourceText);

    while (match !== null) {
      const zeroBasedLine = sourceText.slice(0, match.index).split(/\r?\n/).length - 1;
      const suppressed = this.collectSuppressedRules(lines, zeroBasedLine);
      if (!suppressed.has('logic-empty-catch')) {
        issues.push({
          severity: 'warning',
          line: zeroBasedLine + 1,
          category: 'logic',
          ruleId: 'logic-empty-catch',
          source: 'static',
          message: 'Empty `catch` block swallows errors silently. Log or rethrow the error explicitly.',
        });
      }
      match = EMPTY_CATCH_MULTILINE_REGEX.exec(sourceText);
    }
  }

  /**
   * Cross-checks frontend `fetch`/`axios` calls against indexed backend route providers.
   * Only flags HTTP method mismatches or missing `/api/...` routes when the workspace has
   * already indexed at least one matching backend route prefix to avoid false positives.
   *
   * @param lines - File lines for suppression checks.
   * @param apiReferences - API references extracted from the current file.
   * @param providedRoutes - Workspace-wide route → HTTP method map.
   * @param issues - Output issue collector.
   */
  private detectContractMismatches(
    lines: readonly string[],
    apiReferences: readonly ApiReference[],
    providedRoutes: ReadonlyMap<string, ReadonlySet<string>>,
    issues: ValidationIssue[],
  ): void {
    for (const ref of apiReferences) {
      if (ref.role !== 'consumer' || !ref.routePath.startsWith('/api/')) {
        continue;
      }

      const zeroBasedLine = Math.max(0, ref.line - 1);
      const suppressed = this.collectSuppressedRules(lines, zeroBasedLine);
      const matchedMethods = this.findMatchingRouteMethods(ref.routePath, providedRoutes);

      if (!matchedMethods) {
        if (!suppressed.has('contract-missing-route')) {
          issues.push({
            severity: 'warning',
            line: ref.line,
            category: 'contract-mismatch',
            ruleId: 'contract-missing-route',
            source: 'contract',
            message: `No indexed backend handler found for "${ref.routePath}". Verify the route path or re-index the workspace.`,
          });
        }
        continue;
      }

      if (
        ref.method !== 'UNKNOWN' &&
        !matchedMethods.has(ref.method) &&
        !suppressed.has('contract-method-mismatch')
      ) {
        const expected = Array.from(matchedMethods).sort().join(', ');
        issues.push({
          severity: 'error',
          line: ref.line,
          category: 'contract-mismatch',
          ruleId: 'contract-method-mismatch',
          source: 'contract',
          message: `HTTP method mismatch for "${ref.routePath}": caller uses ${ref.method}, backend registers ${expected}.`,
        });
      }
    }
  }

  /**
   * Matches a consumer route against exact or parameterized backend routes (e.g., `/api/users/:id`).
   *
   * @param consumerPath - Normalized frontend route path.
   * @param providedRoutes - Indexed backend route map.
   * @returns Supported HTTP methods set, or `undefined` when no route pattern matches.
   */
  private findMatchingRouteMethods(
    consumerPath: string,
    providedRoutes: ReadonlyMap<string, ReadonlySet<string>>,
  ): ReadonlySet<string> | undefined {
    const exact = providedRoutes.get(consumerPath);
    if (exact) {
      return exact;
    }

    const consumerSegments = consumerPath.split('/').filter((s) => s.length > 0);
    for (const [providerPath, methods] of providedRoutes.entries()) {
      const providerSegments = providerPath.split('/').filter((s) => s.length > 0);
      if (consumerSegments.length !== providerSegments.length) {
        continue;
      }

      const matches = providerSegments.every((seg, idx) => {
        if (seg.startsWith(':') || seg.startsWith('{')) {
          return true;
        }
        return seg === consumerSegments[idx];
      });
      if (matches) {
        return methods;
      }
    }

    return undefined;
  }

  /**
   * Collects rule IDs suppressed via `validator-ignore:` on the current or immediately preceding line.
   *
   * @param lines - Source lines.
   * @param lineIndex - 0-indexed line under inspection.
   * @returns Set of suppressed lowercase rule IDs.
   */
  private collectSuppressedRules(lines: readonly string[], lineIndex: number): Set<string> {
    const suppressed = new Set<string>();
    const candidates = [lines[lineIndex], lineIndex > 0 ? lines[lineIndex - 1] : undefined];

    for (const candidate of candidates) {
      if (!candidate) {
        continue;
      }
      const match = IGNORE_PRAGMA_REGEX.exec(candidate);
      if (!match?.[1]) {
        continue;
      }
      for (const id of match[1].split(',')) {
        const cleaned = id.trim().toLowerCase();
        if (cleaned.length > 0) {
          suppressed.add(cleaned);
        }
      }
    }

    return suppressed;
  }

  /**
   * Strips trailing single-line comments while preserving URLs like `https://` inside strings.
   *
   * @param line - Source line.
   * @param languageId - Language identifier.
   * @returns Line fragment preceding any unquoted trailing comment.
   */
  private stripTrailingLineComment(line: string, languageId: string): string {
    const marker = languageId === 'python' ? '#' : '//';
    let inSingle = false;
    let inDouble = false;
    let inBacktick = false;

    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      const prev = i > 0 ? line[i - 1] : '';
      if (prev === '\\') {
        continue;
      }
      if (ch === "'" && !inDouble && !inBacktick) {
        inSingle = !inSingle;
      } else if (ch === '"' && !inSingle && !inBacktick) {
        inDouble = !inDouble;
      } else if (ch === '`' && !inSingle && !inDouble) {
        inBacktick = !inBacktick;
      } else if (!inSingle && !inDouble && !inBacktick) {
        if (marker === '#' && ch === '#') {
          return line.slice(0, i);
        }
        if (marker === '//' && ch === '/' && line[i + 1] === '/') {
          return line.slice(0, i);
        }
      }
    }

    return line;
  }
}
