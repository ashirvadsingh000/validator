import type { ParsedSymbol, ValidationIssue } from './types';

/**
 * Contract for lightweight intraprocedural taint-flow analysis within function scopes.
 */
export interface ITaintAnalyzer {
  /**
   * Traces untrusted input sources through variable assignments and checks whether tainted
   * values flow unsanitized into dangerous sinks inside each function block.
   *
   * @param sourceText - File contents to scan.
   * @param languageId - Language identifier (JS/TS or Python).
   * @param symbols - Parsed function/method boundaries from {@link AstParser}.
   * @returns Deduplicated taint-flow {@link ValidationIssue} findings.
   */
  analyze(
    sourceText: string,
    languageId: string,
    symbols: readonly ParsedSymbol[],
  ): ValidationIssue[];
}

interface SinkDefinition {
  readonly ruleId: string;
  readonly regex: RegExp;
  readonly label: string;
}

const JS_TS_LANGS: ReadonlySet<string> = new Set([
  'typescript',
  'typescriptreact',
  'javascript',
  'javascriptreact',
]);

const SOURCE_REGEX_JS =
  /\b(?:req\.(?:query|body|params|headers|cookies)|request\.(?:args|form|json|headers)|window\.location(?:\.search|\.hash|\.href)?|document\.cookie|process\.argv|event\.data)\b/;

const SOURCE_REGEX_PY =
  /\b(?:request\.(?:args|form|json|values|headers|cookies)|sys\.argv|input\s*\()/;

const SANITIZER_REGEX =
  /\b(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|escapeHtml|DOMPurify\.sanitize|sanitizeWorkspacePath|sanitizeAgainstRoots|path\.basename|validator\.escape|shlex\.quote|html\.escape|int|float)\s*\(/;

const JS_SINKS: readonly SinkDefinition[] = [
  { ruleId: 'taint-sql-injection', regex: /\b(?:db|pool|client|knex|connection)\.query\s*\((.+)\)/, label: 'SQL query sink' },
  { ruleId: 'taint-cmd-injection', regex: /\b(?:child_process\.)?exec(?:Sync)?\s*\((.+)\)/, label: 'shell execution sink' },
  { ruleId: 'taint-code-exec', regex: /\b(?:eval|Function)\s*\((.+)\)/, label: 'dynamic code execution sink' },
  { ruleId: 'taint-xss', regex: /\.(?:innerHTML|outerHTML)\s*=\s*(.+)/, label: 'HTML injection sink' },
  { ruleId: 'taint-path-traversal', regex: /\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync)\s*\(([^,)]+)/, label: 'filesystem path sink' },
];

const PY_SINKS: readonly SinkDefinition[] = [
  { ruleId: 'taint-sql-injection', regex: /\bcursor\.execute\s*\((.+)\)/, label: 'SQL execution sink' },
  { ruleId: 'taint-cmd-injection', regex: /\b(?:os\.system|subprocess\.(?:run|Popen|call))\s*\((.+)\)/, label: 'shell execution sink' },
  { ruleId: 'taint-code-exec', regex: /\beval\s*\((.+)\)/, label: 'dynamic code execution sink' },
];

const ASSIGN_JS_REGEX = /^\s*(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$/;
const ASSIGN_PY_REGEX = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/;
const IGNORE_PRAGMA_REGEX = /(?:\/\/|#)\s*validator-ignore:\s*([a-z0-9_,\s-]+)/i;

/**
 * Performs fast intraprocedural taint tracking per function scope (`source → propagation → sink`)
 * to catch multi-line injection flows that single-line regex checks miss.
 */
export class TaintAnalyzer implements ITaintAnalyzer {
  /**
   * {@inheritDoc ITaintAnalyzer.analyze}
   */
  public analyze(
    sourceText: string,
    languageId: string,
    symbols: readonly ParsedSymbol[],
  ): ValidationIssue[] {
    const isJsTs = JS_TS_LANGS.has(languageId);
    const isPython = languageId === 'python';
    if (!isJsTs && !isPython) {
      return [];
    }

    const lines = sourceText.split(/\r?\n/);
    const scopes = this.resolveScopes(symbols, lines.length);
    const sourceRegex = isPython ? SOURCE_REGEX_PY : SOURCE_REGEX_JS;
    const assignRegex = isPython ? ASSIGN_PY_REGEX : ASSIGN_JS_REGEX;
    const sinks = isPython ? PY_SINKS : JS_SINKS;
    const findings: ValidationIssue[] = [];
    const seen = new Set<string>();

    for (const scope of scopes) {
      const tainted = new Map<string, number>();

      for (let lineIdx = scope.startLine - 1; lineIdx < scope.endLine; lineIdx += 1) {
        const line = lines[lineIdx];
        if (line === undefined) {
          continue;
        }
        const trimmed = line.trim();
        if (trimmed.length === 0 || trimmed.startsWith('//') || trimmed.startsWith('#')) {
          continue;
        }

        const suppressed = this.collectSuppressed(lines, lineIdx);

        // Step 1: Check dangerous sinks before updating taint for the same line.
        for (const sink of sinks) {
          if (suppressed.has(sink.ruleId)) {
            continue;
          }
          const sinkMatch = sink.regex.exec(line);
          const argExpr = sinkMatch?.[1];
          if (!argExpr || SANITIZER_REGEX.test(argExpr)) {
            continue;
          }

          const directSource = sourceRegex.test(argExpr);
          const taintedVar = this.findTaintedIdentifier(argExpr, tainted);
          if (directSource || taintedVar !== undefined) {
            const key = `${sink.ruleId}:${lineIdx + 1}`;
            if (!seen.has(key)) {
              seen.add(key);
              const originText =
                taintedVar !== undefined
                  ? `tainted variable "${taintedVar}" (from line ${tainted.get(taintedVar)})`
                  : 'untrusted input source';
              findings.push({
                severity: 'error',
                line: lineIdx + 1,
                category: 'taint',
                ruleId: sink.ruleId,
                source: 'taint',
                message: `Potential injection flow: ${originText} reaches ${sink.label} without sanitization.`,
              });
            }
          }
        }

        // Step 2: Propagate or clear taint across simple variable assignments.
        const assignMatch = assignRegex.exec(line);
        const varName = assignMatch?.[1];
        const rhsExpr = assignMatch?.[2];
        if (!varName || !rhsExpr) {
          continue;
        }
        // Ignore equality comparisons or control keywords accidentally matching assignment syntax.
        if (rhsExpr.startsWith('=') || varName === 'if' || varName === 'return') {
          continue;
        }

        if (SANITIZER_REGEX.test(rhsExpr)) {
          tainted.delete(varName);
          continue;
        }

        if (sourceRegex.test(rhsExpr)) {
          tainted.set(varName, lineIdx + 1);
          continue;
        }

        const propagatedFrom = this.findTaintedIdentifier(rhsExpr, tainted);
        if (propagatedFrom !== undefined) {
          tainted.set(varName, tainted.get(propagatedFrom) ?? lineIdx + 1);
        }
      }
    }

    return findings;
  }

  /**
   * Builds non-overlapping analysis scopes from parsed functions/methods, falling back to
   * the whole file when no functions were parsed (e.g., top-level scripts).
   *
   * @param symbols - Parsed structural symbols.
   * @param totalLines - Total line count of the file.
   * @returns Scopes with 1-indexed inclusive ranges.
   */
  private resolveScopes(
    symbols: readonly ParsedSymbol[],
    totalLines: number,
  ): Array<{ readonly startLine: number; readonly endLine: number }> {
    const fnScopes = symbols
      .filter((s) => s.kind === 'function' || s.kind === 'method' || s.kind === 'variable')
      .map((s) => ({
        startLine: Math.max(1, s.startLine),
        endLine: Math.min(totalLines, Math.max(s.startLine, s.endLine)),
      }));

    return fnScopes.length > 0 ? fnScopes : [{ startLine: 1, endLine: Math.max(1, totalLines) }];
  }

  /**
   * Tests whether any tracked tainted variable appears as a standalone identifier inside `expr`,
   * stripping plain quoted string literals first so column names like `"WHERE id = "` do not
   * falsely match a tainted variable named `id`.
   *
   * @param expr - Right-hand side or sink argument expression.
   * @param tainted - Currently tainted variable map in scope.
   * @returns Matching variable name or `undefined`.
   */
  private findTaintedIdentifier(
    expr: string,
    tainted: ReadonlyMap<string, number>,
  ): string | undefined {
    // Replace non-interpolated single/double-quoted literals with spaces; keep `${...}` contents.
    const codeOnly = expr
      .replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, '""')
      .replace(/`([^`]*)`/g, (_full, inner: string) => {
        const interpolations: string[] = [];
        const interpRegex = /\$\{([^}]*)\}/g;
        let match: RegExpExecArray | null = interpRegex.exec(inner);
        while (match !== null) {
          if (match[1]) {
            interpolations.push(match[1]);
          }
          match = interpRegex.exec(inner);
        }
        return interpolations.join(' ');
      });

    for (const varName of tainted.keys()) {
      const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(`\\b${escaped}\\b`);
      if (regex.test(codeOnly)) {
        return varName;
      }
    }
    return undefined;
  }

  /**
   * Extracts inline suppression rule IDs from the current or preceding line.
   *
   * @param lines - Source lines.
   * @param lineIdx - 0-indexed line under analysis.
   * @returns Set of suppressed rule IDs.
   */
  private collectSuppressed(lines: readonly string[], lineIdx: number): Set<string> {
    const suppressed = new Set<string>();
    const candidates = [lines[lineIdx], lineIdx > 0 ? lines[lineIdx - 1] : undefined];
    for (const candidate of candidates) {
      if (!candidate) {
        continue;
      }
      const match = IGNORE_PRAGMA_REGEX.exec(candidate);
      if (!match?.[1]) {
        continue;
      }
      for (const rawId of match[1].split(',')) {
        const cleaned = rawId.trim().toLowerCase();
        if (cleaned.length > 0) {
          suppressed.add(cleaned);
        }
      }
    }
    return suppressed;
  }
}
