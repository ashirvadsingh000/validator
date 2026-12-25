import type { IStaticAnalyzer } from '../context/static-analyzer';
import type { PatchRiskLevel, PatchValidationReport } from '../context/types';

/**
 * Contract for evaluating AI-proposed patches for structural integrity and safety.
 */
export interface IPatchValidator {
  /**
   * Evaluates a proposed patch against the original source to detect truncation,
   * syntax corruption, newly introduced static issues, and diff risk.
   *
   * @param originalCode - Source text prior to patching.
   * @param proposedCode - Replacement text returned by the local LLM.
   * @param languageId - Language identifier controlling delimiter and syntax checks.
   * @returns Structured {@link PatchValidationReport}.
   */
  validate(
    originalCode: string,
    proposedCode: string,
    languageId: string,
  ): PatchValidationReport;
}

const PLACEHOLDER_PATTERNS: readonly RegExp[] = [
  /\/\/\s*\.\.\.\s*(?:rest|remaining|existing|unchanged|other|more)\b/i,
  /\/\*\s*\.\.\.\s*(?:rest|remaining|existing|unchanged|other|more)\b/i,
  /#\s*\.\.\.\s*(?:rest|remaining|existing|unchanged|other|more)\b/i,
  /^\s*\.\.\.\s*$/m,
];

const BRACE_CHECK_LANGUAGES: ReadonlySet<string> = new Set([
  'typescript',
  'typescriptreact',
  'javascript',
  'javascriptreact',
  'go',
  'rust',
  'java',
  'csharp',
  'c',
  'cpp',
  'json',
]);

/**
 * Performs deterministic pre-flight validation on AI-generated patches before they are
 * previewed side-by-side or written to disk.
 */
export class PatchValidator implements IPatchValidator {
  private readonly staticAnalyzer: IStaticAnalyzer;

  /**
   * Constructs a new {@link PatchValidator}.
   *
   * @param staticAnalyzer - Offline analyzer comparing security/logic issues before and after patching.
   */
  public constructor(staticAnalyzer: IStaticAnalyzer) {
    this.staticAnalyzer = staticAnalyzer;
  }

  /**
   * {@inheritDoc IPatchValidator.validate}
   */
  public validate(
    originalCode: string,
    proposedCode: string,
    languageId: string,
  ): PatchValidationReport {
    const blockingErrors: string[] = [];
    const warnings: string[] = [];

    if (proposedCode.trim().length === 0) {
      blockingErrors.push('Proposed patch is empty.');
    }

    for (const pattern of PLACEHOLDER_PATTERNS) {
      if (pattern.test(proposedCode) && !pattern.test(originalCode)) {
        blockingErrors.push(
          'Proposed patch contains truncated placeholder text (e.g., "// ... rest of code").',
        );
        break;
      }
    }

    const originalLines = originalCode.split(/\r?\n/);
    const proposedLines = proposedCode.split(/\r?\n/);
    const { linesAdded, linesRemoved } = this.computeLineDelta(originalLines, proposedLines);

    // Flag dramatic unexpected file shrinkage that commonly indicates local model context cutoff.
    if (originalLines.length >= 25) {
      const ratio = proposedLines.length / originalLines.length;
      if (ratio < 0.2) {
        blockingErrors.push(
          `Proposed patch shrinks file from ${originalLines.length} to ${proposedLines.length} lines (>80% loss).`,
        );
      } else if (ratio < 0.45) {
        warnings.push(
          `Large line-count reduction (${originalLines.length} -> ${proposedLines.length} lines). Review carefully.`,
        );
      }
    }

    if (languageId === 'json') {
      try {
        JSON.parse(proposedCode);
      } catch {
        blockingErrors.push('Proposed JSON patch is not syntactically valid JSON.');
      }
    } else if (BRACE_CHECK_LANGUAGES.has(languageId)) {
      const balanceError = this.checkBalancedDelimiters(proposedCode);
      const originalBalanceError = this.checkBalancedDelimiters(originalCode);
      // Only block when the patch introduces a new delimiter imbalance.
      if (balanceError && !originalBalanceError) {
        blockingErrors.push(balanceError);
      }
    }

    const beforeIssues = this.staticAnalyzer.analyze(originalCode, languageId);
    const afterIssues = this.staticAnalyzer.analyze(proposedCode, languageId);
    const beforeCounts = this.countByRule(beforeIssues.map((i) => i.ruleId ?? i.message));
    const afterCounts = this.countByRule(afterIssues.map((i) => i.ruleId ?? i.message));

    let staticIssuesResolved = 0;
    let staticIssuesIntroduced = 0;

    const allKeys = new Set<string>([...beforeCounts.keys(), ...afterCounts.keys()]);
    for (const key of allKeys) {
      const before = beforeCounts.get(key) ?? 0;
      const after = afterCounts.get(key) ?? 0;
      if (after < before) {
        staticIssuesResolved += before - after;
      } else if (after > before) {
        staticIssuesIntroduced += after - before;
      }
    }

    if (staticIssuesIntroduced > 0) {
      warnings.push(
        `Proposed patch introduces ${staticIssuesIntroduced} new static warning/error finding(s).`,
      );
    }

    const churn = linesAdded + linesRemoved;
    if (churn > 120) {
      warnings.push(`Patch modifies ${churn} lines; inspect carefully before accepting.`);
    }

    const confidenceScore = this.computeConfidenceScore({
      hasBlockingErrors: blockingErrors.length > 0,
      warningCount: warnings.length,
      staticIssuesResolved,
      staticIssuesIntroduced,
      churn,
    });

    const riskLevel: PatchRiskLevel =
      blockingErrors.length > 0 || staticIssuesIntroduced > 0 || warnings.length >= 2
        ? 'high'
        : warnings.length === 1 || churn > 40
          ? 'medium'
          : 'low';

    return {
      isSafe: blockingErrors.length === 0,
      confidenceScore,
      riskLevel,
      linesAdded,
      linesRemoved,
      staticIssuesResolved,
      staticIssuesIntroduced,
      blockingErrors,
      warnings,
    };
  }

  /**
   * Computes added/removed line counts using multiset difference so large files stay O(n).
   *
   * @param originalLines - Lines before patch.
   * @param proposedLines - Lines after patch.
   * @returns Approximate counts of added and removed lines.
   */
  private computeLineDelta(
    originalLines: readonly string[],
    proposedLines: readonly string[],
  ): { readonly linesAdded: number; readonly linesRemoved: number } {
    const counts = new Map<string, number>();
    for (const line of originalLines) {
      counts.set(line, (counts.get(line) ?? 0) + 1);
    }

    let linesAdded = 0;
    for (const line of proposedLines) {
      const remaining = counts.get(line) ?? 0;
      if (remaining > 0) {
        counts.set(line, remaining - 1);
      } else {
        linesAdded += 1;
      }
    }

    let linesRemoved = 0;
    for (const remaining of counts.values()) {
      linesRemoved += remaining;
    }

    return { linesAdded, linesRemoved };
  }

  /**
   * Checks that `()`, `[]`, and `{}` delimiters balance cleanly outside strings and comments.
   *
   * @param code - Source code text.
   * @returns Error message if imbalanced, or `undefined` if balanced.
   */
  private checkBalancedDelimiters(code: string): string | undefined {
    const stack: string[] = [];
    const expectedClose: Readonly<Record<string, string>> = {
      '(': ')',
      '[': ']',
      '{': '}',
    };
    const closingSet: ReadonlySet<string> = new Set([')', ']', '}']);

    let inLineComment = false;
    let inBlockComment = false;
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;

    for (let i = 0; i < code.length; i += 1) {
      const ch = code[i];
      const next = i + 1 < code.length ? code[i + 1] : '';
      const prev = i > 0 ? code[i - 1] : '';

      if (inLineComment) {
        if (ch === '\n') {
          inLineComment = false;
        }
        continue;
      }
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          i += 1;
        }
        continue;
      }
      if (inSingle) {
        if (ch === "'" && prev !== '\\') {
          inSingle = false;
        }
        continue;
      }
      if (inDouble) {
        if (ch === '"' && prev !== '\\') {
          inDouble = false;
        }
        continue;
      }
      if (inTemplate) {
        if (ch === '`' && prev !== '\\') {
          inTemplate = false;
        }
        continue;
      }

      if (ch === '/' && next === '/') {
        inLineComment = true;
        i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        i += 1;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === '`') {
        inTemplate = true;
        continue;
      }

      if (ch !== undefined && ch in expectedClose) {
        stack.push(expectedClose[ch] ?? '');
      } else if (ch !== undefined && closingSet.has(ch)) {
        const expected = stack.pop();
        if (expected !== ch) {
          return `Unbalanced delimiter "${ch}" detected in proposed patch.`;
        }
      }
    }

    if (stack.length > 0) {
      const unclosed = stack[stack.length - 1] ?? '';
      return `Proposed patch leaves delimiter expecting "${unclosed}" unclosed.`;
    }

    return undefined;
  }

  /**
   * Builds a frequency table keyed by rule identifier.
   *
   * @param keys - List of rule IDs.
   * @returns Frequency map.
   */
  private countByRule(keys: readonly string[]): Map<string, number> {
    const map = new Map<string, number>();
    for (const key of keys) {
      map.set(key, (map.get(key) ?? 0) + 1);
    }
    return map;
  }

  /**
   * Computes a bounded 0–100 confidence score combining structural safety, issue resolution,
   * and patch compactness.
   *
   * @param input - Scoring factors.
   * @returns Integer confidence score in `[0, 100]`.
   */
  private computeConfidenceScore(input: {
    readonly hasBlockingErrors: boolean;
    readonly warningCount: number;
    readonly staticIssuesResolved: number;
    readonly staticIssuesIntroduced: number;
    readonly churn: number;
  }): number {
    if (input.hasBlockingErrors) {
      return 15;
    }

    let score = 88;
    score += Math.min(12, input.staticIssuesResolved * 6);
    score -= input.warningCount * 10;
    score -= input.staticIssuesIntroduced * 18;
    if (input.churn > 100) {
      score -= 10;
    } else if (input.churn > 40) {
      score -= 4;
    }

    return Math.min(100, Math.max(0, score));
  }
}
