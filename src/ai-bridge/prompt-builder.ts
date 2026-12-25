import * as path from 'path';
import type {
  AstChangeSummary,
  DependentFileContext,
  PatchHunk,
  ValidationIssue,
} from '../context/types';
import { HunkApplier } from '../patcher/hunk-applier';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';

/**
 * Input bundle supplied to {@link PromptBuilder.buildPatchPrompt}.
 */
export interface PatchRequest {
  /** Canonical absolute path of the target file. */
  readonly filePath: string;
  /** Optional workspace root used to render compact relative paths inside prompts. */
  readonly workspaceRoot?: string;
  /** Language identifier (e.g., `typescript`, `python`). */
  readonly languageId: string;
  /** Current file text being validated. */
  readonly sourceText: string;
  /** Symbol delta and unified diff computed by {@link AstParser}. */
  readonly changeSummary: AstChangeSummary;
  /** Related cross-file contracts retrieved from {@link DependencyMap} / hybrid RAG. */
  readonly relatedFiles: readonly DependentFileContext[];
  /** Findings already discovered locally by static/taint/contract analyzers. */
  readonly knownIssues?: readonly ValidationIssue[];
  /** Optional compiler/test feedback fed back during closed-loop APR retries. */
  readonly verificationFeedback?: string;
  /** Learned accepted/rejected patch examples from local {@link FeedbackMemory}. */
  readonly feedbackGuidance?: {
    readonly acceptedPatterns: readonly string[];
    readonly rejectedPatterns: readonly string[];
  };
  /** Optional context window token budget (defaults to `8192`). */
  readonly numCtx?: number;
  /** Hint controlling whether the model focuses on quick detection or surgical patch synthesis. */
  readonly mode: 'validate' | 'patch';
}

/**
 * Deterministic prompt pair handed off to the local Ollama inference client.
 */
export interface BuiltPrompt {
  /** System instructions defining the strict JSON response contract. */
  readonly system: string;
  /** User payload containing compressed file context, diff, and dependency metadata. */
  readonly user: string;
}

/**
 * Validated structured response returned by the local LLM.
 */
export interface PatchProposal {
  /** Concise summary of findings and applied fixes. */
  readonly summary: string;
  /** Detected logic, security, or cross-file contract issues. */
  readonly issues: readonly ValidationIssue[];
  /** Surgical search/replace hunks returned by the model. */
  readonly hunks: readonly PatchHunk[];
  /** Complete patched replacement text (synthesized from hunks or full-file fallback). */
  readonly patchedCode: string;
  /** Whether the proposal modifies the original source text. */
  readonly hasChanges: boolean;
  /** Non-fatal warnings if one or more surgical hunks could not match. */
  readonly hunkConflicts?: readonly string[];
}

/**
 * Contract for transforming AST and dependency context into structured LLM prompts.
 */
export interface IPromptBuilder {
  /**
   * Builds a compact system and user prompt budgeted to 30% diff/rules, 50% AST/RAG context,
   * and 20% reserved output headroom.
   *
   * @param request - File text, AST delta, and dependency context.
   * @returns Structured {@link BuiltPrompt}.
   */
  buildPatchPrompt(request: PatchRequest): BuiltPrompt;

  /**
   * Parses and strictly validates the raw JSON text emitted by the local LLM, preferring
   * surgical search/replace hunks over full-file rewrites when available.
   *
   * @param rawResponse - Raw string returned in Ollama's `response` field.
   * @param originalCode - Original file text used to apply hunks and verify actual changes.
   * @returns Validated {@link PatchProposal}.
   * @throws {ValidatorError} With code `INVALID_MODEL_RESPONSE` if JSON or schema is invalid.
   */
  parsePatchProposal(rawResponse: string, originalCode: string): PatchProposal;
}

const SYSTEM_PROMPT = [
  'You are a strict local-first code validator and surgical self-healing engine.',
  'Analyze the target file for logic flaws, taint/security vulnerabilities, and cross-file contract mismatches.',
  'Prefer minimal targeted edits in "hunks" (exact search/replace snippets with startLine) instead of rewriting the entire file.',
  'Do NOT invent missing imports or external cloud APIs. Preserve existing style and comments.',
  'Respond ONLY with a single valid JSON object matching:',
  '{"summary":"string","issues":[{"severity":"error|warning|info","line":1,"category":"string","message":"string"}],"hunks":[{"search":"exact snippet","replace":"fixed snippet","startLine":1}],"patchedCode":""}',
].join('\n');

/**
 * Builds token-budgeted contextual prompts and parses surgical JSON patch responses.
 */
export class PromptBuilder implements IPromptBuilder {
  private readonly hunkApplier = new HunkApplier();

  /**
   * {@inheritDoc IPromptBuilder.buildPatchPrompt}
   */
  public buildPatchPrompt(request: PatchRequest): BuiltPrompt {
    // Allocate 30% instructions/diff, 50% AST+RAG source context, leaving 20% for output (~3.6 chars/token).
    const totalCharsBudget = Math.max(6000, Math.floor((request.numCtx ?? 8192) * 3.6));
    const maxDiffChars = Math.floor(totalCharsBudget * 0.22);
    const maxContextChars = Math.floor(totalCharsBudget * 0.5);

    const displayPath = request.workspaceRoot
      ? path.relative(request.workspaceRoot, request.filePath)
      : path.basename(request.filePath);

    const changedSymbolsSection = this.formatSymbolChanges(request.changeSummary);
    const dependenciesSection = this.formatDependencies(
      request.relatedFiles,
      request.workspaceRoot,
      Math.floor(maxContextChars * 0.35),
    );
    const diffSection = this.truncate(request.changeSummary.unifiedDiff, maxDiffChars);
    const sourceBudget = Math.max(3000, Math.floor(maxContextChars * 0.65));
    const sourceSection = this.truncate(request.sourceText, sourceBudget);

    const taskInstruction =
      request.mode === 'patch'
        ? 'Identify all defects and return minimal surgical fixes in "hunks" (leave "patchedCode" as "" when hunks suffice).'
        : 'Identify defects; return surgical "hunks" only when a concrete safe fix exists, otherwise leave "hunks": [] and "patchedCode": "".';

    const sections: string[] = [
      `TASK: ${taskInstruction}`,
      `FILE: ${displayPath} (${request.languageId})`,
      `CHANGED SYMBOLS:\n${changedSymbolsSection}`,
    ];

    if (diffSection.length > 0) {
      sections.push(`RECENT DIFF:\n${diffSection}`);
    }

    if (request.knownIssues && request.knownIssues.length > 0) {
      const knownLines = request.knownIssues
        .slice(0, 15)
        .map(
          (issue) =>
            `- [${issue.severity.toUpperCase()}] L${issue.line} (${issue.ruleId ?? issue.category ?? 'check'}): ${issue.message}`,
        )
        .join('\n');
      sections.push(`PRE-DETECTED LOCAL ISSUES (PRIORITIZE FIXING THESE):\n${knownLines}`);
    }

    if (request.verificationFeedback && request.verificationFeedback.trim().length > 0) {
      sections.push(
        `PREVIOUS PATCH FAILED LOCAL VERIFICATION — FIX THESE ERRORS:\n${this.truncate(request.verificationFeedback, 2400)}`,
      );
    }

    if (request.feedbackGuidance) {
      const memoryLines: string[] = [];
      for (const p of request.feedbackGuidance.rejectedPatterns) {
        memoryLines.push(`- AVOID (previously rejected in this repo): ${p}`);
      }
      for (const p of request.feedbackGuidance.acceptedPatterns) {
        memoryLines.push(`- PREFER (previously accepted in this repo): ${p}`);
      }
      if (memoryLines.length > 0) {
        sections.push(`LOCAL REPOSITORY FEEDBACK MEMORY:\n${memoryLines.join('\n')}`);
      }
    }

    if (request.sourceText.length > sourceBudget) {
      const focusSnippets = this.extractPrioritySnippets(
        request.sourceText,
        request.changeSummary,
      );
      if (focusSnippets.length > 0) {
        sections.push(`HIGH-PRIORITY MODIFIED SYMBOLS:\n${focusSnippets}`);
      }
    }

    sections.push(`RELATED WORKSPACE FILES:\n${dependenciesSection}`);
    sections.push(`FULL SOURCE:\n${sourceSection}`);

    return {
      system: SYSTEM_PROMPT,
      user: sections.join('\n\n'),
    };
  }

  /**
   * {@inheritDoc IPromptBuilder.parsePatchProposal}
   */
  public parsePatchProposal(rawResponse: string, originalCode: string): PatchProposal {
    const jsonText = this.extractJsonObject(rawResponse);
    let parsed: unknown;

    try {
      parsed = JSON.parse(jsonText);
    } catch (error: unknown) {
      throw new ValidatorError(
        ValidatorErrorCode.INVALID_MODEL_RESPONSE,
        'Local model output was not valid JSON.',
        { preview: rawResponse.slice(0, 200) },
        error,
      );
    }

    if (!this.isRecord(parsed)) {
      throw new ValidatorError(
        ValidatorErrorCode.INVALID_MODEL_RESPONSE,
        'Local model JSON response must be an object.',
      );
    }

    const summary =
      typeof parsed['summary'] === 'string' && parsed['summary'].trim().length > 0
        ? parsed['summary'].trim()
        : 'Validation completed.';

    const issues = this.parseIssues(parsed['issues']);
    const hunks = this.parseHunks(parsed['hunks']);

    let patchedCode = '';
    let hunkConflicts: string[] | undefined;

    if (hunks.length > 0) {
      const applied = this.hunkApplier.applyHunks(originalCode, hunks);
      if (applied.appliedCount > 0) {
        patchedCode = applied.content;
      }
      if (applied.conflicts.length > 0) {
        hunkConflicts = [...applied.conflicts];
      }
    }

    // Fall back to full-file replacement only when surgical hunks produced no edits.
    if (patchedCode.length === 0 && typeof parsed['patchedCode'] === 'string') {
      patchedCode = parsed['patchedCode'];
    }

    const hasChanges = patchedCode.length > 0 && patchedCode !== originalCode;

    return {
      summary,
      issues,
      hunks,
      patchedCode: hasChanges ? patchedCode : '',
      hasChanges,
      hunkConflicts,
    };
  }

  /**
   * Formats added, modified, and removed AST symbols into a dense bullet list.
   *
   * @param summary - Change summary from {@link AstParser}.
   * @returns Compact human-readable symbol diff description.
   */
  private formatSymbolChanges(summary: AstChangeSummary): string {
    if (summary.isInitialSnapshot) {
      return '- Initial full-file analysis.';
    }

    const lines: string[] = [];
    for (const sym of summary.addedSymbols.slice(0, 10)) {
      lines.push(
        `+ ${sym.kind} ${sym.name} (L${sym.startLine}-L${sym.endLine}, complexity=${sym.complexity})`,
      );
    }
    for (const sym of summary.modifiedSymbols.slice(0, 10)) {
      lines.push(
        `~ ${sym.kind} ${sym.name} (L${sym.startLine}-L${sym.endLine}, complexity=${sym.complexity})`,
      );
    }
    for (const sym of summary.removedSymbols.slice(0, 10)) {
      lines.push(`- ${sym.kind} ${sym.name}`);
    }

    return lines.length > 0 ? lines.join('\n') : '- No structural symbol changes detected.';
  }

  /**
   * Formats related dependency file contracts and optional RAG snippets within a budget.
   *
   * @param relatedFiles - Related context summaries.
   * @param workspaceRoot - Optional root for shortening file paths.
   * @param budgetChars - Maximum character allowance for dependency context.
   * @returns Formatted dependency block.
   */
  private formatDependencies(
    relatedFiles: readonly DependentFileContext[],
    workspaceRoot: string | undefined,
    budgetChars: number,
  ): string {
    if (relatedFiles.length === 0) {
      return '- None indexed yet.';
    }

    const formatted = relatedFiles
      .map((dep) => {
        const display = workspaceRoot
          ? path.relative(workspaceRoot, dep.filePath)
          : path.basename(dep.filePath);
        const exportsText =
          dep.exportedSymbols.length > 0 ? dep.exportedSymbols.slice(0, 10).join(', ') : 'none';
        const sigText =
          dep.signatures.length > 0 ? `\n  sigs: ${dep.signatures.slice(0, 4).join(' | ')}` : '';
        const snippetText = dep.snippet
          ? `\n  snippet: ${this.truncate(dep.snippet, 420)}`
          : '';
        return `- [${dep.relationship}] ${display} (exports: ${exportsText})${sigText}${snippetText}`;
      })
      .join('\n');

    return this.truncate(formatted, budgetChars);
  }

  /**
   * Extracts a raw JSON object even when a local model wraps its output in markdown code fences.
   *
   * @param raw - Raw model output text.
   * @returns Candidate JSON substring.
   * @throws {ValidatorError} If no JSON object delimiters exist.
   */
  private extractJsonObject(raw: string): string {
    const trimmed = raw.trim();
    const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
    const candidate = fenceMatch?.[1]?.trim() ?? trimmed;

    const firstBrace = candidate.indexOf('{');
    const lastBrace = candidate.lastIndexOf('}');
    if (firstBrace === -1 || lastBrace === -1 || lastBrace <= firstBrace) {
      throw new ValidatorError(
        ValidatorErrorCode.INVALID_MODEL_RESPONSE,
        'Local model output did not contain a JSON object.',
        { preview: trimmed.slice(0, 200) },
      );
    }

    return candidate.slice(firstBrace, lastBrace + 1);
  }

  /**
   * Normalizes the `hunks` array from untrusted LLM JSON into strictly typed records.
   *
   * @param rawHunks - Unknown value from parsed JSON `hunks` field.
   * @returns Validated {@link PatchHunk} array.
   */
  private parseHunks(rawHunks: unknown): PatchHunk[] {
    if (!Array.isArray(rawHunks)) {
      return [];
    }

    const result: PatchHunk[] = [];
    for (const item of rawHunks) {
      if (!this.isRecord(item)) {
        continue;
      }
      const search = item['search'];
      const replace = item['replace'];
      if (typeof search !== 'string' || typeof replace !== 'string' || search.length === 0) {
        continue;
      }
      const rawStart = item['startLine'];
      const startLine =
        typeof rawStart === 'number' && Number.isFinite(rawStart) && rawStart >= 1
          ? Math.floor(rawStart)
          : undefined;

      result.push({ search, replace, startLine });
    }
    return result;
  }

  /**
   * Normalizes the `issues` array from untrusted LLM JSON into strictly typed records.
   *
   * @param rawIssues - Unknown value from parsed JSON `issues` field.
   * @returns Validated {@link ValidationIssue} array.
   */
  private parseIssues(rawIssues: unknown): ValidationIssue[] {
    if (!Array.isArray(rawIssues)) {
      return [];
    }

    const result: ValidationIssue[] = [];
    for (const item of rawIssues) {
      if (!this.isRecord(item)) {
        continue;
      }

      const rawMessage = item['message'];
      if (typeof rawMessage !== 'string' || rawMessage.trim().length === 0) {
        continue;
      }

      const rawSeverity = item['severity'];
      const severity: ValidationIssue['severity'] =
        rawSeverity === 'error' || rawSeverity === 'warning' || rawSeverity === 'info'
          ? rawSeverity
          : 'warning';

      const rawLine = item['line'];
      const line =
        typeof rawLine === 'number' && Number.isFinite(rawLine) && rawLine >= 1
          ? Math.floor(rawLine)
          : 1;

      const category = typeof item['category'] === 'string' ? item['category'].trim() : undefined;

      result.push({
        severity,
        line,
        message: rawMessage.trim(),
        category,
        source: 'ai',
      });
    }

    return result;
  }

  /**
   * Extracts the highest-complexity modified/added symbol blocks when a file exceeds the
   * local model character budget so critical context is never lost to truncation.
   *
   * @param sourceText - Complete file source text.
   * @param summary - Change summary containing symbol line ranges and complexity scores.
   * @returns Compact concatenated snippet string.
   */
  private extractPrioritySnippets(sourceText: string, summary: AstChangeSummary): string {
    const lines = sourceText.split(/\r?\n/);
    const candidates = [...summary.modifiedSymbols, ...summary.addedSymbols]
      .sort((a, b) => b.complexity - a.complexity)
      .slice(0, 3);

    const blocks: string[] = [];
    for (const sym of candidates) {
      const slice = lines.slice(Math.max(0, sym.startLine - 1), sym.endLine).join('\n');
      blocks.push(
        `// ${sym.kind} ${sym.name} (L${sym.startLine}-L${sym.endLine})\n${this.truncate(slice, 1800)}`,
      );
    }
    return blocks.join('\n\n');
  }

  /**
   * Truncates text safely to stay within a character budget.
   *
   * @param text - Input text.
   * @param maxChars - Maximum permitted length.
   * @returns Original text or truncated text with explicit marker.
   */
  private truncate(text: string, maxChars: number): string {
    if (text.length <= maxChars) {
      return text;
    }
    return `${text.slice(0, maxChars)}\n/* [truncated for local model context budget] */`;
  }

  /**
   * Runtime type guard narrowing unknown JSON values to plain records.
   *
   * @param value - Unknown value to test.
   * @returns `true` if `value` is a non-null, non-array object.
   */
  private isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }
}
