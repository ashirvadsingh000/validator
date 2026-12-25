import * as path from 'path';
import type { AstChangeSummary, DependentFileContext, ValidationIssue } from '../context/types';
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
  /** Related cross-file contracts retrieved from {@link DependencyMap}. */
  readonly relatedFiles: readonly DependentFileContext[];
  /** Findings already discovered locally by static/contract analyzers to guide patching. */
  readonly knownIssues?: readonly ValidationIssue[];
  /** Hint controlling whether the model focuses on quick issue detection or full patch synthesis. */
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
  /** Complete patched replacement text for the target file (empty string if no changes needed). */
  readonly patchedCode: string;
  /** Whether the proposal modifies the original source text. */
  readonly hasChanges: boolean;
}

/**
 * Contract for transforming AST and dependency context into structured LLM prompts.
 */
export interface IPromptBuilder {
  /**
   * Builds a compact system and user prompt suitable for local coding models.
   *
   * @param request - File text, AST delta, and dependency context.
   * @returns Structured {@link BuiltPrompt}.
   */
  buildPatchPrompt(request: PatchRequest): BuiltPrompt;

  /**
   * Parses and strictly validates the raw JSON text emitted by the local LLM.
   *
   * @param rawResponse - Raw string returned in Ollama's `response` field.
   * @param originalCode - Original file text used to determine whether the patch makes changes.
   * @returns Validated {@link PatchProposal}.
   * @throws {ValidatorError} With code `INVALID_MODEL_RESPONSE` if JSON or schema is invalid.
   */
  parsePatchProposal(rawResponse: string, originalCode: string): PatchProposal;
}

/**
 * Character budget caps keeping prompts responsive on consumer CPU/GPU hardware.
 */
const MAX_SOURCE_CHARS = 18000;
const MAX_DIFF_CHARS = 4000;

const SYSTEM_PROMPT = [
  'You are a strict local-first code validator and self-healing patch engine.',
  'Analyze the target file for logic flaws, security vulnerabilities (injection, traversal, unhandled errors), and cross-file contract mismatches.',
  'Do NOT invent missing imports or external cloud APIs. Preserve existing style and comments.',
  'Respond ONLY with a single valid JSON object matching this exact schema:',
  '{"summary":"string","issues":[{"severity":"error|warning|info","line":1,"category":"string","message":"string"}],"patchedCode":"full corrected file contents or empty string when no fix is needed"}',
].join('\n');

/**
 * Builds compressed contextual prompts and validates structured JSON patch responses.
 */
export class PromptBuilder implements IPromptBuilder {
  /**
   * {@inheritDoc IPromptBuilder.buildPatchPrompt}
   */
  public buildPatchPrompt(request: PatchRequest): BuiltPrompt {
    const displayPath = request.workspaceRoot
      ? path.relative(request.workspaceRoot, request.filePath)
      : path.basename(request.filePath);

    const changedSymbolsSection = this.formatSymbolChanges(request.changeSummary);
    const dependenciesSection = this.formatDependencies(
      request.relatedFiles,
      request.workspaceRoot,
    );
    const diffSection = this.truncate(request.changeSummary.unifiedDiff, MAX_DIFF_CHARS);
    const sourceSection = this.truncate(request.sourceText, MAX_SOURCE_CHARS);

    const taskInstruction =
      request.mode === 'patch'
        ? 'Identify all defects and return the complete fixed file in "patchedCode".'
        : 'Identify defects; return "patchedCode" only when a concrete safe fix exists, otherwise "".';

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

    if (request.sourceText.length > MAX_SOURCE_CHARS) {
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
    const patchedCode =
      typeof parsed['patchedCode'] === 'string' ? parsed['patchedCode'] : '';
    const hasChanges = patchedCode.length > 0 && patchedCode !== originalCode;

    return {
      summary,
      issues,
      patchedCode: hasChanges ? patchedCode : '',
      hasChanges,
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
      lines.push(`+ ${sym.kind} ${sym.name} (L${sym.startLine}-L${sym.endLine}, complexity=${sym.complexity})`);
    }
    for (const sym of summary.modifiedSymbols.slice(0, 10)) {
      lines.push(`~ ${sym.kind} ${sym.name} (L${sym.startLine}-L${sym.endLine}, complexity=${sym.complexity})`);
    }
    for (const sym of summary.removedSymbols.slice(0, 10)) {
      lines.push(`- ${sym.kind} ${sym.name}`);
    }

    return lines.length > 0 ? lines.join('\n') : '- No structural symbol changes detected.';
  }

  /**
   * Formats related dependency file contracts into a compact overview.
   *
   * @param relatedFiles - Related context summaries.
   * @param workspaceRoot - Optional root for shortening file paths.
   * @returns Formatted dependency block.
   */
  private formatDependencies(
    relatedFiles: readonly DependentFileContext[],
    workspaceRoot?: string,
  ): string {
    if (relatedFiles.length === 0) {
      return '- None indexed yet.';
    }

    return relatedFiles
      .map((dep) => {
        const display = workspaceRoot ? path.relative(workspaceRoot, dep.filePath) : path.basename(dep.filePath);
        const exportsText =
          dep.exportedSymbols.length > 0 ? dep.exportedSymbols.slice(0, 10).join(', ') : 'none';
        const sigText =
          dep.signatures.length > 0
            ? `\n  sigs: ${dep.signatures.slice(0, 4).join(' | ')}`
            : '';
        return `- [${dep.relationship}] ${display} (exports: ${exportsText})${sigText}`;
      })
      .join('\n');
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
      blocks.push(`// ${sym.kind} ${sym.name} (L${sym.startLine}-L${sym.endLine})\n${this.truncate(slice, 1800)}`);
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
