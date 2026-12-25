import type { PatchHunk } from '../context/types';

/**
 * Outcome of applying one or more surgical {@link PatchHunk} edits to source text.
 */
export interface HunkApplyResult {
  /** Resulting file text after applying all matched hunks. */
  readonly content: string;
  /** Number of hunks successfully located and applied. */
  readonly appliedCount: number;
  /** Human-readable descriptions of hunks that could not be matched uniquely. */
  readonly conflicts: readonly string[];
}

/**
 * Contract for applying surgical search/replace hunks instead of full-file rewrites.
 */
export interface IHunkApplier {
  /**
   * Applies an ordered list of {@link PatchHunk} edits to `originalContent`.
   *
   * @param originalContent - Baseline file text.
   * @param hunks - Search/replace hunks returned by the local LLM.
   * @returns Updated text, applied count, and any unmatched conflict messages.
   */
  applyHunks(originalContent: string, hunks: readonly PatchHunk[]): HunkApplyResult;
}

/**
 * Applies minimal targeted edits using exact matching first and line-whitespace-normalized
 * fuzzy matching second, using `startLine` hints to disambiguate duplicate snippets.
 */
export class HunkApplier implements IHunkApplier {
  /**
   * {@inheritDoc IHunkApplier.applyHunks}
   */
  public applyHunks(originalContent: string, hunks: readonly PatchHunk[]): HunkApplyResult {
    let working = originalContent;
    let appliedCount = 0;
    const conflicts: string[] = [];

    for (let idx = 0; idx < hunks.length; idx += 1) {
      const hunk = hunks[idx];
      if (!hunk || hunk.search.length === 0) {
        conflicts.push(`Hunk #${idx + 1} has an empty search block.`);
        continue;
      }

      const exactResult = this.applyExact(working, hunk);
      if (exactResult !== undefined) {
        working = exactResult;
        appliedCount += 1;
        continue;
      }

      const fuzzyResult = this.applyWhitespaceFuzzy(working, hunk);
      if (fuzzyResult !== undefined) {
        working = fuzzyResult;
        appliedCount += 1;
        continue;
      }

      const preview = hunk.search.split(/\r?\n/)[0]?.slice(0, 60) ?? '';
      conflicts.push(`Hunk #${idx + 1} could not be matched cleanly ("${preview}").`);
    }

    return {
      content: working,
      appliedCount,
      conflicts,
    };
  }

  /**
   * Attempts an exact substring replacement, selecting the occurrence closest to `startLine`
   * when duplicate matches exist.
   *
   * @param content - Current working text.
   * @param hunk - Edit hunk.
   * @returns Updated text on match, or `undefined`.
   */
  private applyExact(content: string, hunk: PatchHunk): string | undefined {
    const indices: number[] = [];
    let cursor = 0;

    while (cursor <= content.length - hunk.search.length) {
      const found = content.indexOf(hunk.search, cursor);
      if (found === -1) {
        break;
      }
      indices.push(found);
      cursor = found + Math.max(1, hunk.search.length);
    }

    if (indices.length === 0) {
      return undefined;
    }

    let chosenIndex = indices[0] ?? 0;
    if (indices.length > 1 && hunk.startLine !== undefined) {
      let bestDistance = Number.POSITIVE_INFINITY;
      for (const candidateIndex of indices) {
        const lineNum = content.slice(0, candidateIndex).split(/\r?\n/).length;
        const distance = Math.abs(lineNum - hunk.startLine);
        if (distance < bestDistance) {
          bestDistance = distance;
          chosenIndex = candidateIndex;
        }
      }
    }

    return (
      content.slice(0, chosenIndex) +
      hunk.replace +
      content.slice(chosenIndex + hunk.search.length)
    );
  }

  /**
   * Attempts a line-based match ignoring leading/trailing whitespace differences so minor
   * indentation drift from small local models does not break valid surgical patches.
   *
   * @param content - Current working text.
   * @param hunk - Edit hunk.
   * @returns Updated text on match, or `undefined`.
   */
  private applyWhitespaceFuzzy(content: string, hunk: PatchHunk): string | undefined {
    const eol = content.includes('\r\n') ? '\r\n' : '\n';
    const docLines = content.split(/\r?\n/);
    const searchLines = hunk.search.split(/\r?\n/);
    const normalizedSearch = searchLines.map((l) => l.trim());

    if (searchLines.length === 0 || searchLines.length > docLines.length) {
      return undefined;
    }

    const matchStarts: number[] = [];
    for (let i = 0; i <= docLines.length - searchLines.length; i += 1) {
      let allMatch = true;
      for (let j = 0; j < searchLines.length; j += 1) {
        if ((docLines[i + j] ?? '').trim() !== normalizedSearch[j]) {
          allMatch = false;
          break;
        }
      }
      if (allMatch) {
        matchStarts.push(i);
      }
    }

    if (matchStarts.length === 0) {
      return undefined;
    }

    let chosenLine = matchStarts[0] ?? 0;
    if (matchStarts.length > 1 && hunk.startLine !== undefined) {
      const targetZero = Math.max(0, hunk.startLine - 1);
      let bestDistance = Number.POSITIVE_INFINITY;
      for (const candidate of matchStarts) {
        const distance = Math.abs(candidate - targetZero);
        if (distance < bestDistance) {
          bestDistance = distance;
          chosenLine = candidate;
        }
      }
    }

    const replaceLines = hunk.replace.split(/\r?\n/);
    const updated = [
      ...docLines.slice(0, chosenLine),
      ...replaceLines,
      ...docLines.slice(chosenLine + searchLines.length),
    ];

    return updated.join(eol);
  }
}
