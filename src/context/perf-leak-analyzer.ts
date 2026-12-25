import type { ValidationIssue } from './types';

/**
 * Contract for deterministic performance anti-pattern and memory-leak detection.
 */
export interface IPerfLeakAnalyzer {
  /**
   * Scans source code offline for N+1 queries/fetches inside loops, nested O(n^2) loops,
   * synchronous blocking I/O inside async functions, unbounded module caches, and missing
   * listener/timer cleanup.
   *
   * @param sourceText - File contents to scan.
   * @param languageId - Language identifier.
   * @returns Array of {@link ValidationIssue} performance/leak diagnostics.
   */
  analyze(sourceText: string, languageId: string): ValidationIssue[];
}

const JS_TS_LANGS: ReadonlySet<string> = new Set([
  'typescript',
  'typescriptreact',
  'javascript',
  'javascriptreact',
]);

const LOOP_START_REGEX = /^\s*(?:for\s*\(|while\s*\(|\.forEach\s*\()/;
const ASYNC_IO_IN_LOOP_REGEX = /\bawait\s+(?:fetch|axios\.[a-z]+|[A-Za-z0-9_]+\.(?:query|findOne|findMany|save|update|delete))\s*\(/;
const SYNC_FS_REGEX = /\bfs\.(?:readFileSync|writeFileSync|statSync|readdirSync|existsSync)\s*\(/;
const IGNORE_PRAGMA_REGEX = /(?:\/\/|#)\s*validator-ignore:\s*([a-z0-9_,\s-]+)/i;

/**
 * Catches production performance regressions and slow memory leaks deterministically without
 * waiting on a local LLM.
 */
export class PerfLeakAnalyzer implements IPerfLeakAnalyzer {
  /**
   * {@inheritDoc IPerfLeakAnalyzer.analyze}
   */
  public analyze(sourceText: string, languageId: string): ValidationIssue[] {
    if (!JS_TS_LANGS.has(languageId)) {
      return [];
    }

    const lines = sourceText.split(/\r?\n/);
    const issues: ValidationIssue[] = [];
    let braceDepth = 0;
    const loopDepthStack: number[] = [];
    const asyncFnDepthStack: number[] = [];

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }
      const trimmed = line.trim();
      if (trimmed.length === 0 || trimmed.startsWith('//') || trimmed.startsWith('*')) {
        continue;
      }

      const suppressed = this.collectSuppressed(lines, i);

      if (/\basync\s+(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*\()/.test(line)) {
        asyncFnDepthStack.push(braceDepth);
      }

      // 1. Nested loops (O(n^2) risk) and N+1 async calls inside loops.
      if (LOOP_START_REGEX.test(line)) {
        if (loopDepthStack.length >= 1 && !suppressed.has('perf-nested-loop')) {
          issues.push({
            severity: 'info',
            line: i + 1,
            category: 'perf',
            ruleId: 'perf-nested-loop',
            source: 'perf',
            message: 'Nested loop detected (potential O(n²) scaling). Consider a Map/Set lookup if iterating collections.',
          });
        }
        loopDepthStack.push(braceDepth);
      }

      if (loopDepthStack.length >= 1 && ASYNC_IO_IN_LOOP_REGEX.test(line) && !suppressed.has('perf-n-plus-one')) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'perf',
          ruleId: 'perf-n-plus-one',
          source: 'perf',
          message: 'Awaited network/database call inside loop (N+1 pattern). Batch queries or run bounded `Promise.all`.',
        });
      }

      // 2. Blocking synchronous filesystem I/O inside async functions.
      if (asyncFnDepthStack.length >= 1 && SYNC_FS_REGEX.test(line) && !suppressed.has('perf-sync-io-in-async')) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'perf',
          ruleId: 'perf-sync-io-in-async',
          source: 'perf',
          message: 'Synchronous `fs.*Sync` call inside an `async` function blocks the event loop. Prefer `fs.promises`.',
        });
      }

      // Update brace depth tracking for lexical scopes.
      for (const ch of line) {
        if (ch === '{') {
          braceDepth += 1;
        } else if (ch === '}') {
          braceDepth = Math.max(0, braceDepth - 1);
          while (loopDepthStack.length > 0 && (loopDepthStack[loopDepthStack.length - 1] ?? 0) >= braceDepth) {
            loopDepthStack.pop();
          }
          while (asyncFnDepthStack.length > 0 && (asyncFnDepthStack[asyncFnDepthStack.length - 1] ?? 0) >= braceDepth) {
            asyncFnDepthStack.pop();
          }
        }
      }
    }

    // 3. File-level memory leak checks (missing cleanup counterparts).
    this.detectMissingCleanup(sourceText, lines, issues);
    this.detectUnboundedCaches(lines, issues);

    return issues;
  }

  /**
   * Flags `addEventListener` / `setInterval` lacking corresponding cleanup calls anywhere in the file.
   */
  private detectMissingCleanup(
    sourceText: string,
    lines: readonly string[],
    issues: ValidationIssue[],
  ): void {
    const addListenerIdx = lines.findIndex((l) => /\baddEventListener\s*\(/.test(l));
    if (addListenerIdx !== -1 && !/\bremoveEventListener\s*\(|\bAbortController\b|\bsignal\b/.test(sourceText)) {
      if (!this.collectSuppressed(lines, addListenerIdx).has('leak-missing-remove-listener')) {
        issues.push({
          severity: 'warning',
          line: addListenerIdx + 1,
          category: 'memory-leak',
          ruleId: 'leak-missing-remove-listener',
          source: 'perf',
          message: '`addEventListener` has no matching `removeEventListener` or `AbortController` signal in this file.',
        });
      }
    }

    const intervalIdx = lines.findIndex((l) => /\bsetInterval\s*\(/.test(l));
    if (intervalIdx !== -1 && !/\bclearInterval\s*\(/.test(sourceText)) {
      if (!this.collectSuppressed(lines, intervalIdx).has('leak-missing-clear-interval')) {
        issues.push({
          severity: 'warning',
          line: intervalIdx + 1,
          category: 'memory-leak',
          ruleId: 'leak-missing-clear-interval',
          source: 'perf',
          message: '`setInterval` registered without a corresponding `clearInterval` cleanup call.',
        });
      }
    }
  }

  /**
   * Flags module-level `Map`/`Set` caches that grow via `.set`/`.add` with no eviction calls.
   */
  private detectUnboundedCaches(lines: readonly string[], issues: ValidationIssue[]): void {
    const fullText = lines.join('\n');
    const cacheRegex = /^(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*(?:cache|Cache|store|Store))\s*=\s*new\s+(Map|Set)\b/;

    for (let i = 0; i < lines.length; i += 1) {
      const match = cacheRegex.exec(lines[i] ?? '');
      const name = match?.[1];
      if (!name) {
        continue;
      }
      if (this.collectSuppressed(lines, i).has('leak-unbounded-cache')) {
        continue;
      }
      const hasMutation = new RegExp(`\\b${name}\\.(?:set|add)\\s*\\(`).test(fullText);
      const hasEviction = new RegExp(`\\b${name}\\.(?:delete|clear)\\s*\\(`).test(fullText);
      if (hasMutation && !hasEviction) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'memory-leak',
          ruleId: 'leak-unbounded-cache',
          source: 'perf',
          message: `Module-level cache "${name}" inserts entries without any \`.delete()\` or \`.clear()\` eviction.`,
        });
      }
    }
  }

  /**
   * Extracts inline `validator-ignore:` rule IDs from current or previous line.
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
