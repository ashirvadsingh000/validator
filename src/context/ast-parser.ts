import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createTwoFilesPatch } from 'diff';
import type * as vscode from 'vscode';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import { ILogger } from '../utils/logger';
import type { ISyntaxTreeEngine } from './tree-sitter-adapter';
import type {
  ApiReference,
  AstChangeSummary,
  FileAstSnapshot,
  ParsedImport,
  ParsedSymbol,
  SymbolKind,
} from './types';

/**
 * Contract for syntax analysis, symbol diffing, and temporary AST cache management.
 */
export interface IAstParser extends vscode.Disposable {
  /**
   * Parses source code into a structured {@link FileAstSnapshot} and updates the local cache.
   *
   * @param filePath - Canonical absolute path of the file being analyzed.
   * @param sourceText - Current textual contents of the file.
   * @param languageId - Language identifier (e.g., `typescript`, `python`, `go`).
   * @returns Parsed {@link FileAstSnapshot} and delta against the prior cached snapshot.
   * @throws {ValidatorError} With code `AST_PARSE_ERROR` if analysis fails.
   */
  parseAndDiff(
    filePath: string,
    sourceText: string,
    languageId: string,
  ): { readonly snapshot: FileAstSnapshot; readonly changeSummary: AstChangeSummary };

  /**
   * Returns the latest cached snapshot for a file, if available.
   *
   * @param filePath - Canonical absolute file path.
   * @returns Cached snapshot or `undefined`.
   */
  getSnapshot(filePath: string): FileAstSnapshot | undefined;

  /**
   * Returns a read-only view of all snapshots currently cached in memory.
   *
   * @returns Map of canonical file paths to snapshots.
   */
  getAllSnapshots(): ReadonlyMap<string, FileAstSnapshot>;

  /**
   * Evicts a file's snapshot from memory and removes its temporary cache file.
   *
   * @param filePath - Canonical absolute file path.
   */
  removeSnapshot(filePath: string): void;
}

/**
 * Regex rule matching a language declaration header and capturing the symbol name.
 */
interface DeclarationPattern {
  readonly kind: SymbolKind;
  readonly regex: RegExp;
  readonly nameGroup: number;
}

const JS_TS_PATTERNS: readonly DeclarationPattern[] = [
  {
    kind: 'function',
    regex: /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/,
    nameGroup: 1,
  },
  {
    kind: 'class',
    regex: /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/,
    nameGroup: 1,
  },
  {
    kind: 'interface',
    regex: /^\s*(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)/,
    nameGroup: 1,
  },
  {
    kind: 'type',
    regex: /^\s*(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/,
    nameGroup: 1,
  },
  {
    kind: 'variable',
    regex:
      /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/,
    nameGroup: 1,
  },
  {
    kind: 'variable',
    regex: /^\s*(?:export\s+)(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/,
    nameGroup: 1,
  },
];

const PYTHON_PATTERNS: readonly DeclarationPattern[] = [
  { kind: 'function', regex: /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/, nameGroup: 1 },
  { kind: 'class', regex: /^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b/, nameGroup: 1 },
  { kind: 'variable', regex: /^([A-Z][A-Z0-9_]*)\s*(?::[^=]+)?=/, nameGroup: 1 },
];

const GO_PATTERNS: readonly DeclarationPattern[] = [
  { kind: 'function', regex: /^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/, nameGroup: 1 },
  { kind: 'type', regex: /^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b/, nameGroup: 1 },
];

const RUST_PATTERNS: readonly DeclarationPattern[] = [
  {
    kind: 'function',
    regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b/,
    nameGroup: 1,
  },
  {
    kind: 'type',
    regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b/,
    nameGroup: 1,
  },
];

const JAVA_CS_PATTERNS: readonly DeclarationPattern[] = [
  {
    kind: 'class',
    regex: /^\s*(?:public|private|protected|internal)?\s*(?:abstract|final|static)?\s*(?:class|record)\s+([A-Za-z_][A-Za-z0-9_]*)\b/,
    nameGroup: 1,
  },
  {
    kind: 'interface',
    regex: /^\s*(?:public|private|protected|internal)?\s*interface\s+([A-Za-z_][A-Za-z0-9_]*)\b/,
    nameGroup: 1,
  },
  {
    kind: 'method',
    regex:
      /^\s*(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?[A-Za-z0-9_<>,[\]?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/,
    nameGroup: 1,
  },
];

const BACKEND_ROUTE_REGEX =
  /\b(?:app|router|server|fastify)\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/i;
const FRONTEND_FETCH_REGEX = /\bfetch\s*\(\s*['"`]((?:\/|https?:\/\/)[^'"`]+)['"`]/i;
const FRONTEND_AXIOS_REGEX =
  /\baxios\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/i;

/**
 * Maximum number of snapshots kept in memory simultaneously to bound RAM usage on large repos.
 */
const MAX_MEMORY_SNAPSHOTS = 200;

/**
 * Multi-language structural parser that extracts symbols, imports, exports, and API routes,
 * computes symbol-level deltas across edits, and persists temporary AST caches in `os.tmpdir()`.
 * All temporary cache files are purged on {@link dispose} per the privacy policy.
 */
export class AstParser implements IAstParser {
  private readonly logger: ILogger;
  private readonly treeSitter?: ISyntaxTreeEngine;
  private readonly cacheDir: string;
  private readonly snapshots = new Map<string, FileAstSnapshot>();
  private disposed = false;

  /**
   * Constructs a new {@link AstParser} with an isolated temporary cache directory.
   *
   * @param logger - Local diagnostic logger.
   * @param treeSitter - Optional `web-tree-sitter` adapter; falls back to structural parsing.
   */
  public constructor(logger: ILogger, treeSitter?: ISyntaxTreeEngine) {
    this.logger = logger;
    this.treeSitter = treeSitter;
    this.cacheDir = path.join(os.tmpdir(), `local-code-validator-ast-${process.pid}`);
    this.ensureCacheDirectory();
  }

  /**
   * {@inheritDoc IAstParser.parseAndDiff}
   */
  public parseAndDiff(
    filePath: string,
    sourceText: string,
    languageId: string,
  ): { readonly snapshot: FileAstSnapshot; readonly changeSummary: AstChangeSummary } {
    if (this.disposed) {
      throw new ValidatorError(
        ValidatorErrorCode.AST_PARSE_ERROR,
        'AstParser has already been disposed.',
        { filePath },
      );
    }

    try {
      const normalizedPath = path.resolve(filePath);
      const previous = this.snapshots.get(normalizedPath);
      const contentHash = this.sha256(sourceText);

      // Fast path when file content has not changed since the last analysis.
      if (previous && previous.contentHash === contentHash) {
        return {
          snapshot: previous,
          changeSummary: {
            filePath: normalizedPath,
            addedSymbols: [],
            modifiedSymbols: [],
            removedSymbols: [],
            unifiedDiff: '',
            isInitialSnapshot: false,
          },
        };
      }

      const lines = sourceText.split(/\r?\n/);
      const treeSitterSymbols = this.treeSitter?.tryParseSymbols(
        normalizedPath,
        sourceText,
        languageId,
      );
      const symbols = treeSitterSymbols ?? this.extractSymbols(lines, languageId);
      const parserEngine: FileAstSnapshot['parserEngine'] = treeSitterSymbols
        ? 'web-tree-sitter'
        : 'structural';
      const imports = this.extractImports(lines, languageId);
      const exports = this.extractExports(lines, languageId);
      const apiReferences = this.extractApiReferences(lines);

      const snapshot: FileAstSnapshot = {
        filePath: normalizedPath,
        languageId,
        contentHash,
        sourceText,
        symbols,
        imports,
        exports,
        apiReferences,
        parsedAt: new Date().toISOString(),
        parserEngine,
      };

      const changeSummary = this.computeDelta(normalizedPath, previous, snapshot);
      this.storeSnapshot(normalizedPath, snapshot);

      return { snapshot, changeSummary };
    } catch (error: unknown) {
      throw new ValidatorError(
        ValidatorErrorCode.AST_PARSE_ERROR,
        `Failed to parse syntax structure for ${path.basename(filePath)}.`,
        { filePath, languageId },
        error,
      );
    }
  }

  /**
   * {@inheritDoc IAstParser.getSnapshot}
   */
  public getSnapshot(filePath: string): FileAstSnapshot | undefined {
    return this.snapshots.get(path.resolve(filePath));
  }

  /**
   * {@inheritDoc IAstParser.getAllSnapshots}
   */
  public getAllSnapshots(): ReadonlyMap<string, FileAstSnapshot> {
    return this.snapshots;
  }

  /**
   * {@inheritDoc IAstParser.removeSnapshot}
   */
  public removeSnapshot(filePath: string): void {
    const normalizedPath = path.resolve(filePath);
    this.snapshots.delete(normalizedPath);
    const cacheFile = this.getCacheFilePath(normalizedPath);
    try {
      if (fs.existsSync(cacheFile)) {
        fs.unlinkSync(cacheFile);
      }
    } catch (error: unknown) {
      this.logger.warn('Failed to remove temporary AST cache file.', {
        cacheFile,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Clears in-memory AST snapshots and purges the temporary AST cache directory from disk.
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.snapshots.clear();

    try {
      if (fs.existsSync(this.cacheDir)) {
        fs.rmSync(this.cacheDir, { recursive: true, force: true });
      }
      this.logger.info('Purged temporary AST cache directory.');
    } catch (error: unknown) {
      this.logger.error('Failed to purge temporary AST cache directory during dispose.', error, {
        cacheDir: this.cacheDir,
      });
    }
  }

  /**
   * Selects declaration regex rules for the provided language identifier.
   *
   * @param languageId - VS Code language identifier.
   * @returns Ordered declaration pattern array.
   */
  private getPatternsForLanguage(languageId: string): readonly DeclarationPattern[] {
    switch (languageId) {
      case 'python':
        return PYTHON_PATTERNS;
      case 'go':
        return GO_PATTERNS;
      case 'rust':
        return RUST_PATTERNS;
      case 'java':
      case 'csharp':
        return JAVA_CS_PATTERNS;
      default:
        return JS_TS_PATTERNS;
    }
  }

  /**
   * Scans source lines to identify declarations and estimate their block boundaries.
   * Uses brace depth (or indentation depth for Python) so each symbol gets a body hash
   * suitable for detecting targeted edits without pulling full AST dependencies.
   *
   * @param lines - File content split into lines.
   * @param languageId - Language identifier.
   * @returns Extracted {@link ParsedSymbol} list.
   */
  private extractSymbols(lines: readonly string[], languageId: string): ParsedSymbol[] {
    const patterns = this.getPatternsForLanguage(languageId);
    const symbols: ParsedSymbol[] = [];

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }

      const trimmed = line.trim();
      if (
        trimmed.length === 0 ||
        trimmed.startsWith('//') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('#')
      ) {
        continue;
      }

      for (const pattern of patterns) {
        const match = pattern.regex.exec(line);
        const symbolName = match?.[pattern.nameGroup];
        if (!match || !symbolName) {
          continue;
        }

        const endIndex =
          languageId === 'python'
            ? this.findPythonBlockEnd(lines, i)
            : this.findBraceBlockEnd(lines, i);
        const bodySlice = lines.slice(i, endIndex + 1).join('\n');

        symbols.push({
          name: symbolName,
          kind: pattern.kind,
          startLine: i + 1,
          endLine: endIndex + 1,
          signature: trimmed.slice(0, 140),
          bodyHash: this.sha256(bodySlice),
          complexity: this.estimateComplexity(bodySlice),
        });
        break;
      }
    }

    return symbols;
  }

  /**
   * Finds the closing line index for a brace-delimited block starting at `startIndex`.
   * Ignores braces inside single/double/template strings and line/block comments so
   * symbol boundaries remain accurate on complex real-world code.
   *
   * @param lines - All source lines.
   * @param startIndex - 0-indexed line containing the declaration header.
   * @returns 0-indexed inclusive ending line index.
   */
  private findBraceBlockEnd(lines: readonly string[], startIndex: number): number {
    let depth = 0;
    let sawOpeningBrace = false;
    let inBlockComment = false;
    let inTemplateString = false;

    for (let i = startIndex; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }

      let inSingle = false;
      let inDouble = false;

      for (let j = 0; j < line.length; j += 1) {
        const ch = line[j];
        const next = j + 1 < line.length ? line[j + 1] : '';
        const prev = j > 0 ? line[j - 1] : '';

        if (inBlockComment) {
          if (ch === '*' && next === '/') {
            inBlockComment = false;
            j += 1;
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
        if (inTemplateString) {
          if (ch === '`' && prev !== '\\') {
            inTemplateString = false;
          }
          continue;
        }

        if (ch === '/' && next === '/') {
          break;
        }
        if (ch === '/' && next === '*') {
          inBlockComment = true;
          j += 1;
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
          inTemplateString = true;
          continue;
        }

        if (ch === '{') {
          depth += 1;
          sawOpeningBrace = true;
        } else if (ch === '}') {
          depth -= 1;
          if (sawOpeningBrace && depth <= 0) {
            return i;
          }
        }
      }

      // Avoid spanning the whole file for single-line arrow functions or type aliases.
      if (!sawOpeningBrace && line.trimEnd().endsWith(';')) {
        return i;
      }
      if (i - startIndex > 500) {
        return i;
      }
    }

    return Math.min(lines.length - 1, startIndex + 25);
  }

  /**
   * Computes a lightweight cyclomatic complexity heuristic from control-flow keywords
   * and logical branch operators so prompts prioritize risky modified symbols.
   *
   * @param bodyText - Source text of the symbol block.
   * @returns Estimated complexity score (minimum `1`).
   */
  private estimateComplexity(bodyText: string): number {
    const branchMatches = bodyText.match(
      /\b(?:if|else\s+if|for|while|case|catch|elif|except)\b|\?\s*[^:?]+\s*:|&&|\|\|/g,
    );
    return 1 + (branchMatches?.length ?? 0);
  }

  /**
   * Finds the closing line index for an indentation-delimited Python block.
   *
   * @param lines - All source lines.
   * @param startIndex - 0-indexed line containing `def` or `class`.
   * @returns 0-indexed inclusive ending line index.
   */
  private findPythonBlockEnd(lines: readonly string[], startIndex: number): number {
    const startLine = lines[startIndex] ?? '';
    const baseIndent = startLine.length - startLine.trimStart().length;
    let lastNonEmpty = startIndex;

    for (let i = startIndex + 1; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined || line.trim().length === 0) {
        continue;
      }
      const indent = line.length - line.trimStart().length;
      if (indent <= baseIndent) {
        return lastNonEmpty;
      }
      lastNonEmpty = i;
    }

    return lastNonEmpty;
  }

  /**
   * Extracts module import and CommonJS `require` statements.
   *
   * @param lines - File lines.
   * @param languageId - Language identifier.
   * @returns Extracted {@link ParsedImport} records.
   */
  private extractImports(lines: readonly string[], languageId: string): ParsedImport[] {
    const imports: ParsedImport[] = [];

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }

      if (languageId === 'python') {
        const pyFrom = /^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+(.+)$/.exec(line);
        if (pyFrom?.[1] && pyFrom[2]) {
          imports.push({
            source: pyFrom[1],
            specifiers: pyFrom[2].split(',').map((s) => s.trim()),
            line: i + 1,
          });
          continue;
        }
        const pyImport = /^\s*import\s+([A-Za-z0-9_.]+)/.exec(line);
        if (pyImport?.[1]) {
          imports.push({ source: pyImport[1], specifiers: [], line: i + 1 });
        }
        continue;
      }

      const esImport = /^\s*import\s+(?:type\s+)?(.+?)\s+from\s+['"]([^'"]+)['"]/.exec(line);
      if (esImport?.[1] && esImport[2]) {
        const specifiers = esImport[1]
          .replace(/[{}*]/g, '')
          .split(',')
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
        imports.push({ source: esImport[2], specifiers, line: i + 1 });
        continue;
      }

      const sideEffectImport = /^\s*import\s+['"]([^'"]+)['"]/.exec(line);
      if (sideEffectImport?.[1]) {
        imports.push({ source: sideEffectImport[1], specifiers: [], line: i + 1 });
        continue;
      }

      const cjsRequire = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/.exec(line);
      if (cjsRequire?.[1]) {
        imports.push({ source: cjsRequire[1], specifiers: [], line: i + 1 });
      }
    }

    return imports;
  }

  /**
   * Extracts exported identifier names to summarize a file's public contract.
   *
   * @param lines - File lines.
   * @param languageId - Language identifier.
   * @returns Deduplicated exported identifier names.
   */
  private extractExports(lines: readonly string[], languageId: string): string[] {
    const exported = new Set<string>();

    for (const line of lines) {
      if (languageId === 'python') {
        const pyDef = /^(?:async\s+)?(?:def|class)\s+([A-Za-z][A-Za-z0-9_]*)/.exec(line);
        if (pyDef?.[1]) {
          exported.add(pyDef[1]);
        }
        continue;
      }

      const declMatch =
        /^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|const|let|var|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
          line,
        );
      if (declMatch?.[1]) {
        exported.add(declMatch[1]);
        continue;
      }

      const listMatch = /^\s*export\s*\{([^}]+)\}/.exec(line);
      if (listMatch?.[1]) {
        for (const item of listMatch[1].split(',')) {
          const name = item.trim().split(/\s+as\s+/)[0]?.trim();
          if (name && name.length > 0) {
            exported.add(name);
          }
        }
      }
    }

    return Array.from(exported);
  }

  /**
   * Detects backend HTTP route handlers and frontend `fetch`/`axios` call sites so the
   * dependency map can link full-stack API contracts across directories.
   *
   * @param lines - Source lines.
   * @returns Discovered {@link ApiReference} entries.
   */
  private extractApiReferences(lines: readonly string[]): ApiReference[] {
    const refs: ApiReference[] = [];

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }

      const routeMatch = BACKEND_ROUTE_REGEX.exec(line);
      if (routeMatch?.[1] && routeMatch[2]) {
        refs.push({
          method: routeMatch[1].toUpperCase(),
          routePath: this.normalizeRoutePath(routeMatch[2]),
          role: 'provider',
          line: i + 1,
        });
        continue;
      }

      const axiosMatch = FRONTEND_AXIOS_REGEX.exec(line);
      if (axiosMatch?.[1] && axiosMatch[2]) {
        refs.push({
          method: axiosMatch[1].toUpperCase(),
          routePath: this.normalizeRoutePath(axiosMatch[2]),
          role: 'consumer',
          line: i + 1,
        });
        continue;
      }

      const fetchMatch = FRONTEND_FETCH_REGEX.exec(line);
      if (fetchMatch?.[1]) {
        refs.push({
          method: 'UNKNOWN',
          routePath: this.normalizeRoutePath(fetchMatch[1]),
          role: 'consumer',
          line: i + 1,
        });
      }
    }

    return refs;
  }

  /**
   * Strips query strings and host prefixes so frontend and backend routes normalize consistently.
   *
   * @param rawRoute - Raw URL or route string.
   * @returns Normalized path beginning with `/`.
   */
  private normalizeRoutePath(rawRoute: string): string {
    const withoutOrigin = rawRoute.replace(/^https?:\/\/[^/]+/i, '');
    const withoutQuery = withoutOrigin.split('?')[0] ?? withoutOrigin;
    return withoutQuery.startsWith('/') ? withoutQuery : `/${withoutQuery}`;
  }

  /**
   * Compares two snapshots to identify added, modified, and removed symbols plus unified diff.
   *
   * @param filePath - Canonical file path.
   * @param previous - Previous cached snapshot, if any.
   * @param current - Newly parsed snapshot.
   * @returns Structured {@link AstChangeSummary}.
   */
  private computeDelta(
    filePath: string,
    previous: FileAstSnapshot | undefined,
    current: FileAstSnapshot,
  ): AstChangeSummary {
    if (!previous) {
      return {
        filePath,
        addedSymbols: current.symbols,
        modifiedSymbols: [],
        removedSymbols: [],
        unifiedDiff: '',
        isInitialSnapshot: true,
      };
    }

    const prevMap = new Map<string, ParsedSymbol>();
    for (const sym of previous.symbols) {
      prevMap.set(`${sym.kind}:${sym.name}`, sym);
    }

    const currMap = new Map<string, ParsedSymbol>();
    const addedSymbols: ParsedSymbol[] = [];
    const modifiedSymbols: ParsedSymbol[] = [];

    for (const sym of current.symbols) {
      const key = `${sym.kind}:${sym.name}`;
      currMap.set(key, sym);
      const oldSym = prevMap.get(key);
      if (!oldSym) {
        addedSymbols.push(sym);
      } else if (oldSym.bodyHash !== sym.bodyHash || oldSym.signature !== sym.signature) {
        modifiedSymbols.push(sym);
      }
    }

    const removedSymbols: ParsedSymbol[] = [];
    for (const sym of previous.symbols) {
      const key = `${sym.kind}:${sym.name}`;
      if (!currMap.has(key)) {
        removedSymbols.push(sym);
      }
    }

    const baseName = path.basename(filePath);
    const unifiedDiff = createTwoFilesPatch(
      `a/${baseName}`,
      `b/${baseName}`,
      previous.sourceText,
      current.sourceText,
      'previous',
      'current',
      { context: 3 },
    );

    return {
      filePath,
      addedSymbols,
      modifiedSymbols,
      removedSymbols,
      unifiedDiff,
      isInitialSnapshot: false,
    };
  }

  /**
   * Stores a snapshot in memory (evicting the oldest entry past {@link MAX_MEMORY_SNAPSHOTS})
   * and writes a compact metadata cache JSON inside `os.tmpdir()`.
   *
   * @param filePath - Canonical file path.
   * @param snapshot - Snapshot to persist.
   */
  private storeSnapshot(filePath: string, snapshot: FileAstSnapshot): void {
    // Re-insert so Map iteration order tracks least-recently-used entries.
    this.snapshots.delete(filePath);
    this.snapshots.set(filePath, snapshot);

    if (this.snapshots.size > MAX_MEMORY_SNAPSHOTS) {
      const oldestKey = this.snapshots.keys().next().value;
      if (oldestKey !== undefined) {
        this.snapshots.delete(oldestKey);
      }
    }

    const cacheFile = this.getCacheFilePath(filePath);
    try {
      const metadata = {
        filePath: snapshot.filePath,
        languageId: snapshot.languageId,
        contentHash: snapshot.contentHash,
        symbols: snapshot.symbols,
        imports: snapshot.imports,
        exports: snapshot.exports,
        apiReferences: snapshot.apiReferences,
        parsedAt: snapshot.parsedAt,
      };
      fs.writeFileSync(cacheFile, JSON.stringify(metadata), { encoding: 'utf8', mode: 0o600 });
    } catch (error: unknown) {
      this.logger.warn('Failed to write temporary AST cache file.', {
        cacheFile,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Ensures the process-scoped temporary AST cache directory exists.
   */
  private ensureCacheDirectory(): void {
    try {
      if (!fs.existsSync(this.cacheDir)) {
        fs.mkdirSync(this.cacheDir, { recursive: true, mode: 0o700 });
      }
    } catch (error: unknown) {
      this.logger.warn('Could not initialize temporary AST cache directory.', {
        cacheDir: this.cacheDir,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Computes a collision-resistant cache filename inside {@link cacheDir}.
   *
   * @param filePath - Canonical file path.
   * @returns Absolute temporary cache file path.
   */
  private getCacheFilePath(filePath: string): string {
    return path.join(this.cacheDir, `${this.sha256(filePath)}.json`);
  }

  /**
   * Generates a SHA-256 hex digest for deterministic change comparison.
   *
   * @param input - Input string.
   * @returns Lowercase hexadecimal digest.
   */
  private sha256(input: string): string {
    return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
  }
}
