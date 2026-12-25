/**
 * Classification of structural code symbols extracted from a source file.
 */
export type SymbolKind =
  | 'function'
  | 'class'
  | 'interface'
  | 'type'
  | 'variable'
  | 'method'
  | 'route';

/**
 * Represents a parsed declaration or endpoint within a source file.
 */
export interface ParsedSymbol {
  /** Symbol identifier (or HTTP route pattern for route handlers). */
  readonly name: string;
  /** Structural kind of symbol. */
  readonly kind: SymbolKind;
  /** 1-indexed starting line number. */
  readonly startLine: number;
  /** 1-indexed ending line number. */
  readonly endLine: number;
  /** Extracted declaration header/signature for compact LLM context. */
  readonly signature: string;
  /** Deterministic hash of the symbol's body used to detect modifications across saves. */
  readonly bodyHash: string;
}

/**
 * Represents an import or module dependency declaration in a source file.
 */
export interface ParsedImport {
  /** Raw module specifier as written in source (e.g., `./config` or `node:fs`). */
  readonly source: string;
  /** Named symbols imported from `source`, if explicitly listed. */
  readonly specifiers: readonly string[];
  /** 1-indexed line number where the import appears. */
  readonly line: number;
}

/**
 * Represents a frontend HTTP request site referencing a backend route path.
 */
export interface ApiReference {
  /** Normalized route path prefix (e.g., `/api/users`). */
  readonly routePath: string;
  /** HTTP method when statically known (e.g., `GET`, `POST`, `UNKNOWN`). */
  readonly method: string;
  /** Role of the file relative to this endpoint. */
  readonly role: 'provider' | 'consumer';
  /** 1-indexed line number of the route handler or fetch call. */
  readonly line: number;
}

/**
 * Complete structural snapshot produced by {@link AstParser}.
 */
export interface FileAstSnapshot {
  /** Canonical absolute path of the analyzed file. */
  readonly filePath: string;
  /** VS Code or extension-derived language identifier. */
  readonly languageId: string;
  /** Full source hash enabling O(1) no-op detection. */
  readonly contentHash: string;
  /** Raw file text used to generate unified diffs against subsequent revisions. */
  readonly sourceText: string;
  /** Extracted top-level and notable nested symbols. */
  readonly symbols: readonly ParsedSymbol[];
  /** Extracted imports/requires. */
  readonly imports: readonly ParsedImport[];
  /** Exported symbol names. */
  readonly exports: readonly string[];
  /** Detected backend route handlers and frontend HTTP calls. */
  readonly apiReferences: readonly ApiReference[];
  /** ISO timestamp when this snapshot was produced. */
  readonly parsedAt: string;
}

/**
 * Delta computed between two consecutive {@link FileAstSnapshot} versions of the same file.
 */
export interface AstChangeSummary {
  /** Canonical absolute file path. */
  readonly filePath: string;
  /** Symbols newly added since the previous snapshot. */
  readonly addedSymbols: readonly ParsedSymbol[];
  /** Symbols whose body hash or signature changed since the previous snapshot. */
  readonly modifiedSymbols: readonly ParsedSymbol[];
  /** Symbols present previously that have been removed. */
  readonly removedSymbols: readonly ParsedSymbol[];
  /** Unified diff comparing the previous snapshot text to the current text. */
  readonly unifiedDiff: string;
  /** `true` if no previous snapshot existed in cache. */
  readonly isInitialSnapshot: boolean;
}

/**
 * Summary of a related file supplied to the LLM prompt builder for full-stack context.
 */
export interface DependentFileContext {
  /** Absolute path of the related file. */
  readonly filePath: string;
  /** Relationship between the changed file and this file. */
  readonly relationship: 'imports' | 'imported-by' | 'api-consumer' | 'api-provider';
  /** Key exported symbols or API routes summarizing the file's contract. */
  readonly exportedSymbols: readonly string[];
  /** Compact symbol signatures to fit within local LLM context windows. */
  readonly signatures: readonly string[];
}

/**
 * Validation issue returned by the local LLM or static safety checks.
 */
export interface ValidationIssue {
  /** Severity mapped onto VS Code diagnostics. */
  readonly severity: 'error' | 'warning' | 'info';
  /** Concise human-readable explanation of the logic flaw or vulnerability. */
  readonly message: string;
  /** 1-indexed line number where the issue begins. */
  readonly line: number;
  /** Optional category (e.g., `security`, `logic`, `contract-mismatch`). */
  readonly category?: string;
}
