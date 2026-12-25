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
  /** Heuristic cyclomatic complexity score used to prioritize risky symbols in prompts. */
  readonly complexity: number;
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
 * Represents a frontend HTTP request site or backend route handler referencing an API path.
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
  /** Engine backend that parsed this snapshot (`structural` or `web-tree-sitter`). */
  readonly parserEngine?: 'structural' | 'web-tree-sitter';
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
  readonly relationship: 'imports' | 'imported-by' | 'api-consumer' | 'api-provider' | 'rag-match';
  /** Key exported symbols or API routes summarizing the file's contract. */
  readonly exportedSymbols: readonly string[];
  /** Compact symbol signatures to fit within local LLM context windows. */
  readonly signatures: readonly string[];
  /** Optional relevance snippet surfaced by hybrid local RAG. */
  readonly snippet?: string;
}

/**
 * Origin engine that emitted a validation issue.
 */
export type IssueSource = 'static' | 'taint' | 'contract' | 'policy' | 'architecture' | 'ai';

/**
 * Validation issue returned by local static analysis, taint tracking, contract checks,
 * workspace policy rules, architecture analysis, or the local LLM.
 */
export interface ValidationIssue {
  /** Severity mapped onto VS Code diagnostics. */
  readonly severity: 'error' | 'warning' | 'info';
  /** Concise human-readable explanation of the logic flaw or vulnerability. */
  readonly message: string;
  /** 1-indexed line number where the issue begins. */
  readonly line: number;
  /** Optional category (e.g., `security`, `taint`, `logic`, `contract-mismatch`). */
  readonly category?: string;
  /** Stable rule identifier enabling inline `// validator-ignore: <ruleId>` suppression. */
  readonly ruleId?: string;
  /** Engine that produced this finding. */
  readonly source?: IssueSource;
}

/**
 * Surgical search-and-replace edit emitted by local LLMs to avoid rewriting entire files.
 */
export interface PatchHunk {
  /** Exact or whitespace-matched source snippet to locate. */
  readonly search: string;
  /** Replacement snippet substituted for `search`. */
  readonly replace: string;
  /** Optional 1-indexed line hint disambiguating repeated snippets. */
  readonly startLine?: number;
}

/**
 * Risk classification computed for a proposed AI self-healing patch.
 */
export type PatchRiskLevel = 'low' | 'medium' | 'high';

/**
 * Outcome status of an execution-verified closed-loop APR check.
 */
export type VerificationStatus = 'skipped' | 'verified' | 'failed';

/**
 * Quantitative safety and quality evaluation produced before displaying or applying a patch.
 */
export interface PatchValidationReport {
  /** `true` when the patch passes critical structural and placeholder checks. */
  readonly isSafe: boolean;
  /** Confidence score between `0` and `100`. */
  readonly confidenceScore: number;
  /** Overall risk classification based on diff magnitude and warning flags. */
  readonly riskLevel: PatchRiskLevel;
  /** Number of lines added relative to original source. */
  readonly linesAdded: number;
  /** Number of lines removed relative to original source. */
  readonly linesRemoved: number;
  /** Count of previously flagged static issues that disappear in the proposed code. */
  readonly staticIssuesResolved: number;
  /** Count of newly introduced static issues detected in the proposed code. */
  readonly staticIssuesIntroduced: number;
  /** Blocking errors preventing automatic acceptance without manual override. */
  readonly blockingErrors: readonly string[];
  /** Non-blocking cautions surfaced to the developer during review. */
  readonly warnings: readonly string[];
  /** Status of optional closed-loop verification command execution. */
  readonly verificationStatus?: VerificationStatus;
  /** Short diagnostic tail captured when verification failed. */
  readonly verificationSummary?: string;
}

/**
 * Aggregate metrics summarizing the local workspace dependency index.
 */
export interface WorkspaceIndexStats {
  /** Total number of source files indexed. */
  readonly indexedFiles: number;
  /** Total number of unique backend API routes discovered. */
  readonly providedRoutes: number;
  /** Total number of unique frontend API paths referenced. */
  readonly consumedRoutes: number;
  /** Total number of resolved import edges across indexed files. */
  readonly importEdges: number;
  /** Number of circular dependency cycles detected via Tarjan's SCC algorithm. */
  readonly circularCycles?: number;
  /** ISO timestamp of the most recent completed index pass. */
  readonly lastIndexedAt?: string;
}

/**
 * Architectural insight report produced by graph analysis (Tarjan SCC, coupling, dead exports).
 */
export interface ArchitectureReport {
  /** Strongly connected dependency cycles containing 2+ files. */
  readonly circularCycles: readonly (readonly string[])[];
  /** Files exceeding high fan-in or fan-out coupling thresholds. */
  readonly couplingHotspots: readonly {
    readonly filePath: string;
    readonly fanIn: number;
    readonly fanOut: number;
  }[];
  /** Exported identifiers not referenced by any indexed workspace file. */
  readonly deadExportCandidates: readonly {
    readonly filePath: string;
    readonly symbol: string;
  }[];
}

/**
 * Local streaming inference performance metrics displayed strictly inside VS Code.
 */
export interface InferenceMetrics {
  /** Time to first token in milliseconds. */
  readonly ttftMs: number;
  /** Total wall-clock generation latency in milliseconds. */
  readonly totalMs: number;
  /** Approximate streamed characters or tokens received. */
  readonly chunksReceived: number;
  /** Estimated throughput in chunks/sec. */
  readonly throughputPerSec: number;
  /** `true` when fulfilled from the local content-addressed cache. */
  readonly cacheHit: boolean;
  /** Model identifier used for this call. */
  readonly model: string;
}
