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
export type IssueSource =
  | 'static'
  | 'taint'
  | 'entropy'
  | 'perf'
  | 'flow'
  | 'supply-chain'
  | 'schema-drift'
  | 'contract'
  | 'policy'
  | 'architecture'
  | 'hotspot'
  | 'ai';

/**
 * Validation issue emitted by any local analyzer or the local LLM.
 */
export interface ValidationIssue {
  /** Severity mapped onto editor/LSP diagnostics. */
  readonly severity: 'error' | 'warning' | 'info';
  /** Concise human-readable explanation of the flaw or vulnerability. */
  readonly message: string;
  /** 1-indexed line number where the issue begins. */
  readonly line: number;
  /** Optional category (e.g., `security`, `secret`, `perf`, `async`, `schema-drift`). */
  readonly category?: string;
  /** Stable rule identifier enabling inline `// validator-ignore: <ruleId>` suppression. */
  readonly ruleId?: string;
  /** Engine that produced this finding. */
  readonly source?: IssueSource;
}

/**
 * Surgical search-and-replace edit emitted by local LLMs.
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
 * Outcome status of an execution-verified or mutation-tested patch check.
 */
export type VerificationStatus = 'skipped' | 'verified' | 'failed';

/**
 * Quantitative overfitting & robustness report produced by mutation and property-based checks.
 */
export interface MutationReport {
  /** Total syntactic mutants synthesized for the patched lines. */
  readonly mutantsGenerated: number;
  /** Mutants caught by property probes or behavioral checks. */
  readonly mutantsKilled: number;
  /** Kill ratio in `[0, 100]` indicating how robust the patch/verification is. */
  readonly mutationScore: number;
  /** Edge-case/property probes executed (e.g., empty string, 0, -1, null). */
  readonly propertyProbesCount: number;
  /** Warnings flagging potential overfitting (e.g., newly introduced magic literal returns). */
  readonly overfittingSignals: readonly string[];
}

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
  /** Optional verification outcome. */
  readonly verificationStatus?: VerificationStatus;
  /** Optional diagnostic summary from verification. */
  readonly verificationSummary?: string;
  /** Optional mutation/property-based overfitting report. */
  readonly mutationReport?: MutationReport;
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
 * Behavioral defect hotspot computed from Git churn × complexity × author fragmentation.
 */
export interface HotspotEntry {
  readonly filePath: string;
  readonly relativePath: string;
  readonly commits: number;
  readonly distinctAuthors: number;
  readonly complexity: number;
  /** Composite risk score normalized for sorting. */
  readonly riskScore: number;
}

/**
 * Two files that repeatedly change together in the same Git commits (temporal coupling).
 */
export interface TemporalCouplingEdge {
  readonly fileA: string;
  readonly fileB: string;
  readonly sharedCommits: number;
}

/**
 * Combined behavioral hotspot and temporal coupling report.
 */
export interface HotspotReport {
  readonly hotspots: readonly HotspotEntry[];
  readonly temporalCoupling: readonly TemporalCouplingEdge[];
  readonly analyzedCommits: number;
}

/**
 * Local developer decision recorded by {@link FeedbackMemory}.
 */
export type FeedbackOutcome = 'accepted' | 'rejected' | 'edited';

/**
 * Stored feedback entry guiding future local LLM prompts without cloud telemetry.
 */
export interface FeedbackRecord {
  readonly timestamp: string;
  readonly outcome: FeedbackOutcome;
  readonly languageId: string;
  readonly ruleTag: string;
  readonly summary: string;
  readonly snippetPreview: string;
}

/**
 * Extracted field definition used by the cross-schema drift validator.
 */
export interface SchemaField {
  readonly name: string;
  readonly type: string;
  readonly optional: boolean;
  readonly line: number;
}

/**
 * Normalized data contract extracted from TypeScript DTOs, JSON Schema, or SQL tables.
 */
export interface ExtractedSchema {
  readonly name: string;
  readonly normalizedName: string;
  readonly sourceKind: 'ts-interface' | 'sql-table' | 'json-schema';
  readonly filePath: string;
  readonly line: number;
  readonly fields: readonly SchemaField[];
}

/**
 * Local streaming inference performance metrics displayed strictly inside VS Code.
 */
export interface InferenceMetrics {
  readonly ttftMs: number;
  readonly totalMs: number;
  readonly chunksReceived: number;
  readonly throughputPerSec: number;
  readonly cacheHit: boolean;
  readonly model: string;
}
