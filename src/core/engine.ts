import * as fs from 'fs';
import * as path from 'path';
import { EntropyScanner, type IEntropyScanner } from '../context/entropy-scanner';
import { FlowSafetyAnalyzer, type IFlowSafetyAnalyzer } from '../context/flow-safety-analyzer';
import { PerfLeakAnalyzer, type IPerfLeakAnalyzer } from '../context/perf-leak-analyzer';
import {
  SchemaDriftValidator,
  type ISchemaDriftValidator,
} from '../context/schema-drift-validator';
import { StaticAnalyzer, type IStaticAnalyzer } from '../context/static-analyzer';
import {
  SupplyChainAuditor,
  type ISupplyChainAuditor,
} from '../context/supply-chain-auditor';
import { TaintAnalyzer, type ITaintAnalyzer } from '../context/taint-analyzer';
import type { ExtractedSchema, ParsedSymbol, ValidationIssue } from '../context/types';
import { PolicyLoader, type IPolicyLoader } from '../utils/policy-loader';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Aggregated workspace scan output emitted by {@link CoreValidationEngine}.
 */
export interface EngineWorkspaceResult {
  readonly filesScanned: number;
  readonly totalIssues: number;
  readonly errorCount: number;
  readonly issuesByFile: ReadonlyMap<string, readonly ValidationIssue[]>;
}

const SCAN_EXTENSIONS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.cs',
  '.sql',
]);

const SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'out',
  '.vscode-test',
  '.validator-logs',
]);

/**
 * Pure-Node, editor-agnostic validation engine powering the VS Code extension, headless CLI,
 * and standalone LSP server without any `vscode.*` dependency.
 */
export class CoreValidationEngine {
  private readonly staticAnalyzer: IStaticAnalyzer;
  private readonly taintAnalyzer: ITaintAnalyzer;
  private readonly entropyScanner: IEntropyScanner;
  private readonly perfLeakAnalyzer: IPerfLeakAnalyzer;
  private readonly flowSafetyAnalyzer: IFlowSafetyAnalyzer;
  private readonly schemaDriftValidator: ISchemaDriftValidator;
  private readonly supplyChainAuditor: ISupplyChainAuditor;
  private readonly policyLoader: IPolicyLoader;

  /**
   * Constructs a new {@link CoreValidationEngine} with optional injected analyzers.
   */
  public constructor(deps?: {
    readonly staticAnalyzer?: IStaticAnalyzer;
    readonly taintAnalyzer?: ITaintAnalyzer;
    readonly entropyScanner?: IEntropyScanner;
    readonly perfLeakAnalyzer?: IPerfLeakAnalyzer;
    readonly flowSafetyAnalyzer?: IFlowSafetyAnalyzer;
    readonly schemaDriftValidator?: ISchemaDriftValidator;
    readonly supplyChainAuditor?: ISupplyChainAuditor;
    readonly policyLoader?: IPolicyLoader;
  }) {
    this.staticAnalyzer = deps?.staticAnalyzer ?? new StaticAnalyzer();
    this.taintAnalyzer = deps?.taintAnalyzer ?? new TaintAnalyzer();
    this.entropyScanner = deps?.entropyScanner ?? new EntropyScanner();
    this.perfLeakAnalyzer = deps?.perfLeakAnalyzer ?? new PerfLeakAnalyzer();
    this.flowSafetyAnalyzer = deps?.flowSafetyAnalyzer ?? new FlowSafetyAnalyzer();
    this.schemaDriftValidator = deps?.schemaDriftValidator ?? new SchemaDriftValidator();
    this.supplyChainAuditor = deps?.supplyChainAuditor ?? new SupplyChainAuditor();
    this.policyLoader = deps?.policyLoader ?? new PolicyLoader();
  }

  /**
   * Runs all offline single-file analyzers (static, taint, entropy, perf/leak, flow safety,
   * and `.validatorrc.json` policy rules) on a source string.
   *
   * @param filePath - Canonical path of the file.
   * @param sourceText - File contents.
   * @param languageId - Language identifier.
   * @param workspaceRoot - Workspace root for policy lookup.
   * @param symbols - Optional pre-parsed function boundaries for taint scoping.
   * @returns Policy-adjusted {@link ValidationIssue} array.
   */
  public validateFileText(
    filePath: string,
    sourceText: string,
    languageId: string,
    workspaceRoot: string,
    symbols: readonly ParsedSymbol[] = [],
  ): ValidationIssue[] {
    const policy = this.policyLoader.load(workspaceRoot);

    const staticIssues = this.staticAnalyzer.analyze(sourceText, languageId);
    const taintIssues = this.taintAnalyzer.analyze(sourceText, languageId, symbols);
    const entropyIssues = this.entropyScanner.scan(sourceText, filePath);
    const perfIssues = this.perfLeakAnalyzer.analyze(sourceText, languageId);
    const flowIssues = this.flowSafetyAnalyzer.analyze(sourceText, languageId);
    const customIssues = this.policyLoader.runCustomRules(sourceText, languageId, policy);

    return this.policyLoader.applyToIssues(
      [
        ...staticIssues,
        ...taintIssues,
        ...entropyIssues,
        ...perfIssues,
        ...flowIssues,
        ...customIssues,
      ],
      policy,
    );
  }

  /**
   * Recursively scans a workspace directory offline (including supply-chain manifests and
   * cross-schema field-level drift checks).
   *
   * @param workspaceRoot - Root directory to scan.
   * @param maxFiles - Safety cap on total files inspected (default: `500`).
   * @returns Aggregated {@link EngineWorkspaceResult}.
   */
  public scanWorkspace(workspaceRoot: string, maxFiles = 500): EngineWorkspaceResult {
    const root = path.resolve(workspaceRoot);
    const files = this.collectFiles(root, root, maxFiles);
    const issuesByFile = new Map<string, ValidationIssue[]>();
    const allSchemas: ExtractedSchema[] = [];

    for (const filePath of files) {
      try {
        const safePath = sanitizeWorkspacePath(filePath, root);
        const sourceText = fs.readFileSync(safePath, 'utf8');
        const languageId = this.inferLanguageId(safePath);
        const fileIssues = this.validateFileText(safePath, sourceText, languageId, root);
        if (fileIssues.length > 0) {
          issuesByFile.set(safePath, fileIssues);
        }
        allSchemas.push(
          ...this.schemaDriftValidator.extractSchemas(sourceText, safePath, languageId),
        );
      } catch {
        // Skip unreadable files cleanly during batch CLI scans.
      }
    }

    // Merge cross-schema field drift findings.
    for (const [filePath, driftIssues] of this.schemaDriftValidator.detectDrift(allSchemas)) {
      const existing = issuesByFile.get(filePath) ?? [];
      issuesByFile.set(filePath, [...existing, ...driftIssues]);
    }

    // Merge offline supply-chain manifest findings.
    for (const [filePath, supplyIssues] of this.supplyChainAuditor.auditWorkspace(root)) {
      const existing = issuesByFile.get(filePath) ?? [];
      issuesByFile.set(filePath, [...existing, ...supplyIssues]);
    }

    let totalIssues = 0;
    let errorCount = 0;
    for (const list of issuesByFile.values()) {
      totalIssues += list.length;
      errorCount += list.filter((i) => i.severity === 'error').length;
    }

    return {
      filesScanned: files.length,
      totalIssues,
      errorCount,
      issuesByFile,
    };
  }

  /**
   * Infers a normalized language identifier from a file extension.
   */
  public inferLanguageId(filePath: string): string {
    switch (path.extname(filePath).toLowerCase()) {
      case '.ts':
        return 'typescript';
      case '.tsx':
        return 'typescriptreact';
      case '.js':
      case '.mjs':
      case '.cjs':
        return 'javascript';
      case '.jsx':
        return 'javascriptreact';
      case '.py':
        return 'python';
      case '.go':
        return 'go';
      case '.rs':
        return 'rust';
      case '.java':
        return 'java';
      case '.cs':
        return 'csharp';
      case '.sql':
        return 'sql';
      default:
        return 'plaintext';
    }
  }

  /**
   * Walks workspace directories safely up to `maxFiles`.
   */
  private collectFiles(dir: string, root: string, maxFiles: number): string[] {
    const out: string[] = [];

    const walk = (current: string): void => {
      if (out.length >= maxFiles) {
        return;
      }
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(current, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (out.length >= maxFiles) {
          break;
        }
        if (SKIP_DIRS.has(entry.name)) {
          continue;
        }
        const full = path.join(current, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile() && SCAN_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
          try {
            out.push(sanitizeWorkspacePath(full, root));
          } catch {
            // Skip symlink escapes.
          }
        }
      }
    };

    walk(dir);
    return out;
  }
}
