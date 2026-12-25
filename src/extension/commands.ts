import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import type { IFeedbackMemory } from '../ai-bridge/feedback-memory';
import type { IOllamaClient, OllamaHealthStatus } from '../ai-bridge/ollama-client';
import type { IPromptBuilder, PatchProposal } from '../ai-bridge/prompt-builder';
import type { IResponseCache } from '../ai-bridge/response-cache';
import type { IAstParser } from '../context/ast-parser';
import type { IDependencyMap } from '../context/dependency-map';
import type { IEntropyScanner } from '../context/entropy-scanner';
import type { IFlowSafetyAnalyzer } from '../context/flow-safety-analyzer';
import type { IGraphAnalyzer } from '../context/graph-analyzer';
import type { IHybridRag } from '../context/hybrid-rag';
import type { IPerfLeakAnalyzer } from '../context/perf-leak-analyzer';
import type { ISchemaDriftValidator } from '../context/schema-drift-validator';
import type { IStaticAnalyzer } from '../context/static-analyzer';
import type { ISupplyChainAuditor } from '../context/supply-chain-auditor';
import type { ITaintAnalyzer } from '../context/taint-analyzer';
import type { ISyntaxTreeEngine } from '../context/tree-sitter-adapter';
import type {
  ApiReference,
  ArchitectureReport,
  ExtractedSchema,
  HotspotReport,
  InferenceMetrics,
  ParsedSymbol,
  ValidationIssue,
} from '../context/types';
import type { ISarifExporter } from '../export/sarif-exporter';
import type { IGitReviewer } from '../git/git-reviewer';
import type { IHotspotAnalyzer } from '../git/hotspot-analyzer';
import type { IPatchApplier } from '../patcher/apply-patch';
import { DIFF_URI_SCHEME, type IDiffGenerator } from '../patcher/diff-generator';
import type { IMutationValidator } from '../patcher/mutation-validator';
import type { IPatchValidator } from '../patcher/patch-validator';
import type { ITestGenerator } from '../patcher/test-generator';
import type { ITransactionManager } from '../patcher/transaction-manager';
import type { IVerificationRunner } from '../patcher/verification-loop';
import type { ReportPanel, ReportSnapshot } from '../ui/report-panel';
import type { IConfigService } from '../utils/config';
import { ValidatorError, ValidatorErrorCode, toValidatorError } from '../utils/errors';
import type { ILogger } from '../utils/logger';
import { sanitizeAgainstRoots } from '../utils/path-security';
import type { IPolicyLoader, WorkspacePolicy } from '../utils/policy-loader';
import type { FileChangeEvent, IFsListener } from '../watcher/fs-listener';

/**
 * Command identifier constants synchronized with `package.json`.
 */
export const COMMAND_IDS = {
  validateCurrentFile: 'validator.validateCurrentFile',
  generateDiff: 'validator.generateDiff',
  acceptPatch: 'validator.acceptPatch',
  rejectPatch: 'validator.rejectPatch',
  checkOllamaStatus: 'validator.checkOllamaStatus',
  indexWorkspace: 'validator.indexWorkspace',
  showReport: 'validator.showReport',
  reviewStagedDiff: 'validator.reviewStagedDiff',
  exportSarif: 'validator.exportSarif',
  installPreCommitHook: 'validator.installPreCommitHook',
  analyzeHotspots: 'validator.analyzeHotspots',
  auditSupplyChain: 'validator.auditSupplyChain',
  generateRegressionTest: 'validator.generateRegressionTest',
  resetFeedbackMemory: 'validator.resetFeedbackMemory',
  ignoreRuleOnLine: 'validator.ignoreRuleOnLine',
} as const;

/**
 * Dependencies injected into {@link ValidatorController} following Dependency Inversion.
 */
export interface ValidatorControllerDeps {
  readonly configService: IConfigService;
  readonly logger: ILogger;
  readonly fsListener: IFsListener;
  readonly treeSitter: ISyntaxTreeEngine;
  readonly astParser: IAstParser;
  readonly dependencyMap: IDependencyMap;
  readonly graphAnalyzer: IGraphAnalyzer;
  readonly hybridRag: IHybridRag;
  readonly staticAnalyzer: IStaticAnalyzer;
  readonly taintAnalyzer: ITaintAnalyzer;
  readonly entropyScanner: IEntropyScanner;
  readonly perfLeakAnalyzer: IPerfLeakAnalyzer;
  readonly flowSafetyAnalyzer: IFlowSafetyAnalyzer;
  readonly schemaDriftValidator: ISchemaDriftValidator;
  readonly supplyChainAuditor: ISupplyChainAuditor;
  readonly policyLoader: IPolicyLoader;
  readonly sarifExporter: ISarifExporter;
  readonly gitReviewer: IGitReviewer;
  readonly hotspotAnalyzer: IHotspotAnalyzer;
  readonly promptBuilder: IPromptBuilder;
  readonly responseCache: IResponseCache;
  readonly feedbackMemory: IFeedbackMemory;
  readonly ollamaClient: IOllamaClient;
  readonly patchValidator: IPatchValidator;
  readonly mutationValidator: IMutationValidator;
  readonly testGenerator: ITestGenerator;
  readonly diffGenerator: IDiffGenerator;
  readonly patchApplier: IPatchApplier;
  readonly transactionManager: ITransactionManager;
  readonly verificationRunner: IVerificationRunner;
  readonly reportPanel: ReportPanel;
}

const INDEX_GLOB = '**/*.{ts,tsx,js,jsx,mjs,cjs,py,go,rs,java,cs}';
const INDEX_EXCLUDE = '**/{node_modules,.git,dist,out,.vscode-test,.validator-logs}/**';

/**
 * Orchestrates all VS Code commands, lightbulb quick-fixes, inline CodeLens controls,
 * instant offline static/taint/contract/policy/architecture checks, hybrid local RAG,
 * Git staged review, SARIF export, streaming cached LLM inference, atomic transactions,
 * and closed-loop APR verification.
 */
export class ValidatorController
  implements vscode.CodeActionProvider, vscode.CodeLensProvider, vscode.Disposable
{
  private readonly deps: ValidatorControllerDeps;
  private readonly diagnostics: vscode.DiagnosticCollection;
  private readonly statusBarItem: vscode.StatusBarItem;
  private readonly codeLensEmitter = new vscode.EventEmitter<void>();
  private readonly activeRequests = new Map<string, AbortController>();
  private readonly localIssuesByFile = new Map<string, readonly ValidationIssue[]>();
  private readonly aiIssuesByFile = new Map<string, readonly ValidationIssue[]>();
  private readonly schemasByFile = new Map<string, readonly ExtractedSchema[]>();
  private readonly disposables: vscode.Disposable[] = [];
  private lastHealth: OllamaHealthStatus;
  private lastMetrics: InferenceMetrics | undefined;
  private lastArchitecture: ArchitectureReport = {
    circularCycles: [],
    couplingHotspots: [],
    deadExportCandidates: [],
  };
  private lastHotspots: HotspotReport = {
    hotspots: [],
    temporalCoupling: [],
    analyzedCommits: 0,
  };
  private indexingInProgress = false;
  private disposed = false;

  /**
   * Event prompting VS Code to refresh inline Accept/Reject/View Diff CodeLenses.
   */
  public readonly onDidChangeCodeLenses: vscode.Event<void> = this.codeLensEmitter.event;

  /**
   * Constructs a new {@link ValidatorController} with injected collaborators.
   *
   * @param deps - Service dependencies assembled by the extension entrypoint.
   */
  public constructor(deps: ValidatorControllerDeps) {
    this.deps = deps;
    const cfg = deps.configService.getConfig();
    this.lastHealth = {
      reachable: false,
      modelAvailable: false,
      availableModels: [],
      endpoint: cfg.ollamaEndpoint,
      configuredModel: cfg.model,
      message: 'Local readiness check pending.',
    };

    this.diagnostics = vscode.languages.createDiagnosticCollection('local-code-validator');
    this.statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    this.statusBarItem.command = COMMAND_IDS.showReport;
    this.statusBarItem.text = '$(shield) Validator: Local';
    this.statusBarItem.tooltip = 'Click to open Local Code Validator Report (Zero-Telemetry Mode).';
    this.statusBarItem.show();

    this.deps.reportPanel.setActions({
      onOpenFile: (filePath, line) => {
        void this.openFileAtLine(filePath, line);
      },
      onGenerateDiff: (filePath) => {
        void this.handleGenerateDiffCommand(vscode.Uri.file(filePath));
      },
      onAcceptPatch: (filePath) => {
        void this.acceptPatchForPath(filePath);
      },
      onRejectPatch: (filePath) => {
        this.rejectPatchForPath(filePath);
      },
      onViewDiff: (filePath) => {
        void this.reopenPendingDiff(filePath);
      },
      onReindexWorkspace: () => {
        void this.handleIndexWorkspace(true);
      },
      onReviewStaged: () => {
        void this.handleReviewStagedDiff();
      },
      onExportSarif: () => {
        void this.handleExportSarif();
      },
      onInstallHook: () => {
        this.handleInstallPreCommitHook();
      },
      onAnalyzeHotspots: () => {
        void this.handleAnalyzeHotspots();
      },
      onAuditSupplyChain: () => {
        this.handleAuditSupplyChain();
      },
      onResetMemory: () => {
        this.handleResetFeedbackMemory();
      },
      onRefresh: () => {
        void this.handleCheckOllamaStatus(false).then(() => {
          this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
        });
      },
    });
  }

  /**
   * Registers all VS Code commands, lightbulb quick-fixes, CodeLens actions, and listeners.
   *
   * @returns Array of disposables to attach to the extension context.
   */
  public register(): vscode.Disposable[] {
    this.disposables.push(
      vscode.commands.registerCommand(COMMAND_IDS.validateCurrentFile, () =>
        this.handleValidateCommand(false),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.generateDiff, (uri?: vscode.Uri) =>
        this.handleGenerateDiffCommand(uri),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.acceptPatch, (filePath?: string) =>
        this.handleAcceptPatch(filePath),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.rejectPatch, (filePath?: string) =>
        this.handleRejectPatch(filePath),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.checkOllamaStatus, () =>
        this.handleCheckOllamaStatus(true),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.indexWorkspace, () =>
        this.handleIndexWorkspace(true),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.showReport, () => this.handleShowReport()),
      vscode.commands.registerCommand(COMMAND_IDS.reviewStagedDiff, () =>
        this.handleReviewStagedDiff(),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.exportSarif, () => this.handleExportSarif()),
      vscode.commands.registerCommand(COMMAND_IDS.installPreCommitHook, () =>
        this.handleInstallPreCommitHook(),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.analyzeHotspots, () =>
        this.handleAnalyzeHotspots(),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.auditSupplyChain, () =>
        this.handleAuditSupplyChain(),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.generateRegressionTest, () =>
        this.handleGenerateRegressionTest(),
      ),
      vscode.commands.registerCommand(COMMAND_IDS.resetFeedbackMemory, () =>
        this.handleResetFeedbackMemory(),
      ),
      vscode.commands.registerCommand(
        COMMAND_IDS.ignoreRuleOnLine,
        (uri?: vscode.Uri, line?: number, ruleId?: string) =>
          this.handleIgnoreRuleOnLine(uri, line, ruleId),
      ),
      vscode.languages.registerCodeActionsProvider(
        { scheme: 'file' },
        this,
        { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
      ),
      vscode.languages.registerCodeLensProvider({ scheme: 'file' }, this),
      this.deps.fsListener.onDidFileChange((event) => {
        void this.handleFileChange(event);
      }),
      this.deps.configService.onDidChangeConfig(() => {
        void this.handleCheckOllamaStatus(false);
      }),
    );

    void this.deps.treeSitter.initialize();
    void this.handleCheckOllamaStatus(false);
    if (this.deps.configService.getConfig().enableWorkspaceIndexing) {
      void this.handleIndexWorkspace(false);
    }

    return this.disposables;
  }

  /**
   * Supplies lightbulb quick-fixes: **"Generate Self-Healing Diff"** plus inline suppression.
   */
  public provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext,
  ): vscode.CodeAction[] {
    const validatorDiagnostics = context.diagnostics.filter(
      (diag) => diag.source === 'Local Code Validator',
    );
    const hasFileDiagnostics = (this.diagnostics.get(document.uri)?.length ?? 0) > 0;

    if (validatorDiagnostics.length === 0 && !hasFileDiagnostics) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];
    const healAction = new vscode.CodeAction(
      'Generate Self-Healing Diff',
      vscode.CodeActionKind.QuickFix,
    );
    healAction.command = {
      command: COMMAND_IDS.generateDiff,
      title: 'Generate Self-Healing Diff',
      arguments: [document.uri],
    };
    healAction.isPreferred = true;
    actions.push(healAction);

    const addedRules = new Set<string>();
    for (const diag of validatorDiagnostics) {
      const code = typeof diag.code === 'string' ? diag.code : undefined;
      if (!code || addedRules.has(code) || code.startsWith('ai-')) {
        continue;
      }
      addedRules.add(code);

      const ignoreAction = new vscode.CodeAction(
        `Suppress "${code}" on line ${diag.range.start.line + 1}`,
        vscode.CodeActionKind.QuickFix,
      );
      ignoreAction.command = {
        command: COMMAND_IDS.ignoreRuleOnLine,
        title: 'Suppress Rule on Line',
        arguments: [document.uri, diag.range.start.line, code],
      };
      actions.push(ignoreAction);
    }

    return actions;
  }

  /**
   * Renders inline Accept / Reject / View Diff CodeLenses at the top of files with staged patches.
   */
  public provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    if (document.uri.scheme !== 'file') {
      return [];
    }

    const filePath = path.resolve(document.uri.fsPath);
    const pending = this.deps.diffGenerator.getPendingPatch(filePath);
    if (!pending) {
      return [];
    }

    const topRange = new vscode.Range(0, 0, 0, 0);
    const { validation } = pending;
    const aprTag =
      validation.verificationStatus === 'verified'
        ? ' · VERIFIED'
        : validation.verificationStatus === 'failed'
          ? ' · APR FAILED'
          : '';
    const summaryLabel = `${validation.confidenceScore}% · ${validation.riskLevel.toUpperCase()}${aprTag} (+${validation.linesAdded}/-${validation.linesRemoved})`;

    return [
      new vscode.CodeLens(topRange, {
        title: validation.isSafe
          ? `$(check) Accept Self-Healing Patch (${summaryLabel})`
          : `$(warning) Blocked Patch — Review (${summaryLabel})`,
        command: COMMAND_IDS.acceptPatch,
        arguments: [filePath],
      }),
      new vscode.CodeLens(topRange, {
        title: '$(diff) View Diff',
        command: COMMAND_IDS.generateDiff,
        arguments: [document.uri],
      }),
      new vscode.CodeLens(topRange, {
        title: '$(x) Reject Patch',
        command: COMMAND_IDS.rejectPatch,
        arguments: [filePath],
      }),
    ];
  }

  /**
   * Aborts active requests and disposes all listeners and cached state cleanly.
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;

    for (const controller of this.activeRequests.values()) {
      controller.abort();
    }
    this.activeRequests.clear();
    this.localIssuesByFile.clear();
    this.aiIssuesByFile.clear();

    for (const disposable of this.disposables) {
      disposable.dispose();
    }
    this.disposables.length = 0;

    this.codeLensEmitter.dispose();
    this.diagnostics.clear();
    this.diagnostics.dispose();
    this.statusBarItem.dispose();
  }

  /**
   * Handles debounced file changes by running instant local analyzers (static + taint +
   * contract + policy + architecture) and optionally triggering background fast-model inference.
   */
  private async handleFileChange(event: FileChangeEvent): Promise<void> {
    if (this.disposed) {
      return;
    }

    const filePath = path.resolve(event.uri.fsPath);
    if (event.reason === 'delete') {
      this.abortInFlight(filePath);
      this.deps.astParser.removeSnapshot(filePath);
      this.deps.dependencyMap.removeFile(filePath);
      this.deps.hybridRag.removeFile(filePath);
      this.deps.feedbackMemory.record({
        timestamp: new Date().toISOString(),
        outcome: 'accepted',
        languageId: this.inferLanguageId(filePath),
        ruleTag: pending.proposal.issues[0]?.ruleId ?? 'self-heal',
        summary: pending.proposal.summary,
        snippetPreview: pending.proposedContent.slice(0, 120),
      });
      this.deps.diffGenerator.clearPendingPatch(filePath);
      this.localIssuesByFile.delete(filePath);
      this.aiIssuesByFile.delete(filePath);
      this.schemasByFile.delete(filePath);
      this.diagnostics.delete(event.uri);
      this.codeLensEmitter.fire();
      this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
      return;
    }

    const workspaceRoots = this.getWorkspaceRoots();
    if (workspaceRoots.length === 0) {
      return;
    }

    try {
      const { resolvedPath, rootPath } = sanitizeAgainstRoots(filePath, workspaceRoots);
      const { sourceText, languageId } = this.readDocumentContent(event.uri, resolvedPath);
      const { snapshot, changeSummary } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        sourceText,
        languageId,
      );
      this.deps.dependencyMap.updateFile(snapshot, workspaceRoots);
      this.deps.hybridRag.indexFile(snapshot);
      this.refreshArchitecture();

      this.runLocalChecks(
        event.uri,
        resolvedPath,
        rootPath,
        sourceText,
        languageId,
        snapshot.symbols,
        snapshot.apiReferences,
      );

      if (!this.deps.configService.getConfig().enableAutoValidation) {
        return;
      }
      if (!changeSummary.isInitialSnapshot && changeSummary.unifiedDiff.length === 0) {
        return;
      }

      this.abortInFlight(resolvedPath);
      await this.runInference(
        event.uri,
        resolvedPath,
        rootPath,
        sourceText,
        languageId,
        'validate',
        false,
      );
    } catch (error: unknown) {
      this.deps.logger.error('Background file validation failed.', error, {
        file: path.basename(filePath),
      });
    }
  }

  /**
   * Executes bounded background workspace indexing powering cross-file imports, API contracts,
   * hybrid local RAG chunks, and Tarjan SCC architecture diagnostics.
   */
  private async handleIndexWorkspace(interactive: boolean): Promise<void> {
    if (this.indexingInProgress || this.disposed) {
      return;
    }

    const workspaceRoots = this.getWorkspaceRoots();
    if (workspaceRoots.length === 0) {
      if (interactive) {
        vscode.window.showWarningMessage('Open a workspace folder before indexing.');
      }
      return;
    }

    this.indexingInProgress = true;
    const maxFiles = this.deps.configService.getConfig().maxIndexedFiles;

    const execute = async (token?: vscode.CancellationToken): Promise<void> => {
      const uris = await vscode.workspace.findFiles(INDEX_GLOB, INDEX_EXCLUDE, maxFiles);
      let indexed = 0;

      for (const uri of uris) {
        if (this.disposed || token?.isCancellationRequested) {
          break;
        }
        try {
          const { resolvedPath } = sanitizeAgainstRoots(uri.fsPath, workspaceRoots);
          const { sourceText, languageId } = this.readDocumentContent(uri, resolvedPath);
          const { snapshot } = this.deps.astParser.parseAndDiff(
            resolvedPath,
            sourceText,
            languageId,
          );
          this.deps.dependencyMap.updateFile(snapshot, workspaceRoots);
          this.deps.hybridRag.indexFile(snapshot);
          indexed += 1;
        } catch (error: unknown) {
          this.deps.logger.debug('Skipped file during workspace indexing.', {
            file: path.basename(uri.fsPath),
            detail: error instanceof Error ? error.message : String(error),
          });
        }
      }

      this.refreshArchitecture();

      if (this.deps.configService.getConfig().enableStaticAnalysis && !this.disposed) {
        for (const uri of uris) {
          if (token?.isCancellationRequested) {
            break;
          }
          const resolvedPath = path.resolve(uri.fsPath);
          const snapshot = this.deps.astParser.getSnapshot(resolvedPath);
          if (!snapshot) {
            continue;
          }
          const rootPath = workspaceRoots[0] ?? path.dirname(resolvedPath);
          this.runLocalChecks(
            uri,
            resolvedPath,
            rootPath,
            snapshot.sourceText,
            snapshot.languageId,
            snapshot.symbols,
            snapshot.apiReferences,
          );
        }
      }

      this.deps.dependencyMap.markIndexCompleted();
      this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

      const stats = this.deps.dependencyMap.getStats();
      this.deps.logger.info('Workspace indexing completed.', {
        indexed,
        providedRoutes: stats.providedRoutes,
        importEdges: stats.importEdges,
        circularCycles: this.lastArchitecture.circularCycles.length,
      });

      if (interactive) {
        vscode.window.showInformationMessage(
          `Indexed ${stats.indexedFiles} file(s), ${stats.importEdges} import edge(s), ${stats.providedRoutes} backend route(s), and ${this.lastArchitecture.circularCycles.length} cycle(s).`,
        );
      }
    };

    try {
      if (interactive) {
        await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: 'Local Validator: Indexing workspace...',
            cancellable: true,
          },
          (_progress, token) => execute(token),
        );
      } else {
        await execute();
      }
    } catch (error: unknown) {
      this.deps.logger.error('Workspace indexing failed.', error);
    } finally {
      this.indexingInProgress = false;
    }
  }

  /**
   * Reviews only files staged in Git (`git diff --cached`), surfacing security/taint/policy
   * issues on the changed lines inside the Report Panel.
   */
  private async handleReviewStagedDiff(): Promise<void> {
    const workspaceRoots = this.getWorkspaceRoots();
    const rootPath = workspaceRoots[0];
    if (!rootPath) {
      vscode.window.showWarningMessage('Open a Git workspace folder to review staged changes.');
      return;
    }

    try {
      const staged = await this.deps.gitReviewer.getChangedFiles(rootPath, true);
      if (staged.length === 0) {
        vscode.window.showInformationMessage('No staged Git changes found to review.');
        return;
      }

      let totalFindings = 0;
      for (const file of staged) {
        const uri = vscode.Uri.file(file.filePath);
        const { sourceText, languageId } = this.readDocumentContent(uri, file.filePath);
        const { snapshot } = this.deps.astParser.parseAndDiff(
          file.filePath,
          sourceText,
          languageId,
        );
        this.deps.dependencyMap.updateFile(snapshot, workspaceRoots);
        this.runLocalChecks(
          uri,
          file.filePath,
          rootPath,
          sourceText,
          languageId,
          snapshot.symbols,
          snapshot.apiReferences,
        );
        const changedSet = new Set(file.changedLines);
        const fileIssues = this.localIssuesByFile.get(file.filePath) ?? [];
        totalFindings += fileIssues.filter((i) => changedSet.has(i.line)).length;
      }

      this.deps.reportPanel.show(this.buildReportSnapshot());
      vscode.window.showInformationMessage(
        `Reviewed ${staged.length} staged file(s): ${totalFindings} finding(s) on staged lines.`,
      );
    } catch (error: unknown) {
      const err = toValidatorError(error, ValidatorErrorCode.FILE_IO_ERROR, 'Git staged review failed');
      this.deps.logger.error('Git staged diff review failed.', err);
      vscode.window.showErrorMessage(`Local Code Validator: ${err.message}`);
    }
  }

  /**
   * Exports all active findings locally to `<workspace>/validator-report.sarif`.
   */
  private async handleExportSarif(): Promise<void> {
    const rootPath = this.getWorkspaceRoots()[0];
    if (!rootPath) {
      vscode.window.showWarningMessage('Open a workspace folder before exporting SARIF.');
      return;
    }

    try {
      const merged = this.buildReportSnapshot().issuesByFile;
      const savedPath = this.deps.sarifExporter.exportToFile(
        'validator-report.sarif',
        rootPath,
        merged,
      );
      this.deps.logger.info('Exported SARIF v2.1.0 report locally.', { savedPath });
      vscode.window.showInformationMessage(`Exported SARIF v2.1.0 report to ${path.basename(savedPath)}.`);
    } catch (error: unknown) {
      const err = toValidatorError(error, ValidatorErrorCode.FILE_IO_ERROR, 'SARIF export failed');
      this.deps.logger.error('SARIF export failed.', err);
      vscode.window.showErrorMessage(`Local Code Validator: ${err.message}`);
    }
  }

  /**
   * Installs an opt-in local `.git/hooks/pre-commit` security gate without overwriting existing hooks.
   */
  private handleInstallPreCommitHook(): void {
    const rootPath = this.getWorkspaceRoots()[0];
    if (!rootPath) {
      vscode.window.showWarningMessage('Open a Git workspace folder before installing a hook.');
      return;
    }

    try {
      const hookPath = this.deps.gitReviewer.installPreCommitHook(rootPath);
      this.deps.logger.info('Installed opt-in local pre-commit hook.', { hookPath });
      vscode.window.showInformationMessage('Installed local pre-commit security hook (.git/hooks/pre-commit).');
    } catch (error: unknown) {
      const err = toValidatorError(error, ValidatorErrorCode.PATCH_APPLY_ERROR, 'Hook install failed');
      this.deps.logger.warn('Pre-commit hook installation skipped.', { detail: err.message });
      vscode.window.showWarningMessage(`Local Code Validator: ${err.message}`);
    }
  }

  /**
   * Executes manual validation for the active editor.
   */
  private async handleValidateCommand(openDiffAutomatically: boolean): Promise<void> {
    const uri = this.resolveTargetUri();
    if (!uri) {
      vscode.window.showWarningMessage('Open a workspace source file to validate.');
      return;
    }
    await this.validateAndOptionallyPatch(
      uri,
      openDiffAutomatically ? 'patch' : 'validate',
      openDiffAutomatically,
      true,
    );
  }

  /**
   * Executes **"Generate Self-Healing Diff"** on either the supplied URI or active editor.
   */
  private async handleGenerateDiffCommand(explicitUri?: vscode.Uri): Promise<void> {
    const uri = explicitUri ?? this.resolveTargetUri();
    if (!uri) {
      vscode.window.showWarningMessage('Open a workspace source file to generate a diff.');
      return;
    }
    await this.validateAndOptionallyPatch(uri, 'patch', true, true);
  }

  /**
   * Opens the Local Security & Quality Report dashboard panel.
   */
  private handleShowReport(): void {
    this.deps.reportPanel.show(this.buildReportSnapshot());
  }

  /**
   * Inserts an inline `validator-ignore: <ruleId>` suppression comment above the flagged line.
   */
  private async handleIgnoreRuleOnLine(
    uri?: vscode.Uri,
    zeroBasedLine?: number,
    ruleId?: string,
  ): Promise<void> {
    if (!uri || zeroBasedLine === undefined || !ruleId) {
      return;
    }

    try {
      const document = await vscode.workspace.openTextDocument(uri);
      const clampedLine = Math.min(document.lineCount - 1, Math.max(0, zeroBasedLine));
      const lineText = document.lineAt(clampedLine).text;
      const indent = lineText.slice(0, lineText.length - lineText.trimStart().length);
      const commentPrefix = document.languageId === 'python' ? '#' : '//';
      const insertion = `${indent}${commentPrefix} validator-ignore: ${ruleId}\n`;

      const edit = new vscode.WorkspaceEdit();
      edit.insert(uri, new vscode.Position(clampedLine, 0), insertion);
      await vscode.workspace.applyEdit(edit);

      const resolvedPath = path.resolve(uri.fsPath);
      const rootPath = this.getWorkspaceRoots()[0] ?? path.dirname(resolvedPath);
      const updatedText = document.getText();
      const { snapshot } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        updatedText,
        document.languageId,
      );
      this.runLocalChecks(
        uri,
        resolvedPath,
        rootPath,
        updatedText,
        document.languageId,
        snapshot.symbols,
        snapshot.apiReferences,
      );
    } catch (error: unknown) {
      this.deps.logger.error('Failed to insert validator-ignore comment.', error);
    }
  }

  /**
   * Runs local checks, invokes streaming/cached inference, optionally executes the closed-loop
   * APR verification runner, validates safety, and opens the side-by-side diff editor.
   */
  private async validateAndOptionallyPatch(
    uri: vscode.Uri,
    mode: 'validate' | 'patch',
    openDiff: boolean,
    interactive: boolean,
  ): Promise<void> {
    const workspaceRoots = this.getWorkspaceRoots();
    if (workspaceRoots.length === 0) {
      vscode.window.showWarningMessage(
        'Local Code Validator requires an open workspace folder for path safety.',
      );
      return;
    }

    try {
      const { resolvedPath, rootPath } = sanitizeAgainstRoots(uri.fsPath, workspaceRoots);
      const { sourceText, languageId } = this.readDocumentContent(uri, resolvedPath);
      const { snapshot } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        sourceText,
        languageId,
      );
      this.deps.dependencyMap.updateFile(snapshot, workspaceRoots);
      this.deps.hybridRag.indexFile(snapshot);
      this.runLocalChecks(
        uri,
        resolvedPath,
        rootPath,
        sourceText,
        languageId,
        snapshot.symbols,
        snapshot.apiReferences,
      );

      const runner = async (token?: vscode.CancellationToken): Promise<void> => {
        this.abortInFlight(resolvedPath);
        const cfg = this.deps.configService.getConfig();
        let verificationFeedback: string | undefined;
        let finalProposal: PatchProposal | undefined;
        let verificationStatus: 'skipped' | 'verified' | 'failed' = 'skipped';
        let verificationSummary: string | undefined;

        const maxRounds =
          mode === 'patch' && cfg.enableVerificationLoop && cfg.verificationCommand.length > 0
            ? cfg.verificationMaxIterations
            : 1;

        for (let round = 0; round < maxRounds; round += 1) {
          const proposal = await this.runInference(
            uri,
            resolvedPath,
            rootPath,
            sourceText,
            languageId,
            mode,
            interactive,
            token,
            verificationFeedback,
          );
          if (!proposal) {
            return;
          }
          finalProposal = proposal;

          if (
            !proposal.hasChanges ||
            !cfg.enableVerificationLoop ||
            cfg.verificationCommand.length === 0 ||
            mode !== 'patch'
          ) {
            break;
          }

          const check = await this.deps.verificationRunner.verifyCandidate(
            rootPath,
            resolvedPath,
            proposal.patchedCode,
            cfg.verificationCommand,
            cfg.verificationTimeoutMs,
          );
          verificationStatus = check.status;
          verificationSummary = check.output.slice(0, 300);

          if (check.status === 'verified') {
            break;
          }
          verificationFeedback = check.output;
        }

        if (!finalProposal) {
          return;
        }

        if (finalProposal.hasChanges && (openDiff || interactive)) {
          const baseValidation = this.deps.patchValidator.validate(
            sourceText,
            finalProposal.patchedCode,
            languageId,
          );
          const mutReport = await this.deps.mutationValidator.evaluate(
            sourceText,
            finalProposal.patchedCode,
            languageId,
          );
          const mergedWarnings = [
            ...baseValidation.warnings,
            ...mutReport.overfittingSignals,
          ];
          const validation = {
            ...baseValidation,
            warnings: mergedWarnings,
            riskLevel:
              mutReport.overfittingSignals.length > 0 ? ('high' as const) : baseValidation.riskLevel,
            verificationStatus,
            verificationSummary,
            mutationReport: mutReport,
          };

          await this.deps.diffGenerator.showSideBySideDiff(
            uri,
            sourceText,
            finalProposal,
            validation,
          );
          this.codeLensEmitter.fire();
          this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

          if (interactive) {
            const safetyNote = validation.isSafe
              ? `${validation.confidenceScore}% confidence (${validation.riskLevel.toUpperCase()})`
              : `BLOCKED: ${validation.blockingErrors[0] ?? 'Safety check failed'}`;
            const message = `Self-healing patch ready [${safetyNote}]: ${finalProposal.summary}`;
            const buttons = validation.isSafe
              ? ['Accept Patch', 'Reject Patch']
              : ['Review in Report', 'Reject Patch'];
            const choice = validation.isSafe
              ? await vscode.window.showInformationMessage(message, ...buttons)
              : await vscode.window.showWarningMessage(message, ...buttons);

            if (choice === 'Accept Patch') {
              await this.acceptPatchForPath(resolvedPath);
            } else if (choice === 'Reject Patch') {
              this.rejectPatchForPath(resolvedPath);
            } else if (choice === 'Review in Report') {
              this.handleShowReport();
            }
          }
        } else if (interactive) {
          const totalFindings =
            (this.localIssuesByFile.get(resolvedPath)?.length ?? 0) + finalProposal.issues.length;
          vscode.window.showInformationMessage(
            totalFindings === 0
              ? `No issues detected in ${path.basename(resolvedPath)}.`
              : `${totalFindings} issue(s) noted: ${finalProposal.summary}`,
          );
        }
      };

      if (interactive) {
        await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: `Local Validator: Analyzing ${path.basename(resolvedPath)}...`,
            cancellable: true,
          },
          (_progress, token) => runner(token),
        );
      } else {
        await runner();
      }
    } catch (error: unknown) {
      const validatorError = toValidatorError(
        error,
        ValidatorErrorCode.UNEXPECTED_ERROR,
        'Validation failed',
        { file: path.basename(uri.fsPath) },
      );
      if (validatorError.context['cancelled'] === true) {
        return;
      }
      this.deps.logger.error('Validation command failed.', validatorError);
      if (interactive) {
        vscode.window.showErrorMessage(`Local Code Validator: ${validatorError.message}`);
      }
    }
  }

  /**
   * Executes all zero-latency local analyzers (static + taint + contract + architecture + policy).
   */
  private runLocalChecks(
    uri: vscode.Uri,
    resolvedPath: string,
    rootPath: string,
    sourceText: string,
    languageId: string,
    symbols: readonly ParsedSymbol[],
    apiReferences: readonly ApiReference[],
  ): void {
    if (!this.deps.configService.getConfig().enableStaticAnalysis) {
      this.localIssuesByFile.delete(resolvedPath);
      this.publishMergedDiagnostics(uri, resolvedPath, sourceText);
      return;
    }

    const policy: WorkspacePolicy = this.deps.policyLoader.load(rootPath);
    const staticIssues = this.deps.staticAnalyzer.analyze(
      sourceText,
      languageId,
      apiReferences,
      this.deps.dependencyMap.getProvidedRoutes(),
    );
    const taintIssues = this.deps.taintAnalyzer.analyze(sourceText, languageId, symbols);
    const entropyIssues = this.deps.entropyScanner.scan(sourceText, resolvedPath);
    const perfIssues = this.deps.perfLeakAnalyzer.analyze(sourceText, languageId);
    const flowIssues = this.deps.flowSafetyAnalyzer.analyze(sourceText, languageId);
    this.schemasByFile.set(
      resolvedPath,
      this.deps.schemaDriftValidator.extractSchemas(sourceText, resolvedPath, languageId),
    );
    const allSchemas = Array.from(this.schemasByFile.values()).flat();
    const driftIssues = this.deps.schemaDriftValidator.detectDrift(allSchemas).get(resolvedPath) ?? [];
    const archIssues = this.deps.graphAnalyzer.toIssuesForFile(resolvedPath, this.lastArchitecture);
    const customIssues = this.deps.policyLoader.runCustomRules(sourceText, languageId, policy);

    const combined = this.deps.policyLoader.applyToIssues(
      [
        ...staticIssues,
        ...taintIssues,
        ...entropyIssues,
        ...perfIssues,
        ...flowIssues,
        ...driftIssues,
        ...archIssues,
        ...customIssues,
      ],
      policy,
    );

    this.localIssuesByFile.set(resolvedPath, combined);
    this.publishMergedDiagnostics(uri, resolvedPath, sourceText);
    this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
  }

  /**
   * Recomputes Tarjan SCC cycles, coupling hotspots, and dead-export candidates.
   */
  private refreshArchitecture(): void {
    this.lastArchitecture = this.deps.graphAnalyzer.analyze(
      this.deps.dependencyMap.getForwardGraph(),
      this.deps.astParser.getAllSnapshots(),
    );
  }

  /**
   * Coordinates hybrid RAG lookup, content-addressed cache lookup, dual-model routed streaming
   * Ollama inference, and diagnostic publishing.
   */
  private async runInference(
    uri: vscode.Uri,
    resolvedPath: string,
    rootPath: string,
    sourceText: string,
    languageId: string,
    mode: 'validate' | 'patch',
    throwOnError: boolean,
    token?: vscode.CancellationToken,
    verificationFeedback?: string,
  ): Promise<PatchProposal | undefined> {
    const controller = new AbortController();
    this.activeRequests.set(resolvedPath, controller);
    const cancelSub = token?.onCancellationRequested(() => controller.abort());
    const cfg = this.deps.configService.getConfig();
    const role: 'fast' | 'patch' = mode === 'validate' ? 'fast' : 'patch';
    const selectedModel = role === 'fast' ? cfg.fastModel || cfg.model : cfg.model;

    this.statusBarItem.text = `$(sync~spin) Validator: ${selectedModel}...`;

    try {
      const { snapshot, changeSummary } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        sourceText,
        languageId,
      );
      this.deps.dependencyMap.updateFile(snapshot, this.getWorkspaceRoots());
      const graphRelated = this.deps.dependencyMap.getRelatedContext(resolvedPath, 5);
      const ragRelated = this.deps.hybridRag.search(
        `${changeSummary.unifiedDiff}\n${snapshot.symbols.map((s) => s.name).join(' ')}`,
        resolvedPath,
        3,
      );
      const relatedFiles = [...graphRelated, ...ragRelated];
      const knownIssues = this.localIssuesByFile.get(resolvedPath) ?? [];

      const cacheKey = this.deps.responseCache.computeKey([
        snapshot.contentHash,
        relatedFiles.map((r) => r.filePath).join(','),
        selectedModel,
        mode,
        verificationFeedback ?? '',
      ]);

      let rawResponse: string | undefined;
      if (cfg.enableResponseCache && !verificationFeedback) {
        rawResponse = this.deps.responseCache.get(cacheKey);
        if (rawResponse !== undefined) {
          this.lastMetrics = {
            ttftMs: 0,
            totalMs: 0,
            chunksReceived: 1,
            throughputPerSec: 0,
            cacheHit: true,
            model: selectedModel,
          };
        }
      }

      if (rawResponse === undefined) {
        const prompt = this.deps.promptBuilder.buildPatchPrompt({
          filePath: resolvedPath,
          workspaceRoot: rootPath,
          languageId,
          sourceText,
          changeSummary,
          relatedFiles,
          knownIssues,
          verificationFeedback,
          feedbackGuidance: this.deps.feedbackMemory.getGuidance(languageId),
          numCtx: cfg.numCtx,
          mode,
        });

        rawResponse = await this.deps.ollamaClient.generate(prompt, {
          role,
          signal: controller.signal,
          onToken: (_partial, metrics) => {
            this.statusBarItem.text = `$(sync~spin) ${metrics.throughputPerSec} ch/s · ${selectedModel}`;
          },
          onMetrics: (metrics) => {
            this.lastMetrics = metrics;
          },
        });

        if (cfg.enableResponseCache && !controller.signal.aborted && !verificationFeedback) {
          this.deps.responseCache.set(cacheKey, rawResponse);
        }
      }

      if (controller.signal.aborted) {
        return undefined;
      }

      const proposal = this.deps.promptBuilder.parsePatchProposal(rawResponse, sourceText);
      this.aiIssuesByFile.set(resolvedPath, proposal.issues);
      this.publishMergedDiagnostics(uri, resolvedPath, sourceText);
      this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

      this.statusBarItem.text = `$(shield) Validator: ${cfg.model}`;
      return proposal;
    } catch (error: unknown) {
      if (controller.signal.aborted) {
        this.statusBarItem.text = '$(shield) Validator: Local';
        return undefined;
      }
      this.statusBarItem.text = '$(shield) Validator: Static Only';
      if (throwOnError) {
        throw error;
      }
      this.deps.logger.warn('Background local inference skipped due to error.', {
        file: path.basename(resolvedPath),
        detail: error instanceof Error ? error.message : String(error),
      });
      return undefined;
    } finally {
      cancelSub?.dispose();
      if (this.activeRequests.get(resolvedPath) === controller) {
        this.activeRequests.delete(resolvedPath);
      }
    }
  }

  /**
   * Handles the **Accept Patch** command for an explicit path or the active file/diff editor.
   */
  private async handleAcceptPatch(explicitPath?: string): Promise<void> {
    const targetPath = explicitPath ? path.resolve(explicitPath) : this.resolvePendingTargetPath();
    if (!targetPath) {
      vscode.window.showInformationMessage('No pending self-healing patch found to accept.');
      return;
    }
    await this.acceptPatchForPath(targetPath);
  }

  /**
   * Commits a staged patch using {@link TransactionManager} for safety and rollback guarantees.
   */
  private async acceptPatchForPath(filePath: string): Promise<void> {
    const pending = this.deps.diffGenerator.getPendingPatch(filePath);
    if (!pending) {
      throw new ValidatorError(
        ValidatorErrorCode.PATCH_NOT_FOUND,
        `No pending patch found for ${path.basename(filePath)}.`,
        { filePath },
      );
    }

    if (!pending.validation.isSafe) {
      const override = await vscode.window.showWarningMessage(
        `Safety validator flagged this patch: ${pending.validation.blockingErrors.join(' ')} Apply anyway?`,
        { modal: true },
        'Apply Anyway',
      );
      if (override !== 'Apply Anyway') {
        return;
      }
    }

    try {
      await this.deps.transactionManager.commitTransaction(
        {
          id: `tx-${Date.now()}`,
          summary: pending.proposal.summary,
          patches: [pending],
          createdAt: new Date().toISOString(),
        },
        this.getWorkspaceRoots(),
      );
      this.deps.feedbackMemory.record({
        timestamp: new Date().toISOString(),
        outcome: 'accepted',
        languageId: this.inferLanguageId(filePath),
        ruleTag: pending.proposal.issues[0]?.ruleId ?? 'self-heal',
        summary: pending.proposal.summary,
        snippetPreview: pending.proposedContent.slice(0, 120),
      });
      this.deps.diffGenerator.clearPendingPatch(filePath);
      this.aiIssuesByFile.delete(filePath);
      this.localIssuesByFile.delete(filePath);
      this.diagnostics.delete(vscode.Uri.file(filePath));
      this.codeLensEmitter.fire();
      this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
      vscode.window.showInformationMessage(
        `Applied self-healing patch to ${path.basename(filePath)}.`,
      );
    } catch (error: unknown) {
      const validatorError = toValidatorError(
        error,
        ValidatorErrorCode.PATCH_APPLY_ERROR,
        'Failed to apply accepted patch',
        { filePath },
      );
      this.deps.logger.error('Accept patch failed.', validatorError);
      vscode.window.showErrorMessage(`Local Code Validator: ${validatorError.message}`);
    }
  }

  /**
   * Handles the **Reject Patch** command.
   */
  private handleRejectPatch(explicitPath?: string): void {
    const targetPath = explicitPath ? path.resolve(explicitPath) : this.resolvePendingTargetPath();
    if (!targetPath) {
      vscode.window.showInformationMessage('No pending self-healing patch found to reject.');
      return;
    }
    this.rejectPatchForPath(targetPath);
  }

  /**
   * Discards a staged patch proposal without modifying disk.
   */
  private rejectPatchForPath(filePath: string): void {
    const pending = this.deps.diffGenerator.getPendingPatch(filePath);
    if (pending) {
      this.deps.feedbackMemory.record({
        timestamp: new Date().toISOString(),
        outcome: 'rejected',
        languageId: this.inferLanguageId(filePath),
        ruleTag: pending.proposal.issues[0]?.ruleId ?? 'self-heal',
        summary: pending.proposal.summary,
        snippetPreview: pending.proposedContent.slice(0, 120),
      });
    }
    this.deps.diffGenerator.clearPendingPatch(filePath);
    this.codeLensEmitter.fire();
    this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
    vscode.window.showInformationMessage(
      `Rejected self-healing patch for ${path.basename(filePath)}.`,
    );
  }

  /**
   * Reopens the side-by-side diff editor for an existing pending patch.
   */
  private async reopenPendingDiff(filePath: string): Promise<void> {
    const pending = this.deps.diffGenerator.getPendingPatch(filePath);
    if (!pending) {
      return;
    }
    const baseName = path.basename(filePath);
    const title = `Self-Healing Diff: ${baseName} (+${pending.validation.linesAdded}/-${pending.validation.linesRemoved} · ${pending.validation.confidenceScore}% · ${pending.validation.riskLevel.toUpperCase()})`;
    await vscode.commands.executeCommand(
      'vscode.diff',
      vscode.Uri.file(filePath),
      pending.virtualUri,
      title,
      { preview: true },
    );
  }

  /**
   * Opens a workspace file and positions the cursor at the specified 1-indexed line.
   */
  private async openFileAtLine(filePath: string, oneBasedLine: number): Promise<void> {
    const workspaceRoots = this.getWorkspaceRoots();
    if (workspaceRoots.length === 0) {
      return;
    }
    try {
      const { resolvedPath } = sanitizeAgainstRoots(filePath, workspaceRoots);
      const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(resolvedPath));
      const editor = await vscode.window.showTextDocument(doc);
      const zeroLine = Math.min(doc.lineCount - 1, Math.max(0, Math.floor(oneBasedLine) - 1));
      const position = new vscode.Position(zeroLine, 0);
      editor.selection = new vscode.Selection(position, position);
      editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
    } catch (error: unknown) {
      this.deps.logger.error('Failed to open file from report panel.', error, { filePath });
    }
  }

  /**
   * Queries local Ollama `/api/tags` and updates the status bar indicator.
   */
  private async handleCheckOllamaStatus(showToast: boolean): Promise<void> {
    const status = await this.deps.ollamaClient.checkHealth();
    this.lastHealth = status;
    this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

    if (status.reachable && status.modelAvailable) {
      this.statusBarItem.text = `$(shield) Validator: ${status.configuredModel}`;
      this.statusBarItem.tooltip = `Local Ollama ready at ${status.endpoint} (Zero-Telemetry Mode).`;
      if (showToast) {
        vscode.window.showInformationMessage(
          `Local Code Validator connected to ${status.endpoint} using "${status.configuredModel}".`,
        );
      }
      return;
    }

    if (status.reachable && !status.modelAvailable) {
      this.statusBarItem.text = '$(warning) Validator: Missing Model';
      this.statusBarItem.tooltip = status.message ?? 'Configured model is not installed locally.';
      if (showToast) {
        vscode.window.showWarningMessage(
          `Ollama is running, but "${status.configuredModel}" is not installed. Run: ollama pull ${status.configuredModel}`,
        );
      }
      return;
    }

    this.statusBarItem.text = '$(shield) Validator: Static Only';
    this.statusBarItem.tooltip = `Ollama offline at ${status.endpoint}. Instant local static, taint & contract checks remain active.`;
    if (showToast) {
      vscode.window.showWarningMessage(
        `Local Ollama server is unreachable at ${status.endpoint}. Instant local analyzers remain active.`,
      );
    }
  }

  /**
   * Combines local and AI findings and publishes VS Code diagnostics.
   */
  private publishMergedDiagnostics(
    uri: vscode.Uri,
    resolvedPath: string,
    sourceText: string,
  ): void {
    const merged = [
      ...(this.localIssuesByFile.get(resolvedPath) ?? []),
      ...(this.aiIssuesByFile.get(resolvedPath) ?? []),
    ];
    const lineCount = Math.max(1, sourceText.split(/\r?\n/).length);
    const items = merged.map((issue) => {
      const zeroLine = Math.min(lineCount - 1, Math.max(0, issue.line - 1));
      const range = new vscode.Range(zeroLine, 0, zeroLine, 120);
      const severity =
        issue.severity === 'error'
          ? vscode.DiagnosticSeverity.Error
          : issue.severity === 'info'
            ? vscode.DiagnosticSeverity.Information
            : vscode.DiagnosticSeverity.Warning;
      const sourceTag = issue.source ? `${issue.source}:` : '';
      const prefix = issue.category ? `[${sourceTag}${issue.category}] ` : '';
      const diagnostic = new vscode.Diagnostic(range, `${prefix}${issue.message}`, severity);
      diagnostic.source = 'Local Code Validator';
      if (issue.ruleId) {
        diagnostic.code = issue.ruleId;
      }
      return diagnostic;
    });

    this.diagnostics.set(uri, items);
  }

  /**
   * Computes behavioral defect hotspots (Git churn × complexity × authorship) and temporal coupling.
   */
  private async handleAnalyzeHotspots(): Promise<void> {
    const rootPath = this.getWorkspaceRoots()[0];
    if (!rootPath) {
      vscode.window.showWarningMessage('Open a Git workspace folder to analyze hotspots.');
      return;
    }

    this.lastHotspots = await this.deps.hotspotAnalyzer.analyze(
      rootPath,
      this.deps.astParser.getAllSnapshots(),
    );
    this.deps.reportPanel.show(this.buildReportSnapshot());
    vscode.window.showInformationMessage(
      `Analyzed ${this.lastHotspots.analyzedCommits} commits: ${this.lastHotspots.hotspots.length} hotspot(s), ${this.lastHotspots.temporalCoupling.length} coupled pair(s).`,
    );
  }

  /**
   * Runs offline supply-chain auditing across `package.json`, `package-lock.json`, and `requirements.txt`.
   */
  private handleAuditSupplyChain(): void {
    const rootPath = this.getWorkspaceRoots()[0];
    if (!rootPath) {
      vscode.window.showWarningMessage('Open a workspace folder to audit manifests.');
      return;
    }

    const findings = this.deps.supplyChainAuditor.auditWorkspace(rootPath);
    let total = 0;
    for (const [filePath, issues] of findings.entries()) {
      this.localIssuesByFile.set(filePath, issues);
      this.publishMergedDiagnostics(vscode.Uri.file(filePath), filePath, '');
      total += issues.length;
    }
    this.deps.reportPanel.show(this.buildReportSnapshot());
    vscode.window.showInformationMessage(`Supply-chain audit complete: ${total} finding(s) across ${findings.size} manifest(s).`);
  }

  /**
   * Synthesizes a targeted regression unit test matching the active workspace test runner.
   */
  private async handleGenerateRegressionTest(): Promise<void> {
    const uri = this.resolveTargetUri();
    const rootPath = this.getWorkspaceRoots()[0];
    if (!uri || !rootPath) {
      vscode.window.showWarningMessage('Open a workspace source file to generate a regression test.');
      return;
    }

    const resolvedPath = path.resolve(uri.fsPath);
    const snapshot = this.deps.astParser.getSnapshot(resolvedPath);
    const primarySymbol = snapshot?.symbols[0]?.name ?? 'targetFn';
    const issues = this.localIssuesByFile.get(resolvedPath) ?? [];
    const generated = this.deps.testGenerator.generate(
      resolvedPath,
      rootPath,
      this.inferLanguageId(resolvedPath),
      primarySymbol,
      issues,
    );

    const doc = await vscode.workspace.openTextDocument({
      language: generated.framework === 'pytest' ? 'python' : 'typescript',
      content: generated.content,
    });
    await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
    vscode.window.showInformationMessage(
      `Generated ${generated.framework} regression test preview for ${path.basename(generated.suggestedPath)}.`,
    );
  }

  /**
   * Clears all locally persisted patch feedback memory.
   */
  private handleResetFeedbackMemory(): void {
    this.deps.feedbackMemory.reset();
    this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
    vscode.window.showInformationMessage('Local feedback learning memory cleared.');
  }

  /**
   * Builds a fresh snapshot consumed by {@link ReportPanel}.
   */
  private buildReportSnapshot(): ReportSnapshot {
    const mergedByFile = new Map<string, ValidationIssue[]>();
    const allFiles = new Set<string>([
      ...this.localIssuesByFile.keys(),
      ...this.aiIssuesByFile.keys(),
    ]);

    for (const filePath of allFiles) {
      mergedByFile.set(filePath, [
        ...(this.localIssuesByFile.get(filePath) ?? []),
        ...(this.aiIssuesByFile.get(filePath) ?? []),
      ]);
    }

    const pendingPatches = this.deps.diffGenerator
      .getPendingFilePaths()
      .map((p) => this.deps.diffGenerator.getPendingPatch(p))
      .filter((patch): patch is NonNullable<typeof patch> => patch !== undefined);

    const baseStats = this.deps.dependencyMap.getStats();

    return {
      health: this.lastHealth,
      stats: { ...baseStats, circularCycles: this.lastArchitecture.circularCycles.length },
      architecture: this.lastArchitecture,
      hotspots: this.lastHotspots,
      feedbackStats: this.deps.feedbackMemory.getStats(),
      cacheStats: this.deps.responseCache.getStats(),
      lastMetrics: this.lastMetrics,
      parserEngine: this.deps.treeSitter.engineName,
      issuesByFile: mergedByFile,
      pendingPatches,
    };
  }

  /**
   * Aborts an in-flight Ollama request for the specified file if active.
   */
  private abortInFlight(filePath: string): void {
    const existing = this.activeRequests.get(filePath);
    if (existing) {
      existing.abort();
      this.activeRequests.delete(filePath);
    }
  }

  /**
   * Reads file contents from an open VS Code document buffer if available, or safely from disk.
   */
  private readDocumentContent(
    uri: vscode.Uri,
    resolvedPath: string,
  ): { readonly sourceText: string; readonly languageId: string } {
    const openDoc = vscode.workspace.textDocuments.find(
      (doc) => doc.uri.scheme === 'file' && path.resolve(doc.uri.fsPath) === resolvedPath,
    );
    if (openDoc) {
      return { sourceText: openDoc.getText(), languageId: openDoc.languageId };
    }

    try {
      const sourceText = fs.readFileSync(resolvedPath, 'utf8');
      const languageId = this.inferLanguageId(uri.fsPath);
      return { sourceText, languageId };
    } catch (error: unknown) {
      throw new ValidatorError(
        ValidatorErrorCode.FILE_IO_ERROR,
        `Failed to read file ${path.basename(resolvedPath)}.`,
        { filePath: resolvedPath },
        error,
      );
    }
  }

  /**
   * Infers a VS Code language ID from a file extension for closed workspace files.
   */
  private inferLanguageId(filePath: string): string {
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
      case '.json':
        return 'json';
      default:
        return 'plaintext';
    }
  }

  /**
   * Resolves the real workspace file URI corresponding to the active editor.
   */
  private resolveTargetUri(): vscode.Uri | undefined {
    const activeUri = vscode.window.activeTextEditor?.document.uri;
    if (!activeUri) {
      return undefined;
    }

    if (activeUri.scheme === 'file') {
      return activeUri;
    }

    if (activeUri.scheme === DIFF_URI_SCHEME) {
      const params = new URLSearchParams(activeUri.query);
      const target = params.get('target');
      if (target) {
        return vscode.Uri.file(target);
      }
    }

    return undefined;
  }

  /**
   * Determines which pending patch path should be acted on by Accept/Reject commands.
   */
  private resolvePendingTargetPath(): string | undefined {
    const activeUri = this.resolveTargetUri();
    if (activeUri) {
      const normalized = path.resolve(activeUri.fsPath);
      if (this.deps.diffGenerator.getPendingPatch(normalized)) {
        return normalized;
      }
    }

    const pendingPaths = this.deps.diffGenerator.getPendingFilePaths();
    return pendingPaths.length === 1 ? pendingPaths[0] : undefined;
  }

  /**
   * Returns absolute filesystem paths for all currently open workspace folders.
   */
  private getWorkspaceRoots(): string[] {
    return (vscode.workspace.workspaceFolders ?? []).map((folder) =>
      path.resolve(folder.uri.fsPath),
    );
  }
}
