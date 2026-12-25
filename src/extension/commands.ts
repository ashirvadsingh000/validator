import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { IOllamaClient, OllamaHealthStatus } from '../ai-bridge/ollama-client';
import { IPromptBuilder, PatchProposal } from '../ai-bridge/prompt-builder';
import { IAstParser } from '../context/ast-parser';
import { IDependencyMap } from '../context/dependency-map';
import { IStaticAnalyzer } from '../context/static-analyzer';
import type { ApiReference, ValidationIssue } from '../context/types';
import { IPatchApplier } from '../patcher/apply-patch';
import { DIFF_URI_SCHEME, IDiffGenerator } from '../patcher/diff-generator';
import { IPatchValidator } from '../patcher/patch-validator';
import { ReportPanel, ReportSnapshot } from '../ui/report-panel';
import { IConfigService } from '../utils/config';
import { ValidatorError, ValidatorErrorCode, toValidatorError } from '../utils/errors';
import { ILogger } from '../utils/logger';
import { sanitizeAgainstRoots } from '../utils/path-security';
import { FileChangeEvent, IFsListener } from '../watcher/fs-listener';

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
  ignoreRuleOnLine: 'validator.ignoreRuleOnLine',
} as const;

/**
 * Dependencies injected into {@link ValidatorController} following Dependency Inversion.
 */
export interface ValidatorControllerDeps {
  readonly configService: IConfigService;
  readonly logger: ILogger;
  readonly fsListener: IFsListener;
  readonly astParser: IAstParser;
  readonly dependencyMap: IDependencyMap;
  readonly staticAnalyzer: IStaticAnalyzer;
  readonly promptBuilder: IPromptBuilder;
  readonly ollamaClient: IOllamaClient;
  readonly patchValidator: IPatchValidator;
  readonly diffGenerator: IDiffGenerator;
  readonly patchApplier: IPatchApplier;
  readonly reportPanel: ReportPanel;
}

const INDEX_GLOB = '**/*.{ts,tsx,js,jsx,mjs,cjs,py,go,rs,java,cs}';
const INDEX_EXCLUDE = '**/{node_modules,.git,dist,out,.vscode-test,.validator-logs}/**';

/**
 * Orchestrates VS Code commands, lightbulb CodeActions, inline CodeLens controls,
 * instant offline static/contract checks, local LLM inference with cancellation,
 * bounded workspace indexing, status bar state, and the local report dashboard.
 */
export class ValidatorController
  implements vscode.CodeActionProvider, vscode.CodeLensProvider, vscode.Disposable
{
  private readonly deps: ValidatorControllerDeps;
  private readonly diagnostics: vscode.DiagnosticCollection;
  private readonly statusBarItem: vscode.StatusBarItem;
  private readonly codeLensEmitter = new vscode.EventEmitter<void>();
  private readonly activeRequests = new Map<string, AbortController>();
  private readonly staticIssuesByFile = new Map<string, readonly ValidationIssue[]>();
  private readonly aiIssuesByFile = new Map<string, readonly ValidationIssue[]>();
  private readonly disposables: vscode.Disposable[] = [];
  private lastHealth: OllamaHealthStatus;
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

    void this.handleCheckOllamaStatus(false);
    if (this.deps.configService.getConfig().enableWorkspaceIndexing) {
      void this.handleIndexWorkspace(false);
    }

    return this.disposables;
  }

  /**
   * Supplies lightbulb quick-fixes: **"Generate Self-Healing Diff"** plus inline suppression
   * (**"Suppress `<ruleId>` on this line"**) for static and contract rules.
   *
   * @param document - Document currently inspected by VS Code.
   * @param _range - Active editor selection or diagnostic range.
   * @param context - Code action context containing diagnostics at the cursor.
   * @returns Quick-fix code actions when relevant.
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
   *
   * @param document - Document being rendered in VS Code.
   * @returns CodeLens items when a patch is pending for this file.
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
    const summaryLabel = `${validation.confidenceScore}% confidence · ${validation.riskLevel.toUpperCase()} risk (+${validation.linesAdded}/-${validation.linesRemoved})`;

    return [
      new vscode.CodeLens(topRange, {
        title: validation.isSafe
          ? `$(check) Accept Self-Healing Patch (${summaryLabel})`
          : `$(warning) Blocked Patch — Review Warnings (${summaryLabel})`,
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
   * Aborts active LLM requests and disposes diagnostics, UI items, and listeners cleanly.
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
    this.staticIssuesByFile.clear();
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
   * Handles debounced file changes by running instant static/contract checks first,
   * then optionally triggering cancellable background local LLM inference.
   *
   * @param event - Debounced workspace file event.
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
      this.deps.diffGenerator.clearPendingPatch(filePath);
      this.staticIssuesByFile.delete(filePath);
      this.aiIssuesByFile.delete(filePath);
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

      // Run instant offline static + API contract checks before touching Ollama.
      this.runStaticChecks(event.uri, resolvedPath, sourceText, languageId, snapshot.apiReferences);

      if (!this.deps.configService.getConfig().enableAutoValidation) {
        return;
      }
      if (!changeSummary.isInitialSnapshot && changeSummary.unifiedDiff.length === 0) {
        return;
      }

      // Supersede any stale inference currently running for the same file.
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
   * Executes bounded background indexing across open workspace folders to populate
   * cross-file import and backend↔frontend API contract maps immediately.
   *
   * @param interactive - When `true`, displays progress and summary notifications.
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
          if (this.deps.configService.getConfig().enableStaticAnalysis) {
            this.staticIssuesByFile.set(
              resolvedPath,
              this.deps.staticAnalyzer.analyze(
                sourceText,
                languageId,
                snapshot.apiReferences,
              ),
            );
          }
          indexed += 1;
        } catch (error: unknown) {
          this.deps.logger.debug('Skipped file during workspace indexing.', {
            file: path.basename(uri.fsPath),
            detail: error instanceof Error ? error.message : String(error),
          });
        }
      }

      // Second pass refreshes contract mismatch diagnostics once all backend routes are indexed.
      if (this.deps.configService.getConfig().enableStaticAnalysis && !this.disposed) {
        const providedRoutes = this.deps.dependencyMap.getProvidedRoutes();
        for (const uri of uris) {
          if (token?.isCancellationRequested) {
            break;
          }
          const resolvedPath = path.resolve(uri.fsPath);
          const snapshot = this.deps.astParser.getSnapshot(resolvedPath);
          if (!snapshot) {
            continue;
          }
          const issues = this.deps.staticAnalyzer.analyze(
            snapshot.sourceText,
            snapshot.languageId,
            snapshot.apiReferences,
            providedRoutes,
          );
          this.staticIssuesByFile.set(resolvedPath, issues);
          this.publishMergedDiagnostics(uri, resolvedPath, snapshot.sourceText);
        }
      }

      this.deps.dependencyMap.markIndexCompleted();
      this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

      const stats = this.deps.dependencyMap.getStats();
      this.deps.logger.info('Workspace indexing completed.', {
        indexed,
        providedRoutes: stats.providedRoutes,
        importEdges: stats.importEdges,
      });

      if (interactive) {
        vscode.window.showInformationMessage(
          `Indexed ${stats.indexedFiles} file(s), ${stats.importEdges} import edge(s), and ${stats.providedRoutes} backend route(s).`,
        );
      }
    };

    try {
      if (interactive) {
        await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: 'Local Validator: Indexing workspace dependencies...',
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
   * Executes manual validation for the active editor.
   *
   * @param openDiffAutomatically - When `true`, opens a side-by-side diff if a patch is proposed.
   */
  private async handleValidateCommand(openDiffAutomatically: boolean): Promise<void> {
    const uri = this.resolveTargetUri();
    if (!uri) {
      vscode.window.showWarningMessage('Open a workspace source file to validate.');
      return;
    }

    const mode = openDiffAutomatically ? 'patch' : 'validate';
    await this.validateAndOptionallyPatch(uri, mode, openDiffAutomatically, true);
  }

  /**
   * Executes **"Generate Self-Healing Diff"** on either the supplied URI or active editor.
   *
   * @param explicitUri - Optional URI passed from a lightbulb CodeAction or report panel.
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
   * Inserts an inline `validator-ignore: <ruleId>` suppression comment above the flagged line
   * and immediately re-runs local static analysis so diagnostics update instantaneously.
   *
   * @param uri - Target document URI.
   * @param zeroBasedLine - Line index where the diagnostic appeared.
   * @param ruleId - Rule identifier to suppress.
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
      const updatedText = document.getText();
      const { snapshot } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        updatedText,
        document.languageId,
      );
      this.runStaticChecks(uri, resolvedPath, updatedText, document.languageId, snapshot.apiReferences);
    } catch (error: unknown) {
      this.deps.logger.error('Failed to insert validator-ignore comment.', error);
    }
  }

  /**
   * Parses the target file, runs offline static checks, queries local Ollama with cancellation,
   * validates the proposed patch safety, and opens the side-by-side diff preview.
   *
   * @param uri - File URI to analyze.
   * @param mode - Prompt mode (`validate` or `patch`).
   * @param openDiff - Whether to open the side-by-side diff view when a patch is returned.
   * @param interactive - Whether to show cancellable progress and toast notifications.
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
      this.runStaticChecks(uri, resolvedPath, sourceText, languageId, snapshot.apiReferences);

      const runner = async (token?: vscode.CancellationToken): Promise<void> => {
        this.abortInFlight(resolvedPath);
        const proposal = await this.runInference(
          uri,
          resolvedPath,
          rootPath,
          sourceText,
          languageId,
          mode,
          interactive,
          token,
        );
        if (!proposal) {
          return;
        }

        if (proposal.hasChanges && (openDiff || interactive)) {
          const validation = this.deps.patchValidator.validate(
            sourceText,
            proposal.patchedCode,
            languageId,
          );
          await this.deps.diffGenerator.showSideBySideDiff(uri, sourceText, proposal, validation);
          this.codeLensEmitter.fire();
          this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

          if (interactive) {
            const safetyNote = validation.isSafe
              ? `${validation.confidenceScore}% confidence (${validation.riskLevel.toUpperCase()} risk)`
              : `BLOCKED: ${validation.blockingErrors[0] ?? 'Safety check failed'}`;
            const message = `Self-healing patch ready [${safetyNote}]: ${proposal.summary}`;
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
            (this.staticIssuesByFile.get(resolvedPath)?.length ?? 0) + proposal.issues.length;
          vscode.window.showInformationMessage(
            totalFindings === 0
              ? `No issues detected in ${path.basename(resolvedPath)}.`
              : `${totalFindings} issue(s) noted: ${proposal.summary}`,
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
        this.deps.logger.info('Validation cancelled.', { file: path.basename(uri.fsPath) });
        return;
      }
      this.deps.logger.error('Validation command failed.', validatorError);
      if (interactive) {
        vscode.window.showErrorMessage(`Local Code Validator: ${validatorError.message}`);
      }
    }
  }

  /**
   * Executes offline static and cross-file contract analysis and refreshes diagnostics immediately.
   *
   * @param uri - Document URI.
   * @param resolvedPath - Canonical file path.
   * @param sourceText - Current source content.
   * @param languageId - Language identifier.
   * @param apiReferences - API references extracted for this file.
   */
  private runStaticChecks(
    uri: vscode.Uri,
    resolvedPath: string,
    sourceText: string,
    languageId: string,
    apiReferences: readonly ApiReference[],
  ): void {
    if (!this.deps.configService.getConfig().enableStaticAnalysis) {
      this.staticIssuesByFile.delete(resolvedPath);
      this.publishMergedDiagnostics(uri, resolvedPath, sourceText);
      return;
    }

    const staticIssues = this.deps.staticAnalyzer.analyze(
      sourceText,
      languageId,
      apiReferences,
      this.deps.dependencyMap.getProvidedRoutes(),
    );
    this.staticIssuesByFile.set(resolvedPath, staticIssues);
    this.publishMergedDiagnostics(uri, resolvedPath, sourceText);
    this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
  }

  /**
   * Coordinates AST context assembly, prompt generation (seeded with pre-detected static issues),
   * cancellable local Ollama inference, and merged diagnostic updates.
   *
   * @param uri - File URI.
   * @param resolvedPath - Sanitized absolute path.
   * @param rootPath - Owning workspace root.
   * @param sourceText - Current text content.
   * @param languageId - Language identifier.
   * @param mode - Prompt mode (`validate` or `patch`).
   * @param throwOnError - Whether to rethrow inference errors for interactive callers.
   * @param token - Optional VS Code cancellation token.
   * @returns Parsed {@link PatchProposal} or `undefined` if cancelled/failed in background mode.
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
  ): Promise<PatchProposal | undefined> {
    const controller = new AbortController();
    this.activeRequests.set(resolvedPath, controller);

    const cancelSub = token?.onCancellationRequested(() => {
      controller.abort();
    });

    this.statusBarItem.text = '$(sync~spin) Validator: Checking...';

    try {
      const { snapshot, changeSummary } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        sourceText,
        languageId,
      );
      this.deps.dependencyMap.updateFile(snapshot, this.getWorkspaceRoots());
      const relatedFiles = this.deps.dependencyMap.getRelatedContext(resolvedPath);
      const knownIssues = this.staticIssuesByFile.get(resolvedPath) ?? [];

      const prompt = this.deps.promptBuilder.buildPatchPrompt({
        filePath: resolvedPath,
        workspaceRoot: rootPath,
        languageId,
        sourceText,
        changeSummary,
        relatedFiles,
        knownIssues,
        mode,
      });

      const rawResponse = await this.deps.ollamaClient.generate(prompt, controller.signal);
      if (controller.signal.aborted) {
        return undefined;
      }

      const proposal = this.deps.promptBuilder.parsePatchProposal(rawResponse, sourceText);
      this.aiIssuesByFile.set(resolvedPath, proposal.issues);
      this.publishMergedDiagnostics(uri, resolvedPath, sourceText);
      this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());

      this.statusBarItem.text = `$(shield) Validator: ${this.deps.configService.getConfig().model}`;
      return proposal;
    } catch (error: unknown) {
      if (controller.signal.aborted) {
        this.statusBarItem.text = '$(shield) Validator: Local';
        return undefined;
      }
      this.statusBarItem.text = '$(warning) Validator: Ollama Offline';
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
   *
   * @param explicitPath - Optional path passed from CodeLens or report panel.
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
   * Commits a staged patch after confirming safety checks (prompting explicitly if blocked).
   *
   * @param filePath - Canonical target path.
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
      await this.deps.patchApplier.applyPatch(pending, this.getWorkspaceRoots());
      this.deps.diffGenerator.clearPendingPatch(filePath);
      this.aiIssuesByFile.delete(filePath);
      this.staticIssuesByFile.delete(filePath);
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
   * Handles the **Reject Patch** command for an explicit path or the active file/diff editor.
   *
   * @param explicitPath - Optional path passed from CodeLens or report panel.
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
   * Discards a staged patch proposal without modifying the file on disk.
   *
   * @param filePath - Canonical target path.
   */
  private rejectPatchForPath(filePath: string): void {
    this.deps.diffGenerator.clearPendingPatch(filePath);
    this.codeLensEmitter.fire();
    this.deps.reportPanel.updateIfOpen(this.buildReportSnapshot());
    vscode.window.showInformationMessage(
      `Rejected self-healing patch for ${path.basename(filePath)}.`,
    );
  }

  /**
   * Reopens the side-by-side diff editor for an existing pending patch.
   *
   * @param filePath - Canonical target path.
   */
  private async reopenPendingDiff(filePath: string): Promise<void> {
    const pending = this.deps.diffGenerator.getPendingPatch(filePath);
    if (!pending) {
      return;
    }
    const baseName = path.basename(filePath);
    const title = `Self-Healing Diff: ${baseName} (+${pending.validation.linesAdded}/-${pending.validation.linesRemoved} · ${pending.validation.confidenceScore}% · ${pending.validation.riskLevel.toUpperCase()})`;
    await vscode.commands.executeCommand('vscode.diff', vscode.Uri.file(filePath), pending.virtualUri, title, {
      preview: true,
    });
  }

  /**
   * Opens a workspace file and positions the cursor at the specified 1-indexed line.
   *
   * @param filePath - Canonical target path.
   * @param oneBasedLine - 1-indexed line number to reveal.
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
   *
   * @param showToast - When `true`, displays an explicit user notification.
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
    this.statusBarItem.tooltip = `Ollama offline at ${status.endpoint}. Instant local static & contract checks remain active.`;
    if (showToast) {
      vscode.window.showWarningMessage(
        `Local Ollama server is unreachable at ${status.endpoint}. Instant static/contract checks remain active.`,
      );
    }
  }

  /**
   * Combines offline static/contract issues with AI findings and publishes VS Code diagnostics.
   *
   * @param uri - Document URI.
   * @param resolvedPath - Canonical path.
   * @param sourceText - Current file text used to clamp line indices.
   */
  private publishMergedDiagnostics(
    uri: vscode.Uri,
    resolvedPath: string,
    sourceText: string,
  ): void {
    const merged = [
      ...(this.staticIssuesByFile.get(resolvedPath) ?? []),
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
   * Builds a fresh snapshot consumed by {@link ReportPanel}.
   *
   * @returns Immutable {@link ReportSnapshot}.
   */
  private buildReportSnapshot(): ReportSnapshot {
    const mergedByFile = new Map<string, ValidationIssue[]>();
    const allFiles = new Set<string>([
      ...this.staticIssuesByFile.keys(),
      ...this.aiIssuesByFile.keys(),
    ]);

    for (const filePath of allFiles) {
      mergedByFile.set(filePath, [
        ...(this.staticIssuesByFile.get(filePath) ?? []),
        ...(this.aiIssuesByFile.get(filePath) ?? []),
      ]);
    }

    const pendingPatches = this.deps.diffGenerator
      .getPendingFilePaths()
      .map((p) => this.deps.diffGenerator.getPendingPatch(p))
      .filter((patch): patch is NonNullable<typeof patch> => patch !== undefined);

    return {
      health: this.lastHealth,
      stats: this.deps.dependencyMap.getStats(),
      issuesByFile: mergedByFile,
      pendingPatches,
    };
  }

  /**
   * Aborts an in-flight Ollama request for the specified file if one is active.
   *
   * @param filePath - Canonical file path.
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
   *
   * @param uri - Resource URI.
   * @param resolvedPath - Sanitized absolute path.
   * @returns File contents and language identifier.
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
   *
   * @param filePath - Path whose extension is inspected.
   * @returns Language identifier string.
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
   * Resolves the real workspace file URI corresponding to the active editor, including
   * when focus is currently on the right-hand virtual diff tab (`validator-diff:`).
   *
   * @returns Workspace file URI or `undefined`.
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
        // URLSearchParams already percent-decodes once; avoid double-decoding literal `%` characters.
        return vscode.Uri.file(target);
      }
    }

    return undefined;
  }

  /**
   * Determines which pending patch path should be acted on by Accept/Reject commands.
   * Falls back to the sole pending patch when only one patch is staged across the workspace.
   *
   * @returns Canonical path with a staged patch, or `undefined`.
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
   *
   * @returns Array of workspace root directory paths.
   */
  private getWorkspaceRoots(): string[] {
    return (vscode.workspace.workspaceFolders ?? []).map((folder) =>
      path.resolve(folder.uri.fsPath),
    );
  }
}
