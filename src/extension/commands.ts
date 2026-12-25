import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { IOllamaClient } from '../ai-bridge/ollama-client';
import { IPromptBuilder, PatchProposal } from '../ai-bridge/prompt-builder';
import { IAstParser } from '../context/ast-parser';
import { IDependencyMap } from '../context/dependency-map';
import { ValidationIssue } from '../context/types';
import { IPatchApplier } from '../patcher/apply-patch';
import { DIFF_URI_SCHEME, IDiffGenerator } from '../patcher/diff-generator';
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
  readonly promptBuilder: IPromptBuilder;
  readonly ollamaClient: IOllamaClient;
  readonly diffGenerator: IDiffGenerator;
  readonly patchApplier: IPatchApplier;
}

/**
 * Orchestrates VS Code commands, lightbulb CodeActions, diagnostics, status bar state,
 * and automatic debounced validation across the workspace.
 */
export class ValidatorController implements vscode.CodeActionProvider, vscode.Disposable {
  private readonly deps: ValidatorControllerDeps;
  private readonly diagnostics: vscode.DiagnosticCollection;
  private readonly statusBarItem: vscode.StatusBarItem;
  private readonly inFlightFiles = new Set<string>();
  private readonly disposables: vscode.Disposable[] = [];
  private disposed = false;

  /**
   * Constructs a new {@link ValidatorController} with injected collaborators.
   *
   * @param deps - Service dependencies assembled by the extension entrypoint.
   */
  public constructor(deps: ValidatorControllerDeps) {
    this.deps = deps;
    this.diagnostics = vscode.languages.createDiagnosticCollection('local-code-validator');
    this.statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    this.statusBarItem.command = COMMAND_IDS.checkOllamaStatus;
    this.statusBarItem.text = '$(shield) Validator: Local';
    this.statusBarItem.tooltip = 'Click to check local Ollama status (Zero-Telemetry Mode).';
    this.statusBarItem.show();
  }

  /**
   * Registers all VS Code commands, the lightbulb {@link vscode.CodeActionProvider},
   * and file watcher subscriptions.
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
      vscode.commands.registerCommand(COMMAND_IDS.acceptPatch, () => this.handleAcceptPatch()),
      vscode.commands.registerCommand(COMMAND_IDS.rejectPatch, () => this.handleRejectPatch()),
      vscode.commands.registerCommand(COMMAND_IDS.checkOllamaStatus, () =>
        this.handleCheckOllamaStatus(true),
      ),
      vscode.languages.registerCodeActionsProvider(
        { scheme: 'file' },
        this,
        { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
      ),
      this.deps.fsListener.onDidFileChange((event) => {
        void this.handleFileChange(event);
      }),
      this.deps.configService.onDidChangeConfig(() => {
        void this.handleCheckOllamaStatus(false);
      }),
    );

    // Perform a quiet initial local readiness check without blocking activation.
    void this.handleCheckOllamaStatus(false);
    return this.disposables;
  }

  /**
   * Supplies the lightbulb quick-fix action **"Generate Self-Healing Diff"** whenever
   * diagnostics from this validator exist on the active document.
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
    const hasValidatorDiagnostic = context.diagnostics.some(
      (diag) => diag.source === 'Local Code Validator',
    );
    const hasFileDiagnostics = (this.diagnostics.get(document.uri)?.length ?? 0) > 0;

    if (!hasValidatorDiagnostic && !hasFileDiagnostics) {
      return [];
    }

    const action = new vscode.CodeAction(
      'Generate Self-Healing Diff',
      vscode.CodeActionKind.QuickFix,
    );
    action.command = {
      command: COMMAND_IDS.generateDiff,
      title: 'Generate Self-Healing Diff',
      arguments: [document.uri],
    };
    action.isPreferred = true;
    return [action];
  }

  /**
   * Disposes diagnostics, status bar UI, and registered listeners to prevent memory leaks.
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.inFlightFiles.clear();

    for (const disposable of this.disposables) {
      disposable.dispose();
    }
    this.disposables.length = 0;

    this.diagnostics.clear();
    this.diagnostics.dispose();
    this.statusBarItem.dispose();
  }

  /**
   * Handles debounced file watcher events by refreshing AST/dependency state and optionally
   * running background validation against the local LLM.
   *
   * @param event - Debounced workspace file event.
   */
  private async handleFileChange(event: FileChangeEvent): Promise<void> {
    if (this.disposed) {
      return;
    }

    const filePath = path.resolve(event.uri.fsPath);
    if (event.reason === 'delete') {
      this.deps.astParser.removeSnapshot(filePath);
      this.deps.dependencyMap.removeFile(filePath);
      this.deps.diffGenerator.clearPendingPatch(filePath);
      this.diagnostics.delete(event.uri);
      return;
    }

    const workspaceRoots = this.getWorkspaceRoots();
    if (workspaceRoots.length === 0) {
      return;
    }

    try {
      const { resolvedPath, rootPath } = sanitizeAgainstRoots(filePath, workspaceRoots);
      const { sourceText, languageId } = await this.readDocumentContent(event.uri, resolvedPath);
      const { snapshot, changeSummary } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        sourceText,
        languageId,
      );
      this.deps.dependencyMap.updateFile(snapshot, workspaceRoots);

      // Skip background inference when content hash matches or auto-validation is disabled.
      if (!this.deps.configService.getConfig().enableAutoValidation) {
        return;
      }
      if (!changeSummary.isInitialSnapshot && changeSummary.unifiedDiff.length === 0) {
        return;
      }

      await this.runInference(event.uri, resolvedPath, rootPath, sourceText, languageId, 'validate', false);
    } catch (error: unknown) {
      this.deps.logger.error('Background file validation failed.', error, {
        file: path.basename(filePath),
      });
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
   * @param explicitUri - Optional URI passed from a lightbulb CodeAction.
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
   * Parses the target file, queries local Ollama, updates diagnostics, and optionally opens
   * the side-by-side diff preview.
   *
   * @param uri - File URI to analyze.
   * @param mode - Prompt mode (`validate` or `patch`).
   * @param openDiff - Whether to open the side-by-side diff view when a patch is returned.
   * @param interactive - Whether to show progress and toast notifications to the user.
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
      const { sourceText, languageId } = await this.readDocumentContent(uri, resolvedPath);

      const runner = async (): Promise<void> => {
        const proposal = await this.runInference(
          uri,
          resolvedPath,
          rootPath,
          sourceText,
          languageId,
          mode,
          interactive,
        );
        if (!proposal) {
          return;
        }

        if (proposal.hasChanges && (openDiff || interactive)) {
          await this.deps.diffGenerator.showSideBySideDiff(uri, sourceText, proposal);
          if (interactive) {
            const choice = await vscode.window.showInformationMessage(
              `Self-healing patch ready: ${proposal.summary}`,
              'Accept Patch',
              'Reject Patch',
            );
            if (choice === 'Accept Patch') {
              await this.acceptPatchForPath(resolvedPath);
            } else if (choice === 'Reject Patch') {
              this.rejectPatchForPath(resolvedPath);
            }
          }
        } else if (interactive) {
          vscode.window.showInformationMessage(
            proposal.issues.length === 0
              ? `No issues detected in ${path.basename(resolvedPath)}.`
              : `${proposal.issues.length} issue(s) noted: ${proposal.summary}`,
          );
        }
      };

      if (interactive) {
        await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: `Local Validator: Analyzing ${path.basename(resolvedPath)}...`,
            cancellable: false,
          },
          runner,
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
      this.deps.logger.error('Validation command failed.', validatorError);
      if (interactive) {
        vscode.window.showErrorMessage(`Local Code Validator: ${validatorError.message}`);
      }
    }
  }

  /**
   * Coordinates AST parsing, dependency lookup, prompt generation, local inference,
   * and VS Code diagnostic updates with per-file concurrency guarding.
   *
   * @param uri - File URI.
   * @param resolvedPath - Sanitized absolute path.
   * @param rootPath - Owning workspace root.
   * @param sourceText - Current text content.
   * @param languageId - Language identifier.
   * @param mode - Prompt mode (`validate` or `patch`).
   * @param throwOnError - Whether to rethrow inference errors for interactive callers.
   * @returns Parsed {@link PatchProposal} or `undefined` if skipped/failed in background mode.
   */
  private async runInference(
    uri: vscode.Uri,
    resolvedPath: string,
    rootPath: string,
    sourceText: string,
    languageId: string,
    mode: 'validate' | 'patch',
    throwOnError: boolean,
  ): Promise<PatchProposal | undefined> {
    if (this.inFlightFiles.has(resolvedPath)) {
      this.deps.logger.debug('Skipping overlapping validation request.', {
        file: path.basename(resolvedPath),
      });
      return undefined;
    }

    this.inFlightFiles.add(resolvedPath);
    this.statusBarItem.text = '$(sync~spin) Validator: Checking...';

    try {
      const { snapshot, changeSummary } = this.deps.astParser.parseAndDiff(
        resolvedPath,
        sourceText,
        languageId,
      );
      this.deps.dependencyMap.updateFile(snapshot, this.getWorkspaceRoots());
      const relatedFiles = this.deps.dependencyMap.getRelatedContext(resolvedPath);

      const prompt = this.deps.promptBuilder.buildPatchPrompt({
        filePath: resolvedPath,
        workspaceRoot: rootPath,
        languageId,
        sourceText,
        changeSummary,
        relatedFiles,
        mode,
      });

      const rawResponse = await this.deps.ollamaClient.generate(prompt);
      const proposal = this.deps.promptBuilder.parsePatchProposal(rawResponse, sourceText);

      this.updateDiagnostics(uri, sourceText, proposal.issues);
      this.statusBarItem.text = '$(shield) Validator: Local';
      return proposal;
    } catch (error: unknown) {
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
      this.inFlightFiles.delete(resolvedPath);
    }
  }

  /**
   * Handles the **Accept Patch** command for the active file or diff editor.
   */
  private async handleAcceptPatch(): Promise<void> {
    const targetPath = this.resolvePendingTargetPath();
    if (!targetPath) {
      vscode.window.showInformationMessage('No pending self-healing patch found to accept.');
      return;
    }
    await this.acceptPatchForPath(targetPath);
  }

  /**
   * Commits a staged patch for the given canonical path and clears stale diagnostics.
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

    try {
      await this.deps.patchApplier.applyPatch(pending, this.getWorkspaceRoots());
      this.deps.diffGenerator.clearPendingPatch(filePath);
      this.diagnostics.delete(vscode.Uri.file(filePath));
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
   * Handles the **Reject Patch** command for the active file or diff editor.
   */
  private handleRejectPatch(): void {
    const targetPath = this.resolvePendingTargetPath();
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
    vscode.window.showInformationMessage(
      `Rejected self-healing patch for ${path.basename(filePath)}.`,
    );
  }

  /**
   * Queries local Ollama `/api/tags` and updates the status bar indicator.
   *
   * @param showToast - When `true`, displays an explicit user notification.
   */
  private async handleCheckOllamaStatus(showToast: boolean): Promise<void> {
    const status = await this.deps.ollamaClient.checkHealth();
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

    this.statusBarItem.text = '$(error) Validator: Offline';
    this.statusBarItem.tooltip = `Local Ollama unreachable at ${status.endpoint}.`;
    if (showToast) {
      vscode.window.showWarningMessage(
        `Local Ollama server is unreachable at ${status.endpoint}. Start Ollama locally to enable validation.`,
      );
    }
  }

  /**
   * Translates structured LLM issues into VS Code {@link vscode.Diagnostic} markers.
   *
   * @param uri - Document URI.
   * @param sourceText - Current file text used to clamp line numbers cleanly.
   * @param issues - Validated issues returned by the local model.
   */
  private updateDiagnostics(
    uri: vscode.Uri,
    sourceText: string,
    issues: readonly ValidationIssue[],
  ): void {
    const lineCount = Math.max(1, sourceText.split(/\r?\n/).length);
    const items = issues.map((issue) => {
      const zeroLine = Math.min(lineCount - 1, Math.max(0, issue.line - 1));
      const range = new vscode.Range(zeroLine, 0, zeroLine, 120);
      const severity =
        issue.severity === 'error'
          ? vscode.DiagnosticSeverity.Error
          : issue.severity === 'info'
            ? vscode.DiagnosticSeverity.Information
            : vscode.DiagnosticSeverity.Warning;
      const prefix = issue.category ? `[${issue.category}] ` : '';
      const diagnostic = new vscode.Diagnostic(range, `${prefix}${issue.message}`, severity);
      diagnostic.source = 'Local Code Validator';
      return diagnostic;
    });

    this.diagnostics.set(uri, items);
  }

  /**
   * Reads file contents from an open VS Code document buffer if available, or safely from disk.
   *
   * @param uri - Resource URI.
   * @param resolvedPath - Sanitized absolute path.
   * @returns File contents and language identifier.
   */
  private async readDocumentContent(
    uri: vscode.Uri,
    resolvedPath: string,
  ): Promise<{ readonly sourceText: string; readonly languageId: string }> {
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
      case '.tsx':
        return 'typescript';
      case '.js':
      case '.jsx':
      case '.mjs':
      case '.cjs':
        return 'javascript';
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
