import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createTwoFilesPatch } from 'diff';
import * as vscode from 'vscode';
import { PatchProposal } from '../ai-bridge/prompt-builder';
import { PatchValidationReport } from '../context/types';
import { ILogger } from '../utils/logger';

/**
 * Custom VS Code URI scheme serving proposed self-healing file contents in memory.
 */
export const DIFF_URI_SCHEME = 'validator-diff';

/**
 * Represents a staged self-healing patch awaiting explicit user approval or rejection.
 */
export interface PendingPatch {
  /** Canonical absolute path of the target workspace file. */
  readonly filePath: string;
  /** File text captured when the patch was generated (used to detect stale overwrites). */
  readonly originalContent: string;
  /** Complete proposed replacement text. */
  readonly proposedContent: string;
  /** Unified diff string rendered for diagnostics and temp-dir audit artifacts. */
  readonly unifiedDiff: string;
  /** Validated proposal metadata (summary and issue list). */
  readonly proposal: PatchProposal;
  /** Pre-flight structural safety and confidence report for this patch. */
  readonly validation: PatchValidationReport;
  /** Virtual document URI shown on the right side of the VS Code diff editor. */
  readonly virtualUri: vscode.Uri;
  /** ISO timestamp when the patch was staged. */
  readonly createdAt: string;
}

/**
 * Contract for staging proposed patches and opening side-by-side VS Code diff previews.
 */
export interface IDiffGenerator extends vscode.Disposable {
  /**
   * Stages a patch proposal, writes a temporary diff artifact, and opens the side-by-side preview.
   *
   * @param targetUri - Workspace file URI being patched.
   * @param originalContent - Exact file contents before the patch.
   * @param proposal - Validated LLM patch proposal.
   * @param validation - Safety and confidence evaluation from {@link PatchValidator}.
   * @returns The staged {@link PendingPatch}.
   */
  showSideBySideDiff(
    targetUri: vscode.Uri,
    originalContent: string,
    proposal: PatchProposal,
    validation: PatchValidationReport,
  ): Promise<PendingPatch>;

  /**
   * Retrieves the staged patch for a file, if one exists.
   *
   * @param filePath - Canonical absolute path of the target file.
   * @returns Pending patch or `undefined`.
   */
  getPendingPatch(filePath: string): PendingPatch | undefined;

  /**
   * Removes a staged patch and its temporary diff file after acceptance or rejection.
   *
   * @param filePath - Canonical absolute path of the target file.
   */
  clearPendingPatch(filePath: string): void;

  /**
   * Returns canonical paths of all files currently holding staged patches.
   *
   * @returns Array of file paths.
   */
  getPendingFilePaths(): string[];
}

/**
 * Implements VS Code's {@link vscode.TextDocumentContentProvider} to render proposed patches
 * side-by-side without touching source files on disk until the user explicitly accepts.
 * Temporary diff artifacts live in `os.tmpdir()` and are purged on {@link dispose}.
 */
export class DiffGenerator implements IDiffGenerator, vscode.TextDocumentContentProvider {
  private readonly logger: ILogger;
  private readonly diffDir: string;
  private readonly onDidChangeEmitter = new vscode.EventEmitter<vscode.Uri>();
  private readonly pendingByPath = new Map<string, PendingPatch>();
  private readonly contentByUri = new Map<string, string>();
  private readonly providerRegistration: vscode.Disposable;
  private disposed = false;

  /**
   * Event required by {@link vscode.TextDocumentContentProvider} to refresh open diff editors.
   */
  public readonly onDidChange: vscode.Event<vscode.Uri> = this.onDidChangeEmitter.event;

  /**
   * Constructs a new {@link DiffGenerator} and registers the `validator-diff:` URI provider.
   *
   * @param logger - Local diagnostic logger.
   */
  public constructor(logger: ILogger) {
    this.logger = logger;
    this.diffDir = path.join(os.tmpdir(), `local-code-validator-diffs-${process.pid}`);
    this.ensureDiffDirectory();
    this.providerRegistration = vscode.workspace.registerTextDocumentContentProvider(
      DIFF_URI_SCHEME,
      this,
    );
  }

  /**
   * Supplies virtual document contents for a `validator-diff:` URI requested by VS Code.
   *
   * @param uri - Virtual diff URI.
   * @returns Proposed file text or empty string if the patch was already cleared.
   */
  public provideTextDocumentContent(uri: vscode.Uri): string {
    return this.contentByUri.get(uri.toString()) ?? '';
  }

  /**
   * {@inheritDoc IDiffGenerator.showSideBySideDiff}
   */
  public async showSideBySideDiff(
    targetUri: vscode.Uri,
    originalContent: string,
    proposal: PatchProposal,
    validation: PatchValidationReport,
  ): Promise<PendingPatch> {
    const filePath = path.resolve(targetUri.fsPath);
    const baseName = path.basename(filePath);
    const encodedPath = encodeURIComponent(filePath);
    const virtualUri = vscode.Uri.parse(`${DIFF_URI_SCHEME}:/${baseName}?target=${encodedPath}`);

    const unifiedDiff = createTwoFilesPatch(
      `a/${baseName}`,
      `b/${baseName}`,
      originalContent,
      proposal.patchedCode,
      'original',
      'proposed-fix',
      { context: 3 },
    );

    const pending: PendingPatch = {
      filePath,
      originalContent,
      proposedContent: proposal.patchedCode,
      unifiedDiff,
      proposal,
      validation,
      virtualUri,
      createdAt: new Date().toISOString(),
    };

    this.pendingByPath.set(filePath, pending);
    this.contentByUri.set(virtualUri.toString(), proposal.patchedCode);
    this.writeTempDiffFile(filePath, unifiedDiff);
    // Notify any already-open virtual diff tab to repaint with the latest proposal.
    this.onDidChangeEmitter.fire(virtualUri);

    const riskBadge = validation.riskLevel.toUpperCase();
    const title = `Self-Healing Diff: ${baseName} (+${validation.linesAdded}/-${validation.linesRemoved} · ${validation.confidenceScore}% · ${riskBadge})`;
    await vscode.commands.executeCommand('vscode.diff', targetUri, virtualUri, title, {
      preview: true,
    });

    this.logger.info('Opened side-by-side self-healing diff preview.', {
      file: baseName,
      issueCount: proposal.issues.length,
      confidenceScore: validation.confidenceScore,
      riskLevel: validation.riskLevel,
      isSafe: validation.isSafe,
    });

    return pending;
  }

  /**
   * {@inheritDoc IDiffGenerator.getPendingPatch}
   */
  public getPendingPatch(filePath: string): PendingPatch | undefined {
    return this.pendingByPath.get(path.resolve(filePath));
  }

  /**
   * {@inheritDoc IDiffGenerator.clearPendingPatch}
   */
  public clearPendingPatch(filePath: string): void {
    const normalized = path.resolve(filePath);
    const pending = this.pendingByPath.get(normalized);
    if (!pending) {
      return;
    }

    this.pendingByPath.delete(normalized);
    this.contentByUri.delete(pending.virtualUri.toString());
    this.onDidChangeEmitter.fire(pending.virtualUri);

    const diffFile = this.getTempDiffPath(normalized);
    try {
      if (fs.existsSync(diffFile)) {
        fs.unlinkSync(diffFile);
      }
    } catch (error: unknown) {
      this.logger.warn('Failed to remove temporary diff artifact.', {
        diffFile,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * {@inheritDoc IDiffGenerator.getPendingFilePaths}
   */
  public getPendingFilePaths(): string[] {
    return Array.from(this.pendingByPath.keys());
  }

  /**
   * Disposes the content provider registration, clears memory maps, and purges temporary diff files.
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;

    this.providerRegistration.dispose();
    this.onDidChangeEmitter.dispose();
    this.pendingByPath.clear();
    this.contentByUri.clear();

    try {
      if (fs.existsSync(this.diffDir)) {
        fs.rmSync(this.diffDir, { recursive: true, force: true });
      }
      this.logger.info('Purged temporary diff directory.');
    } catch (error: unknown) {
      this.logger.error('Failed to purge temporary diff directory during dispose.', error, {
        diffDir: this.diffDir,
      });
    }
  }

  /**
   * Creates the process-scoped temporary directory used for staged diff artifacts.
   */
  private ensureDiffDirectory(): void {
    try {
      if (!fs.existsSync(this.diffDir)) {
        fs.mkdirSync(this.diffDir, { recursive: true, mode: 0o700 });
      }
    } catch (error: unknown) {
      this.logger.warn('Could not initialize temporary diff directory.', {
        diffDir: this.diffDir,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Persists the unified diff locally in `os.tmpdir()` with owner-only permissions.
   *
   * @param filePath - Canonical target file path.
   * @param unifiedDiff - Unified diff string.
   */
  private writeTempDiffFile(filePath: string, unifiedDiff: string): void {
    const diffPath = this.getTempDiffPath(filePath);
    try {
      fs.writeFileSync(diffPath, unifiedDiff, { encoding: 'utf8', mode: 0o600 });
    } catch (error: unknown) {
      this.logger.warn('Failed to write temporary diff artifact.', {
        diffPath,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Computes a collision-free temporary diff filename inside {@link diffDir}.
   *
   * @param filePath - Canonical target file path.
   * @returns Absolute temporary diff file path.
   */
  private getTempDiffPath(filePath: string): string {
    const hash = crypto.createHash('sha256').update(filePath, 'utf8').digest('hex');
    return path.join(this.diffDir, `${hash}.diff`);
  }
}
