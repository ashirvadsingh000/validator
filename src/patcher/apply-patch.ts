import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import { ILogger } from '../utils/logger';
import { sanitizeAgainstRoots } from '../utils/path-security';
import { PendingPatch } from './diff-generator';

/**
 * Outcome returned after safely applying a user-approved patch to disk.
 */
export interface ApplyPatchResult {
  /** Canonical absolute path of the updated file. */
  readonly filePath: string;
  /** Number of UTF-8 bytes written. */
  readonly bytesWritten: number;
  /** Whether the update flowed through an open VS Code editor document (preserving undo stack). */
  readonly appliedViaEditor: boolean;
}

/**
 * Contract for safely committing accepted patches to workspace files.
 */
export interface IPatchApplier {
  /**
   * Validates path boundaries, checks against concurrent edits, and writes the accepted patch.
   *
   * @param pending - Staged {@link PendingPatch} approved by the user.
   * @param workspaceRoots - Open workspace root directories permitted for writes.
   * @returns Result summarizing the committed patch.
   * @throws {ValidatorError} On traversal attempt, stale file mismatch, or filesystem error.
   */
  applyPatch(pending: PendingPatch, workspaceRoots: readonly string[]): Promise<ApplyPatchResult>;
}

/**
 * Applies user-accepted patches with strict path sanitization, stale-content detection,
 * backup creation in `os.tmpdir()`, and atomic replacement for closed files.
 */
export class PatchApplier implements IPatchApplier {
  private readonly logger: ILogger;

  /**
   * Constructs a new {@link PatchApplier}.
   *
   * @param logger - Local diagnostic logger.
   */
  public constructor(logger: ILogger) {
    this.logger = logger;
  }

  /**
   * {@inheritDoc IPatchApplier.applyPatch}
   */
  public async applyPatch(
    pending: PendingPatch,
    workspaceRoots: readonly string[],
  ): Promise<ApplyPatchResult> {
    const { resolvedPath } = sanitizeAgainstRoots(pending.filePath, workspaceRoots);
    const openDoc = vscode.workspace.textDocuments.find(
      (doc) => doc.uri.scheme === 'file' && path.resolve(doc.uri.fsPath) === resolvedPath,
    );

    const currentContent = openDoc
      ? openDoc.getText()
      : this.readDiskContent(resolvedPath);

    // Guard against silently clobbering manual edits made after the diff was generated.
    if (currentContent !== pending.originalContent) {
      throw new ValidatorError(
        ValidatorErrorCode.PATCH_APPLY_ERROR,
        `Cannot apply patch to ${path.basename(resolvedPath)} because the file changed since the diff was generated.`,
        { filePath: resolvedPath },
      );
    }

    const backupPath = this.createTempBackup(resolvedPath, currentContent);

    try {
      let appliedViaEditor = false;
      if (openDoc) {
        appliedViaEditor = await this.applyViaWorkspaceEdit(openDoc, pending.proposedContent);
      }

      if (!appliedViaEditor) {
        this.writeAtomic(resolvedPath, pending.proposedContent);
      }

      const bytesWritten = Buffer.byteLength(pending.proposedContent, 'utf8');
      this.logger.info('Applied accepted self-healing patch.', {
        file: path.basename(resolvedPath),
        bytesWritten,
        appliedViaEditor,
      });

      return { filePath: resolvedPath, bytesWritten, appliedViaEditor };
    } catch (error: unknown) {
      this.restoreFromBackup(resolvedPath, backupPath);
      throw new ValidatorError(
        ValidatorErrorCode.PATCH_APPLY_ERROR,
        `Failed to apply patch to ${path.basename(resolvedPath)}. Original content restored.`,
        { filePath: resolvedPath },
        error,
      );
    } finally {
      this.removeBackup(backupPath);
    }
  }

  /**
   * Reads the current UTF-8 text of a file on disk.
   *
   * @param filePath - Sanitized absolute path.
   * @returns File contents.
   * @throws {ValidatorError} If the file does not exist or cannot be read.
   */
  private readDiskContent(filePath: string): string {
    try {
      return fs.readFileSync(filePath, 'utf8');
    } catch (error: unknown) {
      throw new ValidatorError(
        ValidatorErrorCode.FILE_IO_ERROR,
        `Could not read target file before patching: ${path.basename(filePath)}.`,
        { filePath },
        error,
      );
    }
  }

  /**
   * Applies the patch through VS Code's {@link vscode.WorkspaceEdit} API so the user retains
   * native Undo (`Cmd+Z` / `Ctrl+Z`) history, then saves to disk.
   *
   * @param document - Open VS Code text document matching the target file.
   * @param proposedContent - Complete replacement content.
   * @returns `true` if the edit and save succeeded.
   */
  private async applyViaWorkspaceEdit(
    document: vscode.TextDocument,
    proposedContent: string,
  ): Promise<boolean> {
    const lastLineIndex = Math.max(0, document.lineCount - 1);
    const lastLine = document.lineAt(lastLineIndex);
    const fullRange = new vscode.Range(new vscode.Position(0, 0), lastLine.range.end);

    const edit = new vscode.WorkspaceEdit();
    edit.replace(document.uri, fullRange, proposedContent);

    const applied = await vscode.workspace.applyEdit(edit);
    if (!applied) {
      return false;
    }

    const saved = await document.save();
    return saved;
  }

  /**
   * Writes content to a sibling temp file and atomically renames it over `targetPath`
   * so crashes or power loss cannot leave a half-written source file.
   *
   * @param targetPath - Sanitized absolute path to overwrite.
   * @param content - Complete UTF-8 replacement text.
   */
  private writeAtomic(targetPath: string, content: string): void {
    const dir = path.dirname(targetPath);
    const tempFile = path.join(dir, `.${path.basename(targetPath)}.validator-${process.pid}.tmp`);

    try {
      fs.writeFileSync(tempFile, content, { encoding: 'utf8' });
      fs.renameSync(tempFile, targetPath);
    } catch (error: unknown) {
      try {
        if (fs.existsSync(tempFile)) {
          fs.unlinkSync(tempFile);
        }
      } catch {
        // Best-effort cleanup of temp file.
      }
      throw error;
    }
  }

  /**
   * Creates a short-lived rollback backup in `os.tmpdir()` prior to modifying disk state.
   *
   * @param filePath - Canonical target path.
   * @param originalContent - Pre-patch file text.
   * @returns Path to the temporary backup file.
   */
  private createTempBackup(filePath: string, originalContent: string): string {
    const backupFile = path.join(
      os.tmpdir(),
      `validator-backup-${process.pid}-${Date.now()}-${path.basename(filePath)}`,
    );
    fs.writeFileSync(backupFile, originalContent, { encoding: 'utf8', mode: 0o600 });
    return backupFile;
  }

  /**
   * Restores the original file content from backup when a write fails midway.
   *
   * @param targetPath - Destination file path.
   * @param backupPath - Temporary backup file path.
   */
  private restoreFromBackup(targetPath: string, backupPath: string): void {
    try {
      if (fs.existsSync(backupPath)) {
        const original = fs.readFileSync(backupPath, 'utf8');
        this.writeAtomic(targetPath, original);
      }
    } catch (restoreError: unknown) {
      this.logger.error('Failed to restore original file from temporary backup.', restoreError, {
        targetPath,
      });
    }
  }

  /**
   * Deletes the short-lived backup file after the patch transaction finishes.
   *
   * @param backupPath - Temporary backup file path.
   */
  private removeBackup(backupPath: string): void {
    try {
      if (fs.existsSync(backupPath)) {
        fs.unlinkSync(backupPath);
      }
    } catch (error: unknown) {
      this.logger.warn('Failed to remove temporary backup file.', {
        backupPath,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }
}
