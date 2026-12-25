import * as fs from 'fs';
import * as path from 'path';
import type { PatchValidationReport } from '../context/types';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import type { ILogger } from '../utils/logger';
import { sanitizeAgainstRoots } from '../utils/path-security';
import type { PendingPatch } from './diff-generator';
import type { IPatchApplier } from './apply-patch';

/**
 * Coordinated multi-file atomic patch transaction across related workspace files.
 */
export interface PatchTransaction {
  readonly id: string;
  readonly summary: string;
  readonly patches: readonly PendingPatch[];
  readonly createdAt: string;
}

/**
 * Summary outcome returned after committing a multi-file atomic transaction.
 */
export interface TransactionCommitResult {
  readonly transactionId: string;
  readonly committedFiles: readonly string[];
  readonly rolledBack: boolean;
}

/**
 * Contract for staging and atomically applying coordinated cross-file patches.
 */
export interface ITransactionManager {
  /**
   * Validates that every target path lies inside workspace roots and has not drifted on disk,
   * then applies every patch as an all-or-nothing transaction with automatic rollback.
   *
   * @param transaction - Coordinated bundle of staged {@link PendingPatch} entries.
   * @param workspaceRoots - Permitted workspace root directories.
   * @returns Transaction outcome summarizing committed files.
   * @throws {ValidatorError} If any pre-flight check or write fails (after rolling back).
   */
  commitTransaction(
    transaction: PatchTransaction,
    workspaceRoots: readonly string[],
  ): Promise<TransactionCommitResult>;

  /**
   * Aggregates safety checks across all patches in a transaction.
   *
   * @param validations - Individual file validation reports.
   * @returns `true` only when every file patch passes critical safety checks.
   */
  isTransactionSafe(validations: readonly PatchValidationReport[]): boolean;
}

/**
 * Ensures multi-file coordinated patches (e.g., backend route + frontend `fetch` caller)
 * either commit cleanly together or roll back every modified file to its exact prior content.
 */
export class TransactionManager implements ITransactionManager {
  private readonly patchApplier: IPatchApplier;
  private readonly logger: ILogger;

  /**
   * Constructs a new {@link TransactionManager}.
   *
   * @param patchApplier - Underlying single-file atomic applier.
   * @param logger - Local diagnostic logger.
   */
  public constructor(patchApplier: IPatchApplier, logger: ILogger) {
    this.patchApplier = patchApplier;
    this.logger = logger;
  }

  /**
   * {@inheritDoc ITransactionManager.isTransactionSafe}
   */
  public isTransactionSafe(validations: readonly PatchValidationReport[]): boolean {
    return validations.length > 0 && validations.every((v) => v.isSafe);
  }

  /**
   * {@inheritDoc ITransactionManager.commitTransaction}
   */
  public async commitTransaction(
    transaction: PatchTransaction,
    workspaceRoots: readonly string[],
  ): Promise<TransactionCommitResult> {
    if (transaction.patches.length === 0) {
      throw new ValidatorError(
        ValidatorErrorCode.PATCH_NOT_FOUND,
        'Cannot commit an empty patch transaction.',
      );
    }

    // Phase 1: Pre-flight verify every file path and pre-patch hash before writing a single byte.
    const verified: Array<{ readonly patch: PendingPatch; readonly resolvedPath: string }> = [];
    for (const patch of transaction.patches) {
      const { resolvedPath } = sanitizeAgainstRoots(patch.filePath, workspaceRoots);
      let diskContent: string;
      try {
        diskContent = fs.readFileSync(resolvedPath, 'utf8');
      } catch (error: unknown) {
        throw new ValidatorError(
          ValidatorErrorCode.FILE_IO_ERROR,
          `Transaction pre-flight failed reading ${path.basename(resolvedPath)}.`,
          { transactionId: transaction.id, filePath: resolvedPath },
          error,
        );
      }

      if (diskContent !== patch.originalContent) {
        throw new ValidatorError(
          ValidatorErrorCode.PATCH_APPLY_ERROR,
          `Transaction aborted before writes: ${path.basename(resolvedPath)} changed on disk.`,
          { transactionId: transaction.id, filePath: resolvedPath },
        );
      }

      verified.push({ patch, resolvedPath });
    }

    // Phase 2: Commit sequentially while recording prior states for rollback on any failure.
    const committed: Array<{ readonly resolvedPath: string; readonly originalContent: string }> = [];
    try {
      for (const entry of verified) {
        await this.patchApplier.applyPatch(entry.patch, workspaceRoots);
        committed.push({
          resolvedPath: entry.resolvedPath,
          originalContent: entry.patch.originalContent,
        });
      }

      this.logger.info('Committed multi-file atomic patch transaction.', {
        transactionId: transaction.id,
        fileCount: committed.length,
      });

      return {
        transactionId: transaction.id,
        committedFiles: committed.map((c) => c.resolvedPath),
        rolledBack: false,
      };
    } catch (error: unknown) {
      // Phase 3: Roll back all previously committed files so the workspace remains consistent.
      for (const prev of committed.reverse()) {
        try {
          fs.writeFileSync(prev.resolvedPath, prev.originalContent, { encoding: 'utf8' });
        } catch (rollbackError: unknown) {
          this.logger.error('Rollback failed during aborted transaction.', rollbackError, {
            filePath: prev.resolvedPath,
          });
        }
      }

      throw new ValidatorError(
        ValidatorErrorCode.PATCH_APPLY_ERROR,
        `Multi-file patch transaction failed and rolled back ${committed.length} file(s).`,
        { transactionId: transaction.id },
        error,
      );
    }
  }
}
