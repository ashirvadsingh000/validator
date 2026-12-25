import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { VerificationStatus } from '../context/types';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import type { ILogger } from '../utils/logger';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Outcome of executing a local verification command against a candidate patch.
 */
export interface VerificationRunResult {
  readonly status: VerificationStatus;
  readonly exitCode: number;
  readonly output: string;
  readonly durationMs: number;
}

/**
 * Contract for execution-verified closed-loop Automated Program Repair (APR).
 */
export interface IVerificationRunner {
  /**
   * Parses and validates an allowlisted verification command string.
   *
   * @param commandLine - Configured verification command (e.g., `npm test` or `tsc --noEmit`).
   * @returns Executable binary and argument list, or `undefined` if disabled/disallowed.
   */
  parseCommand(
    commandLine: string,
  ): { readonly binary: string; readonly args: readonly string[] } | undefined;

  /**
   * Executes a local verification command in a temporary snapshot overlay without modifying
   * the user's live file on disk, strictly bounded by timeout and allowlisted binaries.
   *
   * @param workspaceRoot - Canonical workspace root.
   * @param targetFilePath - File being patched.
   * @param candidateContent - Proposed replacement source text.
   * @param commandLine - Configured verification command string.
   * @param timeoutMs - Maximum runtime per attempt.
   * @returns Verification outcome with truncated diagnostic output for LLM self-repair.
   */
  verifyCandidate(
    workspaceRoot: string,
    targetFilePath: string,
    candidateContent: string,
    commandLine: string,
    timeoutMs: number,
  ): Promise<VerificationRunResult>;
}

/**
 * Strictly allowlisted developer build/test binaries permitted for opt-in local verification.
 * Blocks shell metacharacters and arbitrary executables.
 */
const ALLOWED_BINARIES: ReadonlySet<string> = new Set([
  'npm',
  'npx',
  'node',
  'tsc',
  'eslint',
  'pytest',
  'python3',
  'go',
  'cargo',
]);

const SHELL_META_REGEX = /[;&|`$<>\\]/;

/**
 * Safely runs local typecheck/test verification commands against candidate patches
 * to power closed-loop Automated Program Repair (APR).
 */
export class VerificationRunner implements IVerificationRunner {
  private readonly logger: ILogger;

  /**
   * Constructs a new {@link VerificationRunner}.
   *
   * @param logger - Local diagnostic logger.
   */
  public constructor(logger: ILogger) {
    this.logger = logger;
  }

  /**
   * {@inheritDoc IVerificationRunner.parseCommand}
   */
  public parseCommand(
    commandLine: string,
  ): { readonly binary: string; readonly args: readonly string[] } | undefined {
    const trimmed = commandLine.trim();
    if (trimmed.length === 0 || SHELL_META_REGEX.test(trimmed)) {
      return undefined;
    }

    const parts = trimmed.split(/\s+/);
    const binary = parts[0];
    if (!binary || !ALLOWED_BINARIES.has(binary)) {
      return undefined;
    }

    return { binary, args: parts.slice(1) };
  }

  /**
   * {@inheritDoc IVerificationRunner.verifyCandidate}
   */
  public async verifyCandidate(
    workspaceRoot: string,
    targetFilePath: string,
    candidateContent: string,
    commandLine: string,
    timeoutMs: number,
  ): Promise<VerificationRunResult> {
    const parsed = this.parseCommand(commandLine);
    if (!parsed) {
      throw new ValidatorError(
        ValidatorErrorCode.CONFIG_INVALID,
        `Verification command "${commandLine}" is empty, contains shell operators, or uses a non-allowlisted binary.`,
        { commandLine },
      );
    }

    const safeTarget = sanitizeWorkspacePath(targetFilePath, workspaceRoot);
    const originalContent = fs.readFileSync(safeTarget, 'utf8');
    const backupFile = path.join(
      os.tmpdir(),
      `validator-apr-backup-${process.pid}-${Date.now()}-${path.basename(safeTarget)}`,
    );
    const startTime = Date.now();

    // Persist rollback copy in `os.tmpdir()` and always restore the live file in `finally`.
    fs.writeFileSync(backupFile, originalContent, { encoding: 'utf8', mode: 0o600 });

    try {
      fs.writeFileSync(safeTarget, candidateContent, { encoding: 'utf8' });
      const result = await this.execAllowlisted(
        workspaceRoot,
        parsed.binary,
        parsed.args,
        timeoutMs,
      );
      const durationMs = Math.max(1, Date.now() - startTime);

      this.logger.info('Completed closed-loop verification run.', {
        binary: parsed.binary,
        exitCode: result.exitCode,
        durationMs,
      });

      return {
        status: result.exitCode === 0 ? 'verified' : 'failed',
        exitCode: result.exitCode,
        output: result.output.slice(-2400),
        durationMs,
      };
    } finally {
      try {
        fs.writeFileSync(safeTarget, originalContent, { encoding: 'utf8' });
      } catch (restoreErr: unknown) {
        this.logger.error('Failed to restore file after verification run.', restoreErr, {
          targetFilePath: safeTarget,
        });
      }
      try {
        if (fs.existsSync(backupFile)) {
          fs.unlinkSync(backupFile);
        }
      } catch {
        // Best-effort temp cleanup.
      }
    }
  }

  /**
   * Runs an allowlisted executable directly without invoking a shell interpreter.
   */
  private execAllowlisted(
    cwd: string,
    binary: string,
    args: readonly string[],
    timeoutMs: number,
  ): Promise<{ readonly exitCode: number; readonly output: string }> {
    return new Promise((resolve) => {
      execFile(
        binary,
        [...args],
        {
          cwd,
          timeout: Math.min(180000, Math.max(3000, timeoutMs)),
          maxBuffer: 2 * 1024 * 1024,
        },
        (error, stdout, stderr) => {
          const combined = `${stdout}\n${stderr}`.trim();
          if (!error) {
            resolve({ exitCode: 0, output: combined });
            return;
          }
          const exitCode =
            typeof (error as { code?: unknown }).code === 'number'
              ? ((error as { code: number }).code || 1)
              : 1;
          resolve({ exitCode, output: combined || error.message });
        },
      );
    });
  }
}
