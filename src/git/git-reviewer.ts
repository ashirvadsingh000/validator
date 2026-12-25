import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Changed file entry extracted from local `git diff --cached` or working tree diff.
 */
export interface GitChangedFile {
  /** Canonical absolute path of the changed file inside the workspace. */
  readonly filePath: string;
  /** Repository-relative path. */
  readonly relativePath: string;
  /** 1-indexed line numbers added or modified in the diff. */
  readonly changedLines: readonly number[];
  /** Unified diff text scoped to this file. */
  readonly diffText: string;
}

/**
 * Contract for local Git staged-diff review and opt-in pre-commit hook installation.
 */
export interface IGitReviewer {
  /**
   * Reads staged (`--cached`) or unstaged diffs safely via `execFile('git', ...)`.
   *
   * @param workspaceRoot - Canonical Git workspace root.
   * @param stagedOnly - When `true`, inspects only staged changes (`git diff --cached`).
   * @returns Parsed {@link GitChangedFile} entries.
   */
  getChangedFiles(workspaceRoot: string, stagedOnly?: boolean): Promise<GitChangedFile[]>;

  /**
   * Installs an opt-in local pre-commit hook script verifying staged JS/TS files do not
   * introduce critical security flaws (refuses to overwrite existing hooks).
   *
   * @param workspaceRoot - Canonical Git workspace root.
   * @returns Absolute path of the installed `.git/hooks/pre-commit` script.
   * @throws {ValidatorError} If not a Git repo or a pre-commit hook already exists.
   */
  installPreCommitHook(workspaceRoot: string): string;
}

const PRE_COMMIT_SCRIPT = [
  '#!/bin/sh',
  '# Installed by Local-First, Self-Healing Code Validator (Zero-Telemetry Mode)',
  'set -e',
  'STAGED=$(git diff --cached --name-only --diff-filter=ACM | grep -E "\\.(ts|tsx|js|jsx|py)$" || true)',
  'if [ -z "$STAGED" ]; then',
  '  exit 0',
  'fi',
  'echo "[Local Code Validator] Checking staged files for critical security sinks..."',
  'if echo "$STAGED" | xargs grep -nE "rejectUnauthorized[[:space:]]*:[[:space:]]*false|eval[[:space:]]*\\(|pickle\\.loads?[[:space:]]*\\(" 2>/dev/null; then',
  '  echo "[Local Code Validator] Commit blocked: critical security pattern found in staged file(s)."',
  '  echo "Fix the finding or add // validator-ignore: <ruleId> if explicitly safe."',
  '  exit 1',
  'fi',
  'exit 0',
  '',
].join('\n');

/**
 * Integrates with local Git repositories via argument-array `execFile` (never shell strings)
 * to inspect staged diffs and optionally install a lightweight pre-commit security gate.
 */
export class GitReviewer implements IGitReviewer {
  /**
   * {@inheritDoc IGitReviewer.getChangedFiles}
   */
  public async getChangedFiles(workspaceRoot: string, stagedOnly = true): Promise<GitChangedFile[]> {
    const args = stagedOnly
      ? ['diff', '--cached', '--unified=0', '--no-color']
      : ['diff', '--unified=0', '--no-color'];

    const rawDiff = await this.runGit(workspaceRoot, args);
    return this.parseUnifiedDiff(rawDiff, workspaceRoot);
  }

  /**
   * {@inheritDoc IGitReviewer.installPreCommitHook}
   */
  public installPreCommitHook(workspaceRoot: string): string {
    const hookDir = sanitizeWorkspacePath('.git/hooks', workspaceRoot);
    if (!fs.existsSync(hookDir)) {
      throw new ValidatorError(
        ValidatorErrorCode.FILE_IO_ERROR,
        'No .git/hooks directory found. Initialize a Git repository first.',
        { workspaceRoot },
      );
    }

    const hookPath = path.join(hookDir, 'pre-commit');
    if (fs.existsSync(hookPath)) {
      throw new ValidatorError(
        ValidatorErrorCode.PATCH_APPLY_ERROR,
        'A .git/hooks/pre-commit hook already exists. Refusing to overwrite it automatically.',
        { hookPath },
      );
    }

    fs.writeFileSync(hookPath, PRE_COMMIT_SCRIPT, { encoding: 'utf8', mode: 0o755 });
    return hookPath;
  }

  /**
   * Parses a raw unified Git diff into per-file changed line numbers and scoped diff blocks.
   *
   * @param rawDiff - Output of `git diff --unified=0`.
   * @param workspaceRoot - Workspace root directory.
   * @returns Parsed {@link GitChangedFile} list.
   */
  public parseUnifiedDiff(rawDiff: string, workspaceRoot: string): GitChangedFile[] {
    if (rawDiff.trim().length === 0) {
      return [];
    }

    const results: GitChangedFile[] = [];
    const sections = rawDiff.split(/^diff --git /m).filter((s) => s.trim().length > 0);

    for (const section of sections) {
      const headerMatch = /^\+\+\+ b\/(.+)$/m.exec(section);
      const relativePath = headerMatch?.[1]?.trim();
      if (!relativePath || relativePath === '/dev/null') {
        continue;
      }

      let resolvedPath: string;
      try {
        resolvedPath = sanitizeWorkspacePath(relativePath, workspaceRoot);
      } catch {
        continue;
      }

      const changedLines: number[] = [];
      const hunkRegex = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/gm;
      let hunkMatch: RegExpExecArray | null = hunkRegex.exec(section);
      while (hunkMatch !== null) {
        const start = Number(hunkMatch[1] ?? '0');
        const count = hunkMatch[2] !== undefined ? Number(hunkMatch[2]) : 1;
        for (let offset = 0; offset < Math.max(1, count); offset += 1) {
          changedLines.push(start + offset);
        }
        hunkMatch = hunkRegex.exec(section);
      }

      results.push({
        filePath: resolvedPath,
        relativePath,
        changedLines,
        diffText: `diff --git ${section}`,
      });
    }

    return results;
  }

  /**
   * Executes a local `git` subcommand safely without invoking a shell.
   *
   * @param cwd - Repository working directory.
   * @param args - Argument array passed directly to `git`.
   * @returns Standard output text.
   */
  private runGit(cwd: string, args: readonly string[]): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      execFile(
        'git',
        [...args],
        { cwd, maxBuffer: 5 * 1024 * 1024, timeout: 10000 },
        (error, stdout, stderr) => {
          if (error) {
            reject(
              new ValidatorError(
                ValidatorErrorCode.FILE_IO_ERROR,
                `Git command failed: ${stderr.trim() || error.message}`,
                { args: args.join(' ') },
                error,
              ),
            );
            return;
          }
          resolve(stdout);
        },
      );
    });
  }
}
