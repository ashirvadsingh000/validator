import { execFile } from 'child_process';
import * as path from 'path';
import type { FileAstSnapshot, HotspotEntry, HotspotReport, TemporalCouplingEdge } from './types';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Contract for behavioral code-churn, defect-hotspot, and temporal-coupling analysis.
 */
export interface IHotspotAnalyzer {
  /**
   * Inspects local Git commit history (`git log`) and fuses churn + distinct author count
   * with parsed cyclomatic complexity to rank files most likely to harbor defects.
   *
   * @param workspaceRoot - Canonical Git repository root.
   * @param snapshots - Indexed AST snapshots providing symbol complexity scores.
   * @param maxCommits - Upper bound on commits inspected (default: `200`).
   * @returns Ranked {@link HotspotReport}.
   */
  analyze(
    workspaceRoot: string,
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
    maxCommits?: number,
  ): Promise<HotspotReport>;

  /**
   * Pure parser transforming `git log --name-only` records into hotspots and temporal coupling.
   *
   * @param rawLog - Formatted Git log output.
   * @param workspaceRoot - Repository root path.
   * @param snapshots - AST snapshots providing complexity weights.
   * @returns Structured {@link HotspotReport}.
   */
  parseGitLog(
    rawLog: string,
    workspaceRoot: string,
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
  ): HotspotReport;
}

const COMMIT_DELIMITER = '---COMMIT---';

/**
 * Implements *Code-as-a-Crime-Scene* behavioral analysis locally:
 * - **Hotspots**: `churn × complexity × authorFragmentation`
 * - **Temporal coupling**: pairs of files modified together in 3+ commits (hidden dependencies!)
 */
export class HotspotAnalyzer implements IHotspotAnalyzer {
  /**
   * {@inheritDoc IHotspotAnalyzer.analyze}
   */
  public async analyze(
    workspaceRoot: string,
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
    maxCommits = 200,
  ): Promise<HotspotReport> {
    const rawLog = await this.runGitLog(workspaceRoot, Math.min(1000, Math.max(10, maxCommits)));
    return this.parseGitLog(rawLog, workspaceRoot, snapshots);
  }

  /**
   * {@inheritDoc IHotspotAnalyzer.parseGitLog}
   */
  public parseGitLog(
    rawLog: string,
    workspaceRoot: string,
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
  ): HotspotReport {
    const blocks = rawLog.split(COMMIT_DELIMITER).filter((b) => b.trim().length > 0);
    const commitsByFile = new Map<string, number>();
    const authorsByFile = new Map<string, Set<string>>();
    const pairCounts = new Map<string, number>();

    for (const block of blocks) {
      const lines = block
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
      const author = lines[0] ?? 'unknown';
      const files = [...new Set(lines.slice(1))];

      // Track individual file churn and distinct author fragmentation.
      for (const rel of files) {
        commitsByFile.set(rel, (commitsByFile.get(rel) ?? 0) + 1);
        const authors = authorsByFile.get(rel) ?? new Set<string>();
        authors.add(author);
        authorsByFile.set(rel, authors);
      }

      // Skip huge bulk-format commits so temporal coupling reflects real logical co-changes.
      if (files.length >= 2 && files.length <= 15) {
        const sorted = [...files].sort();
        for (let i = 0; i < sorted.length; i += 1) {
          for (let j = i + 1; j < sorted.length; j += 1) {
            const a = sorted[i];
            const b = sorted[j];
            if (!a || !b) {
              continue;
            }
            const key = `${a}\u0000${b}`;
            pairCounts.set(key, (pairCounts.get(key) ?? 0) + 1);
          }
        }
      }
    }

    const hotspots: HotspotEntry[] = [];
    for (const [rel, commits] of commitsByFile.entries()) {
      let absPath: string;
      try {
        absPath = sanitizeWorkspacePath(rel, workspaceRoot);
      } catch {
        continue;
      }

      const snapshot = snapshots.get(path.resolve(absPath));
      const complexity = snapshot
        ? snapshot.symbols.reduce((sum, sym) => sum + sym.complexity, 1)
        : 1;
      const distinctAuthors = authorsByFile.get(rel)?.size ?? 1;
      // Logarithmic author factor prevents huge repos from drowning out genuine complexity churn.
      const riskScore = Math.round(commits * complexity * (1 + Math.log2(Math.max(1, distinctAuthors))));

      hotspots.push({
        filePath: absPath,
        relativePath: rel,
        commits,
        distinctAuthors,
        complexity,
        riskScore,
      });
    }

    hotspots.sort((a, b) => b.riskScore - a.riskScore);

    const temporalCoupling: TemporalCouplingEdge[] = [];
    for (const [key, sharedCommits] of pairCounts.entries()) {
      if (sharedCommits < 3) {
        continue;
      }
      const parts = key.split('\u0000');
      const fileA = parts[0];
      const fileB = parts[1];
      if (fileA && fileB) {
        temporalCoupling.push({ fileA, fileB, sharedCommits });
      }
    }
    temporalCoupling.sort((a, b) => b.sharedCommits - a.sharedCommits);

    return {
      hotspots: hotspots.slice(0, 20),
      temporalCoupling: temporalCoupling.slice(0, 15),
      analyzedCommits: blocks.length,
    };
  }

  /**
   * Executes `git log` via safe argument array without invoking a shell interpreter.
   */
  private runGitLog(cwd: string, maxCommits: number): Promise<string> {
    return new Promise<string>((resolve) => {
      execFile(
        'git',
        [
          'log',
          `-n`,
          String(maxCommits),
          `--pretty=format:${COMMIT_DELIMITER}%n%an`,
          '--name-only',
        ],
        { cwd, maxBuffer: 4 * 1024 * 1024, timeout: 10000 },
        (error, stdout) => {
          resolve(error ? '' : stdout);
        },
      );
    });
  }
}
