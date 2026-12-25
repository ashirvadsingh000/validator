import * as fs from 'fs';
import * as path from 'path';
import type { ValidationIssue } from '../context/types';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Contract for exporting findings in the industry-standard SARIF v2.1.0 format locally.
 */
export interface ISarifExporter {
  /**
   * Builds a SARIF v2.1.0 log object from findings grouped by file path.
   *
   * @param issuesByFile - Map of canonical file paths to findings.
   * @param workspaceRoot - Workspace root used to produce portable relative artifact URIs.
   * @returns Serialized SARIF JSON string.
   */
  serialize(
    issuesByFile: ReadonlyMap<string, readonly ValidationIssue[]>,
    workspaceRoot: string,
  ): string;

  /**
   * Writes a SARIF v2.1.0 report strictly inside `workspaceRoot`.
   *
   * @param outputPath - Target relative or absolute path inside `workspaceRoot`.
   * @param workspaceRoot - Permitted workspace root directory.
   * @param issuesByFile - Findings grouped by file path.
   * @returns Sanitized absolute path of the generated SARIF file.
   */
  exportToFile(
    outputPath: string,
    workspaceRoot: string,
    issuesByFile: ReadonlyMap<string, readonly ValidationIssue[]>,
  ): string;
}

interface SarifRule {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
}

interface SarifResult {
  readonly ruleId: string;
  readonly level: 'error' | 'warning' | 'note';
  readonly message: { readonly text: string };
  readonly locations: readonly {
    readonly physicalLocation: {
      readonly artifactLocation: { readonly uri: string };
      readonly region: { readonly startLine: number };
    };
  }[];
}

/**
 * Exports static, taint, contract, policy, architecture, and AI findings as valid
 * **SARIF v2.1.0** JSON compatible with VS Code SARIF Viewer and local CI pipelines.
 */
export class SarifExporter implements ISarifExporter {
  /**
   * {@inheritDoc ISarifExporter.serialize}
   */
  public serialize(
    issuesByFile: ReadonlyMap<string, readonly ValidationIssue[]>,
    workspaceRoot: string,
  ): string {
    const ruleMap = new Map<string, SarifRule>();
    const results: SarifResult[] = [];

    for (const [filePath, issues] of issuesByFile.entries()) {
      const relativeUri = path
        .relative(workspaceRoot, filePath)
        .split(path.sep)
        .join('/');

      for (const issue of issues) {
        const ruleId = issue.ruleId ?? `${issue.source ?? 'validator'}-${issue.category ?? 'finding'}`;
        if (!ruleMap.has(ruleId)) {
          ruleMap.set(ruleId, {
            id: ruleId,
            name: ruleId,
            shortDescription: { text: issue.message.slice(0, 120) },
          });
        }

        results.push({
          ruleId,
          level:
            issue.severity === 'error'
              ? 'error'
              : issue.severity === 'info'
                ? 'note'
                : 'warning',
          message: { text: issue.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: relativeUri },
                region: { startLine: Math.max(1, issue.line) },
              },
            },
          ],
        });
      }
    }

    const sarif = {
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Local-First Self-Healing Code Validator',
              version: '1.1.0',
              rules: Array.from(ruleMap.values()),
            },
          },
          results,
        },
      ],
    };

    return JSON.stringify(sarif, null, 2);
  }

  /**
   * {@inheritDoc ISarifExporter.exportToFile}
   */
  public exportToFile(
    outputPath: string,
    workspaceRoot: string,
    issuesByFile: ReadonlyMap<string, readonly ValidationIssue[]>,
  ): string {
    const safeTarget = sanitizeWorkspacePath(outputPath, workspaceRoot);
    const json = this.serialize(issuesByFile, workspaceRoot);
    fs.writeFileSync(safeTarget, json, { encoding: 'utf8', mode: 0o600 });
    return safeTarget;
  }
}
