import * as path from 'path';
import type { ArchitectureReport, FileAstSnapshot, ValidationIssue } from './types';

/**
 * Contract for architectural graph analysis over indexed workspace files.
 */
export interface IGraphAnalyzer {
  /**
   * Runs Tarjan's Strongly Connected Components (SCC) algorithm for circular imports,
   * computes coupling hotspots, and flags unreferenced exported symbol candidates.
   *
   * @param forwardGraph - Map from file path to its resolved local imports.
   * @param snapshots - Indexed {@link FileAstSnapshot} records keyed by file path.
   * @param couplingThreshold - Combined fan-in/fan-out count flagging a hotspot (default: `8`).
   * @returns Structured {@link ArchitectureReport}.
   */
  analyze(
    forwardGraph: ReadonlyMap<string, ReadonlySet<string>>,
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
    couplingThreshold?: number,
  ): ArchitectureReport;

  /**
   * Converts architectural findings affecting `filePath` into editor diagnostics.
   *
   * @param filePath - Canonical file path.
   * @param report - Latest workspace {@link ArchitectureReport}.
   * @returns Array of {@link ValidationIssue} diagnostics.
   */
  toIssuesForFile(filePath: string, report: ArchitectureReport): ValidationIssue[];
}

/**
 * Performs $O(V + E)$ architectural health analysis across the workspace dependency graph:
 * circular dependency detection (Tarjan's SCC), coupling hotspots, and dead-export candidates.
 */
export class GraphAnalyzer implements IGraphAnalyzer {
  /**
   * {@inheritDoc IGraphAnalyzer.analyze}
   */
  public analyze(
    forwardGraph: ReadonlyMap<string, ReadonlySet<string>>,
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
    couplingThreshold = 8,
  ): ArchitectureReport {
    const circularCycles = this.findCircularCycles(forwardGraph);
    const fanInMap = new Map<string, number>();

    for (const targets of forwardGraph.values()) {
      for (const target of targets) {
        fanInMap.set(target, (fanInMap.get(target) ?? 0) + 1);
      }
    }

    const couplingHotspots: Array<{
      readonly filePath: string;
      readonly fanIn: number;
      readonly fanOut: number;
    }> = [];

    for (const [filePath, targets] of forwardGraph.entries()) {
      const fanOut = targets.size;
      const fanIn = fanInMap.get(filePath) ?? 0;
      if (fanIn + fanOut >= couplingThreshold) {
        couplingHotspots.push({ filePath, fanIn, fanOut });
      }
    }

    couplingHotspots.sort((a, b) => b.fanIn + b.fanOut - (a.fanIn + a.fanOut));

    const deadExportCandidates = this.findDeadExports(snapshots);

    return {
      circularCycles,
      couplingHotspots: couplingHotspots.slice(0, 20),
      deadExportCandidates: deadExportCandidates.slice(0, 40),
    };
  }

  /**
   * {@inheritDoc IGraphAnalyzer.toIssuesForFile}
   */
  public toIssuesForFile(filePath: string, report: ArchitectureReport): ValidationIssue[] {
    const normalized = path.resolve(filePath);
    const issues: ValidationIssue[] = [];

    for (const cycle of report.circularCycles) {
      if (cycle.includes(normalized)) {
        const names = cycle.map((p) => path.basename(p)).join(' ↔ ');
        issues.push({
          severity: 'warning',
          line: 1,
          category: 'architecture',
          ruleId: 'arch-circular-dependency',
          source: 'architecture',
          message: `Circular import dependency detected: ${names}.`,
        });
      }
    }

    const hotspot = report.couplingHotspots.find((h) => h.filePath === normalized);
    if (hotspot) {
      issues.push({
        severity: 'info',
        line: 1,
        category: 'architecture',
        ruleId: 'arch-high-coupling',
        source: 'architecture',
        message: `High module coupling (fan-in=${hotspot.fanIn}, fan-out=${hotspot.fanOut}). Consider decomposing responsibilities.`,
      });
    }

    return issues;
  }

  /**
   * Implements Tarjan's Strongly Connected Components algorithm in $O(V + E)$ time to
   * identify all import cycles containing 2 or more distinct files.
   *
   * @param graph - Directed adjacency list mapping file path → imported file paths.
   * @returns Sorted list of cycles.
   */
  private findCircularCycles(
    graph: ReadonlyMap<string, ReadonlySet<string>>,
  ): string[][] {
    let nextIndex = 0;
    const indices = new Map<string, number>();
    const lowLink = new Map<string, number>();
    const onStack = new Set<string>();
    const stack: string[] = [];
    const cycles: string[][] = [];

    const strongConnect = (node: string): void => {
      indices.set(node, nextIndex);
      lowLink.set(node, nextIndex);
      nextIndex += 1;
      stack.push(node);
      onStack.add(node);

      for (const neighbor of graph.get(node) ?? []) {
        if (!indices.has(neighbor)) {
          strongConnect(neighbor);
          lowLink.set(
            node,
            Math.min(lowLink.get(node) ?? 0, lowLink.get(neighbor) ?? 0),
          );
        } else if (onStack.has(neighbor)) {
          lowLink.set(
            node,
            Math.min(lowLink.get(node) ?? 0, indices.get(neighbor) ?? 0),
          );
        }
      }

      if (lowLink.get(node) === indices.get(node)) {
        const component: string[] = [];
        while (stack.length > 0) {
          const popped = stack.pop();
          if (popped === undefined) {
            break;
          }
          onStack.delete(popped);
          component.push(popped);
          if (popped === node) {
            break;
          }
        }
        if (component.length >= 2) {
          cycles.push(component.sort());
        }
      }
    };

    for (const node of graph.keys()) {
      if (!indices.has(node)) {
        strongConnect(node);
      }
    }

    return cycles;
  }

  /**
   * Collects exported symbols never imported explicitly by any other indexed workspace file.
   *
   * @param snapshots - All indexed AST snapshots.
   * @returns Candidate unused export entries (excluding common entrypoint filenames).
   */
  private findDeadExports(
    snapshots: ReadonlyMap<string, FileAstSnapshot>,
  ): Array<{ readonly filePath: string; readonly symbol: string }> {
    const referencedSymbols = new Set<string>();
    for (const snap of snapshots.values()) {
      for (const imp of snap.imports) {
        for (const spec of imp.specifiers) {
          const clean = spec.split(/\s+as\s+/)[0]?.trim();
          if (clean) {
            referencedSymbols.add(clean);
          }
        }
      }
    }

    const candidates: Array<{ readonly filePath: string; readonly symbol: string }> = [];
    for (const [filePath, snap] of snapshots.entries()) {
      const base = path.basename(filePath).toLowerCase();
      // Skip common framework entrypoints whose exports are consumed externally.
      if (base === 'extension.ts' || base === 'index.ts' || base === 'main.ts') {
        continue;
      }
      for (const sym of snap.exports) {
        if (!referencedSymbols.has(sym)) {
          candidates.push({ filePath, symbol: sym });
        }
      }
    }
    return candidates;
  }
}
