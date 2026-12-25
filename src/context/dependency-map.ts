import * as fs from 'fs';
import * as path from 'path';
import type * as vscode from 'vscode';
import { ILogger } from '../utils/logger';
import { sanitizeAgainstRoots } from '../utils/path-security';
import { DependentFileContext, FileAstSnapshot, WorkspaceIndexStats } from './types';

/**
 * Contract for tracking module imports and full-stack API relationships across the workspace.
 */
export interface IDependencyMap extends vscode.Disposable {
  /**
   * Updates forward imports, reverse dependents, and API route links for a parsed file.
   *
   * @param snapshot - Latest {@link FileAstSnapshot} for the file.
   * @param workspaceRoots - Open workspace root paths used to sanitize resolved imports.
   */
  updateFile(snapshot: FileAstSnapshot, workspaceRoots: readonly string[]): void;

  /**
   * Removes a deleted file from all forward, reverse, and API route indexes.
   *
   * @param filePath - Canonical absolute path of the removed file.
   */
  removeFile(filePath: string): void;

  /**
   * Retrieves compact context summaries for files related to `filePath`.
   *
   * @param filePath - Canonical absolute path of the changed file.
   * @param maxResults - Maximum number of related files returned to keep prompts compact.
   * @returns Ordered array of {@link DependentFileContext} records.
   */
  getRelatedContext(filePath: string, maxResults?: number): DependentFileContext[];

  /**
   * Returns a read-only map of every indexed backend route path to its registered HTTP methods.
   * Enables instant offline contract mismatch detection against frontend callers.
   *
   * @returns Map of normalized route path to supported uppercase HTTP method names.
   */
  getProvidedRoutes(): ReadonlyMap<string, ReadonlySet<string>>;

  /**
   * Returns aggregate metrics describing the current workspace index.
   *
   * @returns {@link WorkspaceIndexStats} snapshot.
   */
  getStats(): WorkspaceIndexStats;

  /**
   * Returns a read-only view of the directed forward import graph for Tarjan SCC analysis.
   *
   * @returns Map of file path to imported file paths.
   */
  getForwardGraph(): ReadonlyMap<string, ReadonlySet<string>>;

  /**
   * Records the completion timestamp of a workspace-wide indexing pass.
   */
  markIndexCompleted(): void;
}

/**
 * Candidate file extensions appended when resolving extensionless relative imports.
 */
const RESOLVABLE_EXTENSIONS: readonly string[] = [
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
];

/**
 * Tracks both direct module dependencies (imports / reverse dependents) and implicit
 * full-stack API dependencies (backend route handlers <-> frontend `fetch`/`axios` calls).
 */
export class DependencyMap implements IDependencyMap {
  private readonly logger: ILogger;
  private readonly exportsByFile = new Map<string, readonly string[]>();
  private readonly signaturesByFile = new Map<string, readonly string[]>();
  private readonly forwardImports = new Map<string, Set<string>>();
  private readonly reverseDependents = new Map<string, Set<string>>();
  private readonly routeProviders = new Map<string, Set<string>>();
  private readonly routeConsumers = new Map<string, Set<string>>();
  private readonly routeMethodsByFile = new Map<string, Map<string, Set<string>>>();
  private readonly routesProvidedByFile = new Map<string, Set<string>>();
  private readonly routesConsumedByFile = new Map<string, Set<string>>();
  private lastIndexedAt?: string;

  /**
   * Constructs a new {@link DependencyMap}.
   *
   * @param logger - Local diagnostic logger.
   */
  public constructor(logger: ILogger) {
    this.logger = logger;
  }

  /**
   * {@inheritDoc IDependencyMap.updateFile}
   */
  public updateFile(snapshot: FileAstSnapshot, workspaceRoots: readonly string[]): void {
    const filePath = path.resolve(snapshot.filePath);
    // Clear previous edges before re-indexing so deleted imports or routes do not linger.
    this.removeEdgesForFile(filePath);

    this.exportsByFile.set(filePath, snapshot.exports);
    this.signaturesByFile.set(
      filePath,
      snapshot.symbols.slice(0, 12).map((symbol) => symbol.signature),
    );

    const resolvedTargets = new Set<string>();
    for (const imp of snapshot.imports) {
      if (!imp.source.startsWith('.')) {
        continue;
      }
      const target = this.resolveRelativeImport(filePath, imp.source, workspaceRoots);
      if (target && target !== filePath) {
        resolvedTargets.add(target);
      }
    }

    this.forwardImports.set(filePath, resolvedTargets);
    for (const target of resolvedTargets) {
      const dependents = this.reverseDependents.get(target) ?? new Set<string>();
      dependents.add(filePath);
      this.reverseDependents.set(target, dependents);
    }

    const provided = new Set<string>();
    const consumed = new Set<string>();
    const fileMethods = new Map<string, Set<string>>();
    for (const ref of snapshot.apiReferences) {
      if (ref.role === 'provider') {
        provided.add(ref.routePath);
        const providers = this.routeProviders.get(ref.routePath) ?? new Set<string>();
        providers.add(filePath);
        this.routeProviders.set(ref.routePath, providers);

        const methods = fileMethods.get(ref.routePath) ?? new Set<string>();
        methods.add(ref.method);
        fileMethods.set(ref.routePath, methods);
      } else {
        consumed.add(ref.routePath);
        const consumers = this.routeConsumers.get(ref.routePath) ?? new Set<string>();
        consumers.add(filePath);
        this.routeConsumers.set(ref.routePath, consumers);
      }
    }
    this.routeMethodsByFile.set(filePath, fileMethods);
    this.routesProvidedByFile.set(filePath, provided);
    this.routesConsumedByFile.set(filePath, consumed);

    this.logger.debug('Updated dependency graph entry.', {
      file: path.basename(filePath),
      imports: resolvedTargets.size,
      routesProvided: provided.size,
      routesConsumed: consumed.size,
    });
  }

  /**
   * {@inheritDoc IDependencyMap.removeFile}
   */
  public removeFile(filePath: string): void {
    const normalized = path.resolve(filePath);
    this.removeEdgesForFile(normalized);
    this.exportsByFile.delete(normalized);
    this.signaturesByFile.delete(normalized);
  }

  /**
   * {@inheritDoc IDependencyMap.getRelatedContext}
   */
  public getRelatedContext(filePath: string, maxResults = 8): DependentFileContext[] {
    const normalized = path.resolve(filePath);
    const seen = new Set<string>([normalized]);
    const results: DependentFileContext[] = [];

    const append = (
      targetPath: string,
      relationship: DependentFileContext['relationship'],
    ): void => {
      if (results.length >= maxResults || seen.has(targetPath)) {
        return;
      }
      seen.add(targetPath);
      results.push({
        filePath: targetPath,
        relationship,
        exportedSymbols: this.exportsByFile.get(targetPath) ?? [],
        signatures: this.signaturesByFile.get(targetPath) ?? [],
      });
    };

    // Prioritize cross-file contract impact: reverse dependents & API consumers first.
    for (const dep of this.reverseDependents.get(normalized) ?? []) {
      append(dep, 'imported-by');
    }

    for (const route of this.routesProvidedByFile.get(normalized) ?? []) {
      for (const consumer of this.routeConsumers.get(route) ?? []) {
        append(consumer, 'api-consumer');
      }
    }

    for (const route of this.routesConsumedByFile.get(normalized) ?? []) {
      for (const provider of this.routeProviders.get(route) ?? []) {
        append(provider, 'api-provider');
      }
    }

    for (const target of this.forwardImports.get(normalized) ?? []) {
      append(target, 'imports');
    }

    return results;
  }

  /**
   * {@inheritDoc IDependencyMap.getProvidedRoutes}
   */
  public getProvidedRoutes(): ReadonlyMap<string, ReadonlySet<string>> {
    const merged = new Map<string, Set<string>>();
    for (const fileRoutes of this.routeMethodsByFile.values()) {
      for (const [routePath, methods] of fileRoutes.entries()) {
        const target = merged.get(routePath) ?? new Set<string>();
        for (const method of methods) {
          target.add(method);
        }
        merged.set(routePath, target);
      }
    }
    return merged;
  }

  /**
   * {@inheritDoc IDependencyMap.getStats}
   */
  public getStats(): WorkspaceIndexStats {
    let importEdges = 0;
    for (const targets of this.forwardImports.values()) {
      importEdges += targets.size;
    }

    return {
      indexedFiles: this.exportsByFile.size,
      providedRoutes: this.routeProviders.size,
      consumedRoutes: this.routeConsumers.size,
      importEdges,
      lastIndexedAt: this.lastIndexedAt,
    };
  }

  /**
   * {@inheritDoc IDependencyMap.getForwardGraph}
   */
  public getForwardGraph(): ReadonlyMap<string, ReadonlySet<string>> {
    return this.forwardImports;
  }

  /**
   * {@inheritDoc IDependencyMap.markIndexCompleted}
   */
  public markIndexCompleted(): void {
    this.lastIndexedAt = new Date().toISOString();
  }

  /**
   * Releases all in-memory graph maps to avoid retaining references after deactivation.
   */
  public dispose(): void {
    this.exportsByFile.clear();
    this.signaturesByFile.clear();
    this.forwardImports.clear();
    this.reverseDependents.clear();
    this.routeProviders.clear();
    this.routeConsumers.clear();
    this.routeMethodsByFile.clear();
    this.routesProvidedByFile.clear();
    this.routesConsumedByFile.clear();
  }

  /**
   * Removes all outgoing edges and API route registrations belonging to `filePath`.
   *
   * @param filePath - Canonical absolute file path.
   */
  private removeEdgesForFile(filePath: string): void {
    const oldImports = this.forwardImports.get(filePath);
    if (oldImports) {
      for (const target of oldImports) {
        const rev = this.reverseDependents.get(target);
        if (rev) {
          rev.delete(filePath);
          if (rev.size === 0) {
            this.reverseDependents.delete(target);
          }
        }
      }
      this.forwardImports.delete(filePath);
    }

    this.routeMethodsByFile.delete(filePath);

    const oldProvided = this.routesProvidedByFile.get(filePath);
    if (oldProvided) {
      for (const route of oldProvided) {
        const providers = this.routeProviders.get(route);
        if (providers) {
          providers.delete(filePath);
          if (providers.size === 0) {
            this.routeProviders.delete(route);
          }
        }
      }
      this.routesProvidedByFile.delete(filePath);
    }

    const oldConsumed = this.routesConsumedByFile.get(filePath);
    if (oldConsumed) {
      for (const route of oldConsumed) {
        const consumers = this.routeConsumers.get(route);
        if (consumers) {
          consumers.delete(filePath);
          if (consumers.size === 0) {
            this.routeConsumers.delete(route);
          }
        }
      }
      this.routesConsumedByFile.delete(filePath);
    }
  }

  /**
   * Resolves a relative import specifier to an existing file strictly inside workspace roots.
   *
   * @param fromFile - Absolute path of the importing file.
   * @param specifier - Relative module specifier (starts with `.`).
   * @param workspaceRoots - Allowed workspace root directories.
   * @returns Sanitized resolved absolute path, or `undefined` if not found or outside workspace.
   */
  private resolveRelativeImport(
    fromFile: string,
    specifier: string,
    workspaceRoots: readonly string[],
  ): string | undefined {
    if (workspaceRoots.length === 0) {
      return undefined;
    }

    const baseDir = path.dirname(fromFile);
    const rawCandidate = path.resolve(baseDir, specifier);
    const candidates: string[] = [rawCandidate];

    for (const ext of RESOLVABLE_EXTENSIONS) {
      candidates.push(`${rawCandidate}${ext}`);
      candidates.push(path.join(rawCandidate, `index${ext}`));
    }

    for (const candidate of candidates) {
      try {
        const { resolvedPath } = sanitizeAgainstRoots(candidate, workspaceRoots);
        if (fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isFile()) {
          return resolvedPath;
        }
      } catch {
        // Ignore traversal attempts or missing candidates cleanly without polluting the graph.
      }
    }

    return undefined;
  }
}
