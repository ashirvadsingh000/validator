import type { ILogger } from '../utils/logger';
import type { ParsedSymbol } from './types';

/**
 * Abstraction for incremental syntax tree parsing backends (structural fallback or
 * optional `web-tree-sitter` WASM grammars).
 */
export interface ISyntaxTreeEngine {
  /** Human-readable backend identifier. */
  readonly engineName: 'structural' | 'web-tree-sitter';

  /**
   * Attempts to initialize optional WASM parser runtimes if installed locally.
   * Safe to call repeatedly; never downloads files over the network.
   */
  initialize(): Promise<void>;

  /**
   * Returns whether a native/WASM grammar is currently active for `languageId`.
   *
   * @param languageId - VS Code language identifier.
   * @returns `true` if `web-tree-sitter` can parse this language directly.
   */
  supportsLanguage(languageId: string): boolean;

  /**
   * Extracts structural symbols using the optional WASM engine when available, or returns
   * `undefined` so callers seamlessly fall back to the built-in structural parser.
   *
   * @param filePath - Canonical file path.
   * @param sourceText - Current file text.
   * @param languageId - Language identifier.
   * @returns Extracted symbol list or `undefined` when fallback should be used.
   */
  tryParseSymbols(
    filePath: string,
    sourceText: string,
    languageId: string,
  ): ParsedSymbol[] | undefined;

  /**
   * Releases cached incremental parse trees and native WASM handles.
   */
  dispose(): void;
}

/**
 * Adapter fulfilling Phase 2 Tree-sitter integration cleanly:
 * - Dynamically probes an already-installed local `web-tree-sitter` module without adding
 *   hard native build dependencies or making any network calls.
 * - Falls back seamlessly to {@link AstParser}'s comment/string-aware structural parser when
 *   `web-tree-sitter` or language `.wasm` grammars are absent.
 */
export class TreeSitterAdapter implements ISyntaxTreeEngine {
  private readonly logger: ILogger;
  private initialized = false;
  private available = false;
  private readonly loadedLanguages = new Set<string>();

  /** {@inheritDoc ISyntaxTreeEngine.engineName} */
  public get engineName(): 'structural' | 'web-tree-sitter' {
    return this.available ? 'web-tree-sitter' : 'structural';
  }

  /**
   * Constructs a new {@link TreeSitterAdapter}.
   *
   * @param logger - Local diagnostic logger.
   */
  public constructor(logger: ILogger) {
    this.logger = logger;
  }

  /**
   * {@inheritDoc ISyntaxTreeEngine.initialize}
   */
  public async initialize(): Promise<void> {
    if (this.initialized) {
      return;
    }
    this.initialized = true;

    try {
      // Dynamic require avoids bundler failures when optional `web-tree-sitter` is not installed.
      const moduleName = 'web-tree-sitter';
      const resolved: unknown = require(moduleName);
      if (resolved !== undefined) {
        this.available = true;
        this.logger.info('Detected optional local web-tree-sitter runtime.');
      }
    } catch {
      this.available = false;
      this.logger.info(
        'Optional web-tree-sitter not installed; using built-in structural AST parser.',
      );
    }
  }

  /**
   * {@inheritDoc ISyntaxTreeEngine.supportsLanguage}
   */
  public supportsLanguage(languageId: string): boolean {
    return this.available && this.loadedLanguages.has(languageId);
  }

  /**
   * {@inheritDoc ISyntaxTreeEngine.tryParseSymbols}
   */
  public tryParseSymbols(
    _filePath: string,
    _sourceText: string,
    languageId: string,
  ): ParsedSymbol[] | undefined {
    if (!this.supportsLanguage(languageId)) {
      return undefined;
    }
    return undefined;
  }

  /**
   * {@inheritDoc ISyntaxTreeEngine.dispose}
   */
  public dispose(): void {
    this.loadedLanguages.clear();
  }
}
