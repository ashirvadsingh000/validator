import * as path from 'path';
import * as vscode from 'vscode';
import { IConfigService } from '../utils/config';
import { ILogger } from '../utils/logger';

/**
 * Normalized event emitted by {@link FsListener} after debouncing edits or saves.
 */
export interface FileChangeEvent {
  /** URI of the changed or saved file. */
  readonly uri: vscode.Uri;
  /** Event origin (`change`, `save`, `create`, or `delete`). */
  readonly reason: 'change' | 'save' | 'create' | 'delete';
}

/**
 * Contract for debounced workspace file system monitoring.
 */
export interface IFsListener extends vscode.Disposable {
  /**
   * Event fired once per file after the debounce window settles.
   */
  readonly onDidFileChange: vscode.Event<FileChangeEvent>;

  /**
   * Starts listening to document edits, saves, and workspace file system events.
   */
  start(): void;
}

/**
 * Path segments excluded from monitoring to avoid wasting local LLM cycles on generated files.
 */
const IGNORED_SEGMENTS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'out',
  '.vscode-test',
  '.validator-logs',
]);

/**
 * File extensions monitored by the validator.
 */
const SUPPORTED_EXTENSIONS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.cs',
  '.c',
  '.cpp',
  '.h',
  '.hpp',
]);

/**
 * Monitors workspace files and open documents with per-file debouncing to avoid
 * flooding the local LLM during rapid typing or bulk formatting operations.
 */
export class FsListener implements IFsListener {
  private readonly configService: IConfigService;
  private readonly logger: ILogger;
  private readonly emitter = new vscode.EventEmitter<FileChangeEvent>();
  private readonly pendingTimers = new Map<string, NodeJS.Timeout>();
  private readonly disposables: vscode.Disposable[] = [];
  private started = false;
  private disposed = false;

  /** {@inheritDoc IFsListener.onDidFileChange} */
  public readonly onDidFileChange: vscode.Event<FileChangeEvent> = this.emitter.event;

  /**
   * Constructs a new {@link FsListener}.
   *
   * @param configService - Configuration service supplying live debounce settings.
   * @param logger - Local diagnostic logger.
   */
  public constructor(configService: IConfigService, logger: ILogger) {
    this.configService = configService;
    this.logger = logger;
  }

  /**
   * {@inheritDoc IFsListener.start}
   */
  public start(): void {
    if (this.started || this.disposed) {
      return;
    }
    this.started = true;

    this.disposables.push(
      vscode.workspace.onDidChangeTextDocument((event) => {
        if (event.contentChanges.length === 0) {
          return;
        }
        this.schedule(event.document.uri, 'change');
      }),
    );

    this.disposables.push(
      vscode.workspace.onDidSaveTextDocument((document) => {
        // Saves signal an explicit pause point; use a shorter settle window than typing.
        this.schedule(document.uri, 'save', Math.min(250, this.configService.getConfig().debounceMs));
      }),
    );

    const watcher = vscode.workspace.createFileSystemWatcher('**/*');
    this.disposables.push(
      watcher,
      watcher.onDidCreate((uri) => this.schedule(uri, 'create')),
      watcher.onDidChange((uri) => this.schedule(uri, 'change')),
      watcher.onDidDelete((uri) => this.emitImmediate(uri, 'delete')),
    );

    this.logger.info('File system listener started.', {
      debounceMs: this.configService.getConfig().debounceMs,
    });
  }

  /**
   * Cancels all pending debounce timers and disposes VS Code listeners and event emitters.
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;

    for (const timer of this.pendingTimers.values()) {
      clearTimeout(timer);
    }
    this.pendingTimers.clear();

    for (const disposable of this.disposables) {
      disposable.dispose();
    }
    this.disposables.length = 0;

    this.emitter.dispose();
    this.logger.info('File system listener disposed.');
  }

  /**
   * Debounces a file change or save event keyed by its absolute path.
   *
   * @param uri - URI of the affected resource.
   * @param reason - Event origin.
   * @param overrideDelayMs - Optional shorter delay for explicit save events.
   */
  private schedule(
    uri: vscode.Uri,
    reason: 'change' | 'save' | 'create',
    overrideDelayMs?: number,
  ): void {
    if (this.disposed || !this.shouldMonitor(uri)) {
      return;
    }

    const key = path.resolve(uri.fsPath);
    const existing = this.pendingTimers.get(key);
    if (existing !== undefined) {
      clearTimeout(existing);
    }

    const delayMs = overrideDelayMs ?? this.configService.getConfig().debounceMs;
    const timer = setTimeout(() => {
      this.pendingTimers.delete(key);
      if (!this.disposed) {
        this.emitter.fire({ uri, reason });
      }
    }, delayMs);

    this.pendingTimers.set(key, timer);
  }

  /**
   * Cancels any queued edit timer and emits a deletion notification immediately so stale
   * caches and diagnostics are evicted without delay.
   *
   * @param uri - URI of the deleted file.
   * @param reason - Deletion reason.
   */
  private emitImmediate(uri: vscode.Uri, reason: 'delete'): void {
    if (this.disposed || !this.shouldMonitor(uri)) {
      return;
    }

    const key = path.resolve(uri.fsPath);
    const existing = this.pendingTimers.get(key);
    if (existing !== undefined) {
      clearTimeout(existing);
      this.pendingTimers.delete(key);
    }

    this.emitter.fire({ uri, reason });
  }

  /**
   * Determines whether a URI represents a supported local workspace source file.
   *
   * @param uri - Resource URI to inspect.
   * @returns `true` if the resource should be monitored.
   */
  private shouldMonitor(uri: vscode.Uri): boolean {
    // Skip virtual documents such as `validator-diff:` or `git:` to prevent feedback loops.
    if (uri.scheme !== 'file') {
      return false;
    }

    const segments = uri.fsPath.split(path.sep);
    if (segments.some((segment) => IGNORED_SEGMENTS.has(segment))) {
      return false;
    }

    const ext = path.extname(uri.fsPath).toLowerCase();
    return SUPPORTED_EXTENSIONS.has(ext);
  }
}
