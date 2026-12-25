import * as vscode from 'vscode';
import { ValidatorError, ValidatorErrorCode } from './errors';
import { ILogger, LogLevel } from './logger';
import { assertLocalEndpoint } from './path-security';

/**
 * Strongly typed snapshot of all user-configurable validator settings.
 */
export interface ValidatorConfig {
  /** Validated loopback HTTP(S) URL for the local Ollama instance. */
  readonly ollamaEndpoint: string;
  /** Primary local coding model tag used for deep patch synthesis. */
  readonly model: string;
  /** Optional smaller/faster model tag used for background checks (defaults to `model`). */
  readonly fastModel: string;
  /** Optional local embedding model used for hybrid BM25 + vector RAG. */
  readonly embeddingModel: string;
  /** Context window size passed to Ollama `options.num_ctx`. */
  readonly numCtx: number;
  /** Ollama `keep_alive` duration keeping weights warm in local RAM/VRAM. */
  readonly keepAlive: string;
  /** Whether to stream Ollama NDJSON responses for real-time local progress feedback. */
  readonly enableStreaming: boolean;
  /** Whether to cache identical inference requests locally in `os.tmpdir()`. */
  readonly enableResponseCache: boolean;
  /** File-change debounce delay in milliseconds. */
  readonly debounceMs: number;
  /** Whether background LLM validation runs automatically on debounced edits/saves. */
  readonly enableAutoValidation: boolean;
  /** Whether instant offline static security, taint, and API contract checks run on changes. */
  readonly enableStaticAnalysis: boolean;
  /** Whether the workspace dependency graph is pre-indexed on activation. */
  readonly enableWorkspaceIndexing: boolean;
  /** Upper bound on workspace source files scanned during background indexing. */
  readonly maxIndexedFiles: number;
  /** Per-attempt local Ollama request timeout in milliseconds. */
  readonly requestTimeoutMs: number;
  /** Opt-in flag enabling closed-loop APR verification command execution. */
  readonly enableVerificationLoop: boolean;
  /** Allowlisted local verification command (e.g., `npm test` or `tsc --noEmit`). */
  readonly verificationCommand: string;
  /** Maximum repair iterations in the closed-loop verification engine. */
  readonly verificationMaxIterations: number;
  /** Timeout in milliseconds per verification command run. */
  readonly verificationTimeoutMs: number;
  /** Low sampling temperature promoting deterministic JSON patches. */
  readonly temperature: number;
  /** Minimum severity emitted by the local logger. */
  readonly logLevel: LogLevel;
}

/**
 * Contract for reading validated settings and subscribing to live configuration updates.
 */
export interface IConfigService extends vscode.Disposable {
  /**
   * Returns the current validated configuration snapshot.
   *
   * @returns Immutable {@link ValidatorConfig}.
   */
  getConfig(): ValidatorConfig;

  /**
   * Event fired whenever relevant `validator.*` workspace settings change.
   */
  readonly onDidChangeConfig: vscode.Event<ValidatorConfig>;
}

const DEFAULT_CONFIG: ValidatorConfig = {
  ollamaEndpoint: 'http://127.0.0.1:11434',
  model: 'codellama',
  fastModel: '',
  embeddingModel: 'nomic-embed-text',
  numCtx: 8192,
  keepAlive: '15m',
  enableStreaming: true,
  enableResponseCache: true,
  debounceMs: 1500,
  enableAutoValidation: true,
  enableStaticAnalysis: true,
  enableWorkspaceIndexing: true,
  maxIndexedFiles: 400,
  requestTimeoutMs: 30000,
  enableVerificationLoop: false,
  verificationCommand: '',
  verificationMaxIterations: 2,
  verificationTimeoutMs: 30000,
  temperature: 0.1,
  logLevel: 'info',
};

const VALID_LOG_LEVELS: ReadonlySet<LogLevel> = new Set(['debug', 'info', 'warn', 'error']);
const MODEL_NAME_PATTERN = /^[a-zA-Z0-9._:/-]+$/;
const KEEP_ALIVE_PATTERN = /^-?\d+(?:ns|us|ms|s|m|h)?$/;

/**
 * Manages extension settings with strict validation and loopback-only enforcement.
 * Injects {@link ILogger} so invalid settings are surfaced locally without crashing activation.
 */
export class ConfigService implements IConfigService {
  private readonly logger: ILogger;
  private readonly emitter = new vscode.EventEmitter<ValidatorConfig>();
  private readonly listener: vscode.Disposable;
  private cachedConfig: ValidatorConfig;

  /** {@inheritDoc IConfigService.onDidChangeConfig} */
  public readonly onDidChangeConfig: vscode.Event<ValidatorConfig> = this.emitter.event;

  /**
   * Constructs a new {@link ConfigService} and immediately loads validated settings.
   *
   * @param logger - Local diagnostic logger for validation warnings.
   */
  public constructor(logger: ILogger) {
    this.logger = logger;
    this.cachedConfig = this.loadAndValidate();
    this.logger.setLevel(this.cachedConfig.logLevel);

    this.listener = vscode.workspace.onDidChangeConfiguration((event) => {
      if (!event.affectsConfiguration('validator')) {
        return;
      }
      this.cachedConfig = this.loadAndValidate();
      this.logger.setLevel(this.cachedConfig.logLevel);
      this.emitter.fire(this.cachedConfig);
    });
  }

  /**
   * {@inheritDoc IConfigService.getConfig}
   */
  public getConfig(): ValidatorConfig {
    return this.cachedConfig;
  }

  /**
   * Disposes the configuration watcher and event emitter to prevent memory leaks.
   */
  public dispose(): void {
    this.listener.dispose();
    this.emitter.dispose();
  }

  /**
   * Reads raw values from VS Code workspace settings and coerces/validates every field.
   *
   * @returns Validated {@link ValidatorConfig}.
   */
  private loadAndValidate(): ValidatorConfig {
    const raw = vscode.workspace.getConfiguration('validator');

    const endpointRaw = raw.get<string>('ollamaEndpoint', DEFAULT_CONFIG.ollamaEndpoint);
    let ollamaEndpoint = DEFAULT_CONFIG.ollamaEndpoint;
    try {
      const validated = assertLocalEndpoint(endpointRaw);
      ollamaEndpoint = validated.toString().replace(/\/+$/, '');
    } catch (error: unknown) {
      this.logger.error(
        'Invalid or non-local validator.ollamaEndpoint; reverting to default loopback address.',
        error,
      );
      vscode.window.showWarningMessage(
        'Local Code Validator blocked a non-local endpoint. Using http://127.0.0.1:11434 to preserve privacy.',
      );
    }

    const model = this.validateModelName(
      raw.get<string>('model', DEFAULT_CONFIG.model).trim(),
      DEFAULT_CONFIG.model,
    );
    const fastModelRaw = raw.get<string>('fastModel', DEFAULT_CONFIG.fastModel).trim();
    const fastModel = fastModelRaw.length > 0 ? this.validateModelName(fastModelRaw, model) : model;
    const embeddingModel = this.validateModelName(
      raw.get<string>('embeddingModel', DEFAULT_CONFIG.embeddingModel).trim(),
      DEFAULT_CONFIG.embeddingModel,
    );

    const keepAliveRaw = raw.get<string>('keepAlive', DEFAULT_CONFIG.keepAlive).trim();
    const keepAlive = KEEP_ALIVE_PATTERN.test(keepAliveRaw)
      ? keepAliveRaw
      : DEFAULT_CONFIG.keepAlive;

    const debounceMs = this.clampNumber(
      raw.get<number>('debounceMs', DEFAULT_CONFIG.debounceMs),
      250,
      30000,
      'debounceMs',
    );
    const numCtx = this.clampIntegerSafe(
      raw.get<number>('numCtx', DEFAULT_CONFIG.numCtx),
      1024,
      65536,
      DEFAULT_CONFIG.numCtx,
    );
    const maxIndexedFiles = this.clampIntegerSafe(
      raw.get<number>('maxIndexedFiles', DEFAULT_CONFIG.maxIndexedFiles),
      25,
      5000,
      DEFAULT_CONFIG.maxIndexedFiles,
    );
    const requestTimeoutMs = this.clampIntegerSafe(
      raw.get<number>('requestTimeoutMs', DEFAULT_CONFIG.requestTimeoutMs),
      3000,
      180000,
      DEFAULT_CONFIG.requestTimeoutMs,
    );
    const verificationMaxIterations = this.clampIntegerSafe(
      raw.get<number>('verificationMaxIterations', DEFAULT_CONFIG.verificationMaxIterations),
      1,
      5,
      DEFAULT_CONFIG.verificationMaxIterations,
    );
    const verificationTimeoutMs = this.clampIntegerSafe(
      raw.get<number>('verificationTimeoutMs', DEFAULT_CONFIG.verificationTimeoutMs),
      3000,
      180000,
      DEFAULT_CONFIG.verificationTimeoutMs,
    );

    const logLevelRaw = raw.get<string>('logLevel', DEFAULT_CONFIG.logLevel);
    const logLevel: LogLevel = this.isLogLevel(logLevelRaw) ? logLevelRaw : DEFAULT_CONFIG.logLevel;

    return {
      ollamaEndpoint,
      model,
      fastModel,
      embeddingModel,
      numCtx,
      keepAlive,
      enableStreaming: raw.get<boolean>('enableStreaming', DEFAULT_CONFIG.enableStreaming),
      enableResponseCache: raw.get<boolean>(
        'enableResponseCache',
        DEFAULT_CONFIG.enableResponseCache,
      ),
      debounceMs,
      enableAutoValidation: raw.get<boolean>(
        'enableAutoValidation',
        DEFAULT_CONFIG.enableAutoValidation,
      ),
      enableStaticAnalysis: raw.get<boolean>(
        'enableStaticAnalysis',
        DEFAULT_CONFIG.enableStaticAnalysis,
      ),
      enableWorkspaceIndexing: raw.get<boolean>(
        'enableWorkspaceIndexing',
        DEFAULT_CONFIG.enableWorkspaceIndexing,
      ),
      maxIndexedFiles,
      requestTimeoutMs,
      enableVerificationLoop: raw.get<boolean>(
        'enableVerificationLoop',
        DEFAULT_CONFIG.enableVerificationLoop,
      ),
      verificationCommand: raw
        .get<string>('verificationCommand', DEFAULT_CONFIG.verificationCommand)
        .trim(),
      verificationMaxIterations,
      verificationTimeoutMs,
      temperature: this.clampTemperature(
        raw.get<number>('temperature', DEFAULT_CONFIG.temperature),
      ),
      logLevel,
    };
  }

  /**
   * Ensures a model identifier contains only safe characters.
   *
   * @param candidate - Raw model tag string.
   * @param fallback - Fallback model tag when invalid.
   * @returns Sanitized model tag.
   */
  private validateModelName(candidate: string, fallback: string): string {
    if (candidate.length > 0 && MODEL_NAME_PATTERN.test(candidate)) {
      return candidate;
    }
    this.logger.warn('Invalid model identifier configured; using fallback.', { candidate });
    return fallback;
  }

  /**
   * Bounds a numeric setting strictly and raises {@link ValidatorError} for non-finite inputs.
   *
   * @param candidate - Raw numeric value.
   * @param min - Minimum allowed value.
   * @param max - Maximum allowed value.
   * @param settingName - Setting key included in error message.
   * @returns Bounded integer value.
   * @throws {ValidatorError} If `candidate` is `NaN` or infinite.
   */
  private clampNumber(candidate: number, min: number, max: number, settingName: string): number {
    if (!Number.isFinite(candidate)) {
      throw new ValidatorError(
        ValidatorErrorCode.CONFIG_INVALID,
        `validator.${settingName} must be a finite number.`,
      );
    }
    return Math.min(max, Math.max(min, Math.round(candidate)));
  }

  /**
   * Bounds an integer setting safely, reverting to `fallback` if invalid.
   *
   * @param candidate - Raw numeric value.
   * @param min - Minimum permitted integer.
   * @param max - Maximum permitted integer.
   * @param fallback - Default value when input is non-finite.
   * @returns Bounded integer value.
   */
  private clampIntegerSafe(candidate: number, min: number, max: number, fallback: number): number {
    if (!Number.isFinite(candidate)) {
      return fallback;
    }
    return Math.min(max, Math.max(min, Math.round(candidate)));
  }

  /**
   * Clamps LLM sampling temperature to `[0, 1]`.
   *
   * @param candidate - Raw temperature setting.
   * @returns Clamped temperature.
   */
  private clampTemperature(candidate: number): number {
    if (!Number.isFinite(candidate)) {
      return DEFAULT_CONFIG.temperature;
    }
    return Math.min(1, Math.max(0, candidate));
  }

  /**
   * Type guard validating supported log level strings.
   *
   * @param value - Unknown string from settings.
   * @returns `true` if `value` is a recognized {@link LogLevel}.
   */
  private isLogLevel(value: string): value is LogLevel {
    return VALID_LOG_LEVELS.has(value as LogLevel);
  }
}
