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
  /** Local model tag (e.g., `codellama`, `deepseek-coder`). */
  readonly model: string;
  /** File-change debounce delay in milliseconds. */
  readonly debounceMs: number;
  /** Whether background LLM validation runs automatically on debounced edits/saves. */
  readonly enableAutoValidation: boolean;
  /** Whether instant offline static security/logic checks run on every debounced change. */
  readonly enableStaticAnalysis: boolean;
  /** Whether the workspace dependency graph is pre-indexed on activation. */
  readonly enableWorkspaceIndexing: boolean;
  /** Upper bound on workspace source files scanned during background indexing. */
  readonly maxIndexedFiles: number;
  /** Per-attempt local Ollama request timeout in milliseconds. */
  readonly requestTimeoutMs: number;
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

/**
 * Configuration defaults mirroring `package.json` `contributes.configuration`.
 */
const DEFAULT_CONFIG: ValidatorConfig = {
  ollamaEndpoint: 'http://127.0.0.1:11434',
  model: 'codellama',
  debounceMs: 1500,
  enableAutoValidation: true,
  enableStaticAnalysis: true,
  enableWorkspaceIndexing: true,
  maxIndexedFiles: 400,
  requestTimeoutMs: 30000,
  temperature: 0.1,
  logLevel: 'info',
};

const VALID_LOG_LEVELS: ReadonlySet<LogLevel> = new Set(['debug', 'info', 'warn', 'error']);
const MODEL_NAME_PATTERN = /^[a-zA-Z0-9._:/-]+$/;
const MIN_DEBOUNCE_MS = 250;
const MAX_DEBOUNCE_MS = 30000;
const MIN_INDEX_FILES = 25;
const MAX_INDEX_FILES = 5000;
const MIN_TIMEOUT_MS = 3000;
const MAX_TIMEOUT_MS = 180000;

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
   * Falls back to safe local defaults when a user supplies an invalid or non-local value.
   *
   * @returns Validated {@link ValidatorConfig}.
   */
  private loadAndValidate(): ValidatorConfig {
    const raw = vscode.workspace.getConfiguration('validator');

    const endpointRaw = raw.get<string>('ollamaEndpoint', DEFAULT_CONFIG.ollamaEndpoint);
    let ollamaEndpoint = DEFAULT_CONFIG.ollamaEndpoint;
    try {
      const validated = assertLocalEndpoint(endpointRaw);
      // Remove trailing slash so endpoint joins remain deterministic.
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

    const modelRaw = raw.get<string>('model', DEFAULT_CONFIG.model).trim();
    const model = this.validateModelName(modelRaw);

    const debounceRaw = raw.get<number>('debounceMs', DEFAULT_CONFIG.debounceMs);
    const debounceMs = this.clampNumber(debounceRaw, MIN_DEBOUNCE_MS, MAX_DEBOUNCE_MS, 'debounceMs');

    const enableAutoValidation = raw.get<boolean>(
      'enableAutoValidation',
      DEFAULT_CONFIG.enableAutoValidation,
    );
    const enableStaticAnalysis = raw.get<boolean>(
      'enableStaticAnalysis',
      DEFAULT_CONFIG.enableStaticAnalysis,
    );
    const enableWorkspaceIndexing = raw.get<boolean>(
      'enableWorkspaceIndexing',
      DEFAULT_CONFIG.enableWorkspaceIndexing,
    );

    const maxIndexedRaw = raw.get<number>('maxIndexedFiles', DEFAULT_CONFIG.maxIndexedFiles);
    const maxIndexedFiles = this.clampIntegerSafe(
      maxIndexedRaw,
      MIN_INDEX_FILES,
      MAX_INDEX_FILES,
      DEFAULT_CONFIG.maxIndexedFiles,
    );

    const timeoutRaw = raw.get<number>('requestTimeoutMs', DEFAULT_CONFIG.requestTimeoutMs);
    const requestTimeoutMs = this.clampIntegerSafe(
      timeoutRaw,
      MIN_TIMEOUT_MS,
      MAX_TIMEOUT_MS,
      DEFAULT_CONFIG.requestTimeoutMs,
    );

    const temperatureRaw = raw.get<number>('temperature', DEFAULT_CONFIG.temperature);
    const temperature = this.clampTemperature(temperatureRaw);

    const logLevelRaw = raw.get<string>('logLevel', DEFAULT_CONFIG.logLevel);
    const logLevel: LogLevel = this.isLogLevel(logLevelRaw) ? logLevelRaw : DEFAULT_CONFIG.logLevel;

    return {
      ollamaEndpoint,
      model,
      debounceMs,
      enableAutoValidation,
      enableStaticAnalysis,
      enableWorkspaceIndexing,
      maxIndexedFiles,
      requestTimeoutMs,
      temperature,
      logLevel,
    };
  }

  /**
   * Ensures the configured model identifier contains only safe characters.
   *
   * @param candidate - Raw model tag string.
   * @returns Sanitized model tag or default `codellama`.
   */
  private validateModelName(candidate: string): string {
    if (candidate.length > 0 && MODEL_NAME_PATTERN.test(candidate)) {
      return candidate;
    }

    this.logger.warn('Invalid validator.model configured; using default.', { candidate });
    return DEFAULT_CONFIG.model;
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
