import * as http from 'http';
import * as https from 'https';
import { IConfigService } from '../utils/config';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import { ILogger } from '../utils/logger';
import { assertLocalEndpoint } from '../utils/path-security';
import { BuiltPrompt } from './prompt-builder';

/**
 * Health check status describing the local Ollama daemon and configured model availability.
 */
export interface OllamaHealthStatus {
  /** Whether the local Ollama HTTP endpoint responded cleanly. */
  readonly reachable: boolean;
  /** Whether the currently configured coding model is already pulled locally. */
  readonly modelAvailable: boolean;
  /** Model tags reported by Ollama `/api/tags`. */
  readonly availableModels: readonly string[];
  /** Endpoint that was queried. */
  readonly endpoint: string;
  /** Configured model identifier. */
  readonly configuredModel: string;
  /** Optional diagnostic detail when unreachable or misconfigured. */
  readonly message?: string;
}

/**
 * Contract for local-only LLM inference communication.
 */
export interface IOllamaClient {
  /**
   * Checks whether the local Ollama server is running and has the configured model loaded.
   *
   * @returns Health snapshot suitable for status bar and user notifications.
   */
  checkHealth(): Promise<OllamaHealthStatus>;

  /**
   * Sends a structured prompt to the local Ollama `/api/generate` endpoint with retries,
   * timeout, and optional {@link AbortSignal} cancellation.
   *
   * @param prompt - System and user prompts assembled by {@link PromptBuilder}.
   * @param signal - Optional cancellation signal fired when newer edits supersede this request.
   * @returns Raw string content emitted by the model.
   * @throws {ValidatorError} On non-local endpoint, timeout, abort, unreachable daemon, or HTTP failure.
   */
  generate(prompt: BuiltPrompt, signal?: AbortSignal): Promise<string>;
}

/**
 * Optional tuning overrides for {@link OllamaClient}.
 */
export interface OllamaClientOptions {
  /** Per-attempt socket timeout in milliseconds (default: `30000`). */
  readonly timeoutMs?: number;
  /** Number of retry attempts after transient failures (default: `2`). */
  readonly maxRetries?: number;
  /** Initial exponential backoff delay in milliseconds (default: `400`). */
  readonly baseRetryDelayMs?: number;
}

/**
 * HTTP wrapper strictly targeting a local Ollama daemon (`127.0.0.1`, `localhost`, or `::1`).
 * Never contacts external APIs or transmits telemetry.
 */
export class OllamaClient implements IOllamaClient {
  private readonly configService: IConfigService;
  private readonly logger: ILogger;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly baseRetryDelayMs: number;

  /**
   * Constructs a new {@link OllamaClient}.
   *
   * @param configService - Live extension configuration provider.
   * @param logger - Local diagnostic logger.
   * @param options - Optional timeout and retry tuning parameters.
   */
  public constructor(
    configService: IConfigService,
    logger: ILogger,
    options: OllamaClientOptions = {},
  ) {
    this.configService = configService;
    this.logger = logger;
    this.timeoutMs = options.timeoutMs ?? 30000;
    this.maxRetries = options.maxRetries ?? 2;
    this.baseRetryDelayMs = options.baseRetryDelayMs ?? 400;
  }

  /**
   * {@inheritDoc IOllamaClient.checkHealth}
   */
  public async checkHealth(): Promise<OllamaHealthStatus> {
    const config = this.configService.getConfig();
    try {
      const endpointUrl = assertLocalEndpoint(config.ollamaEndpoint);
      const rawBody = await this.performRequest(endpointUrl, '/api/tags', 'GET', undefined, 5000);
      const availableModels = this.extractModelNames(rawBody);
      const modelAvailable = availableModels.some(
        (tag) => tag === config.model || tag.startsWith(`${config.model}:`),
      );

      return {
        reachable: true,
        modelAvailable,
        availableModels,
        endpoint: config.ollamaEndpoint,
        configuredModel: config.model,
        message: modelAvailable
          ? `Ollama ready with model "${config.model}".`
          : `Ollama is running, but model "${config.model}" is not pulled locally.`,
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.warn('Local Ollama health check failed.', {
        endpoint: config.ollamaEndpoint,
        detail: message,
      });
      return {
        reachable: false,
        modelAvailable: false,
        availableModels: [],
        endpoint: config.ollamaEndpoint,
        configuredModel: config.model,
        message,
      };
    }
  }

  /**
   * {@inheritDoc IOllamaClient.generate}
   */
  public async generate(prompt: BuiltPrompt, signal?: AbortSignal): Promise<string> {
    const config = this.configService.getConfig();
    // Re-validate immediately before opening any socket as defense in depth.
    const endpointUrl = assertLocalEndpoint(config.ollamaEndpoint);
    const effectiveTimeoutMs = config.requestTimeoutMs || this.timeoutMs;

    const payload = JSON.stringify({
      model: config.model,
      system: prompt.system,
      prompt: prompt.user,
      stream: false,
      format: 'json',
      options: {
        temperature: config.temperature,
      },
    });

    let lastError: ValidatorError | undefined;

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      if (signal?.aborted) {
        throw new ValidatorError(
          ValidatorErrorCode.OLLAMA_TIMEOUT,
          'Local Ollama request was cancelled by newer edits or user action.',
          { cancelled: true },
        );
      }

      try {
        const rawBody = await this.performRequest(
          endpointUrl,
          '/api/generate',
          'POST',
          payload,
          effectiveTimeoutMs,
          signal,
        );
        return this.extractGenerateResponse(rawBody);
      } catch (error: unknown) {
        const validatorError =
          error instanceof ValidatorError
            ? error
            : new ValidatorError(
                ValidatorErrorCode.OLLAMA_UNREACHABLE,
                `Failed to communicate with local Ollama server: ${String(error)}`,
                { endpoint: config.ollamaEndpoint, attempt },
                error,
              );
        lastError = validatorError;

        // Do not retry user cancellations, non-local blocks, or malformed responses.
        if (
          validatorError.context['cancelled'] === true ||
          !this.isRetryable(validatorError) ||
          attempt === this.maxRetries
        ) {
          if (validatorError.context['cancelled'] !== true) {
            this.logger.error('Local Ollama inference failed.', validatorError, {
              attempt: attempt + 1,
              maxAttempts: this.maxRetries + 1,
              model: config.model,
            });
          }
          throw validatorError;
        }

        const backoffMs = this.baseRetryDelayMs * Math.pow(2, attempt);
        this.logger.warn('Transient local Ollama error; retrying with backoff.', {
          attempt: attempt + 1,
          backoffMs,
          code: validatorError.code,
        });
        await this.delay(backoffMs, signal);
      }
    }

    throw (
      lastError ??
      new ValidatorError(
        ValidatorErrorCode.OLLAMA_UNREACHABLE,
        'Local Ollama inference exhausted retries without a response.',
      )
    );
  }

  /**
   * Executes a single HTTP/HTTPS request strictly to a validated loopback {@link URL}.
   *
   * @param baseUrl - Validated loopback endpoint URL.
   * @param apiPath - Relative Ollama REST path (e.g., `/api/generate`).
   * @param method - HTTP method (`GET` or `POST`).
   * @param body - Optional JSON request body string.
   * @param timeoutMs - Request timeout in milliseconds.
   * @returns Raw UTF-8 response body.
   * @throws {ValidatorError} On timeout, connection error, or non-2xx HTTP status.
   */
  private performRequest(
    baseUrl: URL,
    apiPath: string,
    method: 'GET' | 'POST',
    body: string | undefined,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<string> {
    const requestUrl = new URL(apiPath, baseUrl);
    const transport = requestUrl.protocol === 'https:' ? https : http;
    const headers: Record<string, string | number> = {
      Accept: 'application/json',
    };

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(body, 'utf8');
    }

    return new Promise<string>((resolve, reject) => {
      let settled = false;
      const cleanupAbort = (): void => {
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
      };

      const settleReject = (err: ValidatorError): void => {
        if (settled) {
          return;
        }
        settled = true;
        cleanupAbort();
        reject(err);
      };

      const req = transport.request(
        {
          protocol: requestUrl.protocol,
          hostname: requestUrl.hostname,
          port: requestUrl.port,
          path: `${requestUrl.pathname}${requestUrl.search}`,
          method,
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            if (settled) {
              return;
            }
            settled = true;
            cleanupAbort();

            const responseText = Buffer.concat(chunks).toString('utf8');
            const statusCode = res.statusCode ?? 0;

            if (statusCode < 200 || statusCode >= 300) {
              reject(
                new ValidatorError(
                  ValidatorErrorCode.OLLAMA_HTTP_ERROR,
                  `Local Ollama returned HTTP ${statusCode}.`,
                  { statusCode, path: apiPath, detail: responseText.slice(0, 200) },
                ),
              );
              return;
            }
            resolve(responseText);
          });
        },
      );

      const onAbort = (): void => {
        req.destroy();
        settleReject(
          new ValidatorError(
            ValidatorErrorCode.OLLAMA_TIMEOUT,
            'Local Ollama request was cancelled by newer edits or user action.',
            { cancelled: true, path: apiPath },
          ),
        );
      };

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });
      }

      req.on('timeout', () => {
        req.destroy();
        settleReject(
          new ValidatorError(
            ValidatorErrorCode.OLLAMA_TIMEOUT,
            `Local Ollama request timed out after ${timeoutMs}ms.`,
            { timeoutMs, path: apiPath },
          ),
        );
      });

      req.on('error', (err: Error) => {
        settleReject(
          new ValidatorError(
            ValidatorErrorCode.OLLAMA_UNREACHABLE,
            `Could not connect to local Ollama at ${baseUrl.toString()}: ${err.message}`,
            { path: apiPath },
            err,
          ),
        );
      });

      if (body !== undefined) {
        req.write(body, 'utf8');
      }
      req.end();
    });
  }

  /**
   * Parses the `response` field from an Ollama `/api/generate` JSON payload.
   *
   * @param rawBody - Raw HTTP response body.
   * @returns Generated text string.
   * @throws {ValidatorError} If response JSON is malformed or missing `response`.
   */
  private extractGenerateResponse(rawBody: string): string {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch (error: unknown) {
      throw new ValidatorError(
        ValidatorErrorCode.INVALID_MODEL_RESPONSE,
        'Ollama returned malformed JSON.',
        { preview: rawBody.slice(0, 200) },
        error,
      );
    }

    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'response' in parsed &&
      typeof (parsed as Record<string, unknown>)['response'] === 'string'
    ) {
      return (parsed as Record<string, unknown>)['response'] as string;
    }

    throw new ValidatorError(
      ValidatorErrorCode.INVALID_MODEL_RESPONSE,
      'Ollama JSON response is missing the "response" string field.',
    );
  }

  /**
   * Extracts installed model tags from Ollama `/api/tags`.
   *
   * @param rawBody - Raw HTTP response body.
   * @returns List of model tag strings.
   */
  private extractModelNames(rawBody: string): string[] {
    try {
      const parsed: unknown = JSON.parse(rawBody);
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        !('models' in parsed) ||
        !Array.isArray((parsed as Record<string, unknown>)['models'])
      ) {
        return [];
      }

      const models = (parsed as Record<string, unknown>)['models'] as unknown[];
      const names: string[] = [];
      for (const entry of models) {
        if (
          typeof entry === 'object' &&
          entry !== null &&
          'name' in entry &&
          typeof (entry as Record<string, unknown>)['name'] === 'string'
        ) {
          names.push((entry as Record<string, unknown>)['name'] as string);
        }
      }
      return names;
    } catch {
      return [];
    }
  }

  /**
   * Determines whether an error warrants retrying against the local Ollama daemon.
   *
   * @param error - Classified {@link ValidatorError}.
   * @returns `true` for transient connectivity or timeout failures.
   */
  private isRetryable(error: ValidatorError): boolean {
    if (
      error.code === ValidatorErrorCode.OLLAMA_UNREACHABLE ||
      error.code === ValidatorErrorCode.OLLAMA_TIMEOUT
    ) {
      return true;
    }

    if (error.code === ValidatorErrorCode.OLLAMA_HTTP_ERROR) {
      const status = error.context['statusCode'];
      return typeof status === 'number' && status >= 500;
    }

    return false;
  }

  /**
   * Asynchronous sleep helper that aborts promptly when `signal` fires.
   *
   * @param ms - Milliseconds to wait.
   * @param signal - Optional cancellation signal.
   * @returns Promise resolved after `ms` milliseconds or immediately on abort.
   */
  private delay(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
        resolve();
      }, ms);

      const onAbort = (): void => {
        clearTimeout(timer);
        resolve();
      };

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });
      }
    });
  }
}
