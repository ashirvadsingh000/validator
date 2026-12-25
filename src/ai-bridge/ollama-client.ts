import * as http from 'http';
import * as https from 'https';
import type { InferenceMetrics } from '../context/types';
import type { IConfigService } from '../utils/config';
import { ValidatorError, ValidatorErrorCode } from '../utils/errors';
import type { ILogger } from '../utils/logger';
import { assertLocalEndpoint } from '../utils/path-security';
import type { BuiltPrompt } from './prompt-builder';
import { PATCH_PROPOSAL_JSON_SCHEMA } from './schemas';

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
  /** Configured primary model identifier. */
  readonly configuredModel: string;
  /** Optional diagnostic detail when unreachable or misconfigured. */
  readonly message?: string;
}

/**
 * Per-call options controlling model routing, strict schema decoding, and live streaming.
 */
export interface GenerateOptions {
  /** Selects the faster background model (`fast`) or full coding model (`patch`). */
  readonly role?: 'fast' | 'patch';
  /** Optional strict JSON Schema object constraining Ollama decoding. */
  readonly schema?: Readonly<Record<string, unknown>>;
  /** Optional callback receiving live streamed text deltas (local UI only). */
  readonly onToken?: (partialText: string, metrics: InferenceMetrics) => void;
  /** Optional callback reporting final inference latency and throughput metrics. */
  readonly onMetrics?: (metrics: InferenceMetrics) => void;
  /** Cancellation signal destroying active sockets immediately when fired. */
  readonly signal?: AbortSignal;
}

/**
 * Contract for local-only LLM inference and embedding communication.
 */
export interface IOllamaClient {
  /**
   * Checks whether the local Ollama server is running and has the configured model loaded.
   *
   * @returns Health snapshot suitable for status bar and report dashboard.
   */
  checkHealth(): Promise<OllamaHealthStatus>;

  /**
   * Sends a structured prompt to local Ollama `/api/generate` with strict JSON Schema output,
   * `num_ctx`/`keep_alive` tuning, retries, streaming, and cancellation.
   *
   * @param prompt - System and user prompts assembled by {@link PromptBuilder}.
   * @param optionsOrSignal - Either an {@link AbortSignal} (legacy) or {@link GenerateOptions}.
   * @returns Raw string content emitted by the model.
   * @throws {ValidatorError} On non-local endpoint, timeout, abort, unreachable daemon, or HTTP failure.
   */
  generate(prompt: BuiltPrompt, optionsOrSignal?: AbortSignal | GenerateOptions): Promise<string>;

  /**
   * Generates a local vector embedding via Ollama `/api/embeddings` for hybrid RAG.
   * Returns `undefined` gracefully if the embedding model is not installed locally.
   *
   * @param text - Semantic chunk or query text.
   * @returns Numeric embedding vector or `undefined` when unavailable.
   */
  embed(text: string): Promise<number[] | undefined>;
}

/**
 * Optional constructor tuning overrides for {@link OllamaClient}.
 */
export interface OllamaClientOptions {
  /** Default per-attempt socket timeout in milliseconds (default: `30000`). */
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
  public async generate(
    prompt: BuiltPrompt,
    optionsOrSignal?: AbortSignal | GenerateOptions,
  ): Promise<string> {
    const opts: GenerateOptions =
      optionsOrSignal instanceof AbortSignal ? { signal: optionsOrSignal } : (optionsOrSignal ?? {});
    const config = this.configService.getConfig();
    // Re-validate immediately before opening any socket as defense in depth.
    const endpointUrl = assertLocalEndpoint(config.ollamaEndpoint);
    const effectiveTimeoutMs = config.requestTimeoutMs || this.timeoutMs;
    const selectedModel = opts.role === 'fast' ? config.fastModel || config.model : config.model;
    const useStreaming = config.enableStreaming;

    const payload = JSON.stringify({
      model: selectedModel,
      system: prompt.system,
      prompt: prompt.user,
      stream: useStreaming,
      format: opts.schema ?? PATCH_PROPOSAL_JSON_SCHEMA,
      keep_alive: config.keepAlive,
      options: {
        temperature: config.temperature,
        num_ctx: config.numCtx,
      },
    });

    let lastError: ValidatorError | undefined;

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      if (opts.signal?.aborted) {
        throw this.createCancelledError('/api/generate');
      }

      try {
        if (useStreaming) {
          return await this.performStreamingGenerate(
            endpointUrl,
            payload,
            effectiveTimeoutMs,
            selectedModel,
            opts,
          );
        }

        const startTime = Date.now();
        const rawBody = await this.performRequest(
          endpointUrl,
          '/api/generate',
          'POST',
          payload,
          effectiveTimeoutMs,
          opts.signal,
        );
        const text = this.extractGenerateResponse(rawBody);
        const totalMs = Math.max(1, Date.now() - startTime);
        opts.onMetrics?.({
          ttftMs: totalMs,
          totalMs,
          chunksReceived: text.length,
          throughputPerSec: Math.round((text.length / totalMs) * 1000),
          cacheHit: false,
          model: selectedModel,
        });
        return text;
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

        if (
          validatorError.context['cancelled'] === true ||
          !this.isRetryable(validatorError) ||
          attempt === this.maxRetries
        ) {
          if (validatorError.context['cancelled'] !== true) {
            this.logger.error('Local Ollama inference failed.', validatorError, {
              attempt: attempt + 1,
              maxAttempts: this.maxRetries + 1,
              model: selectedModel,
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
        await this.delay(backoffMs, opts.signal);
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
   * {@inheritDoc IOllamaClient.embed}
   */
  public async embed(text: string): Promise<number[] | undefined> {
    const config = this.configService.getConfig();
    if (!config.embeddingModel) {
      return undefined;
    }

    try {
      const endpointUrl = assertLocalEndpoint(config.ollamaEndpoint);
      const payload = JSON.stringify({
        model: config.embeddingModel,
        prompt: text.slice(0, 4000),
        keep_alive: config.keepAlive,
      });
      const rawBody = await this.performRequest(
        endpointUrl,
        '/api/embeddings',
        'POST',
        payload,
        8000,
      );
      const parsed: unknown = JSON.parse(rawBody);
      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        'embedding' in parsed &&
        Array.isArray((parsed as Record<string, unknown>)['embedding'])
      ) {
        const vector = (parsed as Record<string, unknown>)['embedding'] as unknown[];
        return vector.every((v) => typeof v === 'number') ? (vector as number[]) : undefined;
      }
      return undefined;
    } catch {
      // Missing embedding model is expected on minimal installs; caller falls back to pure BM25.
      return undefined;
    }
  }

  /**
   * Streams NDJSON chunks from `/api/generate` and emits real-time local TTFT / throughput stats.
   *
   * @param baseUrl - Validated loopback endpoint URL.
   * @param body - Serialized JSON request body.
   * @param timeoutMs - Request timeout in milliseconds.
   * @param model - Model name recorded in metrics.
   * @param opts - Streaming callbacks and cancellation signal.
   * @returns Concatenated complete response string.
   */
  private performStreamingGenerate(
    baseUrl: URL,
    body: string,
    timeoutMs: number,
    model: string,
    opts: GenerateOptions,
  ): Promise<string> {
    const requestUrl = new URL('/api/generate', baseUrl);
    const transport = requestUrl.protocol === 'https:' ? https : http;
    const startTime = Date.now();

    return new Promise<string>((resolve, reject) => {
      let settled = false;
      let buffer = '';
      let accumulated = '';
      let ttftMs = 0;
      let chunksReceived = 0;

      const cleanupAbort = (): void => {
        opts.signal?.removeEventListener('abort', onAbort);
      };

      const settleReject = (err: ValidatorError): void => {
        if (settled) {
          return;
        }
        settled = true;
        cleanupAbort();
        reject(err);
      };

      const emitMetrics = (): InferenceMetrics => {
        const totalMs = Math.max(1, Date.now() - startTime);
        return {
          ttftMs: ttftMs || totalMs,
          totalMs,
          chunksReceived,
          throughputPerSec: Math.round((chunksReceived / totalMs) * 1000),
          cacheHit: false,
          model,
        };
      };

      const processLine = (rawLine: string): void => {
        const line = rawLine.trim();
        if (line.length === 0) {
          return;
        }
        try {
          const parsed: unknown = JSON.parse(line);
          if (typeof parsed !== 'object' || parsed === null) {
            return;
          }
          const rec = parsed as Record<string, unknown>;
          const piece = typeof rec['response'] === 'string' ? rec['response'] : '';
          if (piece.length > 0) {
            if (ttftMs === 0) {
              ttftMs = Date.now() - startTime;
            }
            chunksReceived += 1;
            accumulated += piece;
            opts.onToken?.(accumulated, emitMetrics());
          }
        } catch {
          // Ignore partial or non-JSON keepalive fragments cleanly.
        }
      };

      const req = transport.request(
        {
          protocol: requestUrl.protocol,
          hostname: requestUrl.hostname,
          port: requestUrl.port,
          path: requestUrl.pathname,
          method: 'POST',
          headers: {
            Accept: 'application/x-ndjson',
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(body, 'utf8'),
          },
          timeout: timeoutMs,
        },
        (res) => {
          const statusCode = res.statusCode ?? 0;
          res.setEncoding('utf8');

          if (statusCode < 200 || statusCode >= 300) {
            let errBody = '';
            res.on('data', (chunk: string) => {
              errBody += chunk;
            });
            res.on('end', () => {
              settleReject(
                new ValidatorError(
                  ValidatorErrorCode.OLLAMA_HTTP_ERROR,
                  `Local Ollama returned HTTP ${statusCode}.`,
                  { statusCode, path: '/api/generate', detail: errBody.slice(0, 200) },
                ),
              );
            });
            return;
          }

          res.on('data', (chunk: string) => {
            buffer += chunk;
            const lines = buffer.split(/\r?\n/);
            buffer = lines.pop() ?? '';
            for (const line of lines) {
              processLine(line);
            }
          });

          res.on('end', () => {
            if (settled) {
              return;
            }
            if (buffer.trim().length > 0) {
              processLine(buffer);
            }
            settled = true;
            cleanupAbort();
            opts.onMetrics?.(emitMetrics());
            resolve(accumulated);
          });
        },
      );

      const onAbort = (): void => {
        req.destroy();
        settleReject(this.createCancelledError('/api/generate'));
      };

      if (opts.signal) {
        if (opts.signal.aborted) {
          onAbort();
          return;
        }
        opts.signal.addEventListener('abort', onAbort, { once: true });
      }

      req.on('timeout', () => {
        req.destroy();
        settleReject(
          new ValidatorError(
            ValidatorErrorCode.OLLAMA_TIMEOUT,
            `Local Ollama request timed out after ${timeoutMs}ms.`,
            { timeoutMs, path: '/api/generate' },
          ),
        );
      });

      req.on('error', (err: Error) => {
        settleReject(
          new ValidatorError(
            ValidatorErrorCode.OLLAMA_UNREACHABLE,
            `Could not connect to local Ollama at ${baseUrl.toString()}: ${err.message}`,
            { path: '/api/generate' },
            err,
          ),
        );
      });

      req.write(body, 'utf8');
      req.end();
    });
  }

  /**
   * Executes a single non-streaming HTTP/HTTPS request strictly to a validated loopback {@link URL}.
   *
   * @param baseUrl - Validated loopback endpoint URL.
   * @param apiPath - Relative Ollama REST path.
   * @param method - HTTP method (`GET` or `POST`).
   * @param body - Optional JSON request body string.
   * @param timeoutMs - Request timeout in milliseconds.
   * @param signal - Optional cancellation signal.
   * @returns Raw UTF-8 response body.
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
        signal?.removeEventListener('abort', onAbort);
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
        settleReject(this.createCancelledError(apiPath));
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
   * Builds a standardized cancellation error skipped by retry logic.
   *
   * @param apiPath - Endpoint path cancelled.
   * @returns Classified {@link ValidatorError}.
   */
  private createCancelledError(apiPath: string): ValidatorError {
    return new ValidatorError(
      ValidatorErrorCode.OLLAMA_TIMEOUT,
      'Local Ollama request was cancelled by newer edits or user action.',
      { cancelled: true, path: apiPath },
    );
  }

  /**
   * Parses the `response` field from a non-streaming Ollama `/api/generate` JSON payload.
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
   * @returns `true` for transient connectivity or 5xx HTTP failures.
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
        signal?.removeEventListener('abort', onAbort);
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
