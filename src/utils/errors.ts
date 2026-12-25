/**
 * Enumerates deterministic error codes emitted across the Local-First Code Validator.
 * Explicit codes allow callers and UI handlers to react without brittle string matching.
 */
export enum ValidatorErrorCode {
  CONFIG_INVALID = 'CONFIG_INVALID',
  NON_LOCAL_ENDPOINT = 'NON_LOCAL_ENDPOINT',
  PATH_TRAVERSAL = 'PATH_TRAVERSAL',
  FILE_IO_ERROR = 'FILE_IO_ERROR',
  AST_PARSE_ERROR = 'AST_PARSE_ERROR',
  OLLAMA_UNREACHABLE = 'OLLAMA_UNREACHABLE',
  OLLAMA_TIMEOUT = 'OLLAMA_TIMEOUT',
  OLLAMA_HTTP_ERROR = 'OLLAMA_HTTP_ERROR',
  INVALID_MODEL_RESPONSE = 'INVALID_MODEL_RESPONSE',
  PATCH_NOT_FOUND = 'PATCH_NOT_FOUND',
  PATCH_APPLY_ERROR = 'PATCH_APPLY_ERROR',
  UNEXPECTED_ERROR = 'UNEXPECTED_ERROR',
}

/**
 * Structured metadata attached to a {@link ValidatorError} for local diagnostic logging.
 */
export interface ValidatorErrorContext {
  readonly [key: string]: string | number | boolean | undefined;
}

/**
 * Domain-specific error class used across all extension modules.
 * Preserves the original error cause and contextual metadata without leaking sensitive source code.
 */
export class ValidatorError extends Error {
  public readonly code: ValidatorErrorCode;
  public readonly context: ValidatorErrorContext;
  public readonly timestamp: string;
  public readonly cause?: unknown;

  /**
   * Constructs a new {@link ValidatorError}.
   *
   * @param code - Machine-readable error classification.
   * @param message - Human-readable description safe for local logs and UI notifications.
   * @param context - Optional key-value metadata aiding local troubleshooting.
   * @param cause - Optional underlying error instance that triggered this failure.
   */
  public constructor(
    code: ValidatorErrorCode,
    message: string,
    context: ValidatorErrorContext = {},
    cause?: unknown,
  ) {
    super(message);
    this.name = 'ValidatorError';
    this.code = code;
    this.context = context;
    this.timestamp = new Date().toISOString();
    this.cause = cause;
    // Maintain proper prototype chain when transpiled to CommonJS targets.
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Converts an unknown caught value into a strongly typed {@link ValidatorError}.
 * Never swallows errors; wraps non-ValidatorError values while preserving the original cause.
 *
 * @param error - Unknown value received inside a `catch` block.
 * @param fallbackCode - Error code applied if `error` is not already a {@link ValidatorError}.
 * @param fallbackMessage - Context message prepended when wrapping unexpected errors.
 * @param context - Additional diagnostic metadata to attach.
 * @returns A guaranteed {@link ValidatorError} instance.
 */
export function toValidatorError(
  error: unknown,
  fallbackCode: ValidatorErrorCode = ValidatorErrorCode.UNEXPECTED_ERROR,
  fallbackMessage = 'An unexpected error occurred.',
  context: ValidatorErrorContext = {},
): ValidatorError {
  if (error instanceof ValidatorError) {
    return error;
  }

  const detail = error instanceof Error ? error.message : String(error);
  return new ValidatorError(fallbackCode, `${fallbackMessage}: ${detail}`, context, error);
}
