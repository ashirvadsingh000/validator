import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type * as vscode from 'vscode';
import { ValidatorError, ValidatorErrorContext } from './errors';

/**
 * Supported diagnostic log severity levels ordered from most verbose to most severe.
 */
export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

/**
 * Numeric priority map used to filter messages below the configured threshold.
 */
const LOG_LEVEL_WEIGHT: Readonly<Record<LogLevel, number>> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

/**
 * Abstraction for local diagnostic logging enabling Dependency Inversion and unit testing.
 */
export interface ILogger {
  /**
   * Records a debug-level diagnostic entry.
   *
   * @param message - Log message.
   * @param metadata - Optional structured context.
   */
  debug(message: string, metadata?: ValidatorErrorContext): void;

  /**
   * Records an informational diagnostic entry.
   *
   * @param message - Log message.
   * @param metadata - Optional structured context.
   */
  info(message: string, metadata?: ValidatorErrorContext): void;

  /**
   * Records a warning-level diagnostic entry.
   *
   * @param message - Log message.
   * @param metadata - Optional structured context.
   */
  warn(message: string, metadata?: ValidatorErrorContext): void;

  /**
   * Records an error-level diagnostic entry along with optional error details.
   *
   * @param message - Log message.
   * @param error - Optional error instance or unknown thrown value.
   * @param metadata - Optional structured context.
   */
  error(message: string, error?: unknown, metadata?: ValidatorErrorContext): void;

  /**
   * Updates the active minimum log severity threshold.
   *
   * @param level - New minimum severity level.
   */
  setLevel(level: LogLevel): void;

  /**
   * Disposes underlying VS Code output channels and flushes resources.
   */
  dispose(): void;
}

/**
 * Strictly local diagnostic logger that writes to both a VS Code OutputChannel and
 * `~/.validator-logs/validator-YYYY-MM-DD.log` without emitting any external telemetry.
 */
export class ValidatorLogger implements ILogger {
  private readonly outputChannel: vscode.OutputChannel;
  private readonly logDirectory: string;
  private minLevel: LogLevel;
  private disposed = false;

  /**
   * Constructs a new {@link ValidatorLogger}.
   *
   * @param outputChannel - VS Code output channel dedicated to extension diagnostics.
   * @param initialLevel - Minimum severity level to record.
   * @param logDirectory - Optional custom local directory; defaults to `~/.validator-logs`.
   */
  public constructor(
    outputChannel: vscode.OutputChannel,
    initialLevel: LogLevel = 'info',
    logDirectory: string = path.join(os.homedir(), '.validator-logs'),
  ) {
    this.outputChannel = outputChannel;
    this.minLevel = initialLevel;
    this.logDirectory = path.resolve(logDirectory);
    this.ensureLogDirectory();
  }

  /**
   * {@inheritDoc ILogger.debug}
   */
  public debug(message: string, metadata?: ValidatorErrorContext): void {
    this.write('debug', message, metadata);
  }

  /**
   * {@inheritDoc ILogger.info}
   */
  public info(message: string, metadata?: ValidatorErrorContext): void {
    this.write('info', message, metadata);
  }

  /**
   * {@inheritDoc ILogger.warn}
   */
  public warn(message: string, metadata?: ValidatorErrorContext): void {
    this.write('warn', message, metadata);
  }

  /**
   * {@inheritDoc ILogger.error}
   */
  public error(message: string, error?: unknown, metadata?: ValidatorErrorContext): void {
    const merged: ValidatorErrorContext = { ...metadata };

    if (error instanceof ValidatorError) {
      merged['errorCode'] = error.code;
      merged['errorMessage'] = error.message;
      if (error.cause instanceof Error) {
        merged['cause'] = error.cause.message;
      }
    } else if (error instanceof Error) {
      merged['errorName'] = error.name;
      merged['errorMessage'] = error.message;
    } else if (error !== undefined) {
      merged['errorDetail'] = String(error);
    }

    this.write('error', message, merged);
  }

  /**
   * {@inheritDoc ILogger.setLevel}
   */
  public setLevel(level: LogLevel): void {
    this.minLevel = level;
  }

  /**
   * Returns the absolute directory path where local log files are written.
   *
   * @returns Local log directory path.
   */
  public getLogDirectory(): string {
    return this.logDirectory;
  }

  /**
   * {@inheritDoc ILogger.dispose}
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.outputChannel.dispose();
  }

  /**
   * Formats and writes a single diagnostic record to the output channel and daily log file.
   *
   * @param level - Severity of the entry.
   * @param message - Human-readable diagnostic message.
   * @param metadata - Optional structured metadata (must never contain source code payloads).
   */
  private write(level: LogLevel, message: string, metadata?: ValidatorErrorContext): void {
    if (this.disposed || LOG_LEVEL_WEIGHT[level] < LOG_LEVEL_WEIGHT[this.minLevel]) {
      return;
    }

    const timestamp = new Date().toISOString();
    const metaSuffix =
      metadata && Object.keys(metadata).length > 0 ? ` | ${JSON.stringify(metadata)}` : '';
    const line = `[${timestamp}] [${level.toUpperCase()}] ${message}${metaSuffix}`;

    this.outputChannel.appendLine(line);
    this.appendToFile(line, timestamp.slice(0, 10));
  }

  /**
   * Ensures `~/.validator-logs` exists with owner-only permissions (`0o700`) so logs
   * remain private on multi-user workstations.
   */
  private ensureLogDirectory(): void {
    try {
      if (!fs.existsSync(this.logDirectory)) {
        fs.mkdirSync(this.logDirectory, { recursive: true, mode: 0o700 });
      }
    } catch {
      // Avoid crashing extension activation if home directory is read-only; output channel remains active.
    }
  }

  /**
   * Appends a single formatted line to the local daily log file.
   *
   * @param line - Formatted log record without trailing newline.
   * @param dateStamp - ISO date string (`YYYY-MM-DD`) used for daily log rotation.
   */
  private appendToFile(line: string, dateStamp: string): void {
    const fileName = `validator-${dateStamp}.log`;
    const filePath = path.join(this.logDirectory, fileName);

    // Ensure the computed path cannot escape the designated log directory.
    if (path.dirname(path.resolve(filePath)) !== this.logDirectory) {
      return;
    }

    try {
      fs.appendFileSync(filePath, `${line}\n`, { encoding: 'utf8', mode: 0o600 });
    } catch {
      // Keep running with OutputChannel if local disk logging fails transiently.
    }
  }
}
