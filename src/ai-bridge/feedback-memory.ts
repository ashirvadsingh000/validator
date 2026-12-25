import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { FeedbackOutcome, FeedbackRecord } from '../context/types';

/**
 * Compact memory guidance injected into {@link PromptBuilder} from prior developer choices.
 */
export interface FeedbackGuidance {
  readonly acceptedPatterns: readonly string[];
  readonly rejectedPatterns: readonly string[];
}

/**
 * Contract for local developer feedback memory (accepted / rejected / edited patches).
 */
export interface IFeedbackMemory {
  /**
   * Appends a developer patch decision to the local JSONL preference log.
   *
   * @param record - Outcome record without raw secrets or full files.
   */
  record(record: FeedbackRecord): void;

  /**
   * Retrieves relevant accepted and rejected pattern summaries for `languageId`.
   *
   * @param languageId - Target file language.
   * @param limit - Maximum examples returned per polarity.
   * @returns {@link FeedbackGuidance} injected into local LLM prompts.
   */
  getGuidance(languageId: string, limit?: number): FeedbackGuidance;

  /**
   * Returns summary counters for display in the local Report Panel.
   */
  getStats(): { readonly accepted: number; readonly rejected: number; readonly edited: number };

  /**
   * Clears all stored feedback history on explicit user request.
   */
  reset(): void;
}

const MAX_RECORDS_IN_MEMORY = 250;

/**
 * Persists developer decisions (`accepted`, `rejected`, `edited`) strictly locally in
 * `~/.validator-memory/feedback.jsonl` so the local LLM learns repository conventions and
 * stops repeating suggestions that engineers already rejected.
 */
export class FeedbackMemory implements IFeedbackMemory {
  private readonly storeDir: string;
  private readonly storePath: string;
  private records: FeedbackRecord[] = [];

  /**
   * Constructs a new {@link FeedbackMemory}.
   *
   * @param storeDir - Optional override directory; defaults to `~/.validator-memory`.
   */
  public constructor(storeDir: string = path.join(os.homedir(), '.validator-memory')) {
    this.storeDir = path.resolve(storeDir);
    this.storePath = path.join(this.storeDir, 'feedback.jsonl');
    this.loadExisting();
  }

  /**
   * {@inheritDoc IFeedbackMemory.record}
   */
  public record(record: FeedbackRecord): void {
    const sanitized: FeedbackRecord = {
      timestamp: record.timestamp,
      outcome: record.outcome,
      languageId: record.languageId,
      ruleTag: record.ruleTag.slice(0, 80),
      summary: record.summary.slice(0, 180),
      snippetPreview: record.snippetPreview.slice(0, 160),
    };

    this.records.push(sanitized);
    if (this.records.length > MAX_RECORDS_IN_MEMORY) {
      this.records = this.records.slice(-MAX_RECORDS_IN_MEMORY);
    }

    try {
      if (!fs.existsSync(this.storeDir)) {
        fs.mkdirSync(this.storeDir, { recursive: true, mode: 0o700 });
      }
      fs.appendFileSync(this.storePath, `${JSON.stringify(sanitized)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
    } catch {
      // Keep running in-memory if home directory is read-only.
    }
  }

  /**
   * {@inheritDoc IFeedbackMemory.getGuidance}
   */
  public getGuidance(languageId: string, limit = 4): FeedbackGuidance {
    const matching = this.records.filter((r) => r.languageId === languageId);
    const acceptedPatterns = matching
      .filter((r) => r.outcome === 'accepted' || r.outcome === 'edited')
      .slice(-limit)
      .map((r) => `[${r.ruleTag}] ${r.summary}`);

    const rejectedPatterns = matching
      .filter((r) => r.outcome === 'rejected')
      .slice(-limit)
      .map((r) => `[${r.ruleTag}] ${r.summary}`);

    return { acceptedPatterns, rejectedPatterns };
  }

  /**
   * {@inheritDoc IFeedbackMemory.getStats}
   */
  public getStats(): {
    readonly accepted: number;
    readonly rejected: number;
    readonly edited: number;
  } {
    let accepted = 0;
    let rejected = 0;
    let edited = 0;
    for (const r of this.records) {
      if (r.outcome === 'accepted') {
        accepted += 1;
      } else if (r.outcome === 'rejected') {
        rejected += 1;
      } else {
        edited += 1;
      }
    }
    return { accepted, rejected, edited };
  }

  /**
   * {@inheritDoc IFeedbackMemory.reset}
   */
  public reset(): void {
    this.records = [];
    try {
      if (fs.existsSync(this.storePath)) {
        fs.unlinkSync(this.storePath);
      }
    } catch {
      // Best-effort cleanup.
    }
  }

  /**
   * Reads persisted JSONL history on startup while discarding corrupted lines gracefully.
   */
  private loadExisting(): void {
    try {
      if (!fs.existsSync(this.storePath)) {
        return;
      }
      const lines = fs.readFileSync(this.storePath, 'utf8').split(/\r?\n/);
      const loaded: FeedbackRecord[] = [];
      for (const line of lines) {
        if (line.trim().length === 0) {
          continue;
        }
        try {
          const parsed: unknown = JSON.parse(line);
          if (this.isValidRecord(parsed)) {
            loaded.push(parsed);
          }
        } catch {
          // Ignore partial trailing writes.
        }
      }
      this.records = loaded.slice(-MAX_RECORDS_IN_MEMORY);
    } catch {
      this.records = [];
    }
  }

  /**
   * Runtime type guard validating deserialized feedback records.
   */
  private isValidRecord(value: unknown): value is FeedbackRecord {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return false;
    }
    const obj = value as Record<string, unknown>;
    const outcome = obj['outcome'] as FeedbackOutcome;
    return (
      (outcome === 'accepted' || outcome === 'rejected' || outcome === 'edited') &&
      typeof obj['languageId'] === 'string' &&
      typeof obj['ruleTag'] === 'string' &&
      typeof obj['summary'] === 'string' &&
      typeof obj['timestamp'] === 'string' &&
      typeof obj['snippetPreview'] === 'string'
    );
  }
}
