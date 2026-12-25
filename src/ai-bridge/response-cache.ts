import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * Contract for content-addressed local inference caching.
 */
export interface IResponseCache {
  /**
   * Computes a deterministic SHA-256 cache key from source, dependency, model, and mode inputs.
   *
   * @param parts - Ordered string components defining cache equivalence.
   * @returns Hexadecimal digest key.
   */
  computeKey(parts: readonly string[]): string;

  /**
   * Retrieves a previously cached raw model response by key, updating LRU recency.
   *
   * @param key - Cache digest key.
   * @returns Cached response string or `undefined` on miss.
   */
  get(key: string): string | undefined;

  /**
   * Stores a raw model response in memory and optionally in `os.tmpdir()`.
   *
   * @param key - Cache digest key.
   * @param value - Raw model response string.
   */
  set(key: string, value: string): void;

  /**
   * Returns current cache hit/miss counters for local diagnostics.
   *
   * @returns Cache metrics snapshot.
   */
  getStats(): { readonly entries: number; readonly hits: number; readonly misses: number };

  /**
   * Clears in-memory entries and purges the temporary cache directory from disk.
   */
  dispose(): void;
}

/**
 * Bounded LRU response cache backed by an isolated `os.tmpdir()` directory.
 * Avoids redundant local LLM calls when editing comments, toggling tabs, or re-running checks
 * on unchanged source and dependency states. All files are purged on {@link dispose}.
 */
export class ResponseCache implements IResponseCache {
  private readonly maxEntries: number;
  private readonly cacheDir: string;
  private readonly memory = new Map<string, string>();
  private hits = 0;
  private misses = 0;
  private disposed = false;

  /**
   * Constructs a new {@link ResponseCache}.
   *
   * @param maxEntries - Maximum entries kept in memory (default: `120`).
   * @param cacheDir - Optional override directory; defaults to a PID-scoped folder in `os.tmpdir()`.
   */
  public constructor(
    maxEntries = 120,
    cacheDir: string = path.join(os.tmpdir(), `local-code-validator-resp-${process.pid}`),
  ) {
    this.maxEntries = Math.max(10, maxEntries);
    this.cacheDir = path.resolve(cacheDir);
    this.ensureCacheDir();
  }

  /**
   * {@inheritDoc IResponseCache.computeKey}
   */
  public computeKey(parts: readonly string[]): string {
    const hash = crypto.createHash('sha256');
    for (const part of parts) {
      hash.update(part, 'utf8');
      // Length-safe delimiter prevents concatenation collisions like ["ab", "c"] vs ["a", "bc"].
      hash.update('\u0000', 'utf8');
    }
    return hash.digest('hex');
  }

  /**
   * {@inheritDoc IResponseCache.get}
   */
  public get(key: string): string | undefined {
    if (this.disposed) {
      return undefined;
    }

    const inMem = this.memory.get(key);
    if (inMem !== undefined) {
      this.memory.delete(key);
      this.memory.set(key, inMem);
      this.hits += 1;
      return inMem;
    }

    const diskPath = this.getDiskPath(key);
    try {
      if (fs.existsSync(diskPath)) {
        const value = fs.readFileSync(diskPath, 'utf8');
        this.insertMemory(key, value);
        this.hits += 1;
        return value;
      }
    } catch {
      // Treat transient read errors as cache misses.
    }

    this.misses += 1;
    return undefined;
  }

  /**
   * {@inheritDoc IResponseCache.set}
   */
  public set(key: string, value: string): void {
    if (this.disposed || value.length === 0) {
      return;
    }

    this.insertMemory(key, value);
    try {
      fs.writeFileSync(this.getDiskPath(key), value, { encoding: 'utf8', mode: 0o600 });
    } catch {
      // In-memory LRU still serves hits even if temp disk write fails.
    }
  }

  /**
   * {@inheritDoc IResponseCache.getStats}
   */
  public getStats(): { readonly entries: number; readonly hits: number; readonly misses: number } {
    return { entries: this.memory.size, hits: this.hits, misses: this.misses };
  }

  /**
   * {@inheritDoc IResponseCache.dispose}
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.memory.clear();

    try {
      if (fs.existsSync(this.cacheDir)) {
        fs.rmSync(this.cacheDir, { recursive: true, force: true });
      }
    } catch {
      // Best-effort purge during extension shutdown.
    }
  }

  /**
   * Inserts into the LRU map while evicting the oldest entry if past {@link maxEntries}.
   *
   * @param key - Cache digest key.
   * @param value - Response text.
   */
  private insertMemory(key: string, value: string): void {
    this.memory.delete(key);
    this.memory.set(key, value);
    if (this.memory.size > this.maxEntries) {
      const oldest = this.memory.keys().next().value;
      if (oldest !== undefined) {
        this.memory.delete(oldest);
      }
    }
  }

  /**
   * Ensures the PID-scoped cache directory exists with owner-only permissions.
   */
  private ensureCacheDir(): void {
    try {
      if (!fs.existsSync(this.cacheDir)) {
        fs.mkdirSync(this.cacheDir, { recursive: true, mode: 0o700 });
      }
    } catch {
      // Operate memory-only if temp directory creation fails.
    }
  }

  /**
   * Maps a hex digest key to a safe path inside {@link cacheDir}.
   *
   * @param key - Cache key.
   * @returns Absolute file path.
   */
  private getDiskPath(key: string): string {
    const safeKey = key.replace(/[^a-f0-9]/gi, '').slice(0, 64) || 'empty';
    return path.join(this.cacheDir, `${safeKey}.cache`);
  }
}
