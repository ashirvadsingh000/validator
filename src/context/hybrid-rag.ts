import * as path from 'path';
import type { DependentFileContext, FileAstSnapshot } from './types';

/**
 * Semantic symbol chunk stored inside the hybrid local RAG index.
 */
interface RagChunk {
  readonly id: string;
  readonly filePath: string;
  readonly symbolName: string;
  readonly text: string;
  readonly tokens: readonly string[];
  readonly termFreq: ReadonlyMap<string, number>;
  readonly exports: readonly string[];
  readonly signature: string;
  embedding?: readonly number[];
}

/**
 * Optional local embedding provider enabling vector fusion with BM25 via RRF.
 */
export interface IEmbeddingProvider {
  embed(text: string): Promise<number[] | undefined>;
}

/**
 * Contract for local hybrid lexical (BM25) + vector (RRF) semantic code retrieval.
 */
export interface IHybridRag {
  /**
   * Splits a parsed file snapshot into semantic symbol chunks and updates the BM25 index.
   *
   * @param snapshot - Parsed {@link FileAstSnapshot}.
   */
  indexFile(snapshot: FileAstSnapshot): void;

  /**
   * Optionally attaches local embeddings for chunks belonging to `filePath`.
   *
   * @param filePath - Canonical file path.
   * @param provider - Local embedding generator (e.g., {@link OllamaClient}).
   */
  embedFile(filePath: string, provider: IEmbeddingProvider): Promise<void>;

  /**
   * Removes all chunks associated with a deleted file.
   *
   * @param filePath - Canonical file path.
   */
  removeFile(filePath: string): void;

  /**
   * Searches indexed semantic chunks using BM25 + optional vector cosine similarity fused via
   * Reciprocal Rank Fusion (RRF), excluding `excludeFilePath`.
   *
   * @param queryText - Changed diff, symbol names, or diagnostic messages.
   * @param excludeFilePath - Target file omitted from cross-file retrieval results.
   * @param topK - Maximum chunks returned.
   * @param queryEmbedding - Optional vector embedding of `queryText`.
   * @returns Ranked {@link DependentFileContext} matches.
   */
  search(
    queryText: string,
    excludeFilePath: string,
    topK?: number,
    queryEmbedding?: readonly number[],
  ): DependentFileContext[];

  /**
   * Clears all indexed chunks and statistics from memory.
   */
  dispose(): void;
}

const BM25_K1 = 1.5;
const BM25_B = 0.75;
const RRF_K = 60;
const MAX_CHUNKS_PER_FILE = 40;

/**
 * Pure TypeScript local hybrid code retriever combining **BM25** exact symbol matching
 * with optional local **Ollama embeddings** via **Reciprocal Rank Fusion (RRF)**.
 */
export class HybridRag implements IHybridRag {
  private readonly chunksByFile = new Map<string, RagChunk[]>();

  /**
   * {@inheritDoc IHybridRag.indexFile}
   */
  public indexFile(snapshot: FileAstSnapshot): void {
    const filePath = path.resolve(snapshot.filePath);
    const lines = snapshot.sourceText.split(/\r?\n/);
    const chunks: RagChunk[] = [];

    if (snapshot.symbols.length === 0) {
      const text = snapshot.sourceText.slice(0, 1200);
      chunks.push(
        this.buildChunk(filePath, path.basename(filePath), text, snapshot.exports, path.basename(filePath)),
      );
    } else {
      for (const sym of snapshot.symbols.slice(0, MAX_CHUNKS_PER_FILE)) {
        const text = lines
          .slice(Math.max(0, sym.startLine - 1), Math.min(lines.length, sym.endLine))
          .join('\n')
          .slice(0, 1400);
        chunks.push(
          this.buildChunk(filePath, sym.name, `${sym.signature}\n${text}`, snapshot.exports, sym.signature),
        );
      }
    }

    this.chunksByFile.set(filePath, chunks);
  }

  /**
   * {@inheritDoc IHybridRag.embedFile}
   */
  public async embedFile(filePath: string, provider: IEmbeddingProvider): Promise<void> {
    const chunks = this.chunksByFile.get(path.resolve(filePath));
    if (!chunks) {
      return;
    }

    for (const chunk of chunks.slice(0, 8)) {
      if (chunk.embedding) {
        continue;
      }
      const vec = await provider.embed(chunk.text);
      if (vec && vec.length > 0) {
        chunk.embedding = vec;
      } else {
        // Stop probing if the local embedding model is unavailable.
        break;
      }
    }
  }

  /**
   * {@inheritDoc IHybridRag.removeFile}
   */
  public removeFile(filePath: string): void {
    this.chunksByFile.delete(path.resolve(filePath));
  }

  /**
   * {@inheritDoc IHybridRag.search}
   */
  public search(
    queryText: string,
    excludeFilePath: string,
    topK = 4,
    queryEmbedding?: readonly number[],
  ): DependentFileContext[] {
    const excluded = path.resolve(excludeFilePath);
    const corpus: RagChunk[] = [];
    for (const [filePath, chunks] of this.chunksByFile.entries()) {
      if (filePath !== excluded) {
        corpus.push(...chunks);
      }
    }

    if (corpus.length === 0) {
      return [];
    }

    const queryTokens = this.tokenize(queryText);
    if (queryTokens.length === 0 && !queryEmbedding) {
      return [];
    }

    const avgDocLen =
      corpus.reduce((sum, c) => sum + c.tokens.length, 0) / Math.max(1, corpus.length);

    // Build document frequency map for IDF computation.
    const docFreq = new Map<string, number>();
    const uniqueQueryTerms = new Set(queryTokens);
    for (const term of uniqueQueryTerms) {
      let count = 0;
      for (const chunk of corpus) {
        if (chunk.termFreq.has(term)) {
          count += 1;
        }
      }
      docFreq.set(term, count);
    }

    const bm25Ranked = corpus
      .map((chunk) => ({
        chunk,
        score: this.computeBm25Score(chunk, uniqueQueryTerms, docFreq, corpus.length, avgDocLen),
      }))
      .filter((item) => item.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, topK * 3);

    const fusionScores = new Map<string, { readonly chunk: RagChunk; score: number }>();

    for (let rank = 0; rank < bm25Ranked.length; rank += 1) {
      const entry = bm25Ranked[rank];
      if (!entry) {
        continue;
      }
      const prev = fusionScores.get(entry.chunk.id);
      fusionScores.set(entry.chunk.id, {
        chunk: entry.chunk,
        score: (prev?.score ?? 0) + 1 / (RRF_K + rank + 1),
      });
    }

    if (queryEmbedding && queryEmbedding.length > 0) {
      const vectorRanked = corpus
        .filter((chunk) => chunk.embedding && chunk.embedding.length === queryEmbedding.length)
        .map((chunk) => ({
          chunk,
          score: this.cosineSimilarity(queryEmbedding, chunk.embedding ?? []),
        }))
        .filter((item) => item.score > 0.15)
        .sort((a, b) => b.score - a.score)
        .slice(0, topK * 3);

      for (let rank = 0; rank < vectorRanked.length; rank += 1) {
        const entry = vectorRanked[rank];
        if (!entry) {
          continue;
        }
        const prev = fusionScores.get(entry.chunk.id);
        fusionScores.set(entry.chunk.id, {
          chunk: entry.chunk,
          score: (prev?.score ?? 0) + 1 / (RRF_K + rank + 1),
        });
      }
    }

    return Array.from(fusionScores.values())
      .sort((a, b) => b.score - a.score)
      .slice(0, topK)
      .map(({ chunk }) => ({
        filePath: chunk.filePath,
        relationship: 'rag-match',
        exportedSymbols: chunk.exports,
        signatures: [chunk.signature],
        snippet: chunk.text.slice(0, 420),
      }));
  }

  /**
   * {@inheritDoc IHybridRag.dispose}
   */
  public dispose(): void {
    this.chunksByFile.clear();
  }

  /**
   * Computes classic Okapi BM25 lexical relevance score for a single chunk.
   */
  private computeBm25Score(
    chunk: RagChunk,
    queryTerms: ReadonlySet<string>,
    docFreq: ReadonlyMap<string, number>,
    totalDocs: number,
    avgDocLen: number,
  ): number {
    let score = 0;
    const dl = Math.max(1, chunk.tokens.length);

    for (const term of queryTerms) {
      const tf = chunk.termFreq.get(term) ?? 0;
      if (tf === 0) {
        continue;
      }
      const df = docFreq.get(term) ?? 0;
      const idf = Math.log(1 + (totalDocs - df + 0.5) / (df + 0.5));
      const denom = tf + BM25_K1 * (1 - BM25_B + BM25_B * (dl / Math.max(1, avgDocLen)));
      score += idf * ((tf * (BM25_K1 + 1)) / denom);
    }

    return score;
  }

  /**
   * Computes cosine similarity between two equal-length numeric vectors.
   */
  private cosineSimilarity(a: readonly number[], b: readonly number[]): number {
    let dot = 0;
    let magA = 0;
    let magB = 0;
    for (let i = 0; i < a.length; i += 1) {
      const av = a[i] ?? 0;
      const bv = b[i] ?? 0;
      dot += av * bv;
      magA += av * av;
      magB += bv * bv;
    }
    const denom = Math.sqrt(magA) * Math.sqrt(magB);
    return denom === 0 ? 0 : dot / denom;
  }

  /**
   * Splits code identifiers (including camelCase and snake_case) into normalized search tokens.
   */
  private tokenize(text: string): string[] {
    const expanded = text.replace(/([a-z])([A-Z])/g, '$1 $2');
    return expanded
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((tok) => tok.length >= 2);
  }

  /**
   * Builds a {@link RagChunk} with precomputed token frequencies.
   */
  private buildChunk(
    filePath: string,
    symbolName: string,
    text: string,
    exports: readonly string[],
    signature: string,
  ): RagChunk {
    const tokens = this.tokenize(`${symbolName} ${text}`);
    const termFreq = new Map<string, number>();
    for (const tok of tokens) {
      termFreq.set(tok, (termFreq.get(tok) ?? 0) + 1);
    }
    return {
      id: `${filePath}::${symbolName}`,
      filePath,
      symbolName,
      text,
      tokens,
      termFreq,
      exports,
      signature,
    };
  }
}
