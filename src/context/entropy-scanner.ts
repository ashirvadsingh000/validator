import * as path from 'path';
import type { ValidationIssue } from './types';

/**
 * Contract for context-aware Shannon entropy secret and credential detection.
 */
export interface IEntropyScanner {
  /**
   * Scans source text for known credential prefixes (AWS, GitHub, Stripe, Slack, private PEM keys)
   * and high-entropy string assignments while filtering lockfile hashes, UUIDs, and data URIs.
   *
   * @param sourceText - File contents to scan.
   * @param filePath - File path used to automatically skip lockfiles and checksum manifests.
   * @returns Secret-leak {@link ValidationIssue} findings (never echoing the secret value!).
   */
  scan(sourceText: string, filePath: string): ValidationIssue[];

  /**
   * Computes Shannon entropy in bits per character for a string.
   *
   * @param input - String literal value.
   * @returns Entropy value `H >= 0`.
   */
  calculateShannonEntropy(input: string): number;
}

interface SecretSignature {
  readonly ruleId: string;
  readonly regex: RegExp;
  readonly label: string;
}

const KNOWN_SIGNATURES: readonly SecretSignature[] = [
  { ruleId: 'secret-aws-key', regex: /\bAKIA[0-9A-Z]{16}\b/, label: 'AWS Access Key ID' },
  { ruleId: 'secret-github-token', regex: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, label: 'GitHub Token' },
  { ruleId: 'secret-slack-token', regex: /\bxox[baprs]-[A-Za-z0-9-]{24,}\b/, label: 'Slack Token' },
  { ruleId: 'secret-stripe-live', regex: /\bsk_live_[A-Za-z0-9]{20,}\b/, label: 'Stripe Live Secret Key' },
  { ruleId: 'secret-private-key', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, label: 'Private Cryptographic Key' },
  { ruleId: 'secret-google-api', regex: /\bAIza[0-9A-Za-z_-]{35}\b/, label: 'Google API Key' },
];

const IGNORED_FILES: ReadonlySet<string> = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'gemfile.lock',
]);

const ASSIGNMENT_LITERAL_REGEX =
  /\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{20,160})['"]/g;
const SENSITIVE_NAME_REGEX =
  /(?:key|secret|token|pass|pwd|auth|cred|bearer|jwt|api|sig)/i;
const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_HASH_ONLY_REGEX = /^[0-9a-f]{32,128}$/i;
const IGNORE_PRAGMA_REGEX = /(?:\/\/|#)\s*validator-ignore:\s*([a-z0-9_,\s-]+)/i;

/**
 * Context-aware secret scanner pairing known provider prefixes with **Shannon entropy**
 * analysis. Automatically skips lockfile hashes, UUIDs, data URIs, and never prints raw
 * secret values into logs or diagnostics.
 */
export class EntropyScanner implements IEntropyScanner {
  /**
   * {@inheritDoc IEntropyScanner.scan}
   */
  public scan(sourceText: string, filePath: string): ValidationIssue[] {
    const baseName = path.basename(filePath).toLowerCase();
    if (IGNORED_FILES.has(baseName)) {
      return [];
    }

    const lines = sourceText.split(/\r?\n/);
    const findings: ValidationIssue[] = [];
    const seenLines = new Set<string>();

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line === undefined) {
        continue;
      }
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('#')) {
        continue;
      }

      const suppressed = this.collectSuppressed(lines, i);

      // 1. High-confidence known provider signatures.
      for (const sig of KNOWN_SIGNATURES) {
        if (suppressed.has(sig.ruleId)) {
          continue;
        }
        if (sig.regex.test(line)) {
          const key = `${sig.ruleId}:${i + 1}`;
          if (!seenLines.has(key)) {
            seenLines.add(key);
            findings.push({
              severity: 'error',
              line: i + 1,
              category: 'secret',
              ruleId: sig.ruleId,
              source: 'entropy',
              message: `Detected hardcoded ${sig.label}. Move credentials into environment variables or a secret manager.`,
            });
          }
        }
      }

      // 2. Context-aware Shannon entropy check on string literals assigned to sensitive identifiers.
      if (suppressed.has('secret-high-entropy')) {
        continue;
      }
      ASSIGNMENT_LITERAL_REGEX.lastIndex = 0;
      let match: RegExpExecArray | null = ASSIGNMENT_LITERAL_REGEX.exec(line);
      while (match !== null) {
        const varName = match[1] ?? '';
        const literal = match[2] ?? '';

        if (
          SENSITIVE_NAME_REGEX.test(varName) &&
          !this.isLikelyFalsePositive(literal)
        ) {
          const entropy = this.calculateShannonEntropy(literal);
          const minEntropy = literal.length >= 32 ? 3.8 : 4.2;
          if (entropy >= minEntropy) {
            const key = `secret-high-entropy:${i + 1}`;
            if (!seenLines.has(key)) {
              seenLines.add(key);
              findings.push({
                severity: 'error',
                line: i + 1,
                category: 'secret',
                ruleId: 'secret-high-entropy',
                source: 'entropy',
                message: `High-entropy string assigned to "${varName}" (${entropy.toFixed(2)} bits/char). Verify this is not a hardcoded secret.`,
              });
            }
          }
        }
        match = ASSIGNMENT_LITERAL_REGEX.exec(line);
      }
    }

    return findings;
  }

  /**
   * {@inheritDoc IEntropyScanner.calculateShannonEntropy}
   */
  public calculateShannonEntropy(input: string): number {
    if (input.length === 0) {
      return 0;
    }

    const freq = new Map<string, number>();
    for (const ch of input) {
      freq.set(ch, (freq.get(ch) ?? 0) + 1);
    }

    let entropy = 0;
    const len = input.length;
    for (const count of freq.values()) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  /**
   * Filters common benign high-entropy literals (UUIDs, placeholders, hashes, data URIs).
   */
  private isLikelyFalsePositive(literal: string): boolean {
    if (UUID_REGEX.test(literal)) {
      return true;
    }
    if (HEX_HASH_ONLY_REGEX.test(literal)) {
      return true;
    }
    if (/^(?:example|dummy|placeholder|changeme|your[_-]|test[_-])/i.test(literal)) {
      return true;
    }
    if (literal.startsWith('data:') || literal.includes('/')) {
      return true;
    }
    return false;
  }

  /**
   * Reads inline `validator-ignore:` suppressions on the current or previous line.
   */
  private collectSuppressed(lines: readonly string[], lineIdx: number): Set<string> {
    const out = new Set<string>();
    const candidates = [lines[lineIdx], lineIdx > 0 ? lines[lineIdx - 1] : undefined];
    for (const c of candidates) {
      if (!c) {
        continue;
      }
      const m = IGNORE_PRAGMA_REGEX.exec(c);
      if (!m?.[1]) {
        continue;
      }
      for (const raw of m[1].split(',')) {
        const cleaned = raw.trim().toLowerCase();
        if (cleaned.length > 0) {
          out.add(cleaned);
        }
      }
    }
    return out;
  }
}
