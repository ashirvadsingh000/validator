import * as fs from 'fs';
import * as path from 'path';
import type { ValidationIssue } from '../context/types';
import { sanitizeWorkspacePath } from './path-security';

/**
 * Custom workspace rule loaded from `.validatorrc.json`.
 */
export interface CustomPolicyRule {
  readonly ruleId: string;
  readonly pattern: string;
  readonly severity: ValidationIssue['severity'];
  readonly message: string;
  readonly languages?: readonly string[];
}

/**
 * Parsed, validated workspace policy-as-code configuration.
 */
export interface WorkspacePolicy {
  readonly disabledRules: ReadonlySet<string>;
  readonly severityOverrides: ReadonlyMap<string, ValidationIssue['severity']>;
  readonly customRules: readonly CustomPolicyRule[];
  readonly ignorePatterns: readonly string[];
  /** SHA-like fingerprint summarizing active policy for cache invalidation. */
  readonly policyVersion: string;
}

/**
 * Contract for loading and applying repository-level `.validatorrc.json` policies.
 */
export interface IPolicyLoader {
  /**
   * Reads and validates `<workspaceRoot>/.validatorrc.json` when present.
   *
   * @param workspaceRoot - Canonical workspace root directory.
   * @returns Validated {@link WorkspacePolicy} (empty defaults when file does not exist).
   */
  load(workspaceRoot: string): WorkspacePolicy;

  /**
   * Filters disabled rules and applies severity overrides to a list of findings.
   *
   * @param issues - Raw findings from static, taint, or contract checks.
   * @param policy - Loaded workspace policy.
   * @returns Policy-adjusted findings.
   */
  applyToIssues(issues: readonly ValidationIssue[], policy: WorkspacePolicy): ValidationIssue[];

  /**
   * Evaluates custom regex policy rules against source text safely.
   *
   * @param sourceText - File text.
   * @param languageId - Language identifier.
   * @param policy - Loaded workspace policy.
   * @returns Findings emitted by custom workspace rules.
   */
  runCustomRules(
    sourceText: string,
    languageId: string,
    policy: WorkspacePolicy,
  ): ValidationIssue[];
}

const MAX_PATTERN_LENGTH = 200;

/**
 * Loads `.validatorrc.json` safely with path sanitization, regex length guards, and schema checks
 * so teams can enforce repo-specific security & coding standards locally without touching code.
 */
export class PolicyLoader implements IPolicyLoader {
  /**
   * {@inheritDoc IPolicyLoader.load}
   */
  public load(workspaceRoot: string): WorkspacePolicy {
    const empty: WorkspacePolicy = {
      disabledRules: new Set<string>(),
      severityOverrides: new Map<string, ValidationIssue['severity']>(),
      customRules: [],
      ignorePatterns: [],
      policyVersion: 'default',
    };

    try {
      const policyPath = sanitizeWorkspacePath('.validatorrc.json', workspaceRoot);
      if (!fs.existsSync(policyPath)) {
        return empty;
      }

      const rawText = fs.readFileSync(policyPath, 'utf8');
      const parsed: unknown = JSON.parse(rawText);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        return empty;
      }

      const obj = parsed as Record<string, unknown>;
      const disabledRules = new Set<string>();
      if (Array.isArray(obj['disabledRules'])) {
        for (const item of obj['disabledRules']) {
          if (typeof item === 'string' && item.trim().length > 0) {
            disabledRules.add(item.trim().toLowerCase());
          }
        }
      }

      const severityOverrides = new Map<string, ValidationIssue['severity']>();
      if (typeof obj['severityOverrides'] === 'object' && obj['severityOverrides'] !== null) {
        for (const [k, v] of Object.entries(obj['severityOverrides'] as Record<string, unknown>)) {
          if (v === 'error' || v === 'warning' || v === 'info') {
            severityOverrides.set(k.trim().toLowerCase(), v);
          }
        }
      }

      const customRules: CustomPolicyRule[] = [];
      if (Array.isArray(obj['customRules'])) {
        for (const entry of obj['customRules']) {
          const valid = this.parseCustomRule(entry);
          if (valid) {
            customRules.push(valid);
          }
        }
      }

      const ignorePatterns: string[] = [];
      if (Array.isArray(obj['ignorePatterns'])) {
        for (const item of obj['ignorePatterns']) {
          if (typeof item === 'string' && item.trim().length > 0) {
            ignorePatterns.push(item.trim());
          }
        }
      }

      return {
        disabledRules,
        severityOverrides,
        customRules,
        ignorePatterns,
        policyVersion: `${path.basename(policyPath)}:${rawText.length}:${customRules.length}:${disabledRules.size}`,
      };
    } catch {
      return empty;
    }
  }

  /**
   * {@inheritDoc IPolicyLoader.applyToIssues}
   */
  public applyToIssues(
    issues: readonly ValidationIssue[],
    policy: WorkspacePolicy,
  ): ValidationIssue[] {
    const result: ValidationIssue[] = [];
    for (const issue of issues) {
      const ruleKey = issue.ruleId?.toLowerCase();
      if (ruleKey && policy.disabledRules.has(ruleKey)) {
        continue;
      }
      const override = ruleKey ? policy.severityOverrides.get(ruleKey) : undefined;
      result.push(override ? { ...issue, severity: override } : issue);
    }
    return result;
  }

  /**
   * {@inheritDoc IPolicyLoader.runCustomRules}
   */
  public runCustomRules(
    sourceText: string,
    languageId: string,
    policy: WorkspacePolicy,
  ): ValidationIssue[] {
    if (policy.customRules.length === 0) {
      return [];
    }

    const lines = sourceText.split(/\r?\n/);
    const findings: ValidationIssue[] = [];

    for (const rule of policy.customRules) {
      if (rule.languages && rule.languages.length > 0 && !rule.languages.includes(languageId)) {
        continue;
      }
      if (policy.disabledRules.has(rule.ruleId.toLowerCase())) {
        continue;
      }

      let regex: RegExp;
      try {
        regex = new RegExp(rule.pattern);
      } catch {
        continue;
      }

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (line !== undefined && regex.test(line)) {
          findings.push({
            severity: rule.severity,
            line: i + 1,
            category: 'policy',
            ruleId: rule.ruleId,
            source: 'policy',
            message: rule.message,
          });
        }
      }
    }

    return findings;
  }

  /**
   * Validates a single custom policy rule entry and rejects overly complex/long regex patterns
   * to guard against accidental ReDoS freezes during typing.
   *
   * @param entry - Unknown JSON object from `customRules`.
   * @returns Validated {@link CustomPolicyRule} or `undefined`.
   */
  private parseCustomRule(entry: unknown): CustomPolicyRule | undefined {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      return undefined;
    }
    const obj = entry as Record<string, unknown>;
    const ruleId = typeof obj['ruleId'] === 'string' ? obj['ruleId'].trim() : '';
    const pattern = typeof obj['pattern'] === 'string' ? obj['pattern'] : '';
    const message = typeof obj['message'] === 'string' ? obj['message'].trim() : '';
    const severity = obj['severity'];

    if (
      ruleId.length === 0 ||
      message.length === 0 ||
      pattern.length === 0 ||
      pattern.length > MAX_PATTERN_LENGTH ||
      (severity !== 'error' && severity !== 'warning' && severity !== 'info')
    ) {
      return undefined;
    }

    // Reject nested quantifiers such as `(a+)+` that can trigger catastrophic backtracking.
    if (/\([^)]*[+*][^)]*\)[+*]/.test(pattern)) {
      return undefined;
    }

    try {
      new RegExp(pattern);
    } catch {
      return undefined;
    }

    const languages = Array.isArray(obj['languages'])
      ? obj['languages'].filter((l): l is string => typeof l === 'string' && l.length > 0)
      : undefined;

    return { ruleId, pattern, severity, message, languages };
  }
}
