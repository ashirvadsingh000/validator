import * as fs from 'fs';
import * as path from 'path';
import type { ValidationIssue } from './types';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Contract for offline supply-chain, typosquatting, and lockfile integrity auditing.
 */
export interface ISupplyChainAuditor {
  /**
   * Audits `package.json`, `package-lock.json`, and `requirements.txt` inside `workspaceRoot`
   * strictly offline (zero registry network calls).
   *
   * @param workspaceRoot - Canonical workspace root directory.
   * @returns Supply-chain findings keyed by absolute manifest file path.
   */
  auditWorkspace(workspaceRoot: string): Map<string, ValidationIssue[]>;

  /**
   * Audits a parsed `package.json` string for typosquatting, dangerous lifecycle scripts,
   * and unpinned/insecure dependency sources.
   *
   * @param rawJson - Raw `package.json` text.
   * @returns Array of {@link ValidationIssue} findings.
   */
  auditPackageJson(rawJson: string): ValidationIssue[];

  /**
   * Computes Levenshtein edit distance between two package identifiers.
   */
  levenshtein(a: string, b: string): number;
}

/**
 * Curated list of widely targeted npm/PyPI packages checked offline for edit-distance typosquats.
 */
const POPULAR_NPM_PACKAGES: readonly string[] = [
  'express',
  'react',
  'lodash',
  'axios',
  'typescript',
  'webpack',
  'eslint',
  'prettier',
  'mongoose',
  'sequelize',
  'jsonwebtoken',
  'bcrypt',
  'dotenv',
  'socket.io',
  'commander',
  'chalk',
  'uuid',
  'zod',
  'next',
  'vitest',
];

const POPULAR_PYPI_PACKAGES: readonly string[] = [
  'requests',
  'numpy',
  'pandas',
  'django',
  'flask',
  'fastapi',
  'pydantic',
  'pytest',
  'sqlalchemy',
  'boto3',
  'cryptography',
  'pillow',
  'torch',
  'scipy',
  'pyyaml',
];

const SUSPICIOUS_SCRIPT_REGEX = /\b(?:curl|wget|bash\s+-c|sh\s+-c|powershell|eval\s*\(|nc\s+-e|base64\s+-d)\b/i;

/**
 * Offline software supply-chain auditor protecting against typosquatted or hallucinated
 * package names, malicious lifecycle scripts, unpinned URLs, and weak lockfile integrity.
 */
export class SupplyChainAuditor implements ISupplyChainAuditor {
  /**
   * {@inheritDoc ISupplyChainAuditor.auditWorkspace}
   */
  public auditWorkspace(workspaceRoot: string): Map<string, ValidationIssue[]> {
    const results = new Map<string, ValidationIssue[]>();

    this.tryAuditFile(workspaceRoot, 'package.json', (raw) => this.auditPackageJson(raw), results);
    this.tryAuditFile(workspaceRoot, 'package-lock.json', (raw) => this.auditPackageLock(raw), results);
    this.tryAuditFile(workspaceRoot, 'requirements.txt', (raw) => this.auditRequirements(raw), results);

    return results;
  }

  /**
   * {@inheritDoc ISupplyChainAuditor.auditPackageJson}
   */
  public auditPackageJson(rawJson: string): ValidationIssue[] {
    const issues: ValidationIssue[] = [];
    let parsed: unknown;

    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return [
        {
          severity: 'error',
          line: 1,
          category: 'supply-chain',
          ruleId: 'supply-invalid-manifest',
          source: 'supply-chain',
          message: 'package.json is not valid JSON.',
        },
      ];
    }

    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return issues;
    }

    const pkg = parsed as Record<string, unknown>;
    const lines = rawJson.split(/\r?\n/);

    // 1. Inspect install lifecycle scripts for remote shell execution or piping.
    if (typeof pkg['scripts'] === 'object' && pkg['scripts'] !== null) {
      for (const [scriptName, cmd] of Object.entries(pkg['scripts'] as Record<string, unknown>)) {
        if (typeof cmd !== 'string') {
          continue;
        }
        const isLifecycle =
          scriptName === 'preinstall' ||
          scriptName === 'install' ||
          scriptName === 'postinstall' ||
          scriptName === 'prepare';
        if (isLifecycle && SUSPICIOUS_SCRIPT_REGEX.test(cmd)) {
          issues.push({
            severity: 'error',
            line: this.findLineForKey(lines, scriptName),
            category: 'supply-chain',
            ruleId: 'supply-suspicious-script',
            source: 'supply-chain',
            message: `Lifecycle script "${scriptName}" contains risky shell/download command.`,
          });
        }
      }
    }

    // 2. Inspect dependencies for typosquatting and unpinned/insecure sources.
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
      const deps = pkg[section];
      if (typeof deps !== 'object' || deps === null || Array.isArray(deps)) {
        continue;
      }

      for (const [depName, versionRaw] of Object.entries(deps as Record<string, unknown>)) {
        const version = typeof versionRaw === 'string' ? versionRaw.trim() : '';
        const line = this.findLineForKey(lines, depName);

        if (version === '*' || version === 'latest') {
          issues.push({
            severity: 'warning',
            line,
            category: 'supply-chain',
            ruleId: 'supply-unpinned-version',
            source: 'supply-chain',
            message: `Dependency "${depName}" uses unpinned version "${version}". Pin to a semver range or commit.`,
          });
        } else if (/^http:\/\//i.test(version) || /^git\+http:\/\//i.test(version)) {
          issues.push({
            severity: 'error',
            line,
            category: 'supply-chain',
            ruleId: 'supply-insecure-url',
            source: 'supply-chain',
            message: `Dependency "${depName}" is fetched over unencrypted HTTP.`,
          });
        }

        const squat = this.findTyposquatMatch(depName, POPULAR_NPM_PACKAGES);
        if (squat) {
          issues.push({
            severity: 'error',
            line,
            category: 'supply-chain',
            ruleId: 'supply-typosquat-risk',
            source: 'supply-chain',
            message: `Dependency "${depName}" closely resembles popular package "${squat}" (possible typosquat or hallucinated package).`,
          });
        }
      }
    }

    return issues;
  }

  /**
   * Audits `package-lock.json` for missing integrity digests or insecure HTTP resolved tarballs.
   */
  public auditPackageLock(rawJson: string): ValidationIssue[] {
    const issues: ValidationIssue[] = [];
    const lines = rawJson.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line) {
        continue;
      }
      if (/"resolved"\s*:\s*"http:\/\//i.test(line)) {
        issues.push({
          severity: 'error',
          line: i + 1,
          category: 'supply-chain',
          ruleId: 'supply-lockfile-http',
          source: 'supply-chain',
          message: 'Lockfile entry resolves package tarball over unencrypted HTTP.',
        });
      }
      if (/"integrity"\s*:\s*"sha1-/i.test(line)) {
        issues.push({
          severity: 'warning',
          line: i + 1,
          category: 'supply-chain',
          ruleId: 'supply-lockfile-weak-hash',
          source: 'supply-chain',
          message: 'Lockfile entry uses weak SHA-1 integrity hash; regenerate lockfile with SHA-512.',
        });
      }
    }

    return issues;
  }

  /**
   * Audits Python `requirements.txt` for typosquatted packages and unpinned dependencies.
   */
  public auditRequirements(rawText: string): ValidationIssue[] {
    const issues: ValidationIssue[] = [];
    const lines = rawText.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = (lines[i] ?? '').trim();
      if (trimmed.length === 0 || trimmed.startsWith('#') || trimmed.startsWith('-')) {
        continue;
      }
      const match = /^([A-Za-z0-9_.-]+)(.*)$/.exec(trimmed);
      const pkgName = match?.[1]?.toLowerCase() ?? '';
      const rest = match?.[2]?.trim() ?? '';
      if (!pkgName) {
        continue;
      }

      if (rest.length === 0) {
        issues.push({
          severity: 'info',
          line: i + 1,
          category: 'supply-chain',
          ruleId: 'supply-py-unpinned',
          source: 'supply-chain',
          message: `Python package "${pkgName}" is unpinned. Pin version with \`==\` for reproducible builds.`,
        });
      }

      const squat = this.findTyposquatMatch(pkgName, POPULAR_PYPI_PACKAGES);
      if (squat) {
        issues.push({
          severity: 'error',
          line: i + 1,
          category: 'supply-chain',
          ruleId: 'supply-typosquat-risk',
          source: 'supply-chain',
          message: `Python dependency "${pkgName}" closely resembles popular package "${squat}" (possible typosquat).`,
        });
      }
    }

    return issues;
  }

  /**
   * {@inheritDoc ISupplyChainAuditor.levenshtein}
   */
  public levenshtein(a: string, b: string): number {
    if (a === b) {
      return 0;
    }
    const prev: number[] = Array.from({ length: b.length + 1 }, (_, i) => i);
    const curr: number[] = new Array<number>(b.length + 1).fill(0);

    for (let i = 1; i <= a.length; i += 1) {
      curr[0] = i;
      for (let j = 1; j <= b.length; j += 1) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        curr[j] = Math.min(
          (prev[j] ?? 0) + 1,
          (curr[j - 1] ?? 0) + 1,
          (prev[j - 1] ?? 0) + cost,
        );
      }
      for (let j = 0; j <= b.length; j += 1) {
        prev[j] = curr[j] ?? 0;
      }
    }

    return prev[b.length] ?? 0;
  }

  /**
   * Returns a popular package name when `candidate` is edit-distance `1` away (or `2` for long names).
   */
  private findTyposquatMatch(candidate: string, popular: readonly string[]): string | undefined {
    const normalized = candidate.toLowerCase();
    if (normalized.startsWith('@') || popular.includes(normalized)) {
      return undefined;
    }
    for (const ref of popular) {
      if (Math.abs(normalized.length - ref.length) > 1) {
        continue;
      }
      const dist = this.levenshtein(normalized, ref);
      if (dist === 1 || (dist === 2 && ref.length >= 8)) {
        return ref;
      }
    }
    return undefined;
  }

  /**
   * Safely loads and audits one manifest file relative to `workspaceRoot`.
   */
  private tryAuditFile(
    workspaceRoot: string,
    relativeName: string,
    auditor: (raw: string) => ValidationIssue[],
    out: Map<string, ValidationIssue[]>,
  ): void {
    try {
      const target = sanitizeWorkspacePath(relativeName, workspaceRoot);
      if (!fs.existsSync(target)) {
        return;
      }
      const issues = auditor(fs.readFileSync(target, 'utf8'));
      if (issues.length > 0) {
        out.set(path.resolve(target), issues);
      }
    } catch {
      // Skip inaccessible or outside-root manifests cleanly.
    }
  }

  /**
   * Finds the 1-indexed line number containing a quoted JSON key.
   */
  private findLineForKey(lines: readonly string[], key: string): number {
    const needle = `"${key}"`;
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i]?.includes(needle)) {
        return i + 1;
      }
    }
    return 1;
  }
}
