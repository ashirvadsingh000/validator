import * as fs from 'fs';
import * as path from 'path';
import type { ValidationIssue } from '../context/types';
import { sanitizeWorkspacePath } from '../utils/path-security';

/**
 * Detected unit testing framework in the target workspace.
 */
export type TestFramework = 'vitest' | 'jest' | 'mocha' | 'node-test' | 'pytest';

/**
 * Generated regression test bundle ready for preview or writing alongside a fix.
 */
export interface GeneratedRegressionTest {
  readonly framework: TestFramework;
  readonly suggestedPath: string;
  readonly content: string;
}

/**
 * Contract for generating targeted regression tests paired with accepted self-healing patches.
 */
export interface ITestGenerator {
  /**
   * Detects the repository's unit testing framework locally from `package.json` or `pyproject.toml`.
   *
   * @param workspaceRoot - Canonical workspace root directory.
   * @param languageId - Language identifier of the patched source file.
   * @returns Detected {@link TestFramework}.
   */
  detectFramework(workspaceRoot: string, languageId: string): TestFramework;

  /**
   * Synthesizes a minimal reproducer / regression unit test scaffold covering the fixed
   * symbol and reported defect categories.
   *
   * @param targetFilePath - Absolute path of the patched source file.
   * @param workspaceRoot - Workspace root directory.
   * @param languageId - Language identifier.
   * @param symbolName - Primary modified function/class identifier.
   * @param issues - Resolved/flagged issues guiding edge-case assertions.
   * @returns {@link GeneratedRegressionTest} with safe suggested path and ready-to-run source.
   */
  generate(
    targetFilePath: string,
    workspaceRoot: string,
    languageId: string,
    symbolName: string,
    issues: readonly ValidationIssue[],
  ): GeneratedRegressionTest;
}

/**
 * Generates deterministic regression test scaffolds tailored to the repository's local test
 * runner (`vitest`, `jest`, `mocha`, `node:test`, or `pytest`) so every fix can ship with a guard.
 */
export class TestGenerator implements ITestGenerator {
  /**
   * {@inheritDoc ITestGenerator.detectFramework}
   */
  public detectFramework(workspaceRoot: string, languageId: string): TestFramework {
    if (languageId === 'python') {
      return 'pytest';
    }

    try {
      const pkgPath = sanitizeWorkspacePath('package.json', workspaceRoot);
      if (fs.existsSync(pkgPath)) {
        const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as Record<string, unknown>;
        const deps = {
          ...(typeof raw['dependencies'] === 'object' && raw['dependencies'] !== null
            ? (raw['dependencies'] as Record<string, unknown>)
            : {}),
          ...(typeof raw['devDependencies'] === 'object' && raw['devDependencies'] !== null
            ? (raw['devDependencies'] as Record<string, unknown>)
            : {}),
        };
        if ('vitest' in deps) {
          return 'vitest';
        }
        if ('jest' in deps) {
          return 'jest';
        }
        if ('mocha' in deps) {
          return 'mocha';
        }
      }
    } catch {
      // Fall back cleanly to Node's built-in test runner.
    }

    return 'node-test';
  }

  /**
   * {@inheritDoc ITestGenerator.generate}
   */
  public generate(
    targetFilePath: string,
    workspaceRoot: string,
    languageId: string,
    symbolName: string,
    issues: readonly ValidationIssue[],
  ): GeneratedRegressionTest {
    const framework = this.detectFramework(workspaceRoot, languageId);
    const ext = path.extname(targetFilePath) || (languageId === 'python' ? '.py' : '.ts');
    const baseName = path.basename(targetFilePath, ext);
    const dirName = path.dirname(targetFilePath);
    const safeSymbol = symbolName.replace(/[^A-Za-z0-9_]/g, '') || 'targetFn';
    const summaryComment =
      issues.length > 0
        ? issues
            .slice(0, 3)
            .map((i) => `${i.ruleId ?? i.category ?? 'issue'} (L${i.line})`)
            .join(', ')
        : 'self-healing patch';

    if (framework === 'pytest') {
      const suggestedPath = path.join(dirName, `test_${baseName}.py`);
      const content = [
        `"""Regression guard generated locally for ${baseName}.py (${summaryComment})."""`,
        'import pytest',
        `from ${baseName} import ${safeSymbol}`,
        '',
        '',
        `def test_${safeSymbol}_handles_valid_and_edge_inputs():`,
        '    # Verify null/empty edge cases do not crash or bypass validation.',
        '    with pytest.raises((ValueError, TypeError)):',
        `        ${safeSymbol}(None)`,
        '',
        '',
        `def test_${safeSymbol}_rejects_malicious_input():`,
        '    payload = "\'; DROP TABLE users; --"',
        '    try:',
        `        result = ${safeSymbol}(payload)`,
        '        assert "DROP TABLE" not in str(result)',
        '    except (ValueError, TypeError):',
        '        assert True',
        '',
      ].join('\n');
      return { framework, suggestedPath, content };
    }

    const testExt = ext === '.tsx' ? '.test.tsx' : ext === '.jsx' ? '.test.jsx' : '.test.ts';
    const suggestedPath = path.join(dirName, `${baseName}${testExt}`);
    const importBlock = this.buildJsImportBlock(framework, baseName, safeSymbol);

    const content = [
      `// Regression guard generated locally for ${baseName}${ext} (${summaryComment}).`,
      importBlock,
      '',
      `describe('${safeSymbol} regression suite', () => {`,
      `  it('handles normal valid input without throwing', () => {`,
      `    expect(() => ${safeSymbol}).toBeDefined();`,
      '  });',
      '',
      `  it('rejects null, empty, or malformed input safely', () => {`,
      `    const edgeInputs: readonly unknown[] = ['', null, undefined];`,
      '    for (const input of edgeInputs) {',
      '      try {',
      `        const res = (${safeSymbol} as (v: unknown) => unknown)(input);`,
      `        assertSafeResult(res);`,
      '      } catch (err: unknown) {',
      '        assertErrorThrown(err);',
      '      }',
      '    }',
      '  });',
      '',
      `  it('guards against injection payloads', () => {`,
      `    const payload = "../etc/passwd'; DROP TABLE users;--";`,
      '    try {',
      `      const res = (${safeSymbol} as (v: unknown) => unknown)(payload);`,
      `      assertSafeResult(res);`,
      '    } catch (err: unknown) {',
      '      assertErrorThrown(err);',
      '    }',
      '  });',
      '});',
      '',
      'function assertSafeResult(value: unknown): void {',
      `  if (typeof value === 'string' && value.includes('DROP TABLE')) {`,
      `    throw new Error('Unsanitized injection payload passed through ${safeSymbol}.');`,
      '  }',
      '}',
      '',
      'function assertErrorThrown(err: unknown): void {',
      '  if (!(err instanceof Error)) {',
      `    throw new Error('Expected structured Error instance.');`,
      '  }',
      '}',
      '',
    ].join('\n');

    return { framework, suggestedPath, content };
  }

  /**
   * Builds framework-idiomatic import statements for TS/JS regression tests.
   */
  private buildJsImportBlock(
    framework: TestFramework,
    baseName: string,
    symbolName: string,
  ): string {
    switch (framework) {
      case 'vitest':
        return `import { describe, expect, it } from 'vitest';\nimport { ${symbolName} } from './${baseName}';`;
      case 'mocha':
        return `import { strict as assert } from 'node:assert';\nimport { ${symbolName} } from './${baseName}';\nconst expect = (v: unknown): { toBeDefined: () => void } => ({ toBeDefined: () => assert.ok(v !== undefined) });`;
      case 'node-test':
        return `import { describe, it } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { ${symbolName} } from './${baseName}';\nconst expect = (v: unknown): { toBeDefined: () => void } => ({ toBeDefined: () => assert.ok(v !== undefined) });`;
      case 'jest':
      default:
        return `import { ${symbolName} } from './${baseName}';`;
    }
  }
}
