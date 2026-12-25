import * as path from 'path';
import { CoreValidationEngine } from '../core/engine';
import { SarifExporter } from '../export/sarif-exporter';

/**
 * Headless CLI entrypoint allowing developers and local CI scripts to execute the exact same
 * zero-telemetry validation engine outside VS Code:
 *   `local-validator check <dir> [--json] [--sarif out.sarif]`
 *
 * Uses `process.stdout.write` / `process.stderr.write` to stay compliant with strict lint rules.
 *
 * @param argv - Command-line arguments excluding `node` and script path.
 * @returns Process exit code (`0` clean, `1` errors found, `2` invalid usage).
 */
export function runCli(argv: readonly string[]): number {
  const command = argv[0];
  const targetArg = argv[1];

  if (!command || (command !== 'check' && command !== '--help' && command !== '-h')) {
    process.stderr.write(
      'Usage: local-validator check <workspace-dir> [--json] [--sarif <output.sarif>]\n',
    );
    return command ? 2 : 0;
  }

  if (command === '--help' || command === '-h') {
    process.stdout.write(
      [
        'Local-First, Self-Healing Code Validator CLI (Zero-Telemetry Mode)',
        '',
        'Commands:',
        '  check <dir> [--json] [--sarif <file>]   Run offline static, taint, entropy, perf, flow, schema-drift & supply-chain checks',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const workspaceRoot = path.resolve(targetArg ?? '.');
  const outputJson = argv.includes('--json');
  const sarifIdx = argv.indexOf('--sarif');
  const sarifPath = sarifIdx !== -1 ? argv[sarifIdx + 1] : undefined;

  const engine = new CoreValidationEngine();
  const result = engine.scanWorkspace(workspaceRoot);

  if (sarifPath) {
    const exporter = new SarifExporter();
    const saved = exporter.exportToFile(sarifPath, workspaceRoot, result.issuesByFile);
    process.stdout.write(`SARIF report written to ${saved}\n`);
  }

  if (outputJson) {
    const serialized = {
      workspaceRoot,
      filesScanned: result.filesScanned,
      totalIssues: result.totalIssues,
      errorCount: result.errorCount,
      files: Array.from(result.issuesByFile.entries()).map(([filePath, issues]) => ({
        file: path.relative(workspaceRoot, filePath),
        issues,
      })),
    };
    process.stdout.write(`${JSON.stringify(serialized, null, 2)}\n`);
  } else {
    for (const [filePath, issues] of result.issuesByFile.entries()) {
      const rel = path.relative(workspaceRoot, filePath);
      for (const issue of issues) {
        process.stdout.write(
          `[${issue.severity.toUpperCase()}] ${rel}:${issue.line} (${issue.ruleId ?? issue.source ?? 'check'}) ${issue.message}\n`,
        );
      }
    }
    process.stdout.write(
      `\nScanned ${result.filesScanned} file(s): ${result.totalIssues} finding(s) (${result.errorCount} error(s)).\n`,
    );
  }

  return result.errorCount > 0 ? 1 : 0;
}

if (typeof require !== 'undefined' && require.main === module) {
  const exitCode = runCli(process.argv.slice(2));
  process.exitCode = exitCode;
}
