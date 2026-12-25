import * as vscode from 'vscode';
import { OllamaClient } from '../ai-bridge/ollama-client';
import { PromptBuilder } from '../ai-bridge/prompt-builder';
import { AstParser } from '../context/ast-parser';
import { DependencyMap } from '../context/dependency-map';
import { PatchApplier } from '../patcher/apply-patch';
import { DiffGenerator } from '../patcher/diff-generator';
import { ConfigService } from '../utils/config';
import { ValidatorLogger } from '../utils/logger';
import { FsListener } from '../watcher/fs-listener';
import { ValidatorController } from './commands';

/**
 * Tracks active disposable resources so {@link deactivate} cleans up deterministically
 * even if VS Code tears down the extension host abruptly.
 */
let activeDisposables: vscode.Disposable[] = [];

/**
 * Main VS Code extension activation entrypoint.
 * Wires all services using Dependency Inversion, starts the debounced file listener,
 * and registers all commands and quick-fix providers.
 *
 * @param context - Extension lifecycle context supplied by VS Code.
 */
export function activate(context: vscode.ExtensionContext): void {
  const outputChannel = vscode.window.createOutputChannel('Local Code Validator');
  const logger = new ValidatorLogger(outputChannel);
  const configService = new ConfigService(logger);
  const astParser = new AstParser(logger);
  const dependencyMap = new DependencyMap(logger);
  const promptBuilder = new PromptBuilder();
  const ollamaClient = new OllamaClient(configService, logger);
  const diffGenerator = new DiffGenerator(logger);
  const patchApplier = new PatchApplier(logger);
  const fsListener = new FsListener(configService, logger);

  const controller = new ValidatorController({
    configService,
    logger,
    fsListener,
    astParser,
    dependencyMap,
    promptBuilder,
    ollamaClient,
    diffGenerator,
    patchApplier,
  });

  const commandDisposables = controller.register();
  fsListener.start();

  // Order disposables so dependents stop before the logger and config service they report to.
  activeDisposables = [
    logger,
    configService,
    dependencyMap,
    astParser,
    diffGenerator,
    fsListener,
    controller,
    ...commandDisposables,
  ];

  context.subscriptions.push(
    fsListener,
    controller,
    ...commandDisposables,
    diffGenerator,
    astParser,
    dependencyMap,
    configService,
    logger,
  );

  logger.info('Local-First, Self-Healing Code Validator activated (zero-telemetry mode).', {
    endpoint: configService.getConfig().ollamaEndpoint,
    model: configService.getConfig().model,
    logDirectory: logger.getLogDirectory(),
  });
}

/**
 * Extension deactivation hook.
 * Disposes listeners, clears timers, releases in-memory AST caches, and purges temporary
 * cache/diff directories from `os.tmpdir()`.
 */
export function deactivate(): void {
  // Dispose in reverse initialization order so downstream components finish logging cleanly.
  for (let i = activeDisposables.length - 1; i >= 0; i -= 1) {
    const disposable = activeDisposables[i];
    try {
      disposable?.dispose();
    } catch {
      // Ensure remaining resources still dispose even if one teardown raises.
    }
  }
  activeDisposables = [];
}
