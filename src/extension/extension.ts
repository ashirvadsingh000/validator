import * as vscode from 'vscode';
import { OllamaClient } from '../ai-bridge/ollama-client';
import { PromptBuilder } from '../ai-bridge/prompt-builder';
import { ResponseCache } from '../ai-bridge/response-cache';
import { AstParser } from '../context/ast-parser';
import { DependencyMap } from '../context/dependency-map';
import { GraphAnalyzer } from '../context/graph-analyzer';
import { HybridRag } from '../context/hybrid-rag';
import { StaticAnalyzer } from '../context/static-analyzer';
import { TaintAnalyzer } from '../context/taint-analyzer';
import { TreeSitterAdapter } from '../context/tree-sitter-adapter';
import { SarifExporter } from '../export/sarif-exporter';
import { GitReviewer } from '../git/git-reviewer';
import { PatchApplier } from '../patcher/apply-patch';
import { DiffGenerator } from '../patcher/diff-generator';
import { PatchValidator } from '../patcher/patch-validator';
import { TransactionManager } from '../patcher/transaction-manager';
import { VerificationRunner } from '../patcher/verification-loop';
import { ReportPanel } from '../ui/report-panel';
import { ConfigService } from '../utils/config';
import { ValidatorLogger } from '../utils/logger';
import { PolicyLoader } from '../utils/policy-loader';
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
 * and registers all commands, quick-fixes, CodeLenses, and the local report dashboard.
 *
 * @param context - Extension lifecycle context supplied by VS Code.
 */
export function activate(context: vscode.ExtensionContext): void {
  const outputChannel = vscode.window.createOutputChannel('Local Code Validator');
  const logger = new ValidatorLogger(outputChannel);
  const configService = new ConfigService(logger);
  const treeSitter = new TreeSitterAdapter(logger);
  const astParser = new AstParser(logger, treeSitter);
  const dependencyMap = new DependencyMap(logger);
  const graphAnalyzer = new GraphAnalyzer();
  const hybridRag = new HybridRag();
  const staticAnalyzer = new StaticAnalyzer();
  const taintAnalyzer = new TaintAnalyzer();
  const policyLoader = new PolicyLoader();
  const sarifExporter = new SarifExporter();
  const gitReviewer = new GitReviewer();
  const promptBuilder = new PromptBuilder();
  const responseCache = new ResponseCache();
  const ollamaClient = new OllamaClient(configService, logger);
  const patchValidator = new PatchValidator(staticAnalyzer);
  const diffGenerator = new DiffGenerator(logger);
  const patchApplier = new PatchApplier(logger);
  const transactionManager = new TransactionManager(patchApplier, logger);
  const verificationRunner = new VerificationRunner(logger);
  const reportPanel = new ReportPanel();
  const fsListener = new FsListener(configService, logger);

  const controller = new ValidatorController({
    configService,
    logger,
    fsListener,
    treeSitter,
    astParser,
    dependencyMap,
    graphAnalyzer,
    hybridRag,
    staticAnalyzer,
    taintAnalyzer,
    policyLoader,
    sarifExporter,
    gitReviewer,
    promptBuilder,
    responseCache,
    ollamaClient,
    patchValidator,
    diffGenerator,
    patchApplier,
    transactionManager,
    verificationRunner,
    reportPanel,
  });

  const commandDisposables = controller.register();
  fsListener.start();

  // Order disposables so dependents stop before the logger and config service they report to.
  activeDisposables = [
    logger,
    configService,
    treeSitter,
    responseCache,
    hybridRag,
    dependencyMap,
    astParser,
    diffGenerator,
    reportPanel,
    fsListener,
    controller,
    ...commandDisposables,
  ];

  context.subscriptions.push(
    fsListener,
    controller,
    ...commandDisposables,
    reportPanel,
    diffGenerator,
    astParser,
    dependencyMap,
    hybridRag,
    responseCache,
    treeSitter,
    configService,
    logger,
  );

  logger.info('Local-First, Self-Healing Code Validator v2.0 activated (zero-telemetry mode).', {
    endpoint: configService.getConfig().ollamaEndpoint,
    model: configService.getConfig().model,
    fastModel: configService.getConfig().fastModel,
    logDirectory: logger.getLogDirectory(),
  });
}

/**
 * Extension deactivation hook.
 * Disposes listeners, cancels active requests/timers, releases caches, and purges
 * temporary AST, diff, and inference cache directories from `os.tmpdir()`.
 */
export function deactivate(): void {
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
