import * as crypto from 'crypto';
import * as path from 'path';
import * as vscode from 'vscode';
import { OllamaHealthStatus } from '../ai-bridge/ollama-client';
import { ValidationIssue, WorkspaceIndexStats } from '../context/types';
import { PendingPatch } from '../patcher/diff-generator';

/**
 * Snapshot rendered inside the Local Security & Quality Report Webview panel.
 */
export interface ReportSnapshot {
  readonly health: OllamaHealthStatus;
  readonly stats: WorkspaceIndexStats;
  readonly issuesByFile: ReadonlyMap<string, readonly ValidationIssue[]>;
  readonly pendingPatches: readonly PendingPatch[];
}

/**
 * Action callbacks invoked when the user clicks buttons inside the report Webview.
 */
export interface ReportPanelActions {
  onOpenFile(filePath: string, line: number): void;
  onGenerateDiff(filePath: string): void;
  onAcceptPatch(filePath: string): void;
  onRejectPatch(filePath: string): void;
  onViewDiff(filePath: string): void;
  onReindexWorkspace(): void;
  onRefresh(): void;
}

/**
 * Strictly local, zero-telemetry VS Code Webview dashboard summarizing static, contract,
 * and AI findings alongside patch confidence reports. Enforces a strict Content Security Policy
 * and escapes all dynamic values to prevent HTML/script injection.
 */
export class ReportPanel implements vscode.Disposable {
  private panel: vscode.WebviewPanel | undefined;
  private messageDisposable: vscode.Disposable | undefined;
  private closeDisposable: vscode.Disposable | undefined;
  private actions: ReportPanelActions | undefined;
  private lastSnapshot: ReportSnapshot | undefined;

  /**
   * Binds action handlers used when the user interacts with dashboard controls.
   *
   * @param actions - Callback handlers supplied by {@link ValidatorController}.
   */
  public setActions(actions: ReportPanelActions): void {
    this.actions = actions;
  }

  /**
   * Reveals the report panel (creating it on first use) and renders the latest snapshot.
   *
   * @param snapshot - Current health, index metrics, issues, and pending patches.
   */
  public show(snapshot: ReportSnapshot): void {
    this.lastSnapshot = snapshot;

    if (this.panel) {
      this.panel.reveal(vscode.ViewColumn.Beside, true);
      this.panel.webview.html = this.buildHtml(snapshot);
      return;
    }

    const panel = vscode.window.createWebviewPanel(
      'localValidatorReport',
      'Local Code Validator Report',
      vscode.ViewColumn.Beside,
      {
        enableScripts: true,
        localResourceRoots: [],
      },
    );

    this.panel = panel;
    this.messageDisposable = panel.webview.onDidReceiveMessage((rawMessage: unknown) => {
      this.handleMessage(rawMessage);
    });
    this.closeDisposable = panel.onDidDispose(() => {
      this.clearPanelRefs();
    });

    panel.webview.html = this.buildHtml(snapshot);
  }

  /**
   * Refreshes the panel HTML only if the user already has it open.
   *
   * @param snapshot - Latest snapshot data.
   */
  public updateIfOpen(snapshot: ReportSnapshot): void {
    this.lastSnapshot = snapshot;
    if (this.panel) {
      this.panel.webview.html = this.buildHtml(snapshot);
    }
  }

  /**
   * Disposes the Webview panel and associated event listeners.
   */
  public dispose(): void {
    if (this.panel) {
      this.panel.dispose();
    }
    this.clearPanelRefs();
  }

  /**
   * Clears retained panel and listener references after disposal.
   */
  private clearPanelRefs(): void {
    this.messageDisposable?.dispose();
    this.closeDisposable?.dispose();
    this.messageDisposable = undefined;
    this.closeDisposable = undefined;
    this.panel = undefined;
  }

  /**
   * Routes validated messages from the Webview script to controller callbacks.
   *
   * @param rawMessage - Untrusted message object posted from Webview JS.
   */
  private handleMessage(rawMessage: unknown): void {
    if (!this.actions || typeof rawMessage !== 'object' || rawMessage === null) {
      return;
    }

    const msg = rawMessage as Record<string, unknown>;
    const command = typeof msg['command'] === 'string' ? msg['command'] : '';
    const filePath = typeof msg['filePath'] === 'string' ? msg['filePath'] : '';
    const line = typeof msg['line'] === 'number' && Number.isFinite(msg['line']) ? msg['line'] : 1;

    switch (command) {
      case 'openFile':
        if (filePath) {
          this.actions.onOpenFile(filePath, line);
        }
        break;
      case 'generateDiff':
        if (filePath) {
          this.actions.onGenerateDiff(filePath);
        }
        break;
      case 'acceptPatch':
        if (filePath) {
          this.actions.onAcceptPatch(filePath);
        }
        break;
      case 'rejectPatch':
        if (filePath) {
          this.actions.onRejectPatch(filePath);
        }
        break;
      case 'viewDiff':
        if (filePath) {
          this.actions.onViewDiff(filePath);
        }
        break;
      case 'reindex':
        this.actions.onReindexWorkspace();
        break;
      case 'refresh':
        this.actions.onRefresh();
        break;
      default:
        break;
    }
  }

  /**
   * Renders self-contained, CSP-protected HTML with zero external resources.
   *
   * @param snapshot - Report data to visualize.
   * @returns Complete HTML document string.
   */
  private buildHtml(snapshot: ReportSnapshot): string {
    const nonce = crypto.randomBytes(16).toString('hex');
    const totalIssues = Array.from(snapshot.issuesByFile.values()).reduce(
      (sum, list) => sum + list.length,
      0,
    );

    const statusLabel = snapshot.health.reachable
      ? snapshot.health.modelAvailable
        ? `Ready (${snapshot.health.configuredModel})`
        : `Missing Model (${snapshot.health.configuredModel})`
      : 'Offline (Static Checks Active)';

    const statusClass = snapshot.health.reachable && snapshot.health.modelAvailable ? 'ok' : 'warn';

    const patchesHtml =
      snapshot.pendingPatches.length === 0
        ? '<p class="muted">No pending self-healing patches.</p>'
        : snapshot.pendingPatches.map((patch) => this.renderPatchCard(patch)).join('');

    const issuesHtml =
      totalIssues === 0
        ? '<p class="muted">No static, contract, or AI issues detected in analyzed files.</p>'
        : Array.from(snapshot.issuesByFile.entries())
            .filter(([, list]) => list.length > 0)
            .map(([filePath, list]) => this.renderFileIssues(filePath, list))
            .join('');

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Local Code Validator Report</title>
  <style>
    :root {
      color-scheme: light dark;
      --border: var(--vscode-panel-border, #3c3c3c);
      --card: var(--vscode-editorWidget-background, #1e1e1e);
      --muted: var(--vscode-descriptionForeground, #9a9a9a);
      --accent: var(--vscode-button-background, #0e639c);
      --accent-fg: var(--vscode-button-foreground, #ffffff);
    }
    body {
      font-family: var(--vscode-font-family, system-ui, sans-serif);
      color: var(--vscode-foreground, #e0e0e0);
      background: var(--vscode-editor-background, #141414);
      padding: 16px 20px;
      line-height: 1.45;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
      margin-bottom: 16px;
      gap: 12px;
      flex-wrap: wrap;
    }
    h1 { font-size: 18px; margin: 0; }
    h2 { font-size: 14px; margin: 18px 0 8px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
    .badge {
      display: inline-block;
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
    }
    .badge.ok { color: #3fb950; border-color: #3fb950; }
    .badge.warn { color: #d29922; border-color: #d29922; }
    .badge.err { color: #f85149; border-color: #f85149; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }
    .metric {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 12px;
    }
    .metric-val { font-size: 20px; font-weight: 700; }
    .metric-lbl { font-size: 11px; color: var(--muted); }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 12px;
      margin-bottom: 10px;
    }
    .row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    button {
      background: var(--accent);
      color: var(--accent-fg);
      border: none;
      border-radius: 4px;
      padding: 4px 10px;
      font-size: 12px;
      cursor: pointer;
    }
    button.secondary {
      background: transparent;
      color: inherit;
      border: 1px solid var(--border);
    }
    button:hover { opacity: 0.9; }
    .issue {
      border-top: 1px solid var(--border);
      padding: 6px 0;
      font-size: 12px;
    }
    .muted { color: var(--muted); font-size: 12px; }
    .meta { font-size: 11px; color: var(--muted); margin-top: 4px; }
    .actions { display: flex; gap: 6px; margin-top: 8px; flex-wrap: wrap; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Local Code Validator Report</h1>
      <div class="meta">Zero-Telemetry Mode &middot; Endpoint: ${this.escapeHtml(snapshot.health.endpoint)}</div>
    </div>
    <div class="actions">
      <span class="badge ${statusClass}">${this.escapeHtml(statusLabel)}</span>
      <button class="secondary" data-cmd="reindex">Re-index Workspace</button>
      <button class="secondary" data-cmd="refresh">Refresh</button>
    </div>
  </header>

  <div class="grid">
    <div class="metric"><div class="metric-val">${snapshot.stats.indexedFiles}</div><div class="metric-lbl">Indexed Files</div></div>
    <div class="metric"><div class="metric-val">${snapshot.stats.importEdges}</div><div class="metric-lbl">Import Edges</div></div>
    <div class="metric"><div class="metric-val">${snapshot.stats.providedRoutes}</div><div class="metric-lbl">Backend Routes</div></div>
    <div class="metric"><div class="metric-val">${totalIssues}</div><div class="metric-lbl">Active Findings</div></div>
    <div class="metric"><div class="metric-val">${snapshot.pendingPatches.length}</div><div class="metric-lbl">Pending Patches</div></div>
  </div>

  <h2>Pending Self-Healing Patches</h2>
  ${patchesHtml}

  <h2>Findings by File</h2>
  ${issuesHtml}

  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.addEventListener('click', (event) => {
      const btn = event.target.closest('button[data-cmd]');
      if (!btn) { return; }
      vscode.postMessage({
        command: btn.dataset.cmd,
        filePath: btn.dataset.file || '',
        line: Number(btn.dataset.line || '1'),
      });
    });
  </script>
</body>
</html>`;
  }

  /**
   * Renders a card for a single staged patch with confidence badge and safety warnings.
   *
   * @param patch - Staged {@link PendingPatch}.
   * @returns Escaped HTML fragment.
   */
  private renderPatchCard(patch: PendingPatch): string {
    const fileName = path.basename(patch.filePath);
    const v = patch.validation;
    const badgeClass = v.riskLevel === 'high' ? 'err' : v.riskLevel === 'medium' ? 'warn' : 'ok';
    const blockingHtml = v.blockingErrors
      .map((err) => `<div class="meta" style="color:#f85149;">BLOCKED: ${this.escapeHtml(err)}</div>`)
      .join('');
    const warningsHtml = v.warnings
      .map((w) => `<div class="meta" style="color:#d29922;">Note: ${this.escapeHtml(w)}</div>`)
      .join('');

    return `<div class="card">
      <div class="row">
        <strong>${this.escapeHtml(fileName)}</strong>
        <span class="badge ${badgeClass}">${v.confidenceScore}% confidence &middot; ${this.escapeHtml(v.riskLevel.toUpperCase())} risk</span>
      </div>
      <div class="meta">+${v.linesAdded} / -${v.linesRemoved} lines &middot; Resolved ${v.staticIssuesResolved} static issue(s)</div>
      <div class="meta">${this.escapeHtml(patch.proposal.summary)}</div>
      ${blockingHtml}
      ${warningsHtml}
      <div class="actions">
        <button data-cmd="viewDiff" data-file="${this.escapeAttr(patch.filePath)}">View Diff</button>
        <button data-cmd="acceptPatch" data-file="${this.escapeAttr(patch.filePath)}">Accept Patch</button>
        <button class="secondary" data-cmd="rejectPatch" data-file="${this.escapeAttr(patch.filePath)}">Reject</button>
      </div>
    </div>`;
  }

  /**
   * Renders grouped diagnostic findings for one source file.
   *
   * @param filePath - Absolute file path.
   * @param issues - List of findings on that file.
   * @returns Escaped HTML fragment.
   */
  private renderFileIssues(filePath: string, issues: readonly ValidationIssue[]): string {
    const fileName = path.basename(filePath);
    const rows = issues
      .map((issue) => {
        const cls = issue.severity === 'error' ? 'err' : issue.severity === 'warning' ? 'warn' : 'ok';
        const tag = issue.source ?? 'check';
        return `<div class="issue">
          <div class="row">
            <div>
              <span class="badge ${cls}">${this.escapeHtml(issue.severity.toUpperCase())}</span>
              <span class="badge">${this.escapeHtml(tag)}</span>
              <strong>L${issue.line}</strong> ${this.escapeHtml(issue.message)}
            </div>
            <button class="secondary" data-cmd="openFile" data-file="${this.escapeAttr(filePath)}" data-line="${issue.line}">Open</button>
          </div>
        </div>`;
      })
      .join('');

    return `<div class="card">
      <div class="row">
        <strong>${this.escapeHtml(fileName)}</strong>
        <button data-cmd="generateDiff" data-file="${this.escapeAttr(filePath)}">Generate Self-Healing Diff</button>
      </div>
      ${rows}
    </div>`;
  }

  /**
   * Escapes special HTML characters to prevent XSS in the Webview.
   *
   * @param text - Raw dynamic text.
   * @returns HTML-escaped string.
   */
  private escapeHtml(text: string): string {
    return text
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Escapes values placed inside HTML attributes.
   *
   * @param text - Raw attribute value.
   * @returns Escaped attribute string.
   */
  private escapeAttr(text: string): string {
    return this.escapeHtml(text);
  }
}
