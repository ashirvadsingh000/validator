import * as path from 'path';
import { fileURLToPath } from 'url';
import { CoreValidationEngine } from '../core/engine';
import type { ValidationIssue } from '../context/types';

/**
 * Minimal JSON-RPC 2.0 request envelope received over stdio.
 */
interface JsonRpcMessage {
  readonly jsonrpc?: string;
  readonly id?: number | string | null;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
}

/**
 * Standalone, zero-dependency Language Server Protocol (LSP) server running over stdio
 * (`Content-Length` framed JSON-RPC 2.0). Allows Neovim, Zed, JetBrains, Emacs, and any
 * LSP-capable editor to run the exact same local-first validation engine outside VS Code.
 */
export class ValidatorLspServer {
  private readonly engine = new CoreValidationEngine();
  private workspaceRoot = process.cwd();
  private buffer = Buffer.alloc(0);
  private shutdownRequested = false;

  /**
   * Starts reading framed LSP messages from `process.stdin` until `exit` or EOF.
   */
  public start(): void {
    process.stdin.on('data', (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.drainBuffer();
    });
  }

  /**
   * Processes a single decoded JSON-RPC message (exposed for deterministic unit testing).
   *
   * @param message - Parsed JSON-RPC payload.
   * @returns Optional outgoing JSON-RPC response or notification frames.
   */
  public handleMessage(message: JsonRpcMessage): Array<Record<string, unknown>> {
    const outgoing: Array<Record<string, unknown>> = [];
    const method = message.method;

    if (method === 'initialize') {
      const rootUri =
        typeof message.params?.['rootUri'] === 'string' ? message.params['rootUri'] : undefined;
      if (rootUri?.startsWith('file://')) {
        this.workspaceRoot = fileURLToPath(rootUri);
      }
      outgoing.push({
        jsonrpc: '2.0',
        id: message.id ?? null,
        result: {
          capabilities: {
            textDocumentSync: 1,
          },
          serverInfo: {
            name: 'local-code-validator-lsp',
            version: '3.0.0',
          },
        },
      });
      return outgoing;
    }

    if (method === 'shutdown') {
      this.shutdownRequested = true;
      outgoing.push({ jsonrpc: '2.0', id: message.id ?? null, result: null });
      return outgoing;
    }

    if (method === 'exit') {
      process.exitCode = this.shutdownRequested ? 0 : 1;
      return outgoing;
    }

    if (method === 'textDocument/didOpen' || method === 'textDocument/didChange') {
      const textDoc = message.params?.['textDocument'] as Record<string, unknown> | undefined;
      const uri = typeof textDoc?.['uri'] === 'string' ? textDoc['uri'] : '';
      let text = typeof textDoc?.['text'] === 'string' ? textDoc['text'] : '';

      if (method === 'textDocument/didChange' && Array.isArray(message.params?.['contentChanges'])) {
        const first = message.params['contentChanges'][0] as Record<string, unknown> | undefined;
        if (typeof first?.['text'] === 'string') {
          text = first['text'];
        }
      }

      if (uri.startsWith('file://')) {
        const fsPath = path.resolve(fileURLToPath(uri));
        const languageId =
          typeof textDoc?.['languageId'] === 'string'
            ? textDoc['languageId']
            : this.engine.inferLanguageId(fsPath);
        const issues = this.engine.validateFileText(
          fsPath,
          text,
          languageId,
          this.workspaceRoot,
        );
        outgoing.push({
          jsonrpc: '2.0',
          method: 'textDocument/publishDiagnostics',
          params: {
            uri,
            diagnostics: issues.map((issue) => this.toLspDiagnostic(issue)),
          },
        });
      }
    }

    return outgoing;
  }

  /**
   * Parses `Content-Length` framed JSON-RPC messages from the stdin byte buffer.
   */
  private drainBuffer(): void {
    while (true) {
      const headerEnd = this.buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        return;
      }

      const header = this.buffer.subarray(0, headerEnd).toString('ascii');
      const lenMatch = /Content-Length:\s*(\d+)/i.exec(header);
      if (!lenMatch?.[1]) {
        this.buffer = this.buffer.subarray(headerEnd + 4);
        continue;
      }

      const contentLength = Number(lenMatch[1]);
      const frameEnd = headerEnd + 4 + contentLength;
      if (this.buffer.length < frameEnd) {
        return;
      }

      const bodyText = this.buffer.subarray(headerEnd + 4, frameEnd).toString('utf8');
      this.buffer = this.buffer.subarray(frameEnd);

      try {
        const message = JSON.parse(bodyText) as JsonRpcMessage;
        for (const out of this.handleMessage(message)) {
          this.send(out);
        }
      } catch {
        // Ignore malformed frame cleanly without crashing stdio transport.
      }
    }
  }

  /**
   * Serializes and writes a framed JSON-RPC 2.0 payload to stdout.
   */
  private send(payload: Record<string, unknown>): void {
    const json = JSON.stringify(payload);
    const bytes = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${bytes}\r\n\r\n${json}`);
  }

  /**
   * Maps an internal {@link ValidationIssue} onto an LSP Diagnostic object.
   */
  private toLspDiagnostic(issue: ValidationIssue): Record<string, unknown> {
    const line = Math.max(0, issue.line - 1);
    const severity = issue.severity === 'error' ? 1 : issue.severity === 'warning' ? 2 : 3;
    return {
      range: {
        start: { line, character: 0 },
        end: { line, character: 120 },
      },
      severity,
      code: issue.ruleId,
      source: 'local-code-validator',
      message: issue.message,
    };
  }
}

if (typeof require !== 'undefined' && require.main === module) {
  new ValidatorLspServer().start();
}
