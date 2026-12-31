/**
 * EdgeGuard MCP Server — Structured Tool Argument Validation Error (`src/tools/errors.ts`)
 * Thrown before any payment verification or settlement occurs so invalid inputs map cleanly
 * to JSON-RPC -32602 (Invalid params) without charging the caller.
 */

export class ToolParamsError extends Error {
  readonly details?: Record<string, unknown>;

  constructor(message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'ToolParamsError';
    this.details = details;
  }
}
