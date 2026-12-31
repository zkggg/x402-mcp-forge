/**
 * EdgeGuard MCP Server — Unified Tool Registry & Pre-Billing Validator (`src/tools/registry.ts`)
 */

import type { Env, McpToolDefinition, McpToolResult } from '../types.ts';
import {
  ESTIMATE_TOOL_COST_TOOL,
  SERVER_CAPABILITIES_TOOL,
  runEstimateToolCost,
  runServerCapabilities,
} from './discovery.ts';
import {
  SCRUB_PII_SECRETS_TOOL,
  runScrubPiiSecrets,
  validateScrubPiiArgs,
} from './scrubPiiSecrets.ts';
import {
  AUDIT_COMMERCE_COMPLIANCE_TOOL,
  runAuditCommerceCompliance,
  validateAuditCommerceArgs,
} from './auditCommerceCompliance.ts';
import {
  PREFLIGHT_SOLIDITY_AUDIT_TOOL,
  runPreflightSolidityAudit,
  validatePreflightSolidityArgs,
} from './preflightSolidityAudit.ts';
import { ToolParamsError } from './errors.ts';

export const ALL_MCP_TOOLS: McpToolDefinition[] = [
  SERVER_CAPABILITIES_TOOL,
  ESTIMATE_TOOL_COST_TOOL,
  SCRUB_PII_SECRETS_TOOL,
  AUDIT_COMMERCE_COMPLIANCE_TOOL,
  PREFLIGHT_SOLIDITY_AUDIT_TOOL,
];

/**
 * Validates tool existence and argument schema BEFORE verifying or settling any x402 payment,
 * guaranteeing that malformed requests return JSON-RPC -32602 without charging the caller.
 */
export function validateToolCallBeforeBilling(
  toolName: string,
  args: Record<string, unknown> | undefined
): void {
  switch (toolName) {
    case 'server_capabilities':
      if (args !== undefined && (typeof args !== 'object' || Array.isArray(args) || args === null)) {
        throw new ToolParamsError('Arguments for "server_capabilities" must be a JSON object.');
      }
      if (args?.includeExamples !== undefined && typeof args.includeExamples !== 'boolean') {
        throw new ToolParamsError('Parameter "includeExamples" must be a boolean.');
      }
      return;
    case 'estimate_tool_cost':
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        throw new ToolParamsError('Arguments for "estimate_tool_cost" must include "toolName".');
      }
      if (typeof args.toolName !== 'string' || !args.toolName.trim()) {
        throw new ToolParamsError('Parameter "toolName" is required.');
      }
      return;
    case 'scrub_pii_secrets':
      validateScrubPiiArgs(args);
      return;
    case 'audit_commerce_compliance':
      validateAuditCommerceArgs(args);
      return;
    case 'preflight_solidity_audit':
      validatePreflightSolidityArgs(args);
      return;
    default:
      throw new ToolParamsError(
        `Unknown tool "${toolName}". Call tools/list to inspect available tools.`
      );
  }
}

export async function executeRegisteredTool(
  toolName: string,
  args: Record<string, unknown> | undefined,
  env: Env
): Promise<McpToolResult> {
  let structured: Record<string, unknown>;

  switch (toolName) {
    case 'server_capabilities':
      structured = runServerCapabilities(args, env);
      break;
    case 'estimate_tool_cost':
      structured = runEstimateToolCost(args, env);
      break;
    case 'scrub_pii_secrets':
      structured = await runScrubPiiSecrets(args, env);
      break;
    case 'audit_commerce_compliance':
      structured = runAuditCommerceCompliance(args);
      break;
    case 'preflight_solidity_audit':
      structured = runPreflightSolidityAudit(args);
      break;
    default:
      throw new ToolParamsError(`Unknown tool "${toolName}".`);
  }

  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify(structured, null, 2),
      },
    ],
    structuredContent: structured,
    isError: false,
  };
}
