/**
 * EdgeGuard MCP Server — Free Discovery & Cost Quoting Tools (`src/tools/discovery.ts`)
 * 1. `server_capabilities`
 * 2. `estimate_tool_cost`
 */

import type { Env, McpToolDefinition } from '../types.ts';
import {
  REGISTERED_TOOL_NAMES,
  REST_X402_ENDPOINTS,
  STATIC_PRICING_SCHEDULE,
  quoteToolInvocation,
  resolvePaymentNetworkConfig,
} from '../x402/pricing.ts';
import { ToolParamsError } from './errors.ts';

export const SERVER_CAPABILITIES_TOOL: McpToolDefinition = {
  name: 'server_capabilities',
  description:
    'Free discovery tool returning EdgeGuard MCP server capabilities, supported MCP protocol version, deterministic tool catalog, direct REST x402 Bazaar endpoints, x402 Base USDC payment configuration, Polar.sh Pro API key bypass headers, and rate-limit policy.',
  inputSchema: {
    type: 'object',
    properties: {
      includeExamples: {
        type: 'boolean',
        description: 'When true, includes concise x402 header and Pro API key handshake examples.',
      },
    },
    additionalProperties: false,
  },
  annotations: {
    title: 'Server Capabilities & Billing Discovery',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

export const ESTIMATE_TOOL_COST_TOOL: McpToolDefinition = {
  name: 'estimate_tool_cost',
  description:
    'Free deterministic pricing calculator. Quotes the exact Base Mainnet USDC atomic amount (6 decimals) and USD cost for any EdgeGuard MCP tool based on input payload preview before initiating an x402 payment.',
  inputSchema: {
    type: 'object',
    required: ['toolName'],
    properties: {
      toolName: {
        type: 'string',
        enum: [...REGISTERED_TOOL_NAMES],
        description: 'Target EdgeGuard MCP tool name to quote.',
      },
      argumentsPreview: {
        type: 'object',
        description:
          'Optional preview of tool arguments (or dimension hints such as characterCount, lineCount, mode, or hasBundle) to resolve exact tier pricing.',
        additionalProperties: true,
      },
    },
    additionalProperties: false,
  },
  annotations: {
    title: 'Estimate Tool Cost (x402 USDC)',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

export function runServerCapabilities(
  rawArgs: Record<string, unknown> | undefined,
  env: Env
): Record<string, unknown> {
  if (rawArgs !== undefined && (typeof rawArgs !== 'object' || Array.isArray(rawArgs))) {
    throw new ToolParamsError('Arguments must be a JSON object.');
  }
  const args = rawArgs || {};
  if (args.includeExamples !== undefined && typeof args.includeExamples !== 'boolean') {
    throw new ToolParamsError('Parameter "includeExamples" must be a boolean.');
  }

  const net = resolvePaymentNetworkConfig(env);
  const payToConfigured = Boolean(
    env.X402_PAYTO_ADDRESS && /^0x[0-9a-fA-F]{40}$/.test(env.X402_PAYTO_ADDRESS.trim())
  );
  const proApiKeyConfigured = Boolean(
    (env.PRO_API_KEY_HASH && env.PRO_API_KEY_HASH.trim().length >= 64) ||
      (env.PRO_API_KEY_HMAC_SECRET && env.PRO_API_KEY_HMAC_SECRET.trim().length >= 16)
  );
  const rateLimitRpm = Math.max(1, Number(env.RATE_LIMIT_RPM || 120) || 120);

  const output: Record<string, unknown> = {
    server: {
      name: env.SERVER_NAME || 'edgeguard-mcp',
      version: env.SERVER_VERSION || '1.1.1',
      runtime: 'Cloudflare Workers (Zero-Dependency Pure ESM)',
      mcpProtocolVersion: '2025-03-26',
      openApiPath: '/openapi.json',
      zeroUpstreamDataLeakGuarantee: true,
      zeroExternalLlmCalls: true,
    },
    billingRails: {
      x402Micropayments: {
        supported: true,
        versions: [1, 2],
        bazaarDiscoveryExtension: true,
        scheme: 'exact',
        network: net.network,
        chainId: net.chainId,
        assetSymbol: 'USDC',
        assetDecimals: 6,
        assetContract: net.assetContract,
        payToConfigured,
        facilitatorMode: env.X402_FACILITATOR_MODE || 'facilitator',
        acceptedRequestHeaders: ['PAYMENT-SIGNATURE', 'X-PAYMENT'],
        emittedResponseHeaders: ['PAYMENT-REQUIRED', 'PAYMENT-RESPONSE', 'X-PAYMENT-RESPONSE'],
      },
      proSubscriptionBypass: {
        supported: true,
        configured: proApiKeyConfigured,
        planPriceUsdMonthly: '19.00',
        acceptedHeaders: ['Authorization: Bearer <PRO_API_KEY>', 'X-API-Key: <PRO_API_KEY>'],
        ...(env.POLAR_CHECKOUT_URL ? { checkoutUrl: env.POLAR_CHECKOUT_URL } : {}),
      },
    },
    rateLimit: {
      requestsPerMinute: rateLimitRpm,
      windowSeconds: 60,
    },
    restEndpoints: REST_X402_ENDPOINTS.map((ep) => ({
      path: ep.path,
      methods: ep.methods,
      toolName: ep.toolName,
      priceUsd: ep.priceUsd,
      atomicAmountUsdc: ep.atomicAmountUsdc,
      description: ep.description,
    })),
    pricingSchedule: STATIC_PRICING_SCHEDULE,
  };

  if (args.includeExamples === true) {
    output.handshakeExamples = {
      x402Flow: [
        '1. Send POST /mcp (or POST/GET /api/v1/scrub | /api/v1/audit-commerce | /api/v1/audit-solidity).',
        '2. Receive HTTP 402 with Base64 JSON in PAYMENT-REQUIRED header and x402 accepts[0].',
        '3. Sign EIP-3009 USDC authorization for accepts[0].amount / maxAmountRequired to accepts[0].payTo.',
        '4. Retry request with PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (x402 v1) header set to Base64 JSON payload.',
        '5. Receive HTTP 200 tool result plus PAYMENT-RESPONSE settlement receipt header.',
      ],
      proApiKeyFlow: [
        'Attach header "Authorization: Bearer <YOUR_POLAR_PRO_KEY>" to POST /mcp or /api/v1/* to bypass HTTP 402 per-call micropayments.',
      ],
    };
  }

  return output;
}

export function runEstimateToolCost(
  rawArgs: Record<string, unknown> | undefined,
  env: Env
): Record<string, unknown> {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    throw new ToolParamsError('Arguments must be an object containing "toolName".');
  }
  const toolName = rawArgs.toolName;
  if (typeof toolName !== 'string' || !toolName.trim()) {
    throw new ToolParamsError('Parameter "toolName" is required and must be a non-empty string.');
  }

  const preview =
    rawArgs.argumentsPreview !== undefined
      ? (rawArgs.argumentsPreview as Record<string, unknown>)
      : undefined;
  if (preview !== undefined && (typeof preview !== 'object' || Array.isArray(preview) || preview === null)) {
    throw new ToolParamsError('Parameter "argumentsPreview" must be a JSON object when provided.');
  }

  const quote = quoteToolInvocation(toolName, preview, env);
  if (!quote) {
    throw new ToolParamsError(
      `Unknown tool "${toolName}". Valid tools: ${REGISTERED_TOOL_NAMES.join(', ')}.`
    );
  }

  const payToConfigured = Boolean(
    env.X402_PAYTO_ADDRESS && /^0x[0-9a-fA-F]{40}$/.test(env.X402_PAYTO_ADDRESS.trim())
  );

  return {
    toolName: quote.toolName,
    isFree: quote.isFree,
    tier: quote.tier,
    priceUsd: quote.priceUsd,
    atomicAmountUsdc: quote.atomicAmountUsdc,
    decimals: quote.decimals,
    network: quote.network,
    chainId: quote.chainId,
    assetContract: quote.assetContract,
    description: quote.description,
    payToConfigured,
    proSubscriptionBypassAvailable: true,
  };
}
