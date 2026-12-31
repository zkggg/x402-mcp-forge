/**
 * EdgeGuard MCP Server — Cloudflare Workers Entrypoint (`src/index.ts`)
 *
 * Zero-dependency pure TypeScript/ESM Worker serving:
 *   - `POST /mcp` (and `/v1/mcp`)                  : MCP Streamable HTTP (`2025-03-26`) + x402 Base USDC + Polar.sh API Key
 *   - `GET /openapi.json`                          : OpenAPI 3.1.0 discovery contract (`x402scan` / `@agentcash/discovery`)
 *   - `POST|GET /api/v1/scrub`                     : Direct REST x402 Bazaar endpoint (`scrub_pii_secrets`, $0.002 USDC)
 *   - `POST|GET /api/v1/audit-commerce`            : Direct REST x402 Bazaar endpoint (`audit_commerce_compliance`, $0.005 USDC)
 *   - `POST|GET /api/v1/audit-solidity`            : Direct REST x402 Bazaar endpoint (`preflight_solidity_audit`, $0.005 USDC)
 *   - `GET /health`                                : Readiness health endpoint
 *   - `GET /.well-known/mcp.json`                  : Machine-readable MCP & REST x402 discovery manifest
 *   - `GET /` & static files                       : Developer documentation portal via `env.ASSETS`
 */

import type { Env, ExecutionContextLike } from './types.ts';
import {
  type McpRouterDependencies,
  buildCorsHeaders,
  handleMcpHttpRequest,
} from './mcp/router.ts';
import {
  handleOpenApiRequest,
  handleRestX402Request,
  matchRestX402Endpoint,
} from './rest/router.ts';
import { ALL_MCP_TOOLS } from './tools/registry.ts';
import {
  REST_X402_ENDPOINTS,
  STATIC_PRICING_SCHEDULE,
  resolvePaymentNetworkConfig,
} from './x402/pricing.ts';

export function buildDynamicManifest(requestUrl: string, env: Env): Record<string, unknown> {
  const origin = new URL(requestUrl).origin;
  const net = resolvePaymentNetworkConfig(env);
  return {
    schemaVersion: '1.1',
    name: env.SERVER_NAME || 'edgeguard-mcp',
    displayName: 'EdgeGuard MCP Server',
    version: env.SERVER_VERSION || '1.1.1',
    description:
      'Deterministic zero-retention PII/secret scrubbing, 22-rule Google Merchant Center & JSON-LD compliance auditing, and Trail of Bits guided Solidity static security preflight over MCP Streamable HTTP and direct REST x402 endpoints.',
    protocolVersion: '2025-03-26',
    openApiEndpoint: `${origin}/openapi.json`,
    transport: {
      type: 'streamable-http',
      endpoint: `${origin}/mcp`,
    },
    restEndpoints: REST_X402_ENDPOINTS.map((ep) => ({
      path: ep.path,
      url: `${origin}${ep.path}`,
      methods: ep.methods,
      toolName: ep.toolName,
      priceUsd: ep.priceUsd,
      atomicAmountUsdc: ep.atomicAmountUsdc,
      description: ep.description,
    })),
    billing: {
      x402: {
        supported: true,
        versions: [1, 2],
        bazaarDiscoveryExtension: true,
        openApiDiscoveryEndpoint: `${origin}/openapi.json`,
        scheme: 'exact',
        network: net.network,
        chainId: net.chainId,
        asset: net.assetContract,
        assetSymbol: 'USDC',
        decimals: 6,
      },
      subscription: {
        provider: 'Polar.sh',
        monthlyUsd: '19.00',
        authHeaders: ['Authorization: Bearer <PRO_API_KEY>', 'X-API-Key: <PRO_API_KEY>'],
        ...(env.POLAR_CHECKOUT_URL ? { checkoutUrl: env.POLAR_CHECKOUT_URL } : {}),
      },
    },
    pricingSchedule: STATIC_PRICING_SCHEDULE,
    tools: ALL_MCP_TOOLS.map((t) => ({
      name: t.name,
      description: t.description,
      annotations: t.annotations,
    })),
  };
}

export function createEdgeGuardWorker(deps?: McpRouterDependencies) {
  return {
    async fetch(
      request: Request,
      env: Env = {},
      _ctx?: ExecutionContextLike
    ): Promise<Response> {
      const url = new URL(request.url);
      const pathname = url.pathname;
      const cors = buildCorsHeaders(request.headers.get('origin'));

      if (pathname === '/mcp' || pathname === '/v1/mcp') {
        return handleMcpHttpRequest(request, env, deps);
      }

      if (pathname === '/openapi.json') {
        return handleOpenApiRequest(request, env);
      }

      const restEndpointSpec = matchRestX402Endpoint(pathname);
      if (restEndpointSpec) {
        return handleRestX402Request(request, restEndpointSpec, env, deps);
      }

      if (pathname === '/health') {
        return new Response(
          JSON.stringify({
            status: 'ok',
            service: env.SERVER_NAME || 'edgeguard-mcp',
            version: env.SERVER_VERSION || '1.1.1',
            mcpEndpoint: `${url.origin}/mcp`,
            openApiEndpoint: `${url.origin}/openapi.json`,
            restEndpoints: REST_X402_ENDPOINTS.map((ep) => `${url.origin}${ep.path}`),
            protocolVersion: '2025-03-26',
          }),
          {
            status: 200,
            headers: {
              ...cors,
              'Content-Type': 'application/json; charset=utf-8',
            },
          }
        );
      }

      if (pathname === '/.well-known/mcp.json') {
        return new Response(
          JSON.stringify(buildDynamicManifest(request.url, env), null, 2),
          {
            status: 200,
            headers: {
              ...cors,
              'Content-Type': 'application/json; charset=utf-8',
            },
          }
        );
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      if (pathname === '/mcp-manifest.json') {
        return new Response(
          JSON.stringify(buildDynamicManifest(request.url, env), null, 2),
          {
            status: 200,
            headers: {
              ...cors,
              'Content-Type': 'application/json; charset=utf-8',
            },
          }
        );
      }

      return new Response(
        JSON.stringify({
          error: 'Not Found',
          mcpEndpoint: `${url.origin}/mcp`,
          openApiEndpoint: `${url.origin}/openapi.json`,
          restEndpoints: REST_X402_ENDPOINTS.map((ep) => `${url.origin}${ep.path}`),
          manifestEndpoint: `${url.origin}/.well-known/mcp.json`,
          healthEndpoint: `${url.origin}/health`,
        }),
        {
          status: 404,
          headers: {
            ...cors,
            'Content-Type': 'application/json; charset=utf-8',
          },
        }
      );
    },
  };
}

const worker = createEdgeGuardWorker();
export default worker;
