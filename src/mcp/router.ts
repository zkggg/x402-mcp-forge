/**
 * EdgeGuard MCP Server — MCP Streamable HTTP (`2025-03-26`) Router (`src/mcp/router.ts`)
 */

import type {
  Env,
  JsonRpcErrorResponse,
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  PaymentVerifier,
} from '../types.ts';
import { JSON_RPC_CODES } from '../types.ts';
import { verifyProApiKey } from '../auth/apiKey.ts';
import {
  SlidingWindowRateLimiter,
  defaultRateLimiter,
} from '../security/rateLimiter.ts';
import { quoteToolInvocation } from '../x402/pricing.ts';
import {
  PaymentReplayGuard,
  buildHttp402Response,
  buildX402AcceptOption,
  createPaymentVerifier,
  encodeBase64Json,
  extractPaymentHeader,
} from '../x402/facilitator.ts';
import {
  ALL_MCP_TOOLS,
  executeRegisteredTool,
  validateToolCallBeforeBilling,
} from '../tools/registry.ts';
import { ToolParamsError } from '../tools/errors.ts';

const MAX_REQUEST_BODY_BYTES = 524_288; // 512 KiB
const DEFAULT_MCP_PROTOCOL_VERSION = '2025-03-26';
const SUPPORTED_MCP_PROTOCOL_VERSIONS = new Set([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
  '2025-11-25',
]);

export interface McpRouterDependencies {
  rateLimiter?: SlidingWindowRateLimiter;
  paymentVerifier?: PaymentVerifier;
  replayGuard?: PaymentReplayGuard;
  fetchImpl?: typeof fetch;
}

export function buildCorsHeaders(originHeader: string | null): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': originHeader || '*',
    'Access-Control-Allow-Methods': 'POST, GET, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':
      'Content-Type, Accept, Authorization, X-API-Key, Mcp-Session-Id, Last-Event-ID, PAYMENT-SIGNATURE, X-PAYMENT',
    'Access-Control-Expose-Headers':
      'Mcp-Session-Id, PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-EdgeGuard-Auth, X-RateLimit-Limit, X-RateLimit-Remaining, Retry-After',
    'Access-Control-Max-Age': '86400',
  };
}

export function validateOrigin(originHeader: string | null, env: Env): { ok: boolean; reason?: string } {
  if (!originHeader) {
    return { ok: true };
  }
  let parsed: URL;
  try {
    parsed = new URL(originHeader);
  } catch {
    return { ok: false, reason: 'Malformed Origin header.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'Unsupported Origin protocol.' };
  }

  if (env.ALLOWED_ORIGINS && env.ALLOWED_ORIGINS.trim().length > 0) {
    const allowed = new Set(
      env.ALLOWED_ORIGINS.split(',')
        .map((o) => o.trim().toLowerCase())
        .filter(Boolean)
    );
    if (!allowed.has('*') && !allowed.has(parsed.origin.toLowerCase())) {
      return { ok: false, reason: `Origin "${parsed.origin}" is not in ALLOWED_ORIGINS.` };
    }
  }
  return { ok: true };
}

function makeJsonRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: unknown
): JsonRpcErrorResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function formatMcpResponse(
  payload: JsonRpcResponse | JsonRpcResponse[],
  status: number,
  headers: Record<string, string>,
  preferSse: boolean
): Response {
  if (preferSse && status === 200) {
    const items = Array.isArray(payload) ? payload : [payload];
    const sseBody = items
      .map((item) => `event: message\ndata: ${JSON.stringify(item)}\n\n`)
      .join('');
    return new Response(sseBody, {
      status: 200,
      headers: {
        ...headers,
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
      },
    });
  }

  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...headers,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function clientPrefersSseOnly(request: Request): boolean {
  const url = new URL(request.url);
  if (url.searchParams.get('transport') === 'sse') return true;
  const accept = (request.headers.get('accept') || '').toLowerCase();
  return accept.includes('text/event-stream') && !accept.includes('application/json');
}

export function resolveClientRateKey(request: Request): string {
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp) return `ip:${cfIp.trim()}`;
  const xff = request.headers.get('x-forwarded-for');
  if (xff) return `ip:${xff.split(',')[0].trim()}`;
  const session = request.headers.get('mcp-session-id');
  if (session) return `sess:${session.trim().slice(0, 48)}`;
  return 'ip:anonymous-local';
}

export async function handleMcpHttpRequest(
  request: Request,
  env: Env,
  deps?: McpRouterDependencies
): Promise<Response> {
  const originHeader = request.headers.get('origin');
  const corsHeaders = buildCorsHeaders(originHeader);

  // 1. Origin validation (MCP Streamable HTTP DNS-rebinding & CORS guard)
  const originCheck = validateOrigin(originHeader, env);
  if (!originCheck.ok) {
    return new Response(
      JSON.stringify(
        makeJsonRpcError(null, JSON_RPC_CODES.FORBIDDEN_ORIGIN, originCheck.reason || 'Forbidden Origin')
      ),
      {
        status: 403,
        headers: {
          ...corsHeaders,
          'Content-Type': 'application/json; charset=utf-8',
        },
      }
    );
  }

  // 2. CORS Preflight
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  // 3. Stateless Session Termination
  if (request.method === 'DELETE') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  // 4. Stateless GET handling (405 Method Not Allowed per MCP Streamable HTTP spec)
  if (request.method === 'GET') {
    return new Response(
      JSON.stringify(
        makeJsonRpcError(
          null,
          JSON_RPC_CODES.METHOD_NOT_FOUND,
          'Stateless Streamable HTTP endpoint requires HTTP POST for JSON-RPC messages.'
        )
      ),
      {
        status: 405,
        headers: {
          ...corsHeaders,
          Allow: 'POST, DELETE, OPTIONS',
          'Content-Type': 'application/json; charset=utf-8',
        },
      }
    );
  }

  if (request.method !== 'POST') {
    return new Response(
      JSON.stringify(
        makeJsonRpcError(null, JSON_RPC_CODES.INVALID_REQUEST, `Unsupported HTTP method: ${request.method}`)
      ),
      {
        status: 405,
        headers: {
          ...corsHeaders,
          Allow: 'POST, DELETE, OPTIONS',
          'Content-Type': 'application/json; charset=utf-8',
        },
      }
    );
  }

  // 5. Sliding-window rate limit check
  const limiter = deps?.rateLimiter ?? defaultRateLimiter;
  const rpmLimit = Math.max(1, Number(env.RATE_LIMIT_RPM || 120) || 120);
  const rateRes = limiter.check(resolveClientRateKey(request), rpmLimit);
  const baseHeaders: Record<string, string> = {
    ...corsHeaders,
    'X-RateLimit-Limit': String(rateRes.limit),
    'X-RateLimit-Remaining': String(rateRes.remaining),
  };

  const incomingSessionId = request.headers.get('mcp-session-id');
  if (incomingSessionId && /^[\x21-\x7E]{1,128}$/.test(incomingSessionId)) {
    baseHeaders['Mcp-Session-Id'] = incomingSessionId;
  }

  if (!rateRes.allowed) {
    baseHeaders['Retry-After'] = String(rateRes.retryAfterSeconds);
    return new Response(
      JSON.stringify(
        makeJsonRpcError(
          null,
          JSON_RPC_CODES.RATE_LIMITED,
          `Rate limit exceeded (${rateRes.limit} requests/min). Retry after ${rateRes.retryAfterSeconds}s.`,
          { retryAfterSeconds: rateRes.retryAfterSeconds }
        )
      ),
      {
        status: 429,
        headers: {
          ...baseHeaders,
          'Content-Type': 'application/json; charset=utf-8',
        },
      }
    );
  }

  // 6. Body size guard & JSON parsing
  const contentLength = Number(request.headers.get('content-length') || 0);
  if (contentLength > MAX_REQUEST_BODY_BYTES) {
    return formatMcpResponse(
      makeJsonRpcError(
        null,
        JSON_RPC_CODES.INVALID_REQUEST,
        `Payload exceeds ${MAX_REQUEST_BODY_BYTES} bytes limit.`
      ),
      413,
      baseHeaders,
      false
    );
  }

  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).byteLength > MAX_REQUEST_BODY_BYTES) {
    return formatMcpResponse(
      makeJsonRpcError(
        null,
        JSON_RPC_CODES.INVALID_REQUEST,
        `Payload exceeds ${MAX_REQUEST_BODY_BYTES} bytes limit.`
      ),
      413,
      baseHeaders,
      false
    );
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(rawBody);
  } catch {
    return formatMcpResponse(
      makeJsonRpcError(null, JSON_RPC_CODES.PARSE_ERROR, 'Invalid JSON payload.'),
      400,
      baseHeaders,
      false
    );
  }

  const preferSse = clientPrefersSseOnly(request);

  // Reject empty batch array per JSON-RPC 2.0
  if (Array.isArray(parsedBody)) {
    if (parsedBody.length === 0) {
      return formatMcpResponse(
        makeJsonRpcError(null, JSON_RPC_CODES.INVALID_REQUEST, 'Empty JSON-RPC batch array.'),
        400,
        baseHeaders,
        false
      );
    }

    // If batch consists solely of notifications (no `id`), return 202 Accepted
    const hasAnyRequestWithId = parsedBody.some(
      (item) => item && typeof item === 'object' && 'id' in (item as Record<string, unknown>)
    );
    if (!hasAnyRequestWithId) {
      return new Response(null, { status: 202, headers: baseHeaders });
    }

    // Process batch sequentially; if any single item requires HTTP 402/401, return that HTTP status immediately
    const batchResponses: JsonRpcResponse[] = [];
    for (const item of parsedBody) {
      const singleOutcome = await dispatchSingleJsonRpc(item, request, env, baseHeaders, deps);
      if (singleOutcome.immediateHttpResponse) {
        return singleOutcome.immediateHttpResponse;
      }
      if (singleOutcome.rpcResponse) {
        batchResponses.push(singleOutcome.rpcResponse);
      }
    }
    return formatMcpResponse(batchResponses, 200, baseHeaders, preferSse);
  }

  const singleOutcome = await dispatchSingleJsonRpc(parsedBody, request, env, baseHeaders, deps);
  if (singleOutcome.immediateHttpResponse) {
    return singleOutcome.immediateHttpResponse;
  }
  if (!singleOutcome.rpcResponse) {
    // Pure notification (no `id`) -> 202 Accepted with empty body per MCP Streamable HTTP spec
    return new Response(null, { status: 202, headers: baseHeaders });
  }

  return formatMcpResponse(
    singleOutcome.rpcResponse,
    singleOutcome.httpStatus ?? 200,
    baseHeaders,
    preferSse
  );
}

interface SingleDispatchOutcome {
  rpcResponse?: JsonRpcResponse;
  httpStatus?: number;
  immediateHttpResponse?: Response;
}

async function dispatchSingleJsonRpc(
  rawMsg: unknown,
  request: Request,
  env: Env,
  responseHeaders: Record<string, string>,
  deps?: McpRouterDependencies
): Promise<SingleDispatchOutcome> {
  if (!rawMsg || typeof rawMsg !== 'object' || Array.isArray(rawMsg)) {
    return {
      rpcResponse: makeJsonRpcError(null, JSON_RPC_CODES.INVALID_REQUEST, 'JSON-RPC message must be an object.'),
      httpStatus: 400,
    };
  }

  const msg = rawMsg as Partial<JsonRpcRequest>;
  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined;
  const rpcId: JsonRpcId = hasId ? (msg.id as JsonRpcId) : null;

  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || msg.method.trim().length === 0) {
    return {
      rpcResponse: makeJsonRpcError(
        rpcId,
        JSON_RPC_CODES.INVALID_REQUEST,
        'Invalid JSON-RPC 2.0 envelope (requires jsonrpc="2.0" and string method).'
      ),
      httpStatus: 400,
    };
  }

  // Notifications carry no `id`
  if (!hasId) {
    return {};
  }

  const method = msg.method;

  // -------------------------------------------------------------------------
  // 1. `initialize`
  // -------------------------------------------------------------------------
  if (method === 'initialize') {
    const params =
      msg.params && typeof msg.params === 'object' && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : {};
    const requestedVersion =
      typeof params.protocolVersion === 'string' ? params.protocolVersion.trim() : '';
    const negotiatedVersion = SUPPORTED_MCP_PROTOCOL_VERSIONS.has(requestedVersion)
      ? requestedVersion
      : DEFAULT_MCP_PROTOCOL_VERSION;

    if (!responseHeaders['Mcp-Session-Id']) {
      responseHeaders['Mcp-Session-Id'] = crypto.randomUUID();
    }

    return {
      httpStatus: 200,
      rpcResponse: {
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          protocolVersion: negotiatedVersion,
          capabilities: {
            tools: {
              listChanged: false,
            },
          },
          serverInfo: {
            name: env.SERVER_NAME || 'edgeguard-mcp',
            version: env.SERVER_VERSION || '1.1.0',
          },
          instructions:
            'EdgeGuard MCP provides 2 free discovery tools (server_capabilities, estimate_tool_cost) and 3 deterministic security/compliance tools payable per call via x402 Base USDC or bypassed via Polar.sh Pro API Key.',
        },
      },
    };
  }

  // -------------------------------------------------------------------------
  // 2. `ping`
  // -------------------------------------------------------------------------
  if (method === 'ping') {
    return {
      httpStatus: 200,
      rpcResponse: {
        jsonrpc: '2.0',
        id: rpcId,
        result: {},
      },
    };
  }

  // -------------------------------------------------------------------------
  // 3. `tools/list` (Always Free)
  // -------------------------------------------------------------------------
  if (method === 'tools/list') {
    return {
      httpStatus: 200,
      rpcResponse: {
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          tools: ALL_MCP_TOOLS,
        },
      },
    };
  }

  // -------------------------------------------------------------------------
  // 4. `tools/call` (Free Discovery + Dual-Rail x402 / Polar.sh Pro Gating)
  // -------------------------------------------------------------------------
  if (method === 'tools/call') {
    if (!msg.params || typeof msg.params !== 'object' || Array.isArray(msg.params)) {
      return {
        httpStatus: 400,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.INVALID_PARAMS,
          'Method "tools/call" requires an object params payload containing "name".'
        ),
      };
    }

    const callParams = msg.params as { name?: unknown; arguments?: unknown };
    if (typeof callParams.name !== 'string' || !callParams.name.trim()) {
      return {
        httpStatus: 400,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.INVALID_PARAMS,
          'Parameter "params.name" must be a non-empty tool name string.'
        ),
      };
    }

    const toolName = callParams.name.trim();
    if (
      callParams.arguments !== undefined &&
      (typeof callParams.arguments !== 'object' ||
        callParams.arguments === null ||
        Array.isArray(callParams.arguments))
    ) {
      return {
        httpStatus: 400,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.INVALID_PARAMS,
          'Parameter "params.arguments" must be a JSON object when provided.'
        ),
      };
    }
    const toolArgs = callParams.arguments as Record<string, unknown> | undefined;

    // STEP A: Pre-billing argument validation (never charge on malformed inputs!)
    try {
      validateToolCallBeforeBilling(toolName, toolArgs);
    } catch (err) {
      if (err instanceof ToolParamsError) {
        return {
          httpStatus: 400,
          rpcResponse: makeJsonRpcError(
            rpcId,
            JSON_RPC_CODES.INVALID_PARAMS,
            err.message,
            err.details
          ),
        };
      }
      throw err;
    }

    // STEP B: Check API Key header (if caller supplied an API key, verify it strictly)
    const apiKeyAuth = await verifyProApiKey(request, env);
    if (apiKeyAuth.provided && !apiKeyAuth.authenticated) {
      return {
        httpStatus: 401,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.UNAUTHORIZED_API_KEY,
          apiKeyAuth.reason || 'Invalid API key.'
        ),
      };
    }

    // STEP C: Quote exact deterministic tool cost
    const quote = quoteToolInvocation(toolName, toolArgs, env);
    if (!quote) {
      return {
        httpStatus: 400,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.INVALID_PARAMS,
          `Unknown tool "${toolName}".`
        ),
      };
    }

    // Free tools OR authenticated Polar.sh Pro API Key subscribers execute immediately
    if (quote.isFree || apiKeyAuth.authenticated) {
      responseHeaders['X-EdgeGuard-Auth'] = apiKeyAuth.authenticated
        ? 'pro-api-key'
        : 'free-discovery';
      try {
        const result = await executeRegisteredTool(toolName, toolArgs, env);
        return {
          httpStatus: 200,
          rpcResponse: {
            jsonrpc: '2.0',
            id: rpcId,
            result,
          },
        };
      } catch (err) {
        if (err instanceof ToolParamsError) {
          return {
            httpStatus: 400,
            rpcResponse: makeJsonRpcError(rpcId, JSON_RPC_CODES.INVALID_PARAMS, err.message),
          };
        }
        return {
          httpStatus: 500,
          rpcResponse: makeJsonRpcError(
            rpcId,
            JSON_RPC_CODES.INTERNAL_ERROR,
            'Internal tool execution error.'
          ),
        };
      }
    }

    // STEP D: Paid Tool x402 Base USDC Challenge & Facilitator Settlement Flow
    const payToAddress = (env.X402_PAYTO_ADDRESS || '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(payToAddress)) {
      return {
        httpStatus: 503,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.BILLING_MISCONFIGURED,
          'Paid tool rail unavailable: merchant X402_PAYTO_ADDRESS is not configured on this Worker.'
        ),
      };
    }

    const requirement = buildX402AcceptOption(quote, request.url, payToAddress);
    const paymentHeader = extractPaymentHeader(request);

    if (!paymentHeader) {
      return {
        immediateHttpResponse: buildHttp402Response({
          id: rpcId,
          requirement,
          reason: `Payment Required: ${quote.priceUsd} USDC on ${quote.network} (x402) or valid Polar.sh Pro API Key.`,
          polarCheckoutUrl: env.POLAR_CHECKOUT_URL,
          corsHeaders: responseHeaders,
        }),
      };
    }

    const verifier =
      deps?.paymentVerifier ??
      createPaymentVerifier(env, {
        fetchImpl: deps?.fetchImpl,
        replayGuard: deps?.replayGuard,
      });

    const verifyRes = await verifier.verify(paymentHeader, requirement);
    if (!verifyRes.isValid) {
      return {
        immediateHttpResponse: buildHttp402Response({
          id: rpcId,
          requirement,
          reason: `x402 payment verification failed: ${verifyRes.invalidReason || 'invalid_payment'}`,
          polarCheckoutUrl: env.POLAR_CHECKOUT_URL,
          corsHeaders: responseHeaders,
        }),
      };
    }

    // Execute deterministic work BEFORE final settlement
    let toolResult;
    try {
      toolResult = await executeRegisteredTool(toolName, toolArgs, env);
    } catch (err) {
      if (err instanceof ToolParamsError) {
        return {
          httpStatus: 400,
          rpcResponse: makeJsonRpcError(rpcId, JSON_RPC_CODES.INVALID_PARAMS, err.message),
        };
      }
      return {
        httpStatus: 500,
        rpcResponse: makeJsonRpcError(
          rpcId,
          JSON_RPC_CODES.INTERNAL_ERROR,
          'Tool execution failed prior to settlement; payment was NOT settled.'
        ),
      };
    }

    const settleRes = await verifier.settle(paymentHeader, requirement);
    if (!settleRes.success) {
      return {
        immediateHttpResponse: buildHttp402Response({
          id: rpcId,
          requirement,
          reason: `x402 payment settlement failed: ${settleRes.errorReason || 'settlement_error'}`,
          polarCheckoutUrl: env.POLAR_CHECKOUT_URL,
          corsHeaders: responseHeaders,
        }),
      };
    }

    const receiptEncoded = encodeBase64Json({
      success: true,
      txHash: settleRes.txHash,
      network: settleRes.network,
      payer: settleRes.payer,
      settledAmount: settleRes.settledAmount || requirement.maxAmountRequired,
      toolName,
      tier: quote.tier,
    });

    responseHeaders['PAYMENT-RESPONSE'] = receiptEncoded;
    responseHeaders['X-PAYMENT-RESPONSE'] = receiptEncoded;
    responseHeaders['X-EdgeGuard-Auth'] = 'x402-usdc';

    return {
      httpStatus: 200,
      rpcResponse: {
        jsonrpc: '2.0',
        id: rpcId,
        result: toolResult,
      },
    };
  }

  return {
    httpStatus: 404,
    rpcResponse: makeJsonRpcError(
      rpcId,
      JSON_RPC_CODES.METHOD_NOT_FOUND,
      `Unsupported MCP JSON-RPC method "${method}".`
    ),
  };
}
