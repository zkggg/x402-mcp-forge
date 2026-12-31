/**
 * EdgeGuard MCP Server — Direct REST x402 Bazaar & OpenAPI 3.1 Discovery Router (`src/rest/router.ts`)
 *
 * Exposes `GET /openapi.json` (x402scan / @agentcash/discovery OpenAPI 3.1.0 contract) plus
 * `POST` and `GET` endpoints for autonomous HTTP x402 buyers and Coinbase CDP x402 Bazaar
 * auto-validation (`POST https://api.cdp.coinbase.com/platform/v2/x402/validate`):
 *   - `GET /openapi.json`               -> OpenAPI 3.1.0 discovery document (`x-payment-info` + `x-guidance`)
 *   - `POST/GET /api/v1/scrub`          -> `scrub_pii_secrets` ($0.002 USDC)
 *   - `POST/GET /api/v1/audit-commerce` -> `audit_commerce_compliance` ($0.005 USDC)
 *   - `POST/GET /api/v1/audit-solidity` -> `preflight_solidity_audit` ($0.005 USDC)
 */

import type { Env } from '../types.ts';
import { verifyProApiKey } from '../auth/apiKey.ts';
import {
  type McpRouterDependencies,
  buildCorsHeaders,
  resolveClientRateKey,
  validateOrigin,
} from '../mcp/router.ts';
import { defaultRateLimiter } from '../security/rateLimiter.ts';
import {
  type PaidToolName,
  type RestX402EndpointSpec,
  quoteRestEndpointInvocation,
  resolveRestX402Endpoint,
} from '../x402/pricing.ts';
import {
  buildRestHttp402Response,
  buildX402AcceptOption,
  createPaymentVerifier,
  encodeBase64Json,
  extractPaymentHeader,
} from '../x402/facilitator.ts';
import {
  executeRegisteredTool,
  validateToolCallBeforeBilling,
} from '../tools/registry.ts';
import { ToolParamsError } from '../tools/errors.ts';
import {
  OPENAPI_CONTACT_EMAIL,
  buildOpenApiDocument,
  formatAtomicUsdcToTrimmedUsd,
} from './openapi.ts';

export { OPENAPI_CONTACT_EMAIL, buildOpenApiDocument, formatAtomicUsdcToTrimmedUsd };

const MAX_REST_BODY_BYTES = 524_288; // 512 KiB

function jsonResponse(
  payload: unknown,
  status: number,
  headers: Record<string, string>
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...headers,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function parseJsonQueryParam(paramName: string, rawVal: string): unknown {
  try {
    return JSON.parse(rawVal);
  } catch {
    throw new ToolParamsError(`Query parameter "${paramName}" must be valid JSON.`);
  }
}

function parseStringListQueryParam(paramName: string, rawVal: string): string[] {
  const trimmed = rawVal.trim();
  if (trimmed.startsWith('[')) {
    const parsed = parseJsonQueryParam(paramName, trimmed);
    if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
      throw new ToolParamsError(
        `Query parameter "${paramName}" must be a comma-separated list or JSON array of strings.`
      );
    }
    return parsed;
  }
  return trimmed
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Maps URL query parameters on `GET /api/v1/*` requests into the canonical tool arguments object.
 */
export function parseRestQueryArgs(
  toolName: PaidToolName,
  searchParams: URLSearchParams
): Record<string, unknown> {
  const args: Record<string, unknown> = {};

  if (toolName === 'scrub_pii_secrets') {
    const text = searchParams.get('text');
    if (text !== null) args.text = text;
    const mode = searchParams.get('mode');
    if (mode !== null) args.mode = mode;
    const vaultToken = searchParams.get('vaultToken');
    if (vaultToken !== null) args.vaultToken = vaultToken;

    const categoriesRaw = searchParams.get('categories');
    if (categoriesRaw !== null && categoriesRaw.trim().length > 0) {
      args.categories = parseStringListQueryParam('categories', categoriesRaw);
    }

    const exemptRaw = searchParams.get('exemptPlaceholders');
    if (exemptRaw !== null && exemptRaw.trim().length > 0) {
      args.exemptPlaceholders = parseStringListQueryParam('exemptPlaceholders', exemptRaw);
    }

    const glossaryRaw = searchParams.get('glossary');
    if (glossaryRaw !== null && glossaryRaw.trim().length > 0) {
      args.glossary = parseJsonQueryParam('glossary', glossaryRaw);
    }

    const vaultStateRaw = searchParams.get('vaultState');
    if (vaultStateRaw !== null && vaultStateRaw.trim().length > 0) {
      args.vaultState = parseJsonQueryParam('vaultState', vaultStateRaw);
    }
    return args;
  }

  if (toolName === 'audit_commerce_compliance') {
    const pageUrl = searchParams.get('pageUrl');
    if (pageUrl !== null) args.pageUrl = pageUrl;
    const html = searchParams.get('html');
    if (html !== null) args.html = html;
    const robotsTxt = searchParams.get('robotsTxt');
    if (robotsTxt !== null) args.robotsTxt = robotsTxt;
    const jsonLdRaw = searchParams.get('jsonLd');
    if (jsonLdRaw !== null && jsonLdRaw.trim().length > 0) {
      args.jsonLd = parseJsonQueryParam('jsonLd', jsonLdRaw);
    }
    const policyPagesRaw = searchParams.get('policyPages');
    if (policyPagesRaw !== null && policyPagesRaw.trim().length > 0) {
      args.policyPages = parseJsonQueryParam('policyPages', policyPagesRaw);
    }
    const productsJsonRaw = searchParams.get('productsJson');
    if (productsJsonRaw !== null && productsJsonRaw.trim().length > 0) {
      args.productsJson = parseJsonQueryParam('productsJson', productsJsonRaw);
    }
    return args;
  }

  // preflight_solidity_audit
  const sourceCode = searchParams.get('sourceCode');
  if (sourceCode !== null) args.sourceCode = sourceCode;
  const contractName = searchParams.get('contractName');
  if (contractName !== null) args.contractName = contractName;
  const minSeverity = searchParams.get('minSeverity');
  if (minSeverity !== null) args.minSeverity = minSeverity;
  return args;
}

export function matchRestX402Endpoint(pathname: string): RestX402EndpointSpec | null {
  return resolveRestX402Endpoint(pathname);
}

export function handleOpenApiRequest(request: Request, env: Env): Response {
  const originHeader = request.headers.get('origin');
  const corsHeaders = buildCorsHeaders(originHeader);

  const originCheck = validateOrigin(originHeader, env);
  if (!originCheck.ok) {
    return jsonResponse(
      { error: 'Forbidden Origin', message: originCheck.reason || 'Forbidden Origin' },
      403,
      corsHeaders
    );
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return jsonResponse(
      {
        error: 'Method Not Allowed',
        message: 'Endpoint /openapi.json supports HTTP GET, HEAD, and OPTIONS.',
      },
      405,
      {
        ...corsHeaders,
        Allow: 'GET, HEAD, OPTIONS',
      }
    );
  }

  const doc = buildOpenApiDocument(request.url, env);
  const body = request.method === 'HEAD' ? null : JSON.stringify(doc, null, 2);
  return new Response(body, {
    status: 200,
    headers: {
      ...corsHeaders,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=60',
    },
  });
}

export async function handleRestX402Request(
  request: Request,
  spec: RestX402EndpointSpec,
  env: Env,
  deps?: McpRouterDependencies
): Promise<Response> {
  const originHeader = request.headers.get('origin');
  const corsHeaders = buildCorsHeaders(originHeader);

  // 1. Origin validation
  const originCheck = validateOrigin(originHeader, env);
  if (!originCheck.ok) {
    return jsonResponse(
      { error: 'Forbidden Origin', message: originCheck.reason || 'Forbidden Origin' },
      403,
      corsHeaders
    );
  }

  // 2. CORS preflight
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  // 3. Enforce GET / POST methods
  if (request.method !== 'GET' && request.method !== 'POST') {
    return jsonResponse(
      {
        error: 'Method Not Allowed',
        message: `Endpoint ${spec.path} supports HTTP GET and POST.`,
      },
      405,
      {
        ...corsHeaders,
        Allow: 'GET, POST, OPTIONS',
      }
    );
  }

  // 4. Sliding-window rate limit check
  const limiter = deps?.rateLimiter ?? defaultRateLimiter;
  const rpmLimit = Math.max(1, Number(env.RATE_LIMIT_RPM || 120) || 120);
  const rateRes = limiter.check(resolveClientRateKey(request), rpmLimit);
  const responseHeaders: Record<string, string> = {
    ...corsHeaders,
    'X-RateLimit-Limit': String(rateRes.limit),
    'X-RateLimit-Remaining': String(rateRes.remaining),
  };

  if (!rateRes.allowed) {
    responseHeaders['Retry-After'] = String(rateRes.retryAfterSeconds);
    return jsonResponse(
      {
        error: 'Too Many Requests',
        message: `Rate limit exceeded (${rateRes.limit} requests/min). Retry after ${rateRes.retryAfterSeconds}s.`,
        retryAfterSeconds: rateRes.retryAfterSeconds,
      },
      429,
      responseHeaders
    );
  }

  // 5. Check Polar.sh Pro API Key (if supplied, verify strictly)
  const apiKeyAuth = await verifyProApiKey(request, env);
  if (apiKeyAuth.provided && !apiKeyAuth.authenticated) {
    return jsonResponse(
      {
        error: 'Unauthorized',
        message: apiKeyAuth.reason || 'Invalid API key.',
      },
      401,
      responseHeaders
    );
  }

  const quote = quoteRestEndpointInvocation(spec, env);
  const parsedUrl = new URL(request.url);
  const canonicalResourceUrl = `${parsedUrl.origin}${spec.path}`;
  const payToAddress = (env.X402_PAYTO_ADDRESS || '').trim();
  const paymentHeader = extractPaymentHeader(request);

  // 6. x402 Challenge & Read-Only Payment Verification (prior to input parsing so bare probes return 402!)
  let verifier = deps?.paymentVerifier;
  const requirement = buildX402AcceptOption(
    quote,
    request.url,
    payToAddress,
    canonicalResourceUrl
  );
  requirement.amount = quote.atomicAmountUsdc;

  if (!apiKeyAuth.authenticated) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(payToAddress)) {
      return jsonResponse(
        {
          error: 'Billing Misconfigured',
          message:
            'Paid endpoint unavailable: merchant X402_PAYTO_ADDRESS is not configured on this Worker.',
        },
        503,
        responseHeaders
      );
    }

    if (!paymentHeader) {
      return buildRestHttp402Response({
        spec,
        quote,
        requestUrl: request.url,
        httpMethod: request.method,
        payToAddress,
        reason: `Payment Required: ${quote.priceUsd} USDC on Base (${quote.chainId}) via x402 or valid Polar.sh Pro API Key.`,
        polarCheckoutUrl: env.POLAR_CHECKOUT_URL,
        corsHeaders: responseHeaders,
      });
    }

    verifier =
      verifier ??
      createPaymentVerifier(env, {
        fetchImpl: deps?.fetchImpl,
        replayGuard: deps?.replayGuard,
      });

    const verifyRes = await verifier.verify(paymentHeader, requirement);
    if (!verifyRes.isValid) {
      return buildRestHttp402Response({
        spec,
        quote,
        requestUrl: request.url,
        httpMethod: request.method,
        payToAddress,
        reason: `x402 payment verification failed: ${verifyRes.invalidReason || 'invalid_payment'}`,
        polarCheckoutUrl: env.POLAR_CHECKOUT_URL,
        corsHeaders: responseHeaders,
      });
    }
  }

  // 7. Parse & validate arguments BEFORE settling payment (bad inputs never burn a signed payment!)
  let toolArgs: Record<string, unknown>;
  try {
    if (request.method === 'GET') {
      toolArgs = parseRestQueryArgs(spec.toolName, parsedUrl.searchParams);
    } else {
      const contentLength = Number(request.headers.get('content-length') || 0);
      if (contentLength > MAX_REST_BODY_BYTES) {
        return jsonResponse(
          {
            error: 'Payload Too Large',
            message: `Payload exceeds ${MAX_REST_BODY_BYTES} bytes limit.`,
          },
          413,
          responseHeaders
        );
      }

      const rawBody = await request.text();
      if (new TextEncoder().encode(rawBody).byteLength > MAX_REST_BODY_BYTES) {
        return jsonResponse(
          {
            error: 'Payload Too Large',
            message: `Payload exceeds ${MAX_REST_BODY_BYTES} bytes limit.`,
          },
          413,
          responseHeaders
        );
      }

      if (rawBody.trim().length === 0) {
        toolArgs =
          Array.from(parsedUrl.searchParams.keys()).length > 0
            ? parseRestQueryArgs(spec.toolName, parsedUrl.searchParams)
            : {};
      } else {
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(rawBody);
        } catch {
          return jsonResponse(
            {
              error: 'Invalid JSON',
              message: 'Request body must be valid JSON.',
            },
            400,
            responseHeaders
          );
        }
        if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
          return jsonResponse(
            {
              error: 'Invalid Parameters',
              message: 'Request body must be a JSON object.',
            },
            400,
            responseHeaders
          );
        }
        toolArgs = parsedJson as Record<string, unknown>;
      }
    }

    validateToolCallBeforeBilling(spec.toolName, toolArgs);
  } catch (err) {
    if (err instanceof ToolParamsError) {
      return jsonResponse(
        {
          error: 'Invalid Parameters',
          toolName: spec.toolName,
          message: err.message,
          ...(err.details !== undefined ? { details: err.details } : {}),
        },
        400,
        responseHeaders
      );
    }
    throw err;
  }

  // 8. Execute deterministic engine BEFORE final settlement
  let structuredOutput: Record<string, unknown>;
  try {
    const toolRes = await executeRegisteredTool(spec.toolName, toolArgs, env);
    structuredOutput = (toolRes.structuredContent || {}) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof ToolParamsError) {
      return jsonResponse(
        {
          error: 'Invalid Parameters',
          toolName: spec.toolName,
          message: err.message,
        },
        400,
        responseHeaders
      );
    }
    return jsonResponse(
      {
        error: 'Internal Error',
        message: 'Tool execution failed prior to settlement; payment was NOT settled.',
      },
      500,
      responseHeaders
    );
  }

  // 9. Settle x402 payment (if not bypassed via Polar.sh Pro API Key)
  if (apiKeyAuth.authenticated) {
    responseHeaders['X-EdgeGuard-Auth'] = 'pro-api-key';
  } else {
    const activeVerifier =
      verifier ??
      createPaymentVerifier(env, {
        fetchImpl: deps?.fetchImpl,
        replayGuard: deps?.replayGuard,
      });

    const settleRes = await activeVerifier.settle(paymentHeader!, requirement);
    if (!settleRes.success) {
      return buildRestHttp402Response({
        spec,
        quote,
        requestUrl: request.url,
        httpMethod: request.method,
        payToAddress,
        reason: `x402 payment settlement failed: ${settleRes.errorReason || 'settlement_error'}`,
        polarCheckoutUrl: env.POLAR_CHECKOUT_URL,
        corsHeaders: responseHeaders,
      });
    }

    const settledAmount = settleRes.settledAmount || requirement.maxAmountRequired;
    const receiptEncoded = encodeBase64Json({
      success: true,
      transaction: settleRes.txHash || '',
      txHash: settleRes.txHash || '',
      network: quote.chainId,
      payer: settleRes.payer,
      amount: settledAmount,
      settledAmount,
      toolName: spec.toolName,
      tier: quote.tier,
    });

    responseHeaders['PAYMENT-RESPONSE'] = receiptEncoded;
    responseHeaders['X-PAYMENT-RESPONSE'] = receiptEncoded;
    responseHeaders['X-EdgeGuard-Auth'] = 'x402-usdc';
  }

  return jsonResponse(structuredOutput, 200, responseHeaders);
}
