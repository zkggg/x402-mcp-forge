/**
 * EdgeGuard MCP Server — x402 Base USDC Challenge & Facilitator Abstraction (`src/x402/facilitator.ts`)
 *
 * Interoperable with both x402 v1 (`X-PAYMENT` / `X-PAYMENT-RESPONSE` / HTTP 402 JSON body) and
 * x402 v2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` / `extensions.bazaar`).
 */

import type {
  Env,
  JsonRpcId,
  PaymentVerifier,
  SettlePaymentResult,
  ToolCostQuote,
  VerifyPaymentResult,
  X402AcceptOption,
  X402BazaarExtension,
  X402ClientPayload,
  X402PaymentRequirements,
  X402V2AcceptOption,
  X402V2PaymentRequired,
} from '../types.ts';
import { JSON_RPC_CODES } from '../types.ts';
import { sha256Hex } from '../auth/apiKey.ts';
import type { PaidToolName, RestX402EndpointSpec } from './pricing.ts';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function encodeBase64Json(obj: unknown): string {
  const bytes = encoder.encode(JSON.stringify(obj));
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Json<T = unknown>(b64: string): T {
  const normalized = b64.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return JSON.parse(decoder.decode(bytes)) as T;
}

export function extractPaymentHeader(request: Request): string | null {
  const v2 = request.headers.get('payment-signature');
  if (v2 && v2.trim().length > 0) return v2.trim();
  const v1 = request.headers.get('x-payment');
  if (v1 && v1.trim().length > 0) return v1.trim();
  return null;
}

export function buildX402AcceptOption(
  quote: ToolCostQuote,
  requestUrl: string,
  payToAddress: string,
  exactResourceUrl?: string
): X402AcceptOption {
  const baseResource = requestUrl.split('?')[0].split('#')[0];
  return {
    scheme: 'exact',
    network: quote.network,
    chainId: quote.chainId,
    maxAmountRequired: quote.atomicAmountUsdc,
    resource: exactResourceUrl ?? `${baseResource}#tools/call/${quote.toolName}`,
    description: quote.description.slice(0, 500),
    mimeType: 'application/json',
    payTo: payToAddress,
    maxTimeoutSeconds: 300,
    asset: quote.assetContract,
    extra: {
      name: 'USD Coin',
      version: '2',
      decimals: quote.decimals,
      priceUsd: quote.priceUsd,
      toolName: quote.toolName,
      tier: quote.tier,
    },
  };
}

export function buildHttp402Response(params: {
  id: JsonRpcId;
  requirement: X402AcceptOption;
  reason: string;
  polarCheckoutUrl?: string;
  corsHeaders?: Record<string, string>;
}): Response {
  const paymentRequirements: X402PaymentRequirements = {
    x402Version: 1,
    error: params.reason,
    accepts: [params.requirement],
    ...(params.polarCheckoutUrl ? { polarSubscribeUrl: params.polarCheckoutUrl } : {}),
  };

  const encodedRequirementHeader = encodeBase64Json(paymentRequirements);

  // Dual-compatible MCP JSON-RPC 2.0 error AND top-level x402 fields
  const body = {
    jsonrpc: '2.0' as const,
    id: params.id,
    error: {
      code: JSON_RPC_CODES.PAYMENT_REQUIRED,
      message: params.reason,
      data: paymentRequirements,
    },
    x402Version: 1,
    accepts: paymentRequirements.accepts,
  };

  return new Response(JSON.stringify(body), {
    status: 402,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'PAYMENT-REQUIRED': encodedRequirementHeader,
      ...(params.corsHeaders || {}),
    },
  });
}

interface RestEndpointSampleDescriptor {
  sampleParams: Record<string, string>;
  sampleBody: Record<string, unknown>;
  paramSchemaProperties: Record<string, Record<string, unknown>>;
  requiredFields: string[];
  outputExample: Record<string, unknown>;
}

function getRestEndpointSampleDescriptor(toolName: PaidToolName): RestEndpointSampleDescriptor {
  if (toolName === 'scrub_pii_secrets') {
    return {
      sampleParams: {
        text: 'Contact alice@acme.example or +1-415-555-0199 regarding USD 25,000.',
        mode: 'scrub',
      },
      sampleBody: {
        mode: 'scrub',
        text: 'Contact alice@acme.example or +1-415-555-0199 regarding USD 25,000.',
      },
      paramSchemaProperties: {
        text: {
          type: 'string',
          minLength: 1,
          maxLength: 200000,
          description: 'Plaintext to redact (scrub mode) or placeholder text to restore (rehydrate mode).',
        },
        mode: {
          type: 'string',
          enum: ['scrub', 'rehydrate'],
          description: 'Operation mode: "scrub" (default) or "rehydrate".',
        },
        vaultToken: {
          type: 'string',
          description: 'Optional stateless AES-256-GCM encrypted vault token from a prior scrub call.',
        },
      },
      requiredFields: ['text'],
      outputExample: {
        mode: 'scrub',
        originalLength: 67,
        scrubbedLength: 53,
        scrubbedText: 'Contact [EMAIL_1] or [PHONE_1] regarding [AMOUNT_1].',
        stats: {
          totalOccurrences: 3,
          uniqueEntities: 3,
          exemptedCount: 0,
          elapsedMs: 0.42,
        },
      },
    };
  }

  if (toolName === 'audit_commerce_compliance') {
    const sampleHtml =
      '<html><head><link rel="icon" href="/favicon.ico"></head><body><span class="price">$24.00</span><footer>100 Market St, Suite 200, San Francisco, CA 94105 | support@shop.example | (415) 555-0140 Mon-Fri 9am-5pm PST</footer></body></html>';
    return {
      sampleParams: {
        pageUrl: 'https://shop.example/products/ceramic-mug',
        html: sampleHtml,
      },
      sampleBody: {
        pageUrl: 'https://shop.example/products/ceramic-mug',
        html: sampleHtml,
      },
      paramSchemaProperties: {
        pageUrl: {
          type: 'string',
          minLength: 8,
          description: 'Full HTTP/HTTPS URL of the audited storefront or product page.',
        },
        html: {
          type: 'string',
          minLength: 1,
          maxLength: 350000,
          description: 'Raw HTML source of the audited storefront or product page.',
        },
        robotsTxt: {
          type: 'string',
          description: 'Optional /robots.txt content to verify Googlebot crawl permissions.',
        },
      },
      requiredFields: ['pageUrl', 'html'],
      outputExample: {
        domain: 'shop.example',
        pageUrl: 'https://shop.example/products/ceramic-mug',
        score: 86,
        readyForAppeal: false,
        counts: { fail: 1, warn: 1, pass: 20, total: 22 },
      },
    };
  }

  const sampleSolidity =
    'pragma solidity 0.8.24; contract Vault { mapping(address => uint256) public balances; function withdraw(uint256 amt) external { (bool ok, ) = msg.sender.call{value: amt}(""); require(ok); balances[msg.sender] -= amt; } }';
  return {
    sampleParams: {
      sourceCode: sampleSolidity,
      minSeverity: 'low',
    },
    sampleBody: {
      sourceCode: sampleSolidity,
      minSeverity: 'low',
    },
    paramSchemaProperties: {
      sourceCode: {
        type: 'string',
        minLength: 1,
        maxLength: 150000,
        description: 'Solidity (.sol) smart contract source code to statically audit.',
      },
      contractName: {
        type: 'string',
        description: 'Optional target contract name filter.',
      },
      minSeverity: {
        type: 'string',
        enum: ['informational', 'low', 'medium', 'high', 'critical'],
        description: 'Minimum severity threshold to include in findings (default "low").',
      },
    },
    requiredFields: ['sourceCode'],
    outputExample: {
      pragmaVersion: '0.8.24',
      checkedArithmeticByDefault: true,
      lineCount: 1,
      riskSummary: {
        critical: 0,
        high: 1,
        medium: 0,
        low: 0,
        informational: 0,
        totalFindings: 1,
        readinessVerdict: 'BLOCK_DEPLOY_CRITICAL_HIGH',
      },
    },
  };
}

/**
 * Builds the official x402 v2 `extensions.bazaar` discovery block (`info` + Draft 2020-12 `schema`)
 * matching the exact HTTP verb (`GET` query-parameter shape vs. `POST` JSON-body shape) probed by
 * Coinbase CDP `POST https://api.cdp.coinbase.com/platform/v2/x402/validate`.
 */
export function buildRestBazaarExtension(
  toolName: PaidToolName,
  httpMethod: string
): X402BazaarExtension {
  const normalizedMethod = httpMethod.toUpperCase() === 'GET' ? 'GET' : 'POST';
  const desc = getRestEndpointSampleDescriptor(toolName);

  if (normalizedMethod === 'GET') {
    return {
      info: {
        input: {
          type: 'http',
          method: 'GET',
          queryParams: desc.sampleParams,
        },
        output: {
          type: 'json',
          example: desc.outputExample,
        },
      },
      schema: {
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        type: 'object',
        properties: {
          input: {
            type: 'object',
            properties: {
              type: { type: 'string', const: 'http' },
              method: { type: 'string', enum: ['GET', 'HEAD', 'DELETE'] },
              queryParams: {
                type: 'object',
                properties: desc.paramSchemaProperties,
                required: desc.requiredFields,
              },
              headers: {
                type: 'object',
                additionalProperties: { type: 'string' },
              },
            },
            required: ['type', 'method', 'queryParams'],
            additionalProperties: false,
          },
          output: {
            type: 'object',
            properties: {
              type: { type: 'string' },
              example: { type: 'object' },
            },
            required: ['type'],
          },
        },
        required: ['input'],
      },
    };
  }

  return {
    info: {
      input: {
        type: 'http',
        method: 'POST',
        bodyType: 'json',
        body: desc.sampleBody,
      },
      output: {
        type: 'json',
        example: desc.outputExample,
      },
    },
    schema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        input: {
          type: 'object',
          properties: {
            type: { type: 'string', const: 'http' },
            method: { type: 'string', enum: ['POST', 'PUT', 'PATCH'] },
            bodyType: { type: 'string', enum: ['json', 'form-data', 'text'] },
            body: {
              type: 'object',
              properties: desc.paramSchemaProperties,
              required: desc.requiredFields,
            },
            queryParams: {
              type: 'object',
              additionalProperties: { type: 'string' },
            },
            headers: {
              type: 'object',
              additionalProperties: { type: 'string' },
            },
          },
          required: ['type', 'method', 'bodyType', 'body'],
          additionalProperties: false,
        },
        output: {
          type: 'object',
          properties: {
            type: { type: 'string' },
            example: { type: 'object' },
          },
          required: ['type'],
        },
      },
      required: ['input'],
    },
  };
}

/**
 * Builds a dual-stack x402 v1 + v2 HTTP 402 response for direct REST endpoints (`/api/v1/*`):
 *   - `PAYMENT-REQUIRED` header: Standard Base64 JSON encoding of x402 v2 `PaymentRequired`
 *     with CAIP-2 `network` (`eip155:8453`), `amount`, `resource` (`description <= 500` chars),
 *     and `extensions.bazaar` (`info` + Draft 2020-12 `schema`).
 *   - HTTP 402 JSON body: Standard x402 v1 envelope (`x402Version: 1`, `accepts[0].network: "base"`,
 *     `accepts[0].maxAmountRequired`, `accepts[0].outputSchema`) for legacy v1 client compatibility.
 */
export function buildRestHttp402Response(params: {
  spec: RestX402EndpointSpec;
  quote: ToolCostQuote;
  requestUrl: string;
  httpMethod: string;
  payToAddress: string;
  reason: string;
  polarCheckoutUrl?: string;
  corsHeaders?: Record<string, string>;
}): Response {
  const parsedUrl = new URL(params.requestUrl);
  const canonicalResourceUrl = `${parsedUrl.origin}${params.spec.path}`;
  const conciseDescription = params.spec.description.slice(0, 500);
  const normalizedMethod = params.httpMethod.toUpperCase() === 'GET' ? 'GET' : 'POST';
  const bazaarExt = buildRestBazaarExtension(params.spec.toolName, normalizedMethod);
  const sampleDesc = getRestEndpointSampleDescriptor(params.spec.toolName);

  const v2Accept: X402V2AcceptOption = {
    scheme: 'exact',
    network: params.quote.chainId,
    amount: params.quote.atomicAmountUsdc,
    asset: params.quote.assetContract,
    payTo: params.payToAddress,
    maxTimeoutSeconds: 300,
    extra: {
      name: 'USD Coin',
      version: '2',
    },
  };

  const v2PaymentRequired: X402V2PaymentRequired = {
    x402Version: 2,
    error: params.reason,
    resource: {
      url: canonicalResourceUrl,
      description: conciseDescription,
      mimeType: 'application/json',
      serviceName: 'EdgeGuard MCP',
      tags: [...params.spec.tags],
    },
    accepts: [v2Accept],
    extensions: {
      bazaar: bazaarExt,
    },
  };

  const encodedV2Header = encodeBase64Json(v2PaymentRequired);

  const v1Body = {
    x402Version: 1 as const,
    error: params.reason,
    accepts: [
      {
        scheme: 'exact' as const,
        network: params.quote.network,
        maxAmountRequired: params.quote.atomicAmountUsdc,
        resource: canonicalResourceUrl,
        description: conciseDescription,
        mimeType: 'application/json',
        payTo: params.payToAddress,
        maxTimeoutSeconds: 300,
        asset: params.quote.assetContract,
        extra: {
          name: 'USD Coin',
          version: '2',
        },
        outputSchema: {
          input:
            normalizedMethod === 'GET'
              ? {
                  type: 'http',
                  method: 'GET',
                  queryParams: sampleDesc.paramSchemaProperties,
                }
              : {
                  type: 'http',
                  method: 'POST',
                  bodyType: 'json',
                  bodyFields: sampleDesc.paramSchemaProperties,
                },
          output: sampleDesc.outputExample,
        },
      },
    ],
    ...(params.polarCheckoutUrl ? { polarSubscribeUrl: params.polarCheckoutUrl } : {}),
  };

  return new Response(JSON.stringify(v1Body), {
    status: 402,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'PAYMENT-REQUIRED': encodedV2Header,
      ...(params.corsHeaders || {}),
    },
  });
}

/**
 * Bounded in-isolate replay guard preventing reuse of the same EIP-3009 authorization nonce.
 */
export class PaymentReplayGuard {
  private readonly usedNonces: Map<string, number>;
  private readonly maxEntries: number;

  constructor(maxEntries: number = 4096) {
    this.usedNonces = new Map();
    this.maxEntries = maxEntries;
  }

  has(nonceKey: string): boolean {
    return this.usedNonces.has(nonceKey);
  }

  record(nonceKey: string, nowMs: number = Date.now()): void {
    if (this.usedNonces.size >= this.maxEntries) {
      const oldest = this.usedNonces.keys().next().value;
      if (oldest !== undefined) this.usedNonces.delete(oldest);
    }
    this.usedNonces.set(nonceKey, nowMs);
  }

  clear(): void {
    this.usedNonces.clear();
  }
}

export const sharedReplayGuard = new PaymentReplayGuard();

function buildFacilitatorRequestBody(
  paymentHeader: string,
  requirement: X402AcceptOption
): Record<string, unknown> {
  try {
    const decoded = decodeBase64Json<Partial<X402ClientPayload>>(paymentHeader);
    if (decoded && typeof decoded === 'object' && decoded.x402Version === 2) {
      return {
        x402Version: 2,
        paymentPayload: decoded,
        paymentRequirements: {
          scheme: requirement.scheme,
          network: requirement.chainId,
          amount: requirement.amount || requirement.maxAmountRequired,
          asset: requirement.asset,
          payTo: requirement.payTo,
          maxTimeoutSeconds: requirement.maxTimeoutSeconds,
          extra: {
            name: requirement.extra.name,
            version: requirement.extra.version,
          },
        },
      };
    }
  } catch {
    // Fall back to v1 wire envelope below so the facilitator returns a structured invalidReason
  }

  return {
    x402Version: 1,
    paymentHeader,
    paymentRequirements: requirement,
  };
}

/**
 * Production Facilitator Verifier: delegates signature verification & on-chain EIP-3009
 * gasless USDC settlement to a configured x402 Facilitator (`/verify` and `/settle`).
 */
export class HttpFacilitatorVerifier implements PaymentVerifier {
  readonly mode = 'facilitator' as const;
  private readonly facilitatorBaseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly replayGuard: PaymentReplayGuard;

  constructor(
    facilitatorBaseUrl: string,
    options?: { fetchImpl?: typeof fetch; replayGuard?: PaymentReplayGuard }
  ) {
    this.facilitatorBaseUrl = facilitatorBaseUrl.replace(/\/+$/, '');
    this.fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.replayGuard = options?.replayGuard ?? sharedReplayGuard;
  }

  async verify(paymentHeader: string, requirement: X402AcceptOption): Promise<VerifyPaymentResult> {
    if (!this.facilitatorBaseUrl) {
      return { isValid: false, invalidReason: 'facilitator_url_not_configured' };
    }

    const headerFingerprint = await sha256Hex(paymentHeader);
    if (this.replayGuard.has(headerFingerprint)) {
      return { isValid: false, invalidReason: 'replay_detected' };
    }

    const requestBody = buildFacilitatorRequestBody(paymentHeader, requirement);

    let res: Response;
    try {
      res = await this.fetchImpl(`${this.facilitatorBaseUrl}/verify`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': 'EdgeGuard-MCP/1.1.1',
        },
        body: JSON.stringify(requestBody),
      });
    } catch (err) {
      return {
        isValid: false,
        invalidReason: `facilitator_unreachable: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (!res.ok) {
      try {
        const errData = (await res.json()) as { invalidReason?: string; errorReason?: string };
        if (errData?.invalidReason || errData?.errorReason) {
          return {
            isValid: false,
            invalidReason: errData.invalidReason || errData.errorReason,
          };
        }
      } catch {
        // Ignore non-JSON error body
      }
      return { isValid: false, invalidReason: `facilitator_verify_http_${res.status}` };
    }

    const data = (await res.json()) as {
      isValid?: boolean;
      invalidReason?: string;
      payer?: string;
    };

    if (!data.isValid) {
      return {
        isValid: false,
        invalidReason: data.invalidReason || 'facilitator_rejected_payment',
      };
    }

    return {
      isValid: true,
      payer: data.payer,
      nonce: headerFingerprint,
    };
  }

  async settle(paymentHeader: string, requirement: X402AcceptOption): Promise<SettlePaymentResult> {
    const headerFingerprint = await sha256Hex(paymentHeader);
    const requestBody = buildFacilitatorRequestBody(paymentHeader, requirement);

    let res: Response;
    try {
      res = await this.fetchImpl(`${this.facilitatorBaseUrl}/settle`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': 'EdgeGuard-MCP/1.1.1',
        },
        body: JSON.stringify(requestBody),
      });
    } catch (err) {
      return {
        success: false,
        errorReason: `facilitator_settle_unreachable: ${err instanceof Error ? err.message : String(err)}`,
        network: requirement.network,
      };
    }

    if (!res.ok) {
      return {
        success: false,
        errorReason: `facilitator_settle_http_${res.status}`,
        network: requirement.network,
      };
    }

    const data = (await res.json()) as {
      success?: boolean;
      error?: string;
      errorReason?: string;
      txHash?: string;
      transaction?: string;
      network?: string;
      networkId?: string;
      payer?: string;
    };

    if (!data.success) {
      return {
        success: false,
        errorReason: data.errorReason || data.error || 'facilitator_settlement_failed',
        network: requirement.network,
      };
    }

    this.replayGuard.record(headerFingerprint);

    return {
      success: true,
      txHash: data.txHash || data.transaction || `0xsettled_${headerFingerprint.slice(0, 40)}`,
      network: data.network || data.networkId || requirement.chainId || requirement.network,
      payer: data.payer,
      settledAmount: requirement.amount || requirement.maxAmountRequired,
    };
  }
}

/**
 * Deterministic Mock / Sandbox Facilitator Verifier (`X402_FACILITATOR_MODE = "mock"`):
 * Performs full structural, network (v1 plain name or v2 CAIP-2), recipient, asset, amount,
 * timestamp, signature format, and anti-replay validation for offline CI and sandbox testing.
 */
export class MockFacilitatorVerifier implements PaymentVerifier {
  readonly mode = 'mock' as const;
  private readonly replayGuard: PaymentReplayGuard;
  private readonly nowSecondsFn: () => number;

  constructor(options?: { replayGuard?: PaymentReplayGuard; nowSecondsFn?: () => number }) {
    this.replayGuard = options?.replayGuard ?? sharedReplayGuard;
    this.nowSecondsFn = options?.nowSecondsFn ?? (() => Math.floor(Date.now() / 1000));
  }

  async verify(paymentHeader: string, requirement: X402AcceptOption): Promise<VerifyPaymentResult> {
    let parsed: X402ClientPayload;
    try {
      parsed = decodeBase64Json<X402ClientPayload>(paymentHeader);
    } catch {
      return { isValid: false, invalidReason: 'malformed_base64_payment_header' };
    }

    if (!parsed || typeof parsed !== 'object') {
      return { isValid: false, invalidReason: 'malformed_payment_payload' };
    }

    const effectiveScheme = parsed.scheme ?? parsed.accepted?.scheme;
    if (effectiveScheme !== 'exact') {
      return { isValid: false, invalidReason: 'unsupported_payment_scheme' };
    }

    const effectiveNetwork = parsed.network ?? parsed.accepted?.network;
    if (
      effectiveNetwork !== requirement.network &&
      effectiveNetwork !== requirement.chainId
    ) {
      return {
        isValid: false,
        invalidReason: `network_mismatch: expected ${requirement.chainId} (${requirement.network}), got ${String(effectiveNetwork)}`,
      };
    }

    const auth = parsed.payload?.authorization;
    const sig = parsed.payload?.signature;
    if (!auth || typeof auth !== 'object' || typeof sig !== 'string') {
      return { isValid: false, invalidReason: 'missing_authorization_or_signature' };
    }

    if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) {
      return { isValid: false, invalidReason: 'invalid_evm_signature_format' };
    }

    if (!/^0x[0-9a-fA-F]{40}$/.test(auth.from || '') || !/^0x[0-9a-fA-F]{40}$/.test(auth.to || '')) {
      return { isValid: false, invalidReason: 'invalid_authorization_addresses' };
    }

    if (auth.to.toLowerCase() !== requirement.payTo.toLowerCase()) {
      return { isValid: false, invalidReason: 'payto_recipient_mismatch' };
    }

    if (
      parsed.accepted?.payTo &&
      parsed.accepted.payTo.toLowerCase() !== requirement.payTo.toLowerCase()
    ) {
      return { isValid: false, invalidReason: 'accepted_payto_mismatch' };
    }

    const declaredAsset = auth.asset ?? parsed.accepted?.asset;
    if (declaredAsset && declaredAsset.toLowerCase() !== requirement.asset.toLowerCase()) {
      return { isValid: false, invalidReason: 'asset_contract_mismatch' };
    }

    let paidValue: bigint;
    try {
      paidValue = BigInt(auth.value);
    } catch {
      return { isValid: false, invalidReason: 'invalid_atomic_amount' };
    }

    const requiredValue = BigInt(requirement.amount || requirement.maxAmountRequired);
    if (paidValue < requiredValue) {
      return {
        isValid: false,
        invalidReason: `insufficient_amount: required ${requiredValue.toString()}, got ${paidValue.toString()}`,
      };
    }

    const nowSec = this.nowSecondsFn();
    const validBefore = Number(auth.validBefore);
    if (!Number.isFinite(validBefore) || validBefore <= nowSec) {
      return { isValid: false, invalidReason: 'authorization_expired' };
    }

    if (auth.validAfter !== undefined && Number(auth.validAfter) > nowSec) {
      return { isValid: false, invalidReason: 'authorization_not_yet_valid' };
    }

    if (!auth.nonce || typeof auth.nonce !== 'string' || auth.nonce.trim().length < 4) {
      return { isValid: false, invalidReason: 'missing_or_weak_nonce' };
    }

    const replayKey = `${auth.from.toLowerCase()}:${auth.nonce.trim()}`;
    if (this.replayGuard.has(replayKey)) {
      return { isValid: false, invalidReason: 'replay_detected' };
    }

    return {
      isValid: true,
      payer: auth.from,
      nonce: replayKey,
    };
  }

  async settle(paymentHeader: string, requirement: X402AcceptOption): Promise<SettlePaymentResult> {
    const check = await this.verify(paymentHeader, requirement);
    if (!check.isValid || !check.nonce) {
      return {
        success: false,
        errorReason: check.invalidReason || 'verification_failed_on_settle',
        network: requirement.network,
      };
    }

    this.replayGuard.record(check.nonce);
    const digest = await sha256Hex(`${paymentHeader}:${requirement.resource}`);
    return {
      success: true,
      txHash: `0x${digest}`,
      network: requirement.network,
      payer: check.payer,
      settledAmount: requirement.amount || requirement.maxAmountRequired,
    };
  }
}

export function createPaymentVerifier(
  env: Env,
  overrides?: { fetchImpl?: typeof fetch; replayGuard?: PaymentReplayGuard }
): PaymentVerifier {
  if (env.X402_FACILITATOR_MODE === 'mock') {
    return new MockFacilitatorVerifier({ replayGuard: overrides?.replayGuard });
  }
  return new HttpFacilitatorVerifier(env.X402_FACILITATOR_URL || '', {
    fetchImpl: overrides?.fetchImpl,
    replayGuard: overrides?.replayGuard,
  });
}
