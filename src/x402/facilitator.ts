/**
 * EdgeGuard MCP Server — x402 Base USDC Challenge & Facilitator Abstraction (`src/x402/facilitator.ts`)
 *
 * Interoperable with both x402 v1 (`X-PAYMENT` / `X-PAYMENT-RESPONSE`) and
 * x402 v2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`).
 */

import type {
  Env,
  JsonRpcId,
  PaymentVerifier,
  SettlePaymentResult,
  ToolCostQuote,
  VerifyPaymentResult,
  X402AcceptOption,
  X402ClientPayload,
  X402PaymentRequirements,
} from '../types.ts';
import { JSON_RPC_CODES } from '../types.ts';
import { sha256Hex } from '../auth/apiKey.ts';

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
  payToAddress: string
): X402AcceptOption {
  const baseResource = requestUrl.split('?')[0];
  return {
    scheme: 'exact',
    network: quote.network,
    chainId: quote.chainId,
    maxAmountRequired: quote.atomicAmountUsdc,
    resource: `${baseResource}#tools/call/${quote.toolName}`,
    description: quote.description,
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

  // Dual-compatible payload: valid JSON-RPC 2.0 error AND top-level x402 fields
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

    let res: Response;
    try {
      res = await this.fetchImpl(`${this.facilitatorBaseUrl}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          x402Version: 1,
          paymentHeader,
          paymentRequirements: requirement,
        }),
      });
    } catch (err) {
      return {
        isValid: false,
        invalidReason: `facilitator_unreachable: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (!res.ok) {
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
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.facilitatorBaseUrl}/settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          x402Version: 1,
          paymentHeader,
          paymentRequirements: requirement,
        }),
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
      network: data.network || data.networkId || requirement.network,
      payer: data.payer,
      settledAmount: requirement.maxAmountRequired,
    };
  }
}

/**
 * Deterministic Mock / Sandbox Facilitator Verifier (`X402_FACILITATOR_MODE = "mock"`):
 * Performs full structural, network, recipient, asset, amount, timestamp, signature format,
 * and anti-replay validation for offline CI and sandbox integration testing.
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

    if (!parsed || typeof parsed !== 'object' || parsed.scheme !== 'exact') {
      return { isValid: false, invalidReason: 'unsupported_payment_scheme' };
    }

    if (
      parsed.network !== requirement.network &&
      parsed.network !== requirement.chainId
    ) {
      return {
        isValid: false,
        invalidReason: `network_mismatch: expected ${requirement.network}, got ${String(parsed.network)}`,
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

    if (auth.asset && auth.asset.toLowerCase() !== requirement.asset.toLowerCase()) {
      return { isValid: false, invalidReason: 'asset_contract_mismatch' };
    }

    let paidValue: bigint;
    try {
      paidValue = BigInt(auth.value);
    } catch {
      return { isValid: false, invalidReason: 'invalid_atomic_amount' };
    }

    const requiredValue = BigInt(requirement.maxAmountRequired);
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
      settledAmount: requirement.maxAmountRequired,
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
