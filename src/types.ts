/**
 * EdgeGuard MCP Server — Core Type Definitions (`src/types.ts`)
 * Pure TypeScript interfaces targeting Cloudflare Workers Web Standards Runtime.
 */

export interface FetcherLike {
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface Env {
  ASSETS?: FetcherLike;
  SERVER_NAME?: string;
  SERVER_VERSION?: string;
  X402_NETWORK?: string;
  X402_CHAIN_ID?: string;
  X402_USDC_CONTRACT?: string;
  X402_PAYTO_ADDRESS?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_MODE?: 'facilitator' | 'mock';
  PRO_API_KEY_HASH?: string;
  PRO_API_KEY_HMAC_SECRET?: string;
  VAULT_SECRET?: string;
  POLAR_CHECKOUT_URL?: string;
  RATE_LIMIT_RPM?: string;
  ALLOWED_ORIGINS?: string;
}

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown> | unknown[];
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export const JSON_RPC_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  UNAUTHORIZED_API_KEY: -32001,
  FORBIDDEN_ORIGIN: -32003,
  RATE_LIMITED: -32029,
  BILLING_MISCONFIGURED: -32050,
  PAYMENT_REQUIRED: -32402,
} as const;

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export interface McpToolResult {
  content: Array<{ type: 'text'; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

export interface ToolCostQuote {
  toolName: string;
  isFree: boolean;
  tier: string;
  priceUsd: string;
  atomicAmountUsdc: string;
  decimals: number;
  network: string;
  chainId: string;
  assetContract: string;
  description: string;
}

export interface X402AcceptOption {
  scheme: 'exact';
  network: string;
  chainId: string;
  maxAmountRequired: string;
  amount?: string;
  resource: string;
  description: string;
  mimeType: string;
  payTo: string;
  maxTimeoutSeconds: number;
  asset: string;
  extra: {
    name: string;
    version: string;
    decimals: number;
    priceUsd: string;
    toolName: string;
    tier: string;
  };
}

export interface X402PaymentRequirements {
  x402Version: 1;
  error: string;
  accepts: X402AcceptOption[];
  polarSubscribeUrl?: string;
}

export interface X402V2ResourceInfo {
  url: string;
  description: string;
  mimeType: string;
  serviceName?: string;
  tags?: string[];
}

export interface X402V2AcceptOption {
  scheme: 'exact';
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra: {
    name: string;
    version: string;
  };
}

export interface X402BazaarExtension {
  info: {
    input: Record<string, unknown>;
    output?: {
      type: string;
      example?: unknown;
    };
  };
  schema: Record<string, unknown>;
}

export interface X402V2PaymentRequired {
  x402Version: 2;
  error?: string;
  resource: X402V2ResourceInfo;
  accepts: X402V2AcceptOption[];
  extensions?: {
    bazaar?: X402BazaarExtension;
    [key: string]: unknown;
  };
}

export interface X402ClientPayload {
  x402Version: number;
  scheme?: string;
  network?: string;
  resource?: Record<string, unknown>;
  accepted?: {
    scheme?: string;
    network?: string;
    amount?: string;
    asset?: string;
    payTo?: string;
    maxTimeoutSeconds?: number;
    extra?: Record<string, unknown>;
  };
  payload: {
    signature: string;
    authorization: {
      from: string;
      to: string;
      value: string;
      validAfter?: string | number;
      validBefore: string | number;
      nonce: string;
      asset?: string;
    };
  };
  extensions?: Record<string, unknown>;
}

export interface VerifyPaymentResult {
  isValid: boolean;
  invalidReason?: string;
  payer?: string;
  nonce?: string;
}

export interface SettlePaymentResult {
  success: boolean;
  errorReason?: string;
  txHash?: string;
  network: string;
  payer?: string;
  settledAmount?: string;
}

export interface PaymentVerifier {
  readonly mode: 'facilitator' | 'mock';
  verify(paymentHeader: string, requirement: X402AcceptOption): Promise<VerifyPaymentResult>;
  settle(paymentHeader: string, requirement: X402AcceptOption): Promise<SettlePaymentResult>;
}
