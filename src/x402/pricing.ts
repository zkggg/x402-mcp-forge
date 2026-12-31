/**
 * EdgeGuard MCP Server — Pricing Catalog & Deterministic Tier Estimator (`src/x402/pricing.ts`)
 *
 * Base Mainnet USDC uses 6 decimal places:
 *   "1000"  = $0.001000 USDC
 *   "2000"  = $0.002000 USDC
 *   "5000"  = $0.005000 USDC
 *   "8000"  = $0.008000 USDC
 *   "10000" = $0.010000 USDC
 *   "15000" = $0.015000 USDC
 */

import type { Env, ToolCostQuote } from '../types.ts';

export const DEFAULT_BASE_USDC_CONTRACT = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const USDC_DECIMALS = 6;

export const REGISTERED_TOOL_NAMES = [
  'server_capabilities',
  'estimate_tool_cost',
  'scrub_pii_secrets',
  'audit_commerce_compliance',
  'preflight_solidity_audit',
] as const;

export type RegisteredToolName = (typeof REGISTERED_TOOL_NAMES)[number];

export function formatAtomicUsdcToUsd(atomicUnits: string): string {
  const raw = BigInt(atomicUnits || '0');
  const whole = raw / 1_000_000n;
  const frac = (raw % 1_000_000n).toString().padStart(6, '0');
  return `${whole.toString()}.${frac}`;
}

export function resolvePaymentNetworkConfig(env: Env): {
  network: string;
  chainId: string;
  assetContract: string;
} {
  return {
    network: (env.X402_NETWORK || 'base').trim(),
    chainId: (env.X402_CHAIN_ID || 'eip155:8453').trim(),
    assetContract: (env.X402_USDC_CONTRACT || DEFAULT_BASE_USDC_CONTRACT).trim(),
  };
}

/**
 * Deterministically computes the exact atomic USDC cost for any tool invocation
 * based on tool name and input payload dimensions.
 */
export function quoteToolInvocation(
  toolName: string,
  args: Record<string, unknown> | undefined,
  env: Env
): ToolCostQuote | null {
  const net = resolvePaymentNetworkConfig(env);
  const safeArgs = args && typeof args === 'object' ? args : {};

  if (toolName === 'server_capabilities' || toolName === 'estimate_tool_cost') {
    return {
      toolName,
      isFree: true,
      tier: 'free-discovery',
      priceUsd: '0.000000',
      atomicAmountUsdc: '0',
      decimals: USDC_DECIMALS,
      network: net.network,
      chainId: net.chainId,
      assetContract: net.assetContract,
      description: `Free discovery tool (${toolName})`,
    };
  }

  if (toolName === 'scrub_pii_secrets') {
    const mode = safeArgs.mode === 'rehydrate' ? 'rehydrate' : 'scrub';
    const textLen =
      typeof safeArgs.text === 'string'
        ? safeArgs.text.length
        : typeof safeArgs.characterCount === 'number'
          ? safeArgs.characterCount
          : 0;

    if (mode === 'rehydrate') {
      return {
        toolName,
        isFree: false,
        tier: 'rehydrate',
        priceUsd: formatAtomicUsdcToUsd('1000'),
        atomicAmountUsdc: '1000',
        decimals: USDC_DECIMALS,
        network: net.network,
        chainId: net.chainId,
        assetContract: net.assetContract,
        description: 'EdgeGuard MCP: scrub_pii_secrets (lossless placeholder re-hydration)',
      };
    }

    const isLarge = textLen > 8_000;
    const atomic = isLarge ? '5000' : '2000';
    return {
      toolName,
      isFree: false,
      tier: isLarge ? 'large-document' : 'standard',
      priceUsd: formatAtomicUsdcToUsd(atomic),
      atomicAmountUsdc: atomic,
      decimals: USDC_DECIMALS,
      network: net.network,
      chainId: net.chainId,
      assetContract: net.assetContract,
      description: isLarge
        ? 'EdgeGuard MCP: scrub_pii_secrets (large document > 8,000 chars)'
        : 'EdgeGuard MCP: scrub_pii_secrets (standard tier <= 8,000 chars)',
    };
  }

  if (toolName === 'audit_commerce_compliance') {
    const hasPolicyBundle =
      Boolean(safeArgs.policyPages && typeof safeArgs.policyPages === 'object') ||
      Boolean(safeArgs.productsJson) ||
      safeArgs.hasBundle === true;
    const atomic = hasPolicyBundle ? '10000' : '5000';
    return {
      toolName,
      isFree: false,
      tier: hasPolicyBundle ? 'multi-page-bundle' : 'single-page',
      priceUsd: formatAtomicUsdcToUsd(atomic),
      atomicAmountUsdc: atomic,
      decimals: USDC_DECIMALS,
      network: net.network,
      chainId: net.chainId,
      assetContract: net.assetContract,
      description: hasPolicyBundle
        ? 'EdgeGuard MCP: audit_commerce_compliance (5-layer storefront + policy/catalog bundle audit)'
        : 'EdgeGuard MCP: audit_commerce_compliance (single-page GMC & JSON-LD schema parity audit)',
    };
  }

  if (toolName === 'preflight_solidity_audit') {
    const lineCount =
      typeof safeArgs.sourceCode === 'string'
        ? safeArgs.sourceCode.split('\n').length
        : typeof safeArgs.lineCount === 'number'
          ? safeArgs.lineCount
          : 0;
    const isComplex = lineCount > 400;
    const atomic = isComplex ? '15000' : '8000';
    return {
      toolName,
      isFree: false,
      tier: isComplex ? 'complex-module' : 'standard-contract',
      priceUsd: formatAtomicUsdcToUsd(atomic),
      atomicAmountUsdc: atomic,
      decimals: USDC_DECIMALS,
      network: net.network,
      chainId: net.chainId,
      assetContract: net.assetContract,
      description: isComplex
        ? 'EdgeGuard MCP: preflight_solidity_audit (Trail of Bits static preflight > 400 LOC)'
        : 'EdgeGuard MCP: preflight_solidity_audit (Trail of Bits static preflight <= 400 LOC)',
    };
  }

  return null;
}

export const STATIC_PRICING_SCHEDULE = [
  {
    toolName: 'server_capabilities',
    category: 'discovery',
    isFree: true,
    tiers: [{ tier: 'free-discovery', condition: 'All requests', priceUsd: '0.000000', atomicUsdc: '0' }],
  },
  {
    toolName: 'estimate_tool_cost',
    category: 'discovery',
    isFree: true,
    tiers: [{ tier: 'free-discovery', condition: 'All requests', priceUsd: '0.000000', atomicUsdc: '0' }],
  },
  {
    toolName: 'scrub_pii_secrets',
    category: 'privacy-dlp',
    isFree: false,
    tiers: [
      { tier: 'rehydrate', condition: 'mode = "rehydrate"', priceUsd: '0.001000', atomicUsdc: '1000' },
      { tier: 'standard', condition: 'mode = "scrub", <= 8,000 chars', priceUsd: '0.002000', atomicUsdc: '2000' },
      { tier: 'large-document', condition: 'mode = "scrub", 8,001..200,000 chars', priceUsd: '0.005000', atomicUsdc: '5000' },
    ],
  },
  {
    toolName: 'audit_commerce_compliance',
    category: 'ecommerce-gmc',
    isFree: false,
    tiers: [
      { tier: 'single-page', condition: 'HTML + JSON-LD only', priceUsd: '0.005000', atomicUsdc: '5000' },
      { tier: 'multi-page-bundle', condition: 'Includes policyPages or productsJson', priceUsd: '0.010000', atomicUsdc: '10000' },
    ],
  },
  {
    toolName: 'preflight_solidity_audit',
    category: 'web3-security',
    isFree: false,
    tiers: [
      { tier: 'standard-contract', condition: '<= 400 lines of Solidity', priceUsd: '0.008000', atomicUsdc: '8000' },
      { tier: 'complex-module', condition: '401..4,000 lines of Solidity', priceUsd: '0.015000', atomicUsdc: '15000' },
    ],
  },
] as const;
