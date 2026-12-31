/**
 * EdgeGuard MCP Server — Polar.sh / Enterprise Pro API Key Verifier (`src/auth/apiKey.ts`)
 *
 * Uses Web Crypto SHA-256 + constant-time string comparison so plaintext subscriber keys
 * are never stored in Worker environment config. Also supports stateless HMAC-signed
 * tokens (`eg_pro_<unixExpiry>_<keyId>.<hexHmac>`) when PRO_API_KEY_HMAC_SECRET is set.
 */

import type { Env } from '../types.ts';

const encoder = new TextEncoder();

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(input));
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(message));
  const bytes = new Uint8Array(sig);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Constant-time comparison for equal-length ASCII/hex digests.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export interface ApiKeyAuthResult {
  provided: boolean;
  authenticated: boolean;
  keyFingerprint?: string;
  reason?: string;
}

export function extractRawApiKey(request: Request): string | null {
  const explicitHeader = request.headers.get('x-api-key');
  if (explicitHeader && explicitHeader.trim().length > 0) {
    return explicitHeader.trim();
  }
  const authHeader = request.headers.get('authorization');
  if (authHeader) {
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (match && match[1].trim().length > 0) {
      return match[1].trim();
    }
  }
  return null;
}

export async function verifyProApiKey(
  request: Request,
  env: Env,
  nowSeconds: number = Math.floor(Date.now() / 1000)
): Promise<ApiKeyAuthResult> {
  const rawKey = extractRawApiKey(request);
  if (!rawKey) {
    return { provided: false, authenticated: false };
  }

  // 1. Check against comma-separated SHA-256 hex digests in env.PRO_API_KEY_HASH
  const configuredHashes = (env.PRO_API_KEY_HASH || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter((h) => /^[0-9a-f]{64}$/.test(h));

  const candidateHash = await sha256Hex(rawKey);
  for (const allowedHash of configuredHashes) {
    if (constantTimeEqual(candidateHash, allowedHash)) {
      return {
        provided: true,
        authenticated: true,
        keyFingerprint: candidateHash.slice(0, 12),
      };
    }
  }

  // 2. Check optional stateless HMAC-signed subscription token: eg_pro_<expUnix>_<subId>.<hmacHex>
  if (env.PRO_API_KEY_HMAC_SECRET && rawKey.startsWith('eg_pro_')) {
    const dotIdx = rawKey.lastIndexOf('.');
    if (dotIdx > 7) {
      const payloadPart = rawKey.slice(0, dotIdx);
      const signatureHex = rawKey.slice(dotIdx + 1).toLowerCase();
      const segments = payloadPart.split('_');
      // Expected: ["eg", "pro", "<expUnix>", "<subId...>"]
      if (segments.length >= 4 && /^[0-9a-f]{64}$/.test(signatureHex)) {
        const expUnix = Number(segments[2]);
        const expectedHmac = await hmacSha256Hex(env.PRO_API_KEY_HMAC_SECRET, payloadPart);
        if (constantTimeEqual(signatureHex, expectedHmac)) {
          if (Number.isFinite(expUnix) && expUnix > nowSeconds) {
            return {
              provided: true,
              authenticated: true,
              keyFingerprint: expectedHmac.slice(0, 12),
            };
          }
          return {
            provided: true,
            authenticated: false,
            reason: 'Subscription API token has expired.',
          };
        }
      }
    }
  }

  return {
    provided: true,
    authenticated: false,
    reason: 'Invalid API key. Provide a valid Polar.sh Pro API key or remove the header to pay per call via x402.',
  };
}
