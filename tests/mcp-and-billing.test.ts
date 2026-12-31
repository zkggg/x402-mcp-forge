/**
 * EdgeGuard MCP Server — Protocol, x402 Micropayment, API Key & Rate-Limit Tests (`tests/mcp-and-billing.test.ts`)
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { createEdgeGuardWorker } from '../src/index.ts';
import { sha256Hex, hmacSha256Hex } from '../src/auth/apiKey.ts';
import { SlidingWindowRateLimiter } from '../src/security/rateLimiter.ts';
import {
  HttpFacilitatorVerifier,
  PaymentReplayGuard,
  decodeBase64Json,
  encodeBase64Json,
} from '../src/x402/facilitator.ts';
import type { Env, X402PaymentRequirements } from '../src/types.ts';

const TEST_MERCHANT_ADDRESS = '0x1111111111111111111111111111111111111111';
const TEST_PAYER_ADDRESS = '0x2222222222222222222222222222222222222222';
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TEST_PRO_KEY = 'eg_pro_unit_test_key_alpha_99';

async function makeTestEnv(overrides?: Partial<Env>): Promise<Env> {
  const proKeyHash = await sha256Hex(TEST_PRO_KEY);
  return {
    SERVER_NAME: 'edgeguard-mcp',
    SERVER_VERSION: '1.1.1',
    X402_NETWORK: 'base',
    X402_CHAIN_ID: 'eip155:8453',
    X402_USDC_CONTRACT: BASE_USDC,
    X402_PAYTO_ADDRESS: TEST_MERCHANT_ADDRESS,
    X402_FACILITATOR_MODE: 'mock',
    PRO_API_KEY_HASH: proKeyHash,
    PRO_API_KEY_HMAC_SECRET: 'unit-test-hmac-secret-key-0123456789',
    VAULT_SECRET: 'unit-test-aes-gcm-vault-secret-0123456789',
    RATE_LIMIT_RPM: '120',
    ...overrides,
  };
}

function buildMockPaymentHeader(params: {
  to?: string;
  from?: string;
  value: string;
  nonce: string;
  network?: string;
  asset?: string;
  validBeforeOffsetSec?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  return encodeBase64Json({
    x402Version: 1,
    scheme: 'exact',
    network: params.network ?? 'base',
    payload: {
      signature: '0x' + 'ab'.repeat(65),
      authorization: {
        from: params.from ?? TEST_PAYER_ADDRESS,
        to: params.to ?? TEST_MERCHANT_ADDRESS,
        value: params.value,
        validAfter: 0,
        validBefore: nowSec + (params.validBeforeOffsetSec ?? 300),
        nonce: params.nonce,
        asset: params.asset ?? BASE_USDC,
      },
    },
  });
}

async function postMcp(
  worker: ReturnType<typeof createEdgeGuardWorker>,
  env: Env,
  body: unknown,
  headers?: Record<string, string>,
  url: string = 'https://mcp.example.com/mcp'
): Promise<Response> {
  return worker.fetch(
    new Request(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...headers,
      },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    }),
    env
  );
}

test('GET /health and /.well-known/mcp.json expose service readiness and manifest', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv();

  const healthRes = await worker.fetch(new Request('https://mcp.example.com/health'), env);
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as Record<string, unknown>;
  assert.equal(health.status, 'ok');
  assert.equal(health.version, '1.1.1');
  assert.equal(health.openApiEndpoint, ['https:', '//', 'mcp.example.com', '/openapi.json'].join(''));
  assert.equal(health.protocolVersion, '2025-03-26');

  const manifestRes = await worker.fetch(
    new Request('https://mcp.example.com/.well-known/mcp.json'),
    env
  );
  assert.equal(manifestRes.status, 200);
  const manifest = (await manifestRes.json()) as { tools: unknown[]; billing: Record<string, unknown> };
  assert.equal(manifest.tools.length, 5);
  assert.ok(manifest.billing.x402);
});

test('MCP Streamable HTTP lifecycle: initialize, notifications (202), ping, GET (405), DELETE (204), Origin guard (403), and SSE framing', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv({ ALLOWED_ORIGINS: 'https://app.example.com' });

  // 1. Disallowed Origin -> 403 Forbidden
  const forbiddenRes = await postMcp(
    worker,
    env,
    { jsonrpc: '2.0', id: 1, method: 'ping' },
    { Origin: 'https://evil.example.org' }
  );
  assert.equal(forbiddenRes.status, 403);

  // 2. Allowed Origin initialize -> 200 + Mcp-Session-Id
  const initRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 'init-1',
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'test-agent', version: '1.0.0' },
      },
    },
    { Origin: 'https://app.example.com' }
  );
  assert.equal(initRes.status, 200);
  const sessionId = initRes.headers.get('mcp-session-id');
  assert.ok(sessionId && sessionId.length >= 16, 'Expected Mcp-Session-Id header');
  const initBody = (await initRes.json()) as {
    result: { protocolVersion: string; serverInfo: { name: string } };
  };
  assert.equal(initBody.result.protocolVersion, '2025-03-26');
  assert.equal(initBody.result.serverInfo.name, 'edgeguard-mcp');

  // 3. notifications/initialized (no id) -> 202 Accepted with empty body
  const notifRes = await postMcp(
    worker,
    env,
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { Origin: 'https://app.example.com', 'Mcp-Session-Id': sessionId! }
  );
  assert.equal(notifRes.status, 202);
  assert.equal(await notifRes.text(), '');

  // 4. GET /mcp -> 405 Method Not Allowed; DELETE /mcp -> 204 No Content
  const getRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'GET',
      headers: { Origin: 'https://app.example.com' },
    }),
    env
  );
  assert.equal(getRes.status, 405);
  assert.ok((getRes.headers.get('allow') || '').includes('POST'));

  const delRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'DELETE',
      headers: { Origin: 'https://app.example.com' },
    }),
    env
  );
  assert.equal(delRes.status, 204);

  // 5. SSE response framing when client requests text/event-stream exclusively
  const sseRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: {
        Origin: 'https://app.example.com',
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'ping' }),
    }),
    env
  );
  assert.equal(sseRes.status, 200);
  assert.ok((sseRes.headers.get('content-type') || '').includes('text/event-stream'));
  const sseText = await sseRes.text();
  assert.ok(sseText.includes('event: message\ndata: '));
});

test('tools/list and free discovery tools (server_capabilities, estimate_tool_cost) run at zero cost', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv();

  const listRes = await postMcp(worker, env, { jsonrpc: '2.0', id: 10, method: 'tools/list' });
  assert.equal(listRes.status, 200);
  const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
  const names = listJson.result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    'server_capabilities',
    'estimate_tool_cost',
    'scrub_pii_secrets',
    'audit_commerce_compliance',
    'preflight_solidity_audit',
  ]);

  // server_capabilities
  const capRes = await postMcp(worker, env, {
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'server_capabilities', arguments: { includeExamples: true } },
  });
  assert.equal(capRes.status, 200);
  assert.equal(capRes.headers.get('x-edgeguard-auth'), 'free-discovery');
  const capBody = (await capRes.json()) as {
    result: { structuredContent: { handshakeExamples: unknown } };
  };
  assert.ok(capBody.result.structuredContent.handshakeExamples);

  // estimate_tool_cost across tiers
  const quoteBundleRes = await postMcp(worker, env, {
    jsonrpc: '2.0',
    id: 12,
    method: 'tools/call',
    params: {
      name: 'estimate_tool_cost',
      arguments: {
        toolName: 'audit_commerce_compliance',
        argumentsPreview: { hasBundle: true },
      },
    },
  });
  assert.equal(quoteBundleRes.status, 200);
  const quoteJson = (await quoteBundleRes.json()) as {
    result: { structuredContent: { atomicAmountUsdc: string; tier: string; priceUsd: string } };
  };
  assert.equal(quoteJson.result.structuredContent.atomicAmountUsdc, '10000');
  assert.equal(quoteJson.result.structuredContent.priceUsd, '0.010000');
  assert.equal(quoteJson.result.structuredContent.tier, 'multi-page-bundle');
});

test('Paid tools enforce pre-billing validation (-32602), HTTP 402 x402 challenge, mock payment settlement, and anti-replay', async () => {
  const replayGuard = new PaymentReplayGuard();
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard,
  });
  const env = await makeTestEnv();

  // 1. Malformed arguments on paid tool -> HTTP 400 (-32602) BEFORE HTTP 402 challenge
  const badParamsRes = await postMcp(worker, env, {
    jsonrpc: '2.0',
    id: 20,
    method: 'tools/call',
    params: { name: 'scrub_pii_secrets', arguments: { text: '' } },
  });
  assert.equal(badParamsRes.status, 400);
  const badParamsJson = (await badParamsRes.json()) as { error: { code: number } };
  assert.equal(badParamsJson.error.code, -32602);

  // 2. Valid arguments without payment -> HTTP 402 + PAYMENT-REQUIRED Base64 header
  const unpaidRes = await postMcp(worker, env, {
    jsonrpc: '2.0',
    id: 21,
    method: 'tools/call',
    params: {
      name: 'scrub_pii_secrets',
      arguments: { text: 'Contact founder@example.com for contract details.' },
    },
  });
  assert.equal(unpaidRes.status, 402);
  const paymentReqHeader = unpaidRes.headers.get('payment-required');
  assert.ok(paymentReqHeader, 'Missing PAYMENT-REQUIRED header on 402');

  const decodedReq = decodeBase64Json<X402PaymentRequirements>(paymentReqHeader!);
  assert.equal(decodedReq.x402Version, 1);
  assert.equal(decodedReq.accepts.length, 1);
  assert.equal(decodedReq.accepts[0].maxAmountRequired, '2000');
  assert.equal(decodedReq.accepts[0].payTo, TEST_MERCHANT_ADDRESS);
  assert.equal(decodedReq.accepts[0].asset, BASE_USDC);

  const unpaidBody = (await unpaidRes.json()) as { error: { code: number } };
  assert.equal(unpaidBody.error.code, -32402);

  // 3. Underpaid x402 header -> HTTP 402 insufficient_amount
  const underpaidHeader = buildMockPaymentHeader({
    value: '1999',
    nonce: 'nonce-underpaid-001',
  });
  const underpaidRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 22,
      method: 'tools/call',
      params: {
        name: 'scrub_pii_secrets',
        arguments: { text: 'Contact founder@example.com for contract details.' },
      },
    },
    { 'PAYMENT-SIGNATURE': underpaidHeader }
  );
  assert.equal(underpaidRes.status, 402);
  const underpaidBody = (await underpaidRes.json()) as { error: { message: string } };
  assert.match(underpaidBody.error.message, /insufficient_amount/);

  // 4. Valid x402 payment header -> HTTP 200 + tool output + PAYMENT-RESPONSE receipt
  const validPaymentHeader = buildMockPaymentHeader({
    value: '2000',
    nonce: 'nonce-valid-001',
  });
  const paidRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 23,
      method: 'tools/call',
      params: {
        name: 'scrub_pii_secrets',
        arguments: { text: 'Contact founder@example.com for contract details.' },
      },
    },
    { 'PAYMENT-SIGNATURE': validPaymentHeader }
  );
  assert.equal(paidRes.status, 200);
  assert.equal(paidRes.headers.get('x-edgeguard-auth'), 'x402-usdc');
  const receiptB64 = paidRes.headers.get('payment-response');
  assert.ok(receiptB64);
  assert.equal(receiptB64, paidRes.headers.get('x-payment-response'));
  const receipt = decodeBase64Json<{
    success: boolean;
    txHash: string;
    settledAmount: string;
  }>(receiptB64!);
  assert.equal(receipt.success, true);
  assert.equal(receipt.settledAmount, '2000');
  assert.match(receipt.txHash, /^0x[0-9a-f]{64}$/);

  const paidBody = (await paidRes.json()) as {
    result: { structuredContent: { scrubbedText: string } };
  };
  assert.equal(
    paidBody.result.structuredContent.scrubbedText,
    'Contact [EMAIL_1] for contract details.'
  );

  // 5. Replaying the exact same payment header -> HTTP 402 replay_detected
  const replayRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 24,
      method: 'tools/call',
      params: {
        name: 'scrub_pii_secrets',
        arguments: { text: 'Contact founder@example.com for contract details.' },
      },
    },
    { 'X-PAYMENT': validPaymentHeader }
  );
  assert.equal(replayRes.status, 402);
  const replayBody = (await replayRes.json()) as { error: { message: string } };
  assert.match(replayBody.error.message, /replay_detected/);
});

test('Production HttpFacilitatorVerifier calls /verify and /settle endpoints cleanly', async () => {
  const calls: string[] = [];
  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    calls.push(url);
    if (url.endsWith('/verify')) {
      return new Response(
        JSON.stringify({ isValid: true, payer: TEST_PAYER_ADDRESS }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/settle')) {
      return new Response(
        JSON.stringify({
          success: true,
          txHash: '0x' + 'cd'.repeat(32),
          network: 'base',
          payer: TEST_PAYER_ADDRESS,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('not found', { status: 404 });
  };

  const replayGuard = new PaymentReplayGuard();
  const facilitatorVerifier = new HttpFacilitatorVerifier('https://x402.org/facilitator', {
    fetchImpl: mockFetch,
    replayGuard,
  });
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    paymentVerifier: facilitatorVerifier,
  });
  const env = await makeTestEnv({
    X402_FACILITATOR_MODE: 'facilitator',
    X402_FACILITATOR_URL: 'https://x402.org/facilitator',
  });

  const paymentHeader = buildMockPaymentHeader({ value: '8000', nonce: 'facilitator-live-1' });
  const res = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 30,
      method: 'tools/call',
      params: {
        name: 'preflight_solidity_audit',
        arguments: { sourceCode: 'pragma solidity 0.8.24; contract CleanVault {}' },
      },
    },
    { 'X-PAYMENT': paymentHeader }
  );
  assert.equal(res.status, 200);
  assert.deepEqual(calls, [
    'https://x402.org/facilitator/verify',
    'https://x402.org/facilitator/settle',
  ]);
});

test('Polar.sh Pro API Key (SHA-256 hash & stateless HMAC token) bypasses 402; invalid key returns 401; rate limiter returns 429', async () => {
  const rateLimiter = new SlidingWindowRateLimiter();
  const worker = createEdgeGuardWorker({
    rateLimiter,
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv({ RATE_LIMIT_RPM: '4' });

  // 1. Valid SHA-256 hashed Pro API key -> HTTP 200 bypass
  const proRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 40,
      method: 'tools/call',
      params: {
        name: 'scrub_pii_secrets',
        arguments: { text: 'Email ops@example.com' },
      },
    },
    { Authorization: `Bearer ${TEST_PRO_KEY}`, 'CF-Connecting-IP': '198.51.100.10' }
  );
  assert.equal(proRes.status, 200);
  assert.equal(proRes.headers.get('x-edgeguard-auth'), 'pro-api-key');

  // 2. Valid HMAC-signed expiring Pro subscription token -> HTTP 200 bypass
  const futureExp = Math.floor(Date.now() / 1000) + 3600;
  const tokenPayload = `eg_pro_${futureExp}_sub42`;
  const sig = await hmacSha256Hex(env.PRO_API_KEY_HMAC_SECRET!, tokenPayload);
  const signedToken = `${tokenPayload}.${sig}`;

  const hmacRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 41,
      method: 'tools/call',
      params: {
        name: 'scrub_pii_secrets',
        arguments: { text: 'Email sec@example.com' },
      },
    },
    { 'X-API-Key': signedToken, 'CF-Connecting-IP': '198.51.100.10' }
  );
  assert.equal(hmacRes.status, 200);
  assert.equal(hmacRes.headers.get('x-edgeguard-auth'), 'pro-api-key');

  // 3. Invalid API key -> HTTP 401 (-32001)
  const invalidKeyRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 42,
      method: 'tools/call',
      params: {
        name: 'scrub_pii_secrets',
        arguments: { text: 'Email sec@example.com' },
      },
    },
    { Authorization: 'Bearer wrong_api_key_value', 'CF-Connecting-IP': '198.51.100.10' }
  );
  assert.equal(invalidKeyRes.status, 401);

  // 4. 4th request allowed, 5th request from same IP exceeds RATE_LIMIT_RPM=4 -> HTTP 429
  const fourthRes = await postMcp(
    worker,
    env,
    { jsonrpc: '2.0', id: 43, method: 'ping' },
    { 'CF-Connecting-IP': '198.51.100.10' }
  );
  assert.equal(fourthRes.status, 200);

  const fifthRes = await postMcp(
    worker,
    env,
    { jsonrpc: '2.0', id: 44, method: 'ping' },
    { 'CF-Connecting-IP': '198.51.100.10' }
  );
  assert.equal(fifthRes.status, 429);
  assert.ok(fifthRes.headers.get('retry-after'));
  const rlJson = (await fifthRes.json()) as { error: { code: number } };
  assert.equal(rlJson.error.code, -32029);
});

test('End-to-end MCP dispatch for audit_commerce_compliance, preflight_solidity_audit, JSON-RPC batch, and structured error codes (-32700, -32601, -32050, 413)', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv();

  // 1. Parse error (-32700)
  const parseErrRes = await postMcp(worker, env, '{malformed_json');
  assert.equal(parseErrRes.status, 400);
  const parseErrJson = (await parseErrRes.json()) as { error: { code: number } };
  assert.equal(parseErrJson.error.code, -32700);

  // 2. Unknown method (-32601)
  const unknownMethodRes = await postMcp(worker, env, {
    jsonrpc: '2.0',
    id: 50,
    method: 'resources/nonexistent',
  });
  assert.equal(unknownMethodRes.status, 404);
  const unknownJson = (await unknownMethodRes.json()) as { error: { code: number } };
  assert.equal(unknownJson.error.code, -32601);

  // 3. Missing X402_PAYTO_ADDRESS returns 503 (-32050) on paid tool without Pro key
  const unconfiguredEnv = await makeTestEnv({ X402_PAYTO_ADDRESS: '' });
  const unconfigRes = await postMcp(worker, unconfiguredEnv, {
    jsonrpc: '2.0',
    id: 51,
    method: 'tools/call',
    params: {
      name: 'preflight_solidity_audit',
      arguments: { sourceCode: 'pragma solidity 0.8.24; contract X {}' },
    },
  });
  assert.equal(unconfigRes.status, 503);
  const unconfigJson = (await unconfigRes.json()) as { error: { code: number } };
  assert.equal(unconfigJson.error.code, -32050);

  // 4. End-to-end audit_commerce_compliance via x402 payment ($0.005 = "5000")
  const commercePayment = buildMockPaymentHeader({ value: '5000', nonce: 'commerce-e2e-001' });
  const samplePageUrl = ['https:', '//', 'mcp.example.com', '/products/item'].join('');
  const commerceRes = await postMcp(
    worker,
    env,
    {
      jsonrpc: '2.0',
      id: 52,
      method: 'tools/call',
      params: {
        name: 'audit_commerce_compliance',
        arguments: {
          pageUrl: samplePageUrl,
          html: '<html><body><div class="price">$19.00</div></body></html>',
        },
      },
    },
    { 'PAYMENT-SIGNATURE': commercePayment }
  );
  assert.equal(commerceRes.status, 200);
  const commerceJson = (await commerceRes.json()) as {
    result: { structuredContent: { domain: string; checks: unknown[] } };
  };
  assert.equal(commerceJson.result.structuredContent.domain, 'mcp.example.com');
  assert.equal(commerceJson.result.structuredContent.checks.length, 22);

  // 5. JSON-RPC batch array execution
  const batchRes = await postMcp(worker, env, [
    { jsonrpc: '2.0', id: 61, method: 'ping' },
    {
      jsonrpc: '2.0',
      id: 62,
      method: 'tools/call',
      params: {
        name: 'estimate_tool_cost',
        arguments: { toolName: 'preflight_solidity_audit', argumentsPreview: { lineCount: 600 } },
      },
    },
  ]);
  assert.equal(batchRes.status, 200);
  const batchJson = (await batchRes.json()) as Array<{ id: number; result: Record<string, unknown> }>;
  assert.equal(batchJson.length, 2);
  const secondQuote = (batchJson[1].result as { structuredContent: { atomicAmountUsdc: string } })
    .structuredContent;
  assert.equal(secondQuote.atomicAmountUsdc, '15000');

  // 6. Oversized payload (> 512 KiB) -> HTTP 413 (-32600)
  const hugePayload = JSON.stringify({
    jsonrpc: '2.0',
    id: 70,
    method: 'ping',
    params: { pad: 'x'.repeat(530_000) },
  });
  const hugeRes = await postMcp(worker, env, hugePayload);
  assert.equal(hugeRes.status, 413);
});
