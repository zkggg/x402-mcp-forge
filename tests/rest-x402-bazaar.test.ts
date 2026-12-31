/**
 * EdgeGuard MCP Server v1.1.1 — Direct REST x402 Bazaar & x402scan OpenAPI 3.1 Tests (`tests/rest-x402-bazaar.test.ts`)
 *
 * Covers:
 *   1. Unauthenticated `GET` and empty-body `POST` 402 preflight probes on `/api/v1/scrub` ($0.002),
 *      `/api/v1/audit-commerce` ($0.005), and `/api/v1/audit-solidity` ($0.005)
 *   2. Coinbase CDP `POST /platform/v2/x402/validate` required preflight compliance:
 *      standard Base64 `PAYMENT-REQUIRED` header (`x402Version: 2`, CAIP-2 `eip155:8453`, `amount`,
 *      `resource.description <= 500` chars, verb-matched `extensions.bazaar` Draft 2020-12 schema)
 *      + valid JSON x402 v1 body (`x402Version: 1`, `maxAmountRequired`, `outputSchema`)
 *   3. Paid execution & settlement via x402 v2 (`PAYMENT-SIGNATURE`) and x402 v1 (`X-PAYMENT`)
 *      across both `POST` and `GET`, plus underpay & anti-replay rejection and `HttpFacilitatorVerifier` v2 flow
 *   4. Polar.sh Pro Bearer API Key (`Authorization: Bearer <KEY>`) bypass & 401 invalid-key rejection
 *   5. Parameter validation (`HTTP 400`) without burning or settling signed x402 payment nonces
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { createEdgeGuardWorker } from '../src/index.ts';
import { sha256Hex } from '../src/auth/apiKey.ts';
import { SlidingWindowRateLimiter } from '../src/security/rateLimiter.ts';
import {
  HttpFacilitatorVerifier,
  PaymentReplayGuard,
  decodeBase64Json,
  encodeBase64Json,
} from '../src/x402/facilitator.ts';
import type {
  Env,
  X402PaymentRequirements,
  X402V2PaymentRequired,
} from '../src/types.ts';

const TEST_ORIGIN = 'https://mcp.example.com';
const TEST_MERCHANT_ADDRESS = '0x1111111111111111111111111111111111111111';
const TEST_PAYER_ADDRESS = '0x2222222222222222222222222222222222222222';
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TEST_PRO_KEY = 'eg_pro_rest_bazaar_test_key_v110';

const REST_ROUTES = [
  {
    path: '/api/v1/scrub',
    toolName: 'scrub_pii_secrets',
    expectedAtomic: '2000',
    expectedUsd: '0.002000',
  },
  {
    path: '/api/v1/audit-commerce',
    toolName: 'audit_commerce_compliance',
    expectedAtomic: '5000',
    expectedUsd: '0.005000',
  },
  {
    path: '/api/v1/audit-solidity',
    toolName: 'preflight_solidity_audit',
    expectedAtomic: '5000',
    expectedUsd: '0.005000',
  },
] as const;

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
    RATE_LIMIT_RPM: '240',
    ...overrides,
  };
}

function buildV2PaymentSignatureHeader(params: {
  resourceUrl: string;
  amount: string;
  nonce: string;
  network?: string;
  to?: string;
  from?: string;
  asset?: string;
  validBeforeOffsetSec?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  return encodeBase64Json({
    x402Version: 2,
    resource: {
      url: params.resourceUrl,
      mimeType: 'application/json',
    },
    accepted: {
      scheme: 'exact',
      network: params.network ?? 'eip155:8453',
      amount: params.amount,
      asset: params.asset ?? BASE_USDC,
      payTo: params.to ?? TEST_MERCHANT_ADDRESS,
      maxTimeoutSeconds: 300,
      extra: { name: 'USD Coin', version: '2' },
    },
    payload: {
      signature: '0x' + 'ab'.repeat(65),
      authorization: {
        from: params.from ?? TEST_PAYER_ADDRESS,
        to: params.to ?? TEST_MERCHANT_ADDRESS,
        value: params.amount,
        validAfter: '0',
        validBefore: String(nowSec + (params.validBeforeOffsetSec ?? 300)),
        nonce: params.nonce,
      },
    },
  });
}

function buildV1PaymentHeader(params: {
  value: string;
  nonce: string;
  network?: string;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  return encodeBase64Json({
    x402Version: 1,
    scheme: 'exact',
    network: params.network ?? 'base',
    payload: {
      signature: '0x' + 'cd'.repeat(65),
      authorization: {
        from: TEST_PAYER_ADDRESS,
        to: TEST_MERCHANT_ADDRESS,
        value: params.value,
        validAfter: 0,
        validBefore: nowSec + 300,
        nonce: params.nonce,
        asset: BASE_USDC,
      },
    },
  });
}

test('Unauthenticated GET and empty-body POST probes on all 3 REST endpoints satisfy CDP x402 v2 Bazaar preflight rules', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv();

  // Verify /health and /.well-known/mcp.json advertise v1.1.1, /openapi.json, and all 3 REST endpoints
  const healthRes = await worker.fetch(new Request(`${TEST_ORIGIN}/health`), env);
  assert.equal(healthRes.status, 200);
  const healthJson = (await healthRes.json()) as {
    version: string;
    openApiEndpoint: string;
    restEndpoints: string[];
  };
  assert.equal(healthJson.version, '1.1.1');
  assert.equal(healthJson.openApiEndpoint, `${TEST_ORIGIN}/openapi.json`);
  assert.equal(healthJson.restEndpoints.length, 3);

  const manifestRes = await worker.fetch(new Request(`${TEST_ORIGIN}/.well-known/mcp.json`), env);
  assert.equal(manifestRes.status, 200);
  const manifestJson = (await manifestRes.json()) as {
    version: string;
    openApiEndpoint: string;
    restEndpoints: Array<{ path: string; atomicAmountUsdc: string }>;
  };
  assert.equal(manifestJson.version, '1.1.1');
  assert.equal(manifestJson.openApiEndpoint, `${TEST_ORIGIN}/openapi.json`);
  assert.deepEqual(
    manifestJson.restEndpoints.map((r) => [r.path, r.atomicAmountUsdc]),
    [
      ['/api/v1/scrub', '2000'],
      ['/api/v1/audit-commerce', '5000'],
      ['/api/v1/audit-solidity', '5000'],
    ]
  );

  for (const route of REST_ROUTES) {
    for (const method of ['GET', 'POST'] as const) {
      const resourceUrl = `${TEST_ORIGIN}${route.path}`;
      // Bare GET or empty-body POST probe (mimicking CDP POST /platform/v2/x402/validate)
      const res = await worker.fetch(
        new Request(resourceUrl, {
          method,
          ...(method === 'POST' ? { body: '' } : {}),
        }),
        env
      );

      // 1. returns_402
      assert.equal(res.status, 402, `Expected 402 on bare ${method} ${route.path}`);
      assert.match(res.headers.get('content-type') || '', /application\/json/);

      // 2. payment_required_header (standard Base64, not base64url)
      const rawPaymentRequired = res.headers.get('payment-required');
      assert.ok(rawPaymentRequired, `Missing PAYMENT-REQUIRED header on ${method} ${route.path}`);
      assert.match(
        rawPaymentRequired!,
        /^[A-Za-z0-9+/]*={0,2}$/,
        'PAYMENT-REQUIRED must use standard Base64 alphabet'
      );

      const v2 = decodeBase64Json<X402V2PaymentRequired>(rawPaymentRequired!);
      assert.equal(v2.x402Version, 2);

      // 3. has_resource & description <= 500 chars & printable ASCII serviceName/tags
      assert.equal(v2.resource.url, resourceUrl);
      assert.equal(v2.resource.mimeType, 'application/json');
      assert.ok(
        v2.resource.description.length > 10 && v2.resource.description.length <= 500,
        `Description must be 1..500 chars, got ${v2.resource.description.length}`
      );
      assert.ok(
        v2.resource.serviceName &&
          v2.resource.serviceName.length <= 32 &&
          /^[\x20-\x7E]+$/.test(v2.resource.serviceName)
      );
      assert.ok(
        Array.isArray(v2.resource.tags) &&
          v2.resource.tags.length <= 5 &&
          v2.resource.tags.every((t) => t.length <= 32 && /^[\x20-\x7E]+$/.test(t))
      );

      // 4. accepts[0] structure (CAIP-2 network, atomic amount >= 1000, USDC asset, payTo, EIP-712 extra)
      assert.equal(v2.accepts.length, 1);
      const accept0 = v2.accepts[0];
      assert.equal(accept0.scheme, 'exact');
      assert.equal(accept0.network, 'eip155:8453');
      assert.equal(accept0.amount, route.expectedAtomic);
      assert.equal(accept0.asset, BASE_USDC);
      assert.equal(accept0.payTo, TEST_MERCHANT_ADDRESS);
      assert.equal(typeof accept0.maxTimeoutSeconds, 'number');
      assert.ok(accept0.maxTimeoutSeconds > 0);
      assert.equal(accept0.extra.name, 'USD Coin');
      assert.equal(accept0.extra.version, '2');

      // 5. has_bazaar_extension & verb-matched info/schema consistency
      const bazaar = v2.extensions?.bazaar;
      assert.ok(bazaar, `Missing extensions.bazaar on ${method} ${route.path}`);
      assert.equal(bazaar!.info.input.type, 'http');
      assert.equal(bazaar!.info.input.method, method);
      assert.equal(bazaar!.info.output?.type, 'json');
      assert.equal(bazaar!.schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
      assert.ok(Array.isArray(bazaar!.schema.required) && bazaar!.schema.required.includes('input'));

      const inputSchema = (bazaar!.schema.properties as Record<string, Record<string, unknown>>)
        .input;
      if (method === 'GET') {
        const qpExample = bazaar!.info.input.queryParams as Record<string, unknown>;
        assert.ok(qpExample && Object.keys(qpExample).length > 0);
        const qpSchema = (inputSchema.properties as Record<string, Record<string, unknown>>)
          .queryParams;
        for (const reqKey of (qpSchema.required as string[]) || []) {
          assert.ok(
            typeof qpExample[reqKey] === 'string' && (qpExample[reqKey] as string).length > 0,
            `GET queryParams example missing required key "${reqKey}"`
          );
        }
      } else {
        assert.equal(bazaar!.info.input.bodyType, 'json');
        const bodyExample = bazaar!.info.input.body as Record<string, unknown>;
        assert.ok(bodyExample && Object.keys(bodyExample).length > 0);
        const bodySchema = (inputSchema.properties as Record<string, Record<string, unknown>>).body;
        for (const reqKey of (bodySchema.required as string[]) || []) {
          assert.ok(
            bodyExample[reqKey] !== undefined && String(bodyExample[reqKey]).length > 0,
            `POST body example missing required key "${reqKey}"`
          );
        }
      }

      // 6. valid_json v1 body envelope
      const v1Body = (await res.json()) as X402PaymentRequirements;
      assert.equal(v1Body.x402Version, 1);
      assert.equal(v1Body.accepts.length, 1);
      assert.equal(v1Body.accepts[0].scheme, 'exact');
      assert.equal(v1Body.accepts[0].network, 'base');
      assert.equal(v1Body.accepts[0].maxAmountRequired, route.expectedAtomic);
      assert.equal(v1Body.accepts[0].payTo, TEST_MERCHANT_ADDRESS);
      assert.equal(v1Body.accepts[0].asset, BASE_USDC);
      assert.ok(v1Body.accepts[0].description.length <= 500);
    }
  }
});

test('Paid x402 execution (v2 PAYMENT-SIGNATURE & v1 X-PAYMENT) across POST and GET for scrub, audit-commerce, and audit-solidity', async () => {
  const replayGuard = new PaymentReplayGuard();
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard,
  });
  const env = await makeTestEnv();

  // 1. POST /api/v1/scrub ($0.002 = "2000") via x402 v2 PAYMENT-SIGNATURE
  const scrubUrl = `${TEST_ORIGIN}/api/v1/scrub`;
  const scrubPayV2 = buildV2PaymentSignatureHeader({
    resourceUrl: scrubUrl,
    amount: '2000',
    nonce: 'rest-scrub-post-v2-001',
  });
  const scrubPostRes = await worker.fetch(
    new Request(scrubUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': scrubPayV2,
      },
      body: JSON.stringify({
        mode: 'scrub',
        text: 'Email founder@example.com or call 415-555-0199.',
      }),
    }),
    env
  );
  assert.equal(scrubPostRes.status, 200);
  assert.equal(scrubPostRes.headers.get('x-edgeguard-auth'), 'x402-usdc');
  const scrubReceiptB64 = scrubPostRes.headers.get('payment-response');
  assert.ok(scrubReceiptB64);
  assert.equal(scrubReceiptB64, scrubPostRes.headers.get('x-payment-response'));
  const scrubReceipt = decodeBase64Json<{
    success: boolean;
    transaction: string;
    txHash: string;
    amount: string;
    network: string;
  }>(scrubReceiptB64!);
  assert.equal(scrubReceipt.success, true);
  assert.equal(scrubReceipt.amount, '2000');
  assert.equal(scrubReceipt.network, 'eip155:8453');
  assert.match(scrubReceipt.transaction, /^0x[0-9a-f]{64}$/);
  const scrubPostJson = (await scrubPostRes.json()) as { scrubbedText: string };
  assert.equal(scrubPostJson.scrubbedText, 'Email [EMAIL_1] or call [PHONE_1].');

  // Replay of same payment header -> HTTP 402 replay_detected
  const replayRes = await worker.fetch(
    new Request(scrubUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': scrubPayV2,
      },
      body: JSON.stringify({ text: 'Email founder@example.com' }),
    }),
    env
  );
  assert.equal(replayRes.status, 402);
  const replayBody = (await replayRes.json()) as { error: string };
  assert.match(replayBody.error, /replay_detected/);

  // GET /api/v1/scrub via x402 v1 X-PAYMENT
  const scrubPayV1 = buildV1PaymentHeader({ value: '2000', nonce: 'rest-scrub-get-v1-002' });
  const scrubGetRes = await worker.fetch(
    new Request(
      `${scrubUrl}?text=${encodeURIComponent('Contact legal@example.com')}&categories=EMAIL`,
      {
        method: 'GET',
        headers: { 'X-PAYMENT': scrubPayV1 },
      }
    ),
    env
  );
  assert.equal(scrubGetRes.status, 200);
  const scrubGetJson = (await scrubGetRes.json()) as { scrubbedText: string };
  assert.equal(scrubGetJson.scrubbedText, 'Contact [EMAIL_1]');

  // 2. POST & GET /api/v1/audit-commerce ($0.005 = "5000")
  const commerceUrl = `${TEST_ORIGIN}/api/v1/audit-commerce`;
  const sampleStorePageUrl = `${TEST_ORIGIN}/products/ceramic-cup`;
  const sampleStoreHtml =
    '<html><body><span class="price">$19.00</span><footer>100 Market St, San Francisco, CA 94105 | help@mcp.example.com | (415) 555-0100 Mon-Fri 9am-5pm PST</footer></body></html>';

  // Underpaid ("4999" < "5000") -> HTTP 402 insufficient_amount
  const underpaidCommerce = buildV2PaymentSignatureHeader({
    resourceUrl: commerceUrl,
    amount: '4999',
    nonce: 'rest-commerce-underpaid-001',
  });
  const underpaidCommerceRes = await worker.fetch(
    new Request(commerceUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': underpaidCommerce,
      },
      body: JSON.stringify({ pageUrl: sampleStorePageUrl, html: sampleStoreHtml }),
    }),
    env
  );
  assert.equal(underpaidCommerceRes.status, 402);
  const underpaidBody = (await underpaidCommerceRes.json()) as { error: string };
  assert.match(underpaidBody.error, /insufficient_amount/);

  const commercePayV2 = buildV2PaymentSignatureHeader({
    resourceUrl: commerceUrl,
    amount: '5000',
    nonce: 'rest-commerce-post-v2-001',
  });
  const commercePostRes = await worker.fetch(
    new Request(commerceUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': commercePayV2,
      },
      body: JSON.stringify({ pageUrl: sampleStorePageUrl, html: sampleStoreHtml }),
    }),
    env
  );
  assert.equal(commercePostRes.status, 200);
  const commerceJson = (await commercePostRes.json()) as {
    domain: string;
    checks: unknown[];
    counts: { total: number };
  };
  assert.equal(commerceJson.domain, 'mcp.example.com');
  assert.equal(commerceJson.checks.length, 22);
  assert.equal(commerceJson.counts.total, 22);

  const commercePayGet = buildV1PaymentHeader({
    value: '5000',
    nonce: 'rest-commerce-get-v1-002',
  });
  const commerceGetRes = await worker.fetch(
    new Request(
      `${commerceUrl}?pageUrl=${encodeURIComponent(sampleStorePageUrl)}&html=${encodeURIComponent(sampleStoreHtml)}`,
      {
        method: 'GET',
        headers: { 'X-PAYMENT': commercePayGet },
      }
    ),
    env
  );
  assert.equal(commerceGetRes.status, 200);
  const commerceGetJson = (await commerceGetRes.json()) as { counts: { total: number } };
  assert.equal(commerceGetJson.counts.total, 22);

  // 3. POST & GET /api/v1/audit-solidity ($0.005 = "5000")
  const solidityUrl = `${TEST_ORIGIN}/api/v1/audit-solidity`;
  const vulnSolidity = [
    'pragma solidity 0.8.24;',
    'contract VulnVault {',
    '  mapping(address => uint256) public balances;',
    '  function withdraw(uint256 amt) external {',
    '    (bool ok, ) = msg.sender.call{value: amt}("");',
    '    require(ok);',
    '    balances[msg.sender] -= amt;',
    '  }',
    '}',
  ].join('\n');

  const solidityPayV2 = buildV2PaymentSignatureHeader({
    resourceUrl: solidityUrl,
    amount: '5000',
    nonce: 'rest-solidity-post-v2-001',
  });
  const solidityPostRes = await worker.fetch(
    new Request(solidityUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': solidityPayV2,
      },
      body: JSON.stringify({ sourceCode: vulnSolidity, minSeverity: 'low' }),
    }),
    env
  );
  assert.equal(solidityPostRes.status, 200);
  const solidityJson = (await solidityPostRes.json()) as {
    riskSummary: { high: number; readinessVerdict: string };
    findings: Array<{ ruleId: string }>;
  };
  assert.ok(solidityJson.riskSummary.high >= 1);
  assert.equal(solidityJson.riskSummary.readinessVerdict, 'BLOCK_DEPLOY_CRITICAL_HIGH');
  assert.ok(solidityJson.findings.some((f) => f.ruleId === 'TOB-SOL-001'));

  const solidityPayGet = buildV1PaymentHeader({
    value: '5000',
    nonce: 'rest-solidity-get-v1-002',
  });
  const solidityGetRes = await worker.fetch(
    new Request(
      `${solidityUrl}?sourceCode=${encodeURIComponent(vulnSolidity)}&minSeverity=high`,
      {
        method: 'GET',
        headers: { 'X-PAYMENT': solidityPayGet },
      }
    ),
    env
  );
  assert.equal(solidityGetRes.status, 200);
  const solidityGetJson = (await solidityGetRes.json()) as {
    findings: Array<{ ruleId: string }>;
  };
  assert.ok(solidityGetJson.findings.some((f) => f.ruleId === 'TOB-SOL-001'));
});

test('Production HttpFacilitatorVerifier forwards x402 v2 paymentPayload cleanly on REST endpoints', async () => {
  const facilitatorPayloads: Array<{ url: string; body: Record<string, unknown> }> = [];
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const parsedBody = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    facilitatorPayloads.push({ url, body: parsedBody });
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
          transaction: '0x' + 'ef'.repeat(32),
          network: 'eip155:8453',
          payer: TEST_PAYER_ADDRESS,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('not found', { status: 404 });
  };

  const verifier = new HttpFacilitatorVerifier('https://x402.org/facilitator', {
    fetchImpl: mockFetch,
    replayGuard: new PaymentReplayGuard(),
  });
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    paymentVerifier: verifier,
  });
  const env = await makeTestEnv({
    X402_FACILITATOR_MODE: 'facilitator',
    X402_FACILITATOR_URL: 'https://x402.org/facilitator',
  });

  const scrubUrl = `${TEST_ORIGIN}/api/v1/scrub`;
  const v2Sig = buildV2PaymentSignatureHeader({
    resourceUrl: scrubUrl,
    amount: '2000',
    nonce: 'facilitator-v2-rest-001',
  });
  const res = await worker.fetch(
    new Request(scrubUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': v2Sig,
      },
      body: JSON.stringify({ text: 'Email cto@example.com' }),
    }),
    env
  );
  assert.equal(res.status, 200);
  assert.equal(facilitatorPayloads.length, 2);
  assert.equal(facilitatorPayloads[0].body.x402Version, 2);
  assert.ok(facilitatorPayloads[0].body.paymentPayload);
  const sentReqs = facilitatorPayloads[0].body.paymentRequirements as Record<string, unknown>;
  assert.equal(sentReqs.network, 'eip155:8453');
  assert.equal(sentReqs.amount, '2000');
});

test('Polar.sh Pro Bearer API Key bypasses 402 on all 3 REST endpoints; invalid Bearer key returns 401', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv();

  // Invalid Bearer token -> 401 across all 3 endpoints
  for (const route of REST_ROUTES) {
    const badKeyRes = await worker.fetch(
      new Request(`${TEST_ORIGIN}${route.path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer invalid_pro_key_000',
        },
        body: '{}',
      }),
      env
    );
    assert.equal(badKeyRes.status, 401, `Expected 401 on invalid key for ${route.path}`);
  }

  // 1. /api/v1/scrub with valid Pro Bearer API key
  const proScrubRes = await worker.fetch(
    new Request(`${TEST_ORIGIN}/api/v1/scrub`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_PRO_KEY}`,
      },
      body: JSON.stringify({ text: 'Secret email finance@example.com' }),
    }),
    env
  );
  assert.equal(proScrubRes.status, 200);
  assert.equal(proScrubRes.headers.get('x-edgeguard-auth'), 'pro-api-key');
  const proScrubJson = (await proScrubRes.json()) as { scrubbedText: string };
  assert.equal(proScrubJson.scrubbedText, 'Secret email [EMAIL_1]');

  // 2. /api/v1/audit-commerce with valid Pro Bearer API key
  const proCommerceRes = await worker.fetch(
    new Request(`${TEST_ORIGIN}/api/v1/audit-commerce`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_PRO_KEY}`,
      },
      body: JSON.stringify({
        pageUrl: `${TEST_ORIGIN}/products/item`,
        html: '<html><body><span class="price">$29.00</span></body></html>',
      }),
    }),
    env
  );
  assert.equal(proCommerceRes.status, 200);
  assert.equal(proCommerceRes.headers.get('x-edgeguard-auth'), 'pro-api-key');

  // 3. /api/v1/audit-solidity (GET) with valid Pro Bearer API key
  const proSolidityRes = await worker.fetch(
    new Request(
      `${TEST_ORIGIN}/api/v1/audit-solidity?sourceCode=${encodeURIComponent('pragma solidity 0.8.24; contract Safe {}')}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${TEST_PRO_KEY}` },
      }
    ),
    env
  );
  assert.equal(proSolidityRes.status, 200);
  assert.equal(proSolidityRes.headers.get('x-edgeguard-auth'), 'pro-api-key');
  const proSolidityJson = (await proSolidityRes.json()) as {
    riskSummary: { readinessVerdict: string };
  };
  assert.equal(proSolidityJson.riskSummary.readinessVerdict, 'PASS_PREFLIGHT');
});

test('Parameter validation on all 3 REST endpoints returns HTTP 400 WITHOUT settling/burning signed x402 payments, plus HTTP method/config guards', async () => {
  const replayGuard = new PaymentReplayGuard();
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard,
  });
  const env = await makeTestEnv();

  // 1. /api/v1/scrub: valid x402 payment + invalid/empty body -> 400, then retry SAME payment nonce with valid body -> 200!
  const scrubUrl = `${TEST_ORIGIN}/api/v1/scrub`;
  const reusableScrubPay = buildV2PaymentSignatureHeader({
    resourceUrl: scrubUrl,
    amount: '2000',
    nonce: 'nonce-preserved-on-400-scrub',
  });

  const badScrubJsonRes = await worker.fetch(
    new Request(scrubUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': reusableScrubPay,
      },
      body: '{bad_json',
    }),
    env
  );
  assert.equal(badScrubJsonRes.status, 400);

  const emptyScrubTextRes = await worker.fetch(
    new Request(scrubUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': reusableScrubPay,
      },
      body: JSON.stringify({ text: '' }),
    }),
    env
  );
  assert.equal(emptyScrubTextRes.status, 400);

  // Now retry with the EXACT same signed payment nonce and valid arguments -> must succeed 200!
  const goodScrubRetryRes = await worker.fetch(
    new Request(scrubUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': reusableScrubPay,
      },
      body: JSON.stringify({ text: 'Contact retry@example.com' }),
    }),
    env
  );
  assert.equal(goodScrubRetryRes.status, 200);

  // 2. /api/v1/audit-commerce parameter validation (missing html / invalid pageUrl)
  const badCommerceRes = await worker.fetch(
    new Request(`${TEST_ORIGIN}/api/v1/audit-commerce`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_PRO_KEY}`,
      },
      body: JSON.stringify({ pageUrl: 'not-a-valid-url', html: '<html></html>' }),
    }),
    env
  );
  assert.equal(badCommerceRes.status, 400);

  // 3. /api/v1/audit-solidity parameter validation (missing sourceCode / invalid minSeverity)
  const badSolidityRes = await worker.fetch(
    new Request(`${TEST_ORIGIN}/api/v1/audit-solidity?sourceCode=&minSeverity=extreme`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${TEST_PRO_KEY}` },
    }),
    env
  );
  assert.equal(badSolidityRes.status, 400);

  // 4. OPTIONS -> 204, DELETE -> 405, missing X402_PAYTO_ADDRESS -> 503
  const optRes = await worker.fetch(
    new Request(scrubUrl, { method: 'OPTIONS' }),
    env
  );
  assert.equal(optRes.status, 204);

  const delRes = await worker.fetch(
    new Request(scrubUrl, { method: 'DELETE' }),
    env
  );
  assert.equal(delRes.status, 405);
  assert.match(delRes.headers.get('allow') || '', /GET, POST/);

  const unconfiguredEnv = await makeTestEnv({ X402_PAYTO_ADDRESS: '' });
  const misconfigRes = await worker.fetch(
    new Request(scrubUrl, { method: 'GET' }),
    unconfiguredEnv
  );
  assert.equal(misconfigRes.status, 503);
});

test('GET /openapi.json satisfies x402scan OpenAPI 3.1 discovery spec, schema parity, and runtime 402 atomic USDC alignment', async () => {
  const worker = createEdgeGuardWorker({
    rateLimiter: new SlidingWindowRateLimiter(),
    replayGuard: new PaymentReplayGuard(),
  });
  const env = await makeTestEnv();
  const openApiUrl = `${TEST_ORIGIN}/openapi.json`;

  // 1. CORS preflight, HEAD, and unsupported method guards on /openapi.json
  const optRes = await worker.fetch(new Request(openApiUrl, { method: 'OPTIONS' }), env);
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get('access-control-allow-origin'), '*');

  const headRes = await worker.fetch(new Request(openApiUrl, { method: 'HEAD' }), env);
  assert.equal(headRes.status, 200);
  assert.equal(await headRes.text(), '');

  const postOpenApiRes = await worker.fetch(new Request(openApiUrl, { method: 'POST' }), env);
  assert.equal(postOpenApiRes.status, 405);
  assert.match(postOpenApiRes.headers.get('allow') || '', /GET/);

  // 2. GET /openapi.json top-level OpenAPI 3.1.0 + x402scan discovery metadata
  const res = await worker.fetch(new Request(openApiUrl, { method: 'GET' }), env);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') || '', /application\/json/);

  const doc = (await res.json()) as {
    openapi: string;
    info: {
      title: string;
      version: string;
      description: string;
      'x-guidance': string;
      contact: { name?: string; email: string; url?: string };
    };
    servers: Array<{ url: string }>;
    paths: Record<
      string,
      {
        post?: {
          operationId: string;
          summary: string;
          security?: unknown[];
          'x-payment-info': {
            price: { mode: string; currency: string; amount: string };
            protocols: Array<Record<string, unknown>>;
          };
          requestBody: {
            required: boolean;
            content: {
              'application/json': {
                schema: {
                  type: string;
                  required: string[];
                  properties: Record<string, unknown>;
                };
                example?: Record<string, unknown>;
              };
            };
          };
          responses: Record<string, { description: string; content?: Record<string, unknown> }>;
        };
      }
    >;
  };

  assert.equal(doc.openapi, '3.1.0');
  assert.equal(doc.info.version, '1.1.1');
  assert.ok(doc.info.title.length > 0);
  assert.equal(typeof doc.info['x-guidance'], 'string');
  assert.ok(doc.info['x-guidance'].length >= 80);
  assert.ok(doc.info['x-guidance'].includes('/api/v1/scrub'));
  assert.ok(doc.info['x-guidance'].includes('/api/v1/audit-commerce'));
  assert.ok(doc.info['x-guidance'].includes('/api/v1/audit-solidity'));
  assert.equal(doc.info.contact.email, 'zkg699513@gmail.com');
  assert.equal(doc.servers[0].url, TEST_ORIGIN);

  // 3. Verify all 3 paid POST routes, fixed USD x-payment-info, protocols:[{x402:{}}], schemas, and runtime 402 parity
  const expectedOpenApiRoutes = [
    {
      path: '/api/v1/scrub',
      usdAmount: '0.002',
      atomicUsdc: '2000',
      requiredProps: ['text'],
    },
    {
      path: '/api/v1/audit-commerce',
      usdAmount: '0.005',
      atomicUsdc: '5000',
      requiredProps: ['pageUrl', 'html'],
    },
    {
      path: '/api/v1/audit-solidity',
      usdAmount: '0.005',
      atomicUsdc: '5000',
      requiredProps: ['sourceCode'],
    },
  ] as const;

  assert.deepEqual(Object.keys(doc.paths), expectedOpenApiRoutes.map((r) => r.path));

  for (const expected of expectedOpenApiRoutes) {
    const pathItem = doc.paths[expected.path];
    assert.ok(pathItem && pathItem.post, `Missing POST operation for ${expected.path}`);
    const op = pathItem.post!;

    assert.deepEqual(op.security, []);
    assert.deepEqual(op['x-payment-info'], {
      price: {
        mode: 'fixed',
        currency: 'USD',
        amount: expected.usdAmount,
      },
      protocols: [{ x402: {} }],
    });

    // Input requestBody application/json schema + required fields
    assert.equal(op.requestBody.required, true);
    const jsonMedia = op.requestBody.content['application/json'];
    assert.ok(jsonMedia && jsonMedia.schema);
    assert.equal(jsonMedia.schema.type, 'object');
    assert.deepEqual(jsonMedia.schema.required, [...expected.requiredProps]);
    for (const reqKey of expected.requiredProps) {
      assert.ok(jsonMedia.schema.properties[reqKey], `Missing schema property ${reqKey}`);
      assert.ok(jsonMedia.example && jsonMedia.example[reqKey] !== undefined);
    }

    // Output 200 schema and 402 Payment Required response
    assert.ok(op.responses['200']?.content?.['application/json']);
    assert.ok(op.responses['402'], `Missing 402 response on ${expected.path}`);
    assert.equal(op.responses['402'].description, 'Payment Required');

    // Cross-verify OpenAPI decimal USD against live runtime 402 atomic USDC challenge
    const probeRes = await worker.fetch(
      new Request(`${TEST_ORIGIN}${expected.path}`, { method: 'POST', body: '' }),
      env
    );
    assert.equal(probeRes.status, 402);
    const v2Challenge = decodeBase64Json<X402V2PaymentRequired>(
      probeRes.headers.get('payment-required')!
    );
    assert.equal(v2Challenge.accepts[0].amount, expected.atomicUsdc);
    const expectedAtomicFromUsd = String(Math.round(Number(op['x-payment-info'].price.amount) * 1_000_000));
    assert.equal(v2Challenge.accepts[0].amount, expectedAtomicFromUsd);
  }
});
