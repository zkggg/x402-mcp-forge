/**
 * EdgeGuard MCP Server — OpenAPI 3.1.0 Discovery Contract (`src/rest/openapi.ts`)
 *
 * Conforms 100% to the x402scan & @agentcash/discovery OpenAPI 3.1 specification
 * (`https://www.x402scan.com/discovery/spec`):
 *   - Served at `GET /openapi.json`
 *   - Top-level `openapi: "3.1.0"`, `info["x-guidance"]`, `info.contact.email`, `servers`, `paths`
 *   - Exposes the 3 payable `POST` operations:
 *       1. `POST /api/v1/scrub`          ($0.002 USD fixed, x402)
 *       2. `POST /api/v1/audit-commerce` ($0.005 USD fixed, x402)
 *       3. `POST /api/v1/audit-solidity` ($0.005 USD fixed, x402)
 *   - Each operation defines `requestBody.content["application/json"].schema`,
 *     `x-payment-info` (`price: { mode: "fixed", currency: "USD", amount }` + `protocols: [{ x402: {} }]`),
 *     `responses["200"]` JSON output schema, and `responses["402"]` (`Payment Required`).
 */

import type { Env } from '../types.ts';
import {
  REST_X402_ENDPOINTS,
  formatAtomicUsdcToUsd,
  resolvePaymentNetworkConfig,
} from '../x402/pricing.ts';

export const OPENAPI_CONTACT_EMAIL = 'zkg699513@gmail.com';

/**
 * Formats 6-decimal atomic USDC strings into trimmed decimal USD strings
 * suitable for `x-payment-info.price.amount` (e.g. `"2000"` -> `"0.002"`, `"5000"` -> `"0.005"`).
 */
export function formatAtomicUsdcToTrimmedUsd(atomicUnits: string): string {
  const fixed6 = formatAtomicUsdcToUsd(atomicUnits);
  return fixed6.replace(/(\.\d*?[1-9])0+$/, '$1').replace(/\.0+$/, '.00');
}

function buildX402PaymentInfo(atomicAmountUsdc: string): Record<string, unknown> {
  return {
    price: {
      mode: 'fixed',
      currency: 'USD',
      amount: formatAtomicUsdcToTrimmedUsd(atomicAmountUsdc),
    },
    protocols: [{ x402: {} }],
  };
}

function buildStandardErrorAnd402Responses(): Record<string, unknown> {
  return {
    '400': {
      description:
        'Invalid JSON or invalid request parameters (validated before settlement; signed x402 payment nonce is preserved).',
      content: {
        'application/json': {
          schema: {
            $ref: '#/components/schemas/ErrorResponse',
          },
        },
      },
    },
    '402': {
      description: 'Payment Required',
      headers: {
        'PAYMENT-REQUIRED': {
          description:
            'Base64-encoded x402 v2 PaymentRequired JSON challenge specifying Base Mainnet USDC (eip155:8453) atomic amount, payTo recipient, and extensions.bazaar schema.',
          schema: {
            type: 'string',
          },
        },
      },
      content: {
        'application/json': {
          schema: {
            $ref: '#/components/schemas/X402PaymentRequiredResponse',
          },
        },
      },
    },
  };
}

export function buildOpenApiDocument(requestUrl: string, env: Env): Record<string, unknown> {
  const origin = new URL(requestUrl).origin;
  const version = env.SERVER_VERSION || '1.1.1';
  const net = resolvePaymentNetworkConfig(env);

  const scrubSpec = REST_X402_ENDPOINTS.find((ep) => ep.path === '/api/v1/scrub')!;
  const commerceSpec = REST_X402_ENDPOINTS.find((ep) => ep.path === '/api/v1/audit-commerce')!;
  const soliditySpec = REST_X402_ENDPOINTS.find((ep) => ep.path === '/api/v1/audit-solidity')!;

  const scrubUsd = formatAtomicUsdcToTrimmedUsd(scrubSpec.atomicAmountUsdc);
  const commerceUsd = formatAtomicUsdcToTrimmedUsd(commerceSpec.atomicAmountUsdc);
  const solidityUsd = formatAtomicUsdcToTrimmedUsd(soliditySpec.atomicAmountUsdc);

  const guidance = [
    `EdgeGuard provides 3 deterministic, zero-retention security and compliance POST endpoints on Cloudflare Workers payable per request via x402 (${net.chainId} USDC, contract ${net.assetContract}):`,
    `1. POST /api/v1/scrub ($${scrubUsd} USD): Redacts PEM private keys, API tokens, JWTs, DB URIs, checksum-verified Luhn cards, Mod-97 IBANs, SSNs/PRC IDs, emails, phones, financial amounts, and custom confidential glossary entities into reversible [CATEGORY_N] placeholders, and supports lossless placeholder re-hydration (mode="rehydrate").`,
    `2. POST /api/v1/audit-commerce ($${commerceUsd} USD): Runs a 22-rule static Google Merchant Center (GMC), Shopify storefront, and schema.org/Product JSON-LD compliance audit detecting price/currency mismatches, $0 variants, missing footer physical addresses, webmail support addresses, and policy contradictions.`,
    `3. POST /api/v1/audit-solidity ($${solidityUsd} USD): Runs a Trail of Bits guided Solidity smart contract static security preflight scan (CEI reentrancy, unchecked low-level calls, tx.origin auth, unprotected delegatecall, divide-before-multiply truncation, missing swap slippage guards) with false-positive checks and 1-based line numbers.`,
    'Invocation workflow: send an HTTP POST with Content-Type: application/json matching the route requestBody schema. Unauthenticated requests receive HTTP 402 Payment Required with a Base64 PAYMENT-REQUIRED header (x402 v2) prior to body validation. Sign the EIP-3009 USDC authorization and retry with PAYMENT-SIGNATURE (or X-PAYMENT). Input validation runs prior to settlement so HTTP 400 errors never burn a signed payment nonce.',
  ].join(' ');

  return {
    openapi: '3.1.0',
    info: {
      title: 'EdgeGuard MCP & x402 Security API',
      version,
      description:
        'Deterministic zero-retention PII/secret scrubbing, 22-rule Google Merchant Center & Shopify JSON-LD compliance auditing, and Trail of Bits guided Solidity static security preflight over HTTP x402 and MCP Streamable HTTP.',
      'x-guidance': guidance,
      contact: {
        name: 'EdgeGuard MCP',
        email: OPENAPI_CONTACT_EMAIL,
        url: 'https://github.com/zkggg/x402-mcp-forge',
      },
    },
    servers: [
      {
        url: origin,
        description: 'EdgeGuard Cloudflare Workers Edge Origin',
      },
    ],
    paths: {
      '/api/v1/scrub': {
        post: {
          operationId: 'scrubPiiSecrets',
          summary: 'Deterministic PII & secret redaction with lossless placeholder re-hydration',
          description: scrubSpec.description,
          tags: [...scrubSpec.tags],
          security: [],
          'x-payment-info': buildX402PaymentInfo(scrubSpec.atomicAmountUsdc),
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['text'],
                  additionalProperties: false,
                  properties: {
                    mode: {
                      type: 'string',
                      enum: ['scrub', 'rehydrate'],
                      default: 'scrub',
                      description:
                        '"scrub" redacts sensitive spans into [CATEGORY_N] placeholders; "rehydrate" restores placeholders back to original values using vaultState or vaultToken.',
                    },
                    text: {
                      type: 'string',
                      minLength: 1,
                      maxLength: 200000,
                      description:
                        'Input plaintext to redact (scrub mode) or AI response containing placeholders to restore (rehydrate mode).',
                    },
                    glossary: {
                      type: 'array',
                      maxItems: 200,
                      description:
                        'Optional custom confidential terms (company names, project codenames, client names). ORG terms automatically bind short-name aliases.',
                      items: {
                        type: 'object',
                        required: ['term'],
                        additionalProperties: false,
                        properties: {
                          term: {
                            type: 'string',
                            minLength: 2,
                            description: 'Confidential entity or codename surface string.',
                          },
                          category: {
                            type: 'string',
                            description:
                              'Placeholder prefix tag such as ORG, PROJECT, CLIENT, or PERSON (defaults to PROJECT).',
                          },
                        },
                      },
                    },
                    categories: {
                      type: 'array',
                      items: {
                        type: 'string',
                        enum: [
                          'PRIVATE_KEY',
                          'DB_URI',
                          'JWT',
                          'API_KEY',
                          'GOV_ID',
                          'IBAN',
                          'CARD',
                          'EMAIL',
                          'PHONE',
                          'AMOUNT',
                        ],
                      },
                      description:
                        'Optional allowlist of built-in deterministic detector categories to enable (defaults to all 10 categories).',
                    },
                    exemptPlaceholders: {
                      type: 'array',
                      items: { type: 'string' },
                      description:
                        'Optional list of placeholders (e.g. ["[EMAIL_1]"]) to leave unredacted in output.',
                    },
                    vaultState: {
                      type: 'object',
                      additionalProperties: { type: 'string' },
                      description:
                        'Placeholder-to-canonical dictionary from a previous scrub call for multi-turn consistency or rehydrate mode.',
                    },
                    vaultToken: {
                      type: 'string',
                      description:
                        'Optional AES-256-GCM encrypted stateless vault token returned by a previous scrub call.',
                    },
                  },
                },
                example: {
                  mode: 'scrub',
                  text: 'Contact alice@acme.example or +1-415-555-0199 regarding USD 25,000.',
                },
              },
            },
          },
          responses: {
            '200': {
              description: 'Deterministic PII/secret redaction or placeholder re-hydration result.',
              headers: {
                'PAYMENT-RESPONSE': {
                  description: 'Base64-encoded x402 on-chain settlement receipt JSON.',
                  schema: { type: 'string' },
                },
              },
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['mode', 'stats'],
                    properties: {
                      mode: { type: 'string', enum: ['scrub', 'rehydrate'] },
                      originalLength: { type: 'integer' },
                      scrubbedLength: { type: 'integer' },
                      scrubbedText: { type: 'string' },
                      restoredText: { type: 'string' },
                      restoredCount: { type: 'integer' },
                      unresolvedPlaceholders: {
                        type: 'array',
                        items: { type: 'string' },
                      },
                      entities: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: ['placeholder', 'category', 'source', 'occurrences', 'exempt'],
                          properties: {
                            placeholder: { type: 'string' },
                            category: { type: 'string' },
                            source: { type: 'string' },
                            occurrences: { type: 'integer' },
                            exempt: { type: 'boolean' },
                          },
                        },
                      },
                      spans: {
                        type: 'array',
                        items: { type: 'object' },
                      },
                      stats: {
                        type: 'object',
                        required: ['elapsedMs'],
                        properties: {
                          totalOccurrences: { type: 'integer' },
                          uniqueEntities: { type: 'integer' },
                          exemptedCount: { type: 'integer' },
                          elapsedMs: { type: 'number' },
                        },
                      },
                      vaultState: {
                        type: 'object',
                        additionalProperties: { type: 'string' },
                      },
                      vaultToken: { type: 'string' },
                    },
                  },
                },
              },
            },
            ...buildStandardErrorAnd402Responses(),
          },
        },
      },
      '/api/v1/audit-commerce': {
        post: {
          operationId: 'auditCommerceCompliance',
          summary:
            '22-rule Google Merchant Center, Shopify storefront, and Product JSON-LD compliance audit',
          description: commerceSpec.description,
          tags: [...commerceSpec.tags],
          security: [],
          'x-payment-info': buildX402PaymentInfo(commerceSpec.atomicAmountUsdc),
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['pageUrl', 'html'],
                  additionalProperties: false,
                  properties: {
                    pageUrl: {
                      type: 'string',
                      minLength: 8,
                      description:
                        'Full HTTP/HTTPS URL of the audited storefront or product page (e.g. "https://shop.example/products/ceramic-mug").',
                    },
                    html: {
                      type: 'string',
                      minLength: 1,
                      maxLength: 350000,
                      description:
                        'Raw HTML source of the primary storefront or product page.',
                    },
                    jsonLd: {
                      description:
                        'Optional standalone JSON-LD object, array, or JSON string to merge with <script type="application/ld+json"> blocks extracted from html.',
                      oneOf: [
                        { type: 'object' },
                        { type: 'array', items: { type: 'object' } },
                        { type: 'string' },
                      ],
                    },
                    policyPages: {
                      type: 'object',
                      additionalProperties: false,
                      description:
                        'Optional HTML or plain text of core policy/trust pages for multi-page clause and delivery timeline contradiction auditing.',
                      properties: {
                        shipping: { type: 'string' },
                        refund: { type: 'string' },
                        privacy: { type: 'string' },
                        terms: { type: 'string' },
                        contact: { type: 'string' },
                        about: { type: 'string' },
                        cart: { type: 'string' },
                      },
                    },
                    productsJson: {
                      description:
                        'Optional Shopify /products.json object ({ products: [...] }) or product array for catalog-wide $0 variant and inflated compare-at discount checks.',
                      oneOf: [
                        { type: 'object' },
                        { type: 'array', items: { type: 'object' } },
                      ],
                    },
                    robotsTxt: {
                      type: 'string',
                      description:
                        'Optional /robots.txt text content to verify Googlebot crawl permissions.',
                    },
                  },
                },
                example: {
                  pageUrl: 'https://shop.example/products/ceramic-mug',
                  html: '<html><head><link rel="icon" href="/favicon.ico"></head><body><span class="price">$24.00</span><footer>100 Market St, Suite 200, San Francisco, CA 94105 | support@shop.example | (415) 555-0140 Mon-Fri 9am-5pm PST</footer></body></html>',
                },
              },
            },
          },
          responses: {
            '200': {
              description:
                '22-rule Google Merchant Center & schema.org/Product JSON-LD compliance report.',
              headers: {
                'PAYMENT-RESPONSE': {
                  description: 'Base64-encoded x402 on-chain settlement receipt JSON.',
                  schema: { type: 'string' },
                },
              },
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: [
                      'domain',
                      'pageUrl',
                      'score',
                      'readyForAppeal',
                      'counts',
                      'extractedSchemaSummary',
                      'stats',
                      'checks',
                    ],
                    properties: {
                      domain: { type: 'string' },
                      pageUrl: { type: 'string' },
                      score: { type: 'number', minimum: 0, maximum: 100 },
                      readyForAppeal: { type: 'boolean' },
                      counts: {
                        type: 'object',
                        required: ['fail', 'warn', 'pass', 'total'],
                        properties: {
                          fail: { type: 'integer' },
                          warn: { type: 'integer' },
                          pass: { type: 'integer' },
                          total: { type: 'integer' },
                        },
                      },
                      extractedSchemaSummary: { type: 'object' },
                      stats: {
                        type: 'object',
                        required: ['elapsedMs'],
                        properties: { elapsedMs: { type: 'number' } },
                      },
                      checks: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: [
                            'id',
                            'category',
                            'title',
                            'status',
                            'severity',
                            'evidence',
                            'fix',
                          ],
                          properties: {
                            id: { type: 'string' },
                            category: { type: 'string' },
                            title: { type: 'string' },
                            status: { type: 'string', enum: ['pass', 'warn', 'fail'] },
                            severity: { type: 'string', enum: ['critical', 'high', 'medium'] },
                            evidence: { type: 'string' },
                            fix: { type: 'string' },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
            ...buildStandardErrorAnd402Responses(),
          },
        },
      },
      '/api/v1/audit-solidity': {
        post: {
          operationId: 'preflightSolidityAudit',
          summary:
            'Trail of Bits guided Solidity smart contract static security preflight scan',
          description: soliditySpec.description,
          tags: [...soliditySpec.tags],
          security: [],
          'x-payment-info': buildX402PaymentInfo(soliditySpec.atomicAmountUsdc),
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['sourceCode'],
                  additionalProperties: false,
                  properties: {
                    sourceCode: {
                      type: 'string',
                      minLength: 1,
                      maxLength: 150000,
                      description: 'Solidity (.sol) smart contract source code to statically audit.',
                    },
                    contractName: {
                      type: 'string',
                      description:
                        'Optional target contract name filter; when omitted, audits all contracts and libraries in sourceCode.',
                    },
                    minSeverity: {
                      type: 'string',
                      enum: ['informational', 'low', 'medium', 'high', 'critical'],
                      default: 'low',
                      description:
                        'Minimum finding severity threshold to include in results (default "low").',
                    },
                  },
                },
                example: {
                  sourceCode:
                    'pragma solidity 0.8.24; contract Vault { mapping(address => uint256) public balances; function withdraw(uint256 amt) external { (bool ok, ) = msg.sender.call{value: amt}(""); require(ok); balances[msg.sender] -= amt; } }',
                  minSeverity: 'low',
                },
              },
            },
          },
          responses: {
            '200': {
              description:
                'Deterministic Solidity static security preflight findings and deployment readiness verdict.',
              headers: {
                'PAYMENT-RESPONSE': {
                  description: 'Base64-encoded x402 on-chain settlement receipt JSON.',
                  schema: { type: 'string' },
                },
              },
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: [
                      'pragmaVersion',
                      'checkedArithmeticByDefault',
                      'lineCount',
                      'contractsDetected',
                      'riskSummary',
                      'maturityNotes',
                      'stats',
                      'findings',
                    ],
                    properties: {
                      pragmaVersion: { type: 'string' },
                      checkedArithmeticByDefault: { type: 'boolean' },
                      lineCount: { type: 'integer' },
                      contractsDetected: {
                        type: 'array',
                        items: { type: 'object' },
                      },
                      riskSummary: {
                        type: 'object',
                        required: [
                          'critical',
                          'high',
                          'medium',
                          'low',
                          'informational',
                          'totalFindings',
                          'readinessVerdict',
                        ],
                        properties: {
                          critical: { type: 'integer' },
                          high: { type: 'integer' },
                          medium: { type: 'integer' },
                          low: { type: 'integer' },
                          informational: { type: 'integer' },
                          totalFindings: { type: 'integer' },
                          readinessVerdict: {
                            type: 'string',
                            enum: [
                              'BLOCK_DEPLOY_CRITICAL_HIGH',
                              'REVIEW_MEDIUM_FINDINGS',
                              'PASS_PREFLIGHT',
                            ],
                          },
                        },
                      },
                      maturityNotes: {
                        type: 'array',
                        items: { type: 'string' },
                      },
                      stats: {
                        type: 'object',
                        required: ['elapsedMs'],
                        properties: { elapsedMs: { type: 'number' } },
                      },
                      findings: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: [
                            'ruleId',
                            'title',
                            'severity',
                            'confidence',
                            'line',
                            'endLine',
                            'snippet',
                            'description',
                            'fpCheckNote',
                            'remediation',
                          ],
                          properties: {
                            ruleId: { type: 'string' },
                            title: { type: 'string' },
                            severity: {
                              type: 'string',
                              enum: ['informational', 'low', 'medium', 'high', 'critical'],
                            },
                            confidence: { type: 'string', enum: ['high', 'medium'] },
                            line: { type: 'integer' },
                            endLine: { type: 'integer' },
                            contractName: { type: ['string', 'null'] },
                            functionName: { type: ['string', 'null'] },
                            snippet: { type: 'string' },
                            description: { type: 'string' },
                            fpCheckNote: { type: 'string' },
                            remediation: { type: 'string' },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
            ...buildStandardErrorAnd402Responses(),
          },
        },
      },
    },
    components: {
      schemas: {
        ErrorResponse: {
          type: 'object',
          required: ['error', 'message'],
          properties: {
            error: { type: 'string' },
            message: { type: 'string' },
            toolName: { type: 'string' },
          },
        },
        X402PaymentRequiredResponse: {
          type: 'object',
          required: ['x402Version', 'error', 'accepts'],
          properties: {
            x402Version: { type: 'integer' },
            error: { type: 'string' },
            accepts: {
              type: 'array',
              items: {
                type: 'object',
                required: ['scheme', 'network', 'payTo', 'asset'],
                properties: {
                  scheme: { type: 'string' },
                  network: { type: 'string' },
                  maxAmountRequired: { type: 'string' },
                  resource: { type: 'string' },
                  description: { type: 'string' },
                  mimeType: { type: 'string' },
                  payTo: { type: 'string' },
                  maxTimeoutSeconds: { type: 'integer' },
                  asset: { type: 'string' },
                },
              },
            },
          },
        },
      },
    },
  };
}
