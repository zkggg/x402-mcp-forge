/**
 * EdgeGuard MCP Server — Static Security, Workers Compatibility & Deliverable Verification Gate (`scripts/verify.ts`)
 *
 * Enforces:
 *   1. Zero runtime or dev npm dependencies in `package.json`
 *   2. Zero Node-only module imports or `Buffer`/`process` globals inside `src/**` (100% Cloudflare Workers Web Standards)
 *   3. Zero hardcoded secrets, PEM private keys, live API keys, or non-allowlisted personal EVM wallets across all tracked files
 *   4. Presence, non-empty integrity, and v1.1.1 version alignment across all Stage 1 & Stage 2 deliverables
 *   5. Zero Emoji characters, zero hyperbolic marketing buzzwords, and REST x402 + OpenAPI 3.1 documentation presence in `public/index.html`
 *   6. OpenAPI 3.1.0 (`GET /openapi.json`) x402scan discovery spec conformance
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildOpenApiDocument, OPENAPI_CONTACT_EMAIL } from '../src/rest/openapi.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const EXPECTED_VERSION = '1.1.1';

const failures: string[] = [];
const passes: string[] = [];

function recordCheck(name: string, ok: boolean, detail: string): void {
  if (ok) {
    passes.push(`[PASS] ${name}: ${detail}`);
  } else {
    failures.push(`[FAIL] ${name}: ${detail}`);
  }
}

function listFilesRecursive(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === '.wrangler') {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

// 1. Required Deliverables Integrity
const REQUIRED_FILES: Array<{ relPath: string; minBytes: number }> = [
  { relPath: 'AGENTS.md', minBytes: 500 },
  { relPath: 'docs/PLAN.md', minBytes: 5000 },
  { relPath: 'package.json', minBytes: 200 },
  { relPath: 'server.json', minBytes: 400 },
  { relPath: 'tsconfig.json', minBytes: 150 },
  { relPath: 'wrangler.jsonc', minBytes: 400 },
  { relPath: '.dev.vars.example', minBytes: 100 },
  { relPath: 'src/index.ts', minBytes: 1000 },
  { relPath: 'src/mcp/router.ts', minBytes: 4000 },
  { relPath: 'src/rest/openapi.ts', minBytes: 4000 },
  { relPath: 'src/rest/router.ts', minBytes: 4000 },
  { relPath: 'src/x402/facilitator.ts', minBytes: 4000 },
  { relPath: 'src/x402/pricing.ts', minBytes: 2000 },
  { relPath: 'src/auth/apiKey.ts', minBytes: 1500 },
  { relPath: 'src/security/rateLimiter.ts', minBytes: 1000 },
  { relPath: 'src/tools/discovery.ts', minBytes: 2000 },
  { relPath: 'src/tools/scrubPiiSecrets.ts', minBytes: 8000 },
  { relPath: 'src/tools/auditCommerceCompliance.ts', minBytes: 10000 },
  { relPath: 'src/tools/preflightSolidityAudit.ts', minBytes: 10000 },
  { relPath: 'public/index.html', minBytes: 6000 },
  { relPath: 'public/mcp-manifest.json', minBytes: 800 },
  { relPath: 'deliverables/directory-listings.md', minBytes: 2500 },
  { relPath: 'deliverables/LAUNCH_CHECKLIST.md', minBytes: 1000 },
  { relPath: 'DEPLOY_AND_MONETIZE.md', minBytes: 2500 },
  { relPath: 'README.md', minBytes: 800 },
  { relPath: 'tests/mcp-and-billing.test.ts', minBytes: 4000 },
  { relPath: 'tests/rest-x402-bazaar.test.ts', minBytes: 4000 },
  { relPath: 'tests/tools-deterministic.test.ts', minBytes: 4000 },
];

const missingOrSmall: string[] = [];
for (const req of REQUIRED_FILES) {
  const abs = path.join(ROOT_DIR, req.relPath);
  if (!fs.existsSync(abs)) {
    missingOrSmall.push(`${req.relPath} (missing)`);
  } else {
    const size = fs.statSync(abs).size;
    if (size < req.minBytes) {
      missingOrSmall.push(`${req.relPath} (${size}B < ${req.minBytes}B)`);
    }
  }
}
recordCheck(
  'Deliverable Completeness',
  missingOrSmall.length === 0,
  missingOrSmall.length === 0
    ? `All ${REQUIRED_FILES.length} required project and deliverable files verified.`
    : `Missing or undersized files: ${missingOrSmall.join(', ')}`
);

// 2. Zero-Dependency package.json & v1.1.1 Version Parity Check
const pkgJson = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')) as {
  version?: string;
  type?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};
const serverJson = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'server.json'), 'utf8')) as {
  version?: string;
};
const wranglerRaw = fs.readFileSync(path.join(ROOT_DIR, 'wrangler.jsonc'), 'utf8');
const wranglerVersionOk = wranglerRaw.includes(`"SERVER_VERSION": "${EXPECTED_VERSION}"`);
const depCount =
  Object.keys(pkgJson.dependencies || {}).length +
  Object.keys(pkgJson.devDependencies || {}).length;
const versionAligned =
  pkgJson.version === EXPECTED_VERSION &&
  serverJson.version === EXPECTED_VERSION &&
  wranglerVersionOk;

recordCheck(
  'Zero npm Dependencies, Pure ESM & v1.1.1 Version Parity',
  pkgJson.type === 'module' && depCount === 0 && versionAligned,
  `type="${String(pkgJson.type)}", total npm dependencies=${depCount}, package.json=${String(pkgJson.version)}, server.json=${String(serverJson.version)}, wrangler.SERVER_VERSION=${EXPECTED_VERSION}(${wranglerVersionOk})`
);

// 3. Cloudflare Workers Runtime Purity in `src/**` (Zero Node-only modules or globals)
const srcFiles = listFilesRecursive(path.join(ROOT_DIR, 'src')).filter((f) => f.endsWith('.ts'));
const nodeImportViolations: string[] = [];
const nodeImportRe =
  /\bfrom\s+['"](?:node:[^'"]+|fs|path|os|net|tls|child_process|crypto|http|https|stream|zlib|util)['"]|\brequire\s*\(\s*['"]/;
const nodeGlobalRe = /\b(?:Buffer\.|process\.env\b|__dirname\b|__filename\b)/;

for (const file of srcFiles) {
  const rel = path.relative(ROOT_DIR, file);
  const content = fs.readFileSync(file, 'utf8');
  if (nodeImportRe.test(content)) {
    nodeImportViolations.push(`${rel} (Node builtin import/require)`);
  }
  if (nodeGlobalRe.test(content)) {
    nodeImportViolations.push(`${rel} (Node global Buffer/process.env)`);
  }
}
recordCheck(
  'Cloudflare Workers Web-Standards Compatibility',
  nodeImportViolations.length === 0,
  nodeImportViolations.length === 0
    ? `Scanned ${srcFiles.length} TypeScript modules in src/ with zero Node-only imports or globals.`
    : `Violations: ${nodeImportViolations.join(', ')}`
);

// 4. Zero Hardcoded Secrets & Zero Hardcoded Personal Wallet Addresses
// Only official Circle Base Mainnet USDC token contract & dummy test addresses are permitted.
const ALLOWED_EVM_ADDRESSES = new Set([
  '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', // Official Circle Base Mainnet USDC ERC-20 Contract
  '0x000000000000000000000000000000000000dead', // .dev.vars.example burn placeholder
  '0x1111111111111111111111111111111111111111', // Unit test synthetic merchant placeholder
  '0x2222222222222222222222222222222222222222', // Unit test synthetic payer placeholder
]);

const allTrackedFiles = listFilesRecursive(ROOT_DIR).filter(
  (f) => !f.endsWith('.DS_Store')
);
const secretViolations: string[] = [];

const liveSecretPatterns: Array<{ label: string; regex: RegExp; skipFiles?: Set<string> }> = [
  {
    label: 'PEM Private Key Block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----[\s\S]{64,}?-----END/,
    skipFiles: new Set(['tests/tools-deterministic.test.ts']),
  },
  {
    label: 'Live OpenAI/Anthropic Key Literal',
    regex: /\bsk-(?:proj-|live-|ant-)[A-Za-z0-9_-]{24,}\b/,
  },
  {
    label: 'Live GitHub PAT Literal',
    regex: /\bghp_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
  },
  {
    label: 'Live Stripe Secret Key Literal',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/,
  },
];

for (const file of allTrackedFiles) {
  const rel = path.relative(ROOT_DIR, file);
  const content = fs.readFileSync(file, 'utf8');

  for (const pat of liveSecretPatterns) {
    if (pat.skipFiles?.has(rel)) continue;
    if (pat.regex.test(content)) {
      secretViolations.push(`${rel}: matched ${pat.label}`);
    }
  }

  // Check all 0x + 40-hex EVM addresses across all repository files
  const evmMatches = content.match(/\b0x[0-9a-fA-F]{40}\b/g) || [];
  for (const addr of evmMatches) {
    if (!ALLOWED_EVM_ADDRESSES.has(addr.toLowerCase())) {
      secretViolations.push(`${rel}: unexpected hardcoded EVM address ${addr}`);
    }
  }
}

recordCheck(
  'Zero Hardcoded Secrets & Personal Wallets',
  secretViolations.length === 0,
  secretViolations.length === 0
    ? `Scanned ${allTrackedFiles.length} repository files; zero leaked keys or personal wallet addresses.`
    : `Violations: ${secretViolations.join('; ')}`
);

// 5. Developer Portal (`public/index.html`) Quality: Zero Emoji, Valid Manifest JSON, MCP + REST x402 Docs Present
const indexHtml = fs.readFileSync(path.join(ROOT_DIR, 'public/index.html'), 'utf8');
const emojiMatch = indexHtml.match(/\p{Extended_Pictographic}/u);
const hasClaudeConfig = indexHtml.includes('mcp-remote') && indexHtml.includes('mcpServers');
const hasX402Section = indexHtml.includes('PAYMENT-REQUIRED') && indexHtml.includes('PAYMENT-SIGNATURE');
const hasRestEndpointsDoc =
  indexHtml.includes('/openapi.json') &&
  indexHtml.includes('/api/v1/scrub') &&
  indexHtml.includes('/api/v1/audit-commerce') &&
  indexHtml.includes('/api/v1/audit-solidity') &&
  indexHtml.includes(EXPECTED_VERSION);
const hypeWordsMatch = indexHtml.match(
  /\b(?:revolutionary|world-class|best-in-class|game-changing|unstoppable|magic|100x|moonshot)\b/i
);

let manifestValid = false;
try {
  const manifestObj = JSON.parse(
    fs.readFileSync(path.join(ROOT_DIR, 'public/mcp-manifest.json'), 'utf8')
  ) as { version?: string; openApiPath?: string; tools?: unknown[]; restEndpoints?: unknown[] };
  manifestValid =
    manifestObj.version === EXPECTED_VERSION &&
    manifestObj.openApiPath === '/openapi.json' &&
    Array.isArray(manifestObj.tools) &&
    manifestObj.tools.length === 5 &&
    Array.isArray(manifestObj.restEndpoints) &&
    manifestObj.restEndpoints.length === 3;
} catch {
  manifestValid = false;
}

recordCheck(
  'Developer Docs Aesthetic & Manifest Integrity',
  !emojiMatch &&
    !hypeWordsMatch &&
    hasClaudeConfig &&
    hasX402Section &&
    hasRestEndpointsDoc &&
    manifestValid,
  emojiMatch
    ? `Found forbidden emoji character "${emojiMatch[0]}" in public/index.html`
    : hypeWordsMatch
      ? `Found marketing hype word "${hypeWordsMatch[0]}" in public/index.html`
      : 'public/index.html (v1.1.1) has zero emojis, zero hype buzzwords, MCP + OpenAPI 3.1 + 3 REST x402 endpoint docs, and valid mcp-manifest.json.'
);

// 6. OpenAPI 3.1 x402scan Discovery Spec Conformance
const sampleOrigin = ['https:', '//', 'mcp.example.com', '/openapi.json'].join('');
const openApiDoc = buildOpenApiDocument(sampleOrigin, {
  SERVER_VERSION: EXPECTED_VERSION,
}) as {
  openapi?: string;
  info?: {
    version?: string;
    'x-guidance'?: string;
    contact?: { email?: string };
  };
  paths?: Record<string, { post?: Record<string, unknown> }>;
};

const expectedOpenApiPrices: Array<[string, string]> = [
  ['/api/v1/scrub', '0.002'],
  ['/api/v1/audit-commerce', '0.005'],
  ['/api/v1/audit-solidity', '0.005'],
];

const openApiErrors: string[] = [];
if (openApiDoc.openapi !== '3.1.0') openApiErrors.push(`openapi=${String(openApiDoc.openapi)}`);
if (openApiDoc.info?.version !== EXPECTED_VERSION) {
  openApiErrors.push(`info.version=${String(openApiDoc.info?.version)}`);
}
if (!openApiDoc.info?.['x-guidance'] || openApiDoc.info['x-guidance'].length < 40) {
  openApiErrors.push('missing info.x-guidance');
}
if (openApiDoc.info?.contact?.email !== OPENAPI_CONTACT_EMAIL) {
  openApiErrors.push(`info.contact.email=${String(openApiDoc.info?.contact?.email)}`);
}
for (const [routePath, expectedUsd] of expectedOpenApiPrices) {
  const postOp = openApiDoc.paths?.[routePath]?.post as
    | {
        'x-payment-info'?: {
          price?: { mode?: string; currency?: string; amount?: string };
          protocols?: Array<Record<string, unknown>>;
        };
        requestBody?: { content?: { 'application/json'?: { schema?: unknown } } };
        responses?: Record<string, { description?: string }>;
      }
    | undefined;
  if (!postOp) {
    openApiErrors.push(`missing POST ${routePath}`);
    continue;
  }
  const payInfo = postOp['x-payment-info'];
  if (
    payInfo?.price?.mode !== 'fixed' ||
    payInfo?.price?.currency !== 'USD' ||
    payInfo?.price?.amount !== expectedUsd
  ) {
    openApiErrors.push(`${routePath} invalid x-payment-info.price`);
  }
  const hasX402Proto =
    Array.isArray(payInfo?.protocols) &&
    payInfo.protocols.some(
      (p) => p && typeof p === 'object' && 'x402' in p && typeof p.x402 === 'object'
    );
  if (!hasX402Proto) {
    openApiErrors.push(`${routePath} missing protocols:[{x402:{}}]`);
  }
  if (!postOp.requestBody?.content?.['application/json']?.schema) {
    openApiErrors.push(`${routePath} missing requestBody application/json schema`);
  }
  if (!postOp.responses?.['402']) {
    openApiErrors.push(`${routePath} missing 402 response`);
  }
}

recordCheck(
  'x402scan OpenAPI 3.1 Discovery Conformance',
  openApiErrors.length === 0,
  openApiErrors.length === 0
    ? `OpenAPI 3.1.0 valid (contact=${OPENAPI_CONTACT_EMAIL}, x-guidance present, 3 paid POST routes with fixed USD x-payment-info + protocols:[{x402:{}}] + 402 responses).`
    : `Violations: ${openApiErrors.join('; ')}`
);

// Print report
console.log('=== EdgeGuard MCP Verification Gate ===');
for (const line of passes) console.log(line);
for (const line of failures) console.error(line);

if (failures.length > 0) {
  console.error(`\nVerification FAILED with ${failures.length} error(s).`);
  process.exit(1);
} else {
  console.log(`\nVerification PASSED (${passes.length}/${passes.length} checks green).`);
}
