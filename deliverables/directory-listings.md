# Directory Listing Metadata — EdgeGuard MCP Server (`edgeguard-mcp`)

Ready-to-submit listing copy, tags, transport configuration, and monetization fields for **Glama**, **PulseMCP**, **MCPize**, and **`awesome-mcp-servers` / Smithery**. Replace `https://edgeguard-mcp.zkg699513.workers.dev` with the live Cloudflare Workers domain after executing `npx wrangler deploy`.

---

## 1. Shared Canonical Identity

- **Server Name**: `EdgeGuard MCP`
- **Slug / Package ID**: `edgeguard-mcp`
- **Version**: `1.1.1`
- **Primary Categories**: `Security`, `Developer Tools`, `E-Commerce & SEO`, `Web3 / Smart Contracts`
- **Tags**: `mcp`, `streamable-http`, `x402`, `x402-bazaar`, `x402scan`, `openapi`, `usdc`, `dlp`, `pii-redaction`, `secret-scanning`, `google-merchant-center`, `shopify`, `json-ld`, `solidity`, `static-analysis`, `cloudflare-workers`
- **Transport Protocol**: MCP Streamable HTTP (`2025-03-26`, backward-compatible with `2024-11-05` and `2025-06-18`) + Direct REST x402 Bazaar (`POST/GET /api/v1/*`) + OpenAPI 3.1 (`GET /openapi.json`)
- **Remote MCP Endpoint**: `https://edgeguard-mcp.zkg699513.workers.dev/mcp`
- **Direct REST x402 Endpoints**: `/api/v1/scrub` (`$0.002`), `/api/v1/audit-commerce` (`$0.005`), `/api/v1/audit-solidity` (`$0.005`)
- **Discovery Manifest**: `https://edgeguard-mcp.zkg699513.workers.dev/.well-known/mcp.json`
- **Short Tagline (<= 120 chars)**:
  `Deterministic PII/secret scrubbing, 22-rule GMC/Shopify JSON-LD compliance auditing, and Solidity static preflight.`

### Technical Summary (Zero-Fluff Description for Directories)

EdgeGuard MCP provides three deterministic, zero-retention edge verification tools running in Cloudflare Workers V8 isolates without calling external LLMs or persisting customer payloads:

1. `scrub_pii_secrets`: Redacts PEM private keys, cloud/LLM API tokens, JWTs, database URIs, checksum-verified Luhn payment cards, ISO 7064 Mod-97 IBANs, SSNs/PRC Resident IDs, emails, phone numbers, financial contract amounts, and custom glossary terms (with corporate short-name alias tracking) into `[CATEGORY_N]` placeholders, and losslessly re-hydrates AI replies via stateless `vaultState` or AES-256-GCM sealed `vaultToken`.
2. `audit_commerce_compliance`: Executes 22 static Google Merchant Center (GMC) and Shopify storefront checks across 5 layers: HTTPS/cloned-theme tag hygiene, `schema.org/Product` JSON-LD vs. visible HTML price/currency parity, `/products.json` `$0` variant and `>=50%` inflated compare-at discount sweeps, footer physical address & custom-domain email verification, granular shipping/refund clauses, cross-page delivery day contradictions, and fake urgency timers.
3. `preflight_solidity_audit`: Line-accurate, comment-stripping Solidity static preflight scanner guided by Trail of Bits *Building Secure Contracts* rules and `fp-check` false-positive guards (`nonReentrant`-aware CEI reentrancy, unchecked low-level returns, `tx.origin` auth, unprotected `delegatecall`/`selfdestruct`, divide-before-multiply truncation, zero-slippage DEX swaps, raw non-standard ERC20 calls, and risky `unchecked` arithmetic).

Includes two unauthenticated zero-cost discovery tools (`server_capabilities` and `estimate_tool_cost`). Paid calls support autonomous per-request settlement via `x402` (Base Mainnet USDC, `$0.001`–`$0.015`/call) or unlimited fair-use bypass via a `$19/month` Polar.sh Pro API Key.

---

## 2. Glama (`glama.ai/mcp/servers` Submission Block)

- **Hosting Type**: Remote Streamable HTTP Server + Open Source Reference Config
- **Authentication**: Optional (`tools/list`, `server_capabilities`, and `estimate_tool_cost` require zero auth; paid tools accept `Authorization: Bearer <PRO_API_KEY>` or `x402` `PAYMENT-SIGNATURE` / `X-PAYMENT` header)
- **Glama Client Config Snippet**:

```json
{
  "mcpServers": {
    "edgeguard": {
      "type": "http",
      "url": "https://edgeguard-mcp.zkg699513.workers.dev/mcp",
      "headers": {
        "Authorization": "Bearer ${EDGEGUARD_API_KEY}"
      }
    }
  }
}
```

- **Environment Variable Schema for Glama UI**:
  - `EDGEGUARD_API_KEY` (optional, secret): Polar.sh Pro subscription key. Leave blank when using an x402-capable wallet client.

---

## 3. PulseMCP (`pulsemcp.com` Submission Fields)

- **Title**: EdgeGuard MCP Server
- **Transport**: `Streamable HTTP`
- **Runtime**: `Cloudflare Workers (TypeScript / Pure ESM)`
- **Pricing Model**: `Freemium / Usage-Based (x402 Base USDC $0.001-$0.015) + Pro Subscription ($19/mo)`
- **Tool Count**: `5` (`2` free discovery + `3` deterministic engines)
- **Highlights for PulseMCP Editorial Review**:
  - Sub-20ms deterministic V8 isolate execution; zero third-party LLM data leakage.
  - Native dual-rail billing: autonomous AI agents pay per invocation over HTTP 402 (`x402` Base USDC), while human IDE users (Cursor, Claude Code, Windsurf) pass a static `Bearer` token.
  - Pre-billing JSON Schema parameter validation (`-32602`) ensures callers are never charged for malformed tool arguments.

---

## 4. MCPize Hosted Marketplace (`mcpize.com` Monetization Config)

MCPize handles Stripe billing and distributes `80%–85%` creator revenue share. When listing EdgeGuard MCP on MCPize as a gateway-authenticated server:

1. **Upstream Worker Auth Binding**:
   Generate a dedicated gateway secret key for MCPize, compute its `SHA-256` hex digest, and append that digest to `PRO_API_KEY_HASH` in Cloudflare Workers secrets so MCPize-authenticated requests bypass the Worker's `402` gate cleanly.
2. **Recommended MCPize Tier Structure**:
   - **Free Tier**: `20` calls/month across all tools (zero upstream cost to serve, high conversion funnel).
   - **Developer Pro**: `$19 / month` (`5,000` deterministic calls/month across `scrub_pii_secrets`, `audit_commerce_compliance`, and `preflight_solidity_audit`).
   - **Agency / Security Team**: `$49 / month` (`25,000` calls/month for bulk Shopify/GMC agency audits and CI Solidity preflights).

---

## 5. `awesome-mcp-servers` Pull Request Entry

Add under **Security**:

```markdown
- **EdgeGuard MCP** - Zero-retention deterministic PII/secret scrubbing with lossless placeholder re-hydration, 22-rule Google Merchant Center & Product JSON-LD compliance auditing, and Solidity static security preflight on Cloudflare Workers (`Streamable HTTP`, `x402` Base USDC & API Key).
```
