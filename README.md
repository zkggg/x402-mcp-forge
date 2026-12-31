# EdgeGuard MCP Server (`edgeguard-mcp`)

Zero-dependency, pure TypeScript/ESM Model Context Protocol (MCP) server built for **Cloudflare Workers**. Provides deterministic privacy scrubbing, Google Merchant Center (GMC) / Shopify static compliance auditing, and Trail of Bits guided Solidity static security preflight over **MCP Streamable HTTP (`2025-03-26`)** with **`x402` Base Mainnet USDC** per-call micropayments and **`Polar.sh` Pro API Key** subscription bypass.

## Architecture & Tools

- **`server_capabilities`** (`Free`): Returns supported MCP protocol version, active x402 Base USDC parameters, Pro subscription headers, rate limits, and full pricing schedule.
- **`estimate_tool_cost`** (`Free`): Deterministic pre-call cost calculator returning exact atomic USDC (`6` decimals) and USD quotes for any tool payload.
- **`scrub_pii_secrets`** (`$0.001–$0.005 USDC` or Pro Key): Redacts PEM private keys, API tokens, JWTs, DB URIs, Luhn cards, Mod-97 IBANs, SSNs/PRC IDs, emails, phones, contract amounts, and custom confidential glossary terms (with corporate short-name alias resolution), and losslessly re-hydrates replies via stateless `vaultState` or AES-256-GCM `vaultToken`.
- **`audit_commerce_compliance`** (`$0.005–$0.010 USDC` or Pro Key): 22-rule static GMC, Shopify `/products.json`, policy clause, cross-page shipping timeline contradiction, and `schema.org/Product` JSON-LD parity auditor.
- **`preflight_solidity_audit`** (`$0.008–$0.015 USDC` or Pro Key): Comment-stripping, line-accurate Solidity static analyzer (`TOB-SOL-001`..`TOB-SOL-010`) with Trail of Bits `fp-check` guard awareness.

## Quick Commands

```bash
# Run full automated test suite (Node.js >= 22.18 / 24+)
npm test

# Run zero-secret, Workers compatibility, and documentation verification gate
npm run verify

# Start local Cloudflare Worker dev server
npx wrangler dev --port 8787

# Deploy to Cloudflare Workers
npx wrangler deploy
```

See [`docs/PLAN.md`](docs/PLAN.md) for full protocol & schema specifications, [`DEPLOY_AND_MONETIZE.md`](DEPLOY_AND_MONETIZE.md) for production launch steps, and [`deliverables/directory-listings.md`](deliverables/directory-listings.md) for Glama, PulseMCP, and MCPize listing metadata.
