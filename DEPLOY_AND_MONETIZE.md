# Deployment & Monetization Runbook — EdgeGuard MCP Server

This runbook details the exact steps to verify, deploy, bind non-custodial Base USDC (`x402`) and `Polar.sh` Pro API Key monetization rails, and publish `edgeguard-mcp` to global MCP directories.

---

## 1. Local Verification Gate (Zero Network Required)

Run both automated gates before any deployment:

```bash
# 1. Execute full protocol, billing, rate-limit, and deterministic engine test suite
npm test

# 2. Execute static zero-secret, Workers compatibility, and deliverable integrity checks
npm run verify
```

---

## 2. Deploy to Cloudflare Workers

EdgeGuard MCP has **zero runtime npm dependencies** and uses Cloudflare Workers Static Assets (`./public`) + pure Web Standards TypeScript (`src/index.ts`).

```bash
# Authenticate Wrangler with your Cloudflare account (one-time)
npx wrangler login

# Deploy Worker + static documentation portal (public/index.html & public/mcp-manifest.json)
npx wrangler deploy
```

Cloudflare Workers Free Plan includes `100,000` requests/day at `$0/month`. Because all five tools run 100% deterministically in V8 isolate memory without calling external paid APIs, upstream COGS is `$0.00`.

---

## 3. Configure Rail A — `x402` Base Mainnet USDC Per-Call Micropayments

1. **Prepare Merchant Receiving Address (`X402_PAYTO_ADDRESS`)**:
   - Use a dedicated Base Mainnet (`eip155:8453`) EVM treasury address where you receive USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).
   - If generating a fresh local receiving keypair, store private keys strictly outside any Git repository under `~/.gemini/config/secrets/` (`chmod 600`) or use a hardware wallet; **EdgeGuard MCP only needs your public `0x...` receiving address** and never holds private keys.

2. **Bind Cloudflare Worker Secrets**:

```bash
# Set your public Base Mainnet USDC receiving wallet address
npx wrangler secret put X402_PAYTO_ADDRESS

# Set your x402 Facilitator URL (verifies & sponsors EIP-3009 gasless settlement)
# Example production facilitator: Coinbase CDP x402 Facilitator or https://x402.org/facilitator
npx wrangler secret put X402_FACILITATOR_URL

# Optional: Set 32+ character secret to enable AES-256-GCM encrypted stateless vaultToken in scrub_pii_secrets
npx wrangler secret put VAULT_SECRET
```

3. **Verify Live HTTP 402 Handshake**:

```bash
curl -i -X POST https://<YOUR_WORKER>.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"preflight_solidity_audit","arguments":{"sourceCode":"pragma solidity 0.8.24; contract A {}"}}}'
```

Confirm the response returns `HTTP/2 402`, a Base64 `PAYMENT-REQUIRED` header, and JSON-RPC error `-32402` quoting `"maxAmountRequired": "8000"` (`$0.008000` USDC) payable to your `X402_PAYTO_ADDRESS`.

---

## 4. Configure Rail B — `Polar.sh` Pro Subscription (`$19/month` API Key Bypass)

Per `revenue-kb/TRACK_D_PRODUCTS.md`, `Polar.sh` serves as the global Merchant of Record (MoR) with `0` monthly fee (`5% + $0.50` per transaction), global VAT handling, USD payout via Stripe Connect Express, and native credit card + Alipay/WeChat Pay support.

### Option 1: Static SHA-256 Hashed Keys (Zero Database, Instant Setup)

For direct subscribers or MCPize gateway integration:

```bash
# 1. Mint a high-entropy subscriber key locally (never commit plaintext)
NEW_KEY="eg_live_$(openssl rand -hex 24)"
echo "Deliver to subscriber: $NEW_KEY"

# 2. Compute its SHA-256 hex digest
echo -n "$NEW_KEY" | shasum -a 256 | awk '{print $1}'

# 3. Store comma-separated SHA-256 digests in Cloudflare secret PRO_API_KEY_HASH
npx wrangler secret put PRO_API_KEY_HASH
```

### Option 2: Stateless HMAC-Signed Expiring Subscription Tokens (Zero Worker Redeploy per Subscriber)

When `PRO_API_KEY_HMAC_SECRET` is configured, you can mint self-verifying expiring tokens (`eg_pro_<expUnix>_<customerId>.<hmacSha256Hex>`) from a lightweight Polar.sh `subscription.active` webhook or local script without updating Worker secrets on each sale:

```bash
# 1. Configure HMAC secret once on Cloudflare Workers
npx wrangler secret put PRO_API_KEY_HMAC_SECRET

# 2. Mint a 35-day token locally using Node.js
node -e '
  const crypto = require("node:crypto");
  const secret = process.env.HMAC_SECRET;
  const exp = Math.floor(Date.now() / 1000) + 35 * 86400;
  const payload = `eg_pro_${exp}_sub001`;
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  console.log(`${payload}.${sig}`);
'
```

Also update `POLAR_CHECKOUT_URL` in `wrangler.jsonc` once your Polar.sh product checkout link is live so HTTP 402 responses advertise your direct upgrade URL in `polarSubscribeUrl`.

---

## 5. Directory Distribution Checklist

Once `npx wrangler deploy` is live and `/health` + `/.well-known/mcp.json` return `HTTP 200`:

1. **Glama**: Submit remote server URL + `deliverables/directory-listings.md` Section 2 config.
2. **PulseMCP**: Submit remote Streamable HTTP endpoint + Section 3 metadata.
3. **MCPize**: Create hosted gateway listing using Section 4 tier matrix (`Free 20/mo`, `Pro $19/mo`, `Agency $49/mo`) and bind MCPize's gateway key hash into `PRO_API_KEY_HASH`.
4. **`awesome-mcp-servers`**: Open clean, single-line PR under Security per Section 5.
