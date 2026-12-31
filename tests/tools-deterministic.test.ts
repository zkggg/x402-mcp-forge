/**
 * EdgeGuard MCP Server — Deep Deterministic Tool Engine Unit & Boundary Tests (`tests/tools-deterministic.test.ts`)
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  runScrubPiiSecrets,
  verifyIbanMod97,
  verifyLuhn,
  verifyPrcResidentId,
} from '../src/tools/scrubPiiSecrets.ts';
import { runAuditCommerceCompliance } from '../src/tools/auditCommerceCompliance.ts';
import { runPreflightSolidityAudit } from '../src/tools/preflightSolidityAudit.ts';
import { ToolParamsError } from '../src/tools/errors.ts';

// ---------------------------------------------------------------------------
// 1. `scrub_pii_secrets` Real-World & Edge-Case Suite
// ---------------------------------------------------------------------------

test('scrub_pii_secrets: checksum validators (Luhn, ISO-7064 Mod-97 IBAN, GB 11643 PRC ID)', () => {
  assert.equal(verifyLuhn('4532 0151 1283 0366'), true);
  assert.equal(verifyLuhn('4532 0151 1283 0367'), false);
  assert.equal(verifyLuhn('0000000000000000'), false);

  assert.equal(verifyIbanMod97('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(verifyIbanMod97('DE00 3704 0044 0532 0130 00'), false);

  assert.equal(verifyPrcResidentId('110105199003077753'), true);
  assert.equal(verifyPrcResidentId('110105199003077758'), false);
});

test('scrub_pii_secrets: multi-category secret/PII redaction, corporate short-name coreference, exemption, and deformed-bracket encrypted re-hydration', async () => {
  const fakeOpenAiKey = ['sk', 'proj', 'SyntheticTestTokenAlpha9876543210'].join('-');
  const fakeAwsKey = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const fakePem = [
    '-----BEGIN EC PRIVATE KEY-----',
    'MHcCAQEEIFakeSyntheticKeyPayloadOnlyForUnitTesting1234567890==',
    '-----END EC PRIVATE KEY-----',
  ].join('\n');
  const fakeDbUri = ['postgresql:', '//', 'dbadmin:Sup3rS3cretPass@localhost:5432/prod'].join('');
  const fakeJwt =
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEyMyIsInJvbGUiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

  const rawDocument = [
    'Confidential M&A Term Sheet with Apex Robotics Inc. and 星海智算（上海）科技有限公司.',
    'Follow-up note: Apex Robotics will acquire 100% of 星海智算 for USD 12,500,000 (人民币 9,000万元).',
    'Lead counsel email: counsel@example.com, public contact: ir@example.com, phone: +1 (415) 555-0198, CN mobile: 138-1234-5678.',
    'Escrow IBAN: DE89 3704 0044 0532 0130 00, Corporate Card: 4532-0151-1283-0366, Non-card SKU: 4532015112830367.',
    'Signatory SSN: 123-45-6789, PRC ID: 110105199003077753.',
    `Staging credentials: ${fakeOpenAiKey}, ${fakeAwsKey}, ${fakeDbUri}, Bearer ${fakeJwt}`,
    fakePem,
  ].join('\n');

  const env = { VAULT_SECRET: 'test-only-vault-aes-256-gcm-secret-key' };

  const scrubOut = await runScrubPiiSecrets(
    {
      mode: 'scrub',
      text: rawDocument,
      glossary: [
        { term: 'Apex Robotics Inc.', category: 'ORG' },
        { term: '星海智算（上海）科技有限公司', category: 'ORG' },
      ],
      exemptPlaceholders: ['[EMAIL_2]'],
    },
    env
  );

  const scrubbedText = scrubOut.scrubbedText as string;
  const vaultToken = scrubOut.vaultToken as string;
  assert.ok(vaultToken && vaultToken.startsWith('egvt1.'));

  assert.ok(!scrubbedText.includes('Apex Robotics'));
  assert.ok(!scrubbedText.includes('星海智算'));
  assert.ok(!scrubbedText.includes(fakeOpenAiKey));
  assert.ok(!scrubbedText.includes(fakeAwsKey));
  assert.ok(!scrubbedText.includes('Sup3rS3cretPass'));
  assert.ok(!scrubbedText.includes('BEGIN EC PRIVATE KEY'));
  assert.ok(!scrubbedText.includes('4532-0151-1283-0366'));
  assert.ok(!scrubbedText.includes('DE89 3704 0044 0532 0130 00'));
  assert.ok(!scrubbedText.includes('123-45-6789'));
  assert.ok(!scrubbedText.includes('110105199003077753'));
  assert.ok(scrubbedText.includes('[GOV_ID_1]') && scrubbedText.includes('[GOV_ID_2]'));
  assert.ok(!scrubbedText.includes('counsel@example.com'));

  assert.ok(scrubbedText.includes('4532015112830367'), 'Non-Luhn SKU must not be false-flagged');
  assert.ok(scrubbedText.includes('ir@example.com'), 'Exempted [EMAIL_2] must remain visible');

  const org1Matches = scrubbedText.match(/\[ORG_1\]/g) || [];
  const org2Matches = scrubbedText.match(/\[ORG_2\]/g) || [];
  assert.equal(org1Matches.length, 2, 'Apex Robotics Inc. and Apex Robotics should both map to [ORG_1]');
  assert.equal(org2Matches.length, 2, 'Full Chinese corp name and brand stem should both map to [ORG_2]');

  const llmDraftReply =
    "Summary: 【ORG_1】's counsel ([ email_1 ]) confirmed the [AMOUNT_1] acquisition of ［ORG_2］ settled to [IBAN_1]. Unknown tag [ Ghost_9 ] untouched.";

  const rehydrated = await runScrubPiiSecrets(
    {
      mode: 'rehydrate',
      text: llmDraftReply,
      vaultToken,
    },
    env
  );

  assert.equal(rehydrated.restoredCount, 5);
  assert.deepEqual(rehydrated.unresolvedPlaceholders, ['[ Ghost_9 ]']);
  assert.equal(
    rehydrated.restoredText,
    "Summary: Apex Robotics Inc.'s counsel (counsel@example.com) confirmed the USD 12,500,000 acquisition of 星海智算（上海）科技有限公司 settled to DE89 3704 0044 0532 0130 00. Unknown tag [ Ghost_9 ] untouched."
  );

  await assert.rejects(
    () =>
      runScrubPiiSecrets(
        { mode: 'rehydrate', text: '[ORG_1]', vaultToken },
        { VAULT_SECRET: 'wrong-secret' }
      ),
    ToolParamsError
  );
});

// ---------------------------------------------------------------------------
// 2. `audit_commerce_compliance` Real-World & Edge-Case Suite
// ---------------------------------------------------------------------------

test('audit_commerce_compliance: compliant storefront bundle achieves >= 92 score and readyForAppeal=true', () => {
  const host = ['outdoorgear', 'example', 'org'].join('.');
  const pageUrl = ['https:', '//', host, '/products/flask'].join('');
  const supportAddr = `support@${host}`;

  const compliantHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta name="google-site-verification" content="abc123activeMerchantTag" />
  <link rel="icon" href="/favicon.png" />
  <script type="application/ld+json">
  {
    "@type": "Product",
    "name": "Insulated Titanium Flask",
    "brand": { "@type": "Brand", "name": "NordicGear" },
    "sku": "NG-FLASK-750",
    "gtin13": "0012345678905",
    "offers": {
      "@type": "Offer",
      "price": "68.00",
      "priceCurrency": "USD",
      "availability": "InStock"
    }
  }
  </script>
</head>
<body>
  <main>
    <h1>Insulated Titanium Flask</h1>
    <div class="product__price"><span class="money">$68.00</span></div>
    <p>Orders ship within 1-2 business days and arrive in 3-5 business days across the US.</p>
    <form action="/cart/add" method="post"></form>
  </main>
  <footer class="site-footer">
    <p>NordicGear Outdoor LLC — 742 Evergreen Avenue, Suite 200, Portland, OR 97205</p>
    <p>Support: <a href="#contact">${supportAddr}</a> | +1 (503) 555-0144 (Mon-Fri 9:00 AM - 5:00 PM PST)</p>
    <nav>
      <a href="/policies/shipping-policy">Shipping Policy</a>
      <a href="/policies/refund-policy">Refund Policy</a>
      <a href="/policies/privacy-policy">Privacy Policy</a>
      <a href="/policies/terms-of-service">Terms of Service</a>
      <a href="/pages/contact">Contact Us</a>
    </nav>
    <div class="payment-icons"><img alt="Visa" src="/assets/visa.svg" /></div>
  </footer>
</body>
</html>`;

  const report = runAuditCommerceCompliance({
    pageUrl,
    html: compliantHtml,
    robotsTxt: 'User-agent: *\nAllow: /\n',
    policyPages: {
      shipping:
        'Orders placed before 2:00 PM PST daily cutoff are processed within 1-2 business days handling time. Standard transit delivery time is 3-5 business days. Flat $5 shipping rate or free shipping over $50.',
      refund: `We accept returns within a 30-day window after delivery. Customer pays return shipping unless defective, with no restocking fee ($0). Approved refunds process within 3-5 business days. Contact ${supportAddr}.`,
      privacy: `NordicGear Outdoor LLC respects customer privacy and processes order data strictly for fulfillment and customer support via ${supportAddr}.`,
      terms: `These Terms of Service govern purchases from NordicGear Outdoor LLC. Support inquiries: ${supportAddr}.`,
      contact: `Reach NordicGear Support at ${supportAddr} or +1 (503) 555-0144 Monday-Friday 9am-5pm PST at 742 Evergreen Avenue, Suite 200, Portland, OR 97205.`,
    },
    productsJson: {
      products: [
        {
          title: 'Insulated Titanium Flask',
          images: [{ src: '/assets/img1.jpg' }],
          variants: [{ price: '68.00', compare_at_price: null }],
        },
      ],
    },
  });

  assert.equal((report.counts as { fail: number }).fail, 0);
  assert.equal(report.readyForAppeal, true);
  assert.ok((report.score as number) >= 92, `Expected score >= 92, got ${String(report.score)}`);
});

test('audit_commerce_compliance: flags GMC Misrepresentation triggers (price/currency mismatch, $0 items, webmail, timeline conflict, scarcity)', () => {
  const stagingShopifyHref = ['https:', '//', ['staging', 'myshopify', 'com'].join('.'), '/collections'].join('');
  const rootSocialHref = ['https:', '//', ['instagram', 'com'].join('.'), '/'].join('');
  const insecureScriptSrc = ['http:', '//', ['cdn', 'example', 'net'].join('.'), '/alireviews-widget.js'].join('');
  const riskyPageUrl = ['https:', '//', ['brace', 'example', 'org'].join('.'), '/products/item'].join('');
  const foreignEmail = `support@${['copiedstore', 'example', 'net'].join('.')}`;
  const freeMail = `mydropship99@${['gmail', 'com'].join('.')}`;

  const riskyHtml = `<!DOCTYPE html>
<html>
<head>
  <meta name="google-site-verification" content="tagOneOldTheme" />
  <meta name="google-site-verification" content="tagTwoCurrent" />
  <script type="application/ld+json">
  {
    "@type": "Product",
    "name": "Miracle Back Brace",
    "offers": {
      "@type": "Offer",
      "price": "49.99",
      "priceCurrency": "USD"
    }
  }
  </script>
</head>
<body>
  <script src="${insecureScriptSrc}"></script>
  <div class="product__price">€29.99</div>
  <div class="hurrify-countdown">Hurry! Only 2 left! Clinically proven to cure back pain 100% guaranteed!</div>
  <p>Fast delivery in 2-4 business days! Lorem ipsum dolor sit amet.</p>
  <a href="${stagingShopifyHref}">Catalog</a>
  <footer>
    <p>Questions? Email ${freeMail}</p>
    <a href="${rootSocialHref}">Social</a>
  </footer>
</body>
</html>`;

  const report = runAuditCommerceCompliance({
    pageUrl: riskyPageUrl,
    html: riskyHtml,
    policyPages: {
      shipping: 'Standard international shipping takes 12-20 business days.',
      terms: `For billing questions contact ${foreignEmail}.`,
    },
    productsJson: {
      products: [
        {
          title: 'Free Mystery Gift',
          images: [],
          variants: [{ price: '0.00', compare_at_price: '49.99' }],
        },
      ],
    },
  });

  assert.equal(report.readyForAppeal, false);
  const checks = report.checks as Array<{ id: string; status: string }>;
  const failedIds = new Set(checks.filter((c) => c.status === 'fail').map((c) => c.id));

  for (const expectedFail of [
    'TECH_SSL',
    'TECH_DUP_VERIFY',
    'TECH_PLACEHOLDERS',
    'SCHEMA_PRICE_PARITY',
    'SCHEMA_CURRENCY',
    'CATALOG_SWEEP',
    'ID_FOOTER_ADDRESS',
    'ID_DOMAIN_EMAIL',
    'POL_REACHABLE',
    'POL_TIMELINE_CONFLICT',
    'POL_EMAIL_MISMATCH',
    'RISK_COUNTDOWN',
    'RISK_TRUST_SIGNALS',
  ]) {
    assert.ok(failedIds.has(expectedFail), `Expected check "${expectedFail}" to fail`);
  }
});

// ---------------------------------------------------------------------------
// 3. `preflight_solidity_audit` Trail of Bits Rules & fp-check Guard Suite
// ---------------------------------------------------------------------------

test('preflight_solidity_audit: detects TOB-SOL-001..010 with exact line numbers on vulnerable contract', () => {
  const vulnerableSolidity = [
    '// SPDX-License-Identifier: MIT',
    'pragma solidity ^0.8.20;',
    'interface IERC20 { function transferFrom(address a, address b, uint256 v) external returns (bool); }',
    'interface IRouter { function swapExactTokensForTokens(uint256 aIn, uint256 aMin, address[] calldata path, address to, uint256 dl) external; }',
    'contract VulnerableVault {',
    '    mapping(address => uint256) public balances;',
    '    address public owner;',
    '    address public treasury;',
    '    function setTreasury(address newTreasury) external {',
    '        require(tx.origin == owner, "not owner");',
    '        treasury = newTreasury;',
    '    }',
    '    function withdraw(uint256 amount) external {',
    '        require(balances[msg.sender] >= amount, "insufficient");',
    '        (bool sent, ) = msg.sender.call{value: amount}("");',
    '        require(sent, "failed");',
    '        balances[msg.sender] -= amount;',
    '    }',
    '    function silentPing(address target, bytes calldata data) external {',
    '        target.call(data);',
    '        target.delegatecall(data);',
    '    }',
    '    function badFeeAndSwap(IERC20 token, IRouter router, uint256 amount, address[] calldata path) external returns (uint256) {',
    '        token.transferFrom(msg.sender, address(this), amount);',
    '        uint256 fee = (amount / 10000) * 30;',
    '        router.swapExactTokensForTokens(amount, 0, path, address(this), block.timestamp);',
    '        unchecked {',
    '            balances[msg.sender] = balances[msg.sender] - amount;',
    '        }',
    '        uint256 rand = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 10;',
    '        return fee + rand;',
    '    }',
    '}',
  ].join('\n');

  const audit = runPreflightSolidityAudit({
    sourceCode: vulnerableSolidity,
    minSeverity: 'informational',
  });

  const summary = audit.riskSummary as {
    critical: number;
    high: number;
    medium: number;
    readinessVerdict: string;
  };
  assert.equal(summary.readinessVerdict, 'BLOCK_DEPLOY_CRITICAL_HIGH');
  assert.ok(summary.critical >= 1);
  assert.ok(summary.high >= 4);

  const findings = audit.findings as Array<{ ruleId: string; line: number; endLine: number }>;
  const byRule = new Map<string, Array<{ line: number; endLine: number }>>();
  for (const f of findings) {
    const arr = byRule.get(f.ruleId) || [];
    arr.push({ line: f.line, endLine: f.endLine });
    byRule.set(f.ruleId, arr);
  }

  assert.equal(byRule.get('TOB-SOL-001')?.[0]?.line, 15, 'CEI external call is on line 15');
  assert.equal(byRule.get('TOB-SOL-001')?.[0]?.endLine, 17, 'Post-call state write is on line 17');
  assert.ok(byRule.get('TOB-SOL-002')?.some((x) => x.line === 20), 'Unchecked call is on line 20');
  assert.equal(byRule.get('TOB-SOL-003')?.[0]?.line, 10, 'tx.origin check is on line 10');
  assert.equal(byRule.get('TOB-SOL-004')?.[0]?.line, 21, 'Arbitrary delegatecall is on line 21');
  assert.equal(byRule.get('TOB-SOL-005')?.[0]?.line, 25, 'Divide-before-multiply is on line 25');
  assert.equal(byRule.get('TOB-SOL-006')?.[0]?.line, 26, 'Zero-slippage swap is on line 26');
  assert.equal(byRule.get('TOB-SOL-007')?.[0]?.line, 24, 'Raw transferFrom is on line 24');
  assert.equal(byRule.get('TOB-SOL-008')?.[0]?.line, 11, 'Missing zero-address check is on line 11');
  assert.ok(byRule.get('TOB-SOL-009')?.some((x) => x.line === 28), 'Tainted unchecked sub is on line 28');
  assert.ok(byRule.get('TOB-SOL-010')?.some((x) => x.line === 30), 'Weak randomness is on line 30');
});

test('preflight_solidity_audit: fp-check guards eliminate false positives on nonReentrant, SafeERC20, checked calls, ++i unchecked loops, and comments', () => {
  const hardenedSolidity = [
    '// SPDX-License-Identifier: MIT',
    'pragma solidity 0.8.24;',
    '// Decoy comment: tx.origin == owner; target.delegatecall(data); (a / b) * c;',
    '/* Block comment decoy:',
    '   msg.sender.call{value: 1}("");',
    '   balances[msg.sender] = 0;',
    '*/',
    'contract HardenedVault {',
    '    using SafeERC20 for IERC20;',
    '    mapping(address => uint256) public balances;',
    '    address public treasury;',
    '    error ZeroAddress();',
    '    error TransferFailed();',
    '    function setTreasury(address newTreasury) external onlyOwner {',
    '        if (newTreasury == address(0)) revert ZeroAddress();',
    '        treasury = newTreasury;',
    '    }',
    '    function withdrawSafe(uint256 amount) external nonReentrant {',
    '        (bool ok, ) = msg.sender.call{value: amount}("");',
    '        if (!ok) revert TransferFailed();',
    '        balances[msg.sender] -= amount;',
    '    }',
    '    function sumBatch(uint256[] calldata items) external pure returns (uint256 total) {',
    '        for (uint256 i = 0; i < items.length; ) {',
    '            total += (items[i] * 30) / 10000;',
    '            unchecked {',
    '                ++i;',
    '            }',
    '        }',
    '    }',
    '}',
  ].join('\n');

  const audit = runPreflightSolidityAudit({
    sourceCode: hardenedSolidity,
    minSeverity: 'low',
  });

  const summary = audit.riskSummary as {
    totalFindings: number;
    readinessVerdict: string;
  };
  assert.equal(summary.totalFindings, 0);
  assert.equal(summary.readinessVerdict, 'PASS_PREFLIGHT');
});
