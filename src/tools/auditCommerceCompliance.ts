/**
 * EdgeGuard MCP Server — Static E-Commerce / GMC / JSON-LD Compliance Auditor (`src/tools/auditCommerceCompliance.ts`)
 *
 * Adapted from sibling deterministic GMC scanner `clear-merchant` for zero-network,
 * zero-SSRF Cloudflare Workers edge execution (< 10ms CPU).
 */

import type { McpToolDefinition } from '../types.ts';
import { ToolParamsError } from './errors.ts';

const MAX_HTML_CHARS = 350_000;

export interface CommerceCheckItem {
  id: string;
  category:
    | 'Technical & Theme'
    | 'Schema & Feed Parity'
    | 'Identity & Footer'
    | 'Policies & Conflicts'
    | 'Trust & Risk Signals';
  title: string;
  status: 'pass' | 'warn' | 'fail';
  severity: 'critical' | 'high' | 'medium';
  evidence: string;
  fix: string;
}

export interface PolicyPagesInput {
  shipping?: string;
  refund?: string;
  privacy?: string;
  terms?: string;
  contact?: string;
  about?: string;
  cart?: string;
}

export interface ShopifyProductVariant {
  price?: string | number;
  compare_at_price?: string | number | null;
}

export interface ShopifyProductItem {
  title?: string;
  images?: unknown[];
  variants?: ShopifyProductVariant[];
}

export const AUDIT_COMMERCE_COMPLIANCE_TOOL: McpToolDefinition = {
  name: 'audit_commerce_compliance',
  description:
    'Deterministic 22-rule Google Merchant Center (GMC), Shopify storefront, and schema.org/Product JSON-LD static compliance auditor. Detects Misrepresentation suspension triggers including JSON-LD vs. visible HTML price/currency mismatches, $0 variants, blanket >=50% fake compare-at markdowns, missing physical footer address, free webmail support emails, incomplete shipping/refund clauses, cross-page delivery timeline contradictions, and fake urgency timers.',
  inputSchema: {
    type: 'object',
    required: ['pageUrl', 'html'],
    properties: {
      pageUrl: {
        type: 'string',
        minLength: 8,
        description: 'Audited storefront or product page URL (e.g. "https://brand.example/products/widget").',
      },
      html: {
        type: 'string',
        minLength: 1,
        maxLength: MAX_HTML_CHARS,
        description: 'Raw HTML source of the primary storefront or product page.',
      },
      jsonLd: {
        description: 'Optional standalone JSON-LD object, array, or JSON string to merge with <script type="application/ld+json"> blocks extracted from html.',
      },
      policyPages: {
        type: 'object',
        description: 'Optional HTML or plain text of core policy/trust pages for multi-page contradiction and clause auditing.',
        properties: {
          shipping: { type: 'string' },
          refund: { type: 'string' },
          privacy: { type: 'string' },
          terms: { type: 'string' },
          contact: { type: 'string' },
          about: { type: 'string' },
          cart: { type: 'string' },
        },
        additionalProperties: false,
      },
      productsJson: {
        description: 'Optional Shopify /products.json object ({ products: [...] }) or product array for catalog-wide $0 item and inflated compare-at discount checks.',
      },
      robotsTxt: {
        type: 'string',
        description: 'Optional /robots.txt text content to verify Googlebot crawl permissions.',
      },
    },
    additionalProperties: false,
  },
  annotations: {
    title: 'Audit Commerce & GMC Compliance',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

function decodeHtmlEntities(s: string): string {
  return s
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&euro;/gi, '€')
    .replace(/&pound;/gi, '£');
}

function stripHtmlToText(html: string): string {
  if (!html) return '';
  const withoutNonVisible = html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|noscript|svg|template)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  const withoutTags = withoutNonVisible.replace(/<[^>]+>/g, ' ');
  return decodeHtmlEntities(withoutTags).replace(/\s+/g, ' ').trim();
}

function extractFooterHtml(html: string): string {
  const footerTagMatch = html.match(/<footer\b[^>]*>([\s\S]*?)<\/footer>/i);
  if (footerTagMatch) return footerTagMatch[0];

  const footerDivMatch = html.match(
    /<(?:div|section)\b[^>]*(?:id|class|role)\s*=\s*["'][^"']*(?:shopify-section-footer|site-footer|contentinfo|\bfooter\b)[^"']*["'][^>]*>([\s\S]*?)<\/(?:div|section)>/i
  );
  return footerDivMatch ? footerDivMatch[0] : '';
}

function extractAnchors(html: string): Array<{ href: string; text: string }> {
  const anchors: Array<{ href: string; text: string }> = [];
  const re = /<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    anchors.push({
      href: decodeHtmlEntities(m[1].trim()),
      text: stripHtmlToText(m[2]),
    });
  }
  return anchors;
}

function extractEmails(text: string): string[] {
  if (!text) return [];
  const matches = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\.?/g) || [];
  const blacklist = [
    'sentry.io',
    'wixpress.com',
    'shopify.com',
    'example.com',
    'yourdomain.com',
    'domain.com',
  ];
  return [
    ...new Set(
      matches
        .map((e) => e.trim())
        .filter((e) => {
          const lower = e.toLowerCase();
          if (/\.(png|jpg|jpeg|webp|gif|svg|js|css)\.?$/i.test(lower)) return false;
          return !blacklist.some((b) => lower.includes(b));
        })
    ),
  ];
}

function extractDayRanges(text: string): string[] {
  if (!text) return [];
  const ranges: string[] = [];
  const regex = /(\d{1,2})\s*(?:-|–|—|to)\s*(\d{1,2})\s*(?:business\s+|working\s+)?days/gi;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const a = parseInt(m[1], 10);
    const b = parseInt(m[2], 10);
    if (a > 0 && b >= a && b <= 60) {
      ranges.push(`${a}-${b} days`);
    }
  }
  return [...new Set(ranges)];
}

function collectProductSchemaNodes(rawNode: unknown, out: Array<Record<string, unknown>>): void {
  const queue: unknown[] = Array.isArray(rawNode) ? [...rawNode] : [rawNode];
  while (queue.length > 0) {
    const node = queue.shift();
    if (!node || typeof node !== 'object') continue;
    const obj = node as Record<string, unknown>;
    if (Array.isArray(obj['@graph'])) {
      queue.push(...(obj['@graph'] as unknown[]));
    }
    const rawType = obj['@type'];
    const typeStr = Array.isArray(rawType) ? rawType.join(',') : String(rawType || '');
    if (/\bProduct\b/i.test(typeStr)) {
      out.push(obj);
    }
  }
}

function extractJsonLdProducts(
  html: string,
  explicitJsonLd?: unknown
): { products: Array<Record<string, unknown>>; parseErrors: number } {
  const products: Array<Record<string, unknown>> = [];
  let parseErrors = 0;

  const scriptRe =
    /<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m: RegExpExecArray | null;
  while ((m = scriptRe.exec(html)) !== null) {
    const rawJson = m[1].trim();
    if (!rawJson) continue;
    try {
      const parsed = JSON.parse(rawJson);
      collectProductSchemaNodes(parsed, products);
    } catch {
      parseErrors += 1;
    }
  }

  if (explicitJsonLd !== undefined && explicitJsonLd !== null) {
    if (typeof explicitJsonLd === 'string') {
      try {
        collectProductSchemaNodes(JSON.parse(explicitJsonLd), products);
      } catch {
        parseErrors += 1;
      }
    } else if (typeof explicitJsonLd === 'object') {
      collectProductSchemaNodes(explicitJsonLd, products);
    }
  }

  return { products, parseErrors };
}

/**
 * Extracts active visible product prices from HTML price elements while excluding
 * strikethrough (`<s>`, `<del>`) and compare-at price wrappers.
 */
function extractVisibleDomPrices(html: string): number[] {
  const cleaned = html
    .replace(/<(script|style|noscript|s|del|strike)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(
      /<(?:span|div|p)\b[^>]*\bclass\s*=\s*["'][^"']*compare[^"']*["'][^>]*>[\s\S]*?<\/(?:span|div|p)>/gi,
      ' '
    );

  const prices: number[] = [];
  const priceTagRe =
    /<(?:span|div|p|ins|strong|b)\b[^>]*(?:\bdata-product-price\b|\bclass\s*=\s*["'][^"']*(?:price|money)[^"']*["'])[^>]*>([^<]{1,64})<\/(?:span|div|p|ins|strong|b)>/gi;
  let m: RegExpExecArray | null;
  while ((m = priceTagRe.exec(cleaned)) !== null) {
    const inner = decodeHtmlEntities(m[1]).trim();
    const numMatch = inner.match(/(?:[$€£]|USD|EUR|GBP)?\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]{2}))/);
    if (numMatch) {
      const val = parseFloat(numMatch[1].replace(/,/g, ''));
      if (Number.isFinite(val)) prices.push(val);
    }
  }
  return [...new Set(prices)];
}

export function validateAuditCommerceArgs(rawArgs: Record<string, unknown> | undefined): URL {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    throw new ToolParamsError('Arguments must be a JSON object containing "pageUrl" and "html".');
  }
  if (typeof rawArgs.pageUrl !== 'string' || rawArgs.pageUrl.trim().length < 8) {
    throw new ToolParamsError('Parameter "pageUrl" is required and must be a valid HTTP/HTTPS URL.');
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawArgs.pageUrl.trim());
  } catch {
    throw new ToolParamsError(`Invalid "pageUrl": "${String(rawArgs.pageUrl)}". Must be a full URL including protocol.`);
  }
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new ToolParamsError('Parameter "pageUrl" must use http: or https: protocol.');
  }
  if (typeof rawArgs.html !== 'string' || rawArgs.html.trim().length === 0) {
    throw new ToolParamsError('Parameter "html" is required and must be a non-empty HTML string.');
  }
  if (rawArgs.html.length > MAX_HTML_CHARS) {
    throw new ToolParamsError(`Parameter "html" exceeds maximum size of ${MAX_HTML_CHARS} characters.`);
  }
  if (
    rawArgs.policyPages !== undefined &&
    (typeof rawArgs.policyPages !== 'object' || rawArgs.policyPages === null || Array.isArray(rawArgs.policyPages))
  ) {
    throw new ToolParamsError('Parameter "policyPages" must be a JSON object when provided.');
  }
  return parsedUrl;
}

export function runAuditCommerceCompliance(
  rawArgs: Record<string, unknown> | undefined
): Record<string, unknown> {
  const parsedUrl = validateAuditCommerceArgs(rawArgs);
  const args = rawArgs!;
  const t0 = performance.now();

  const html = args.html as string;
  const bodyText = stripHtmlToText(html);
  const footerHtml = extractFooterHtml(html);
  const footerText = stripHtmlToText(footerHtml);
  const allAnchors = extractAnchors(html);
  const footerAnchors = footerHtml ? extractAnchors(footerHtml) : allAnchors;
  const policyPages = (args.policyPages as PolicyPagesInput | undefined) || {};
  const currentHost = parsedUrl.hostname.replace(/^www\./i, '').toLowerCase();

  const checks: CommerceCheckItem[] = [];
  const addCheck = (
    id: string,
    category: CommerceCheckItem['category'],
    title: string,
    status: CommerceCheckItem['status'],
    severity: CommerceCheckItem['severity'],
    evidence: string,
    fix: string
  ): void => {
    checks.push({ id, category, title, status, severity, evidence, fix });
  };

  // =========================================================================
  // LAYER 1: TECHNICAL & CLONED-THEME CONTAMINATION (5 Checks)
  // =========================================================================

  // 1. HTTPS & Mixed-Content Assets
  const isHttps = parsedUrl.protocol === 'https:';
  const mixedAssets =
    html.match(/<(?:img|script|iframe)\b[^>]*\bsrc\s*=\s*["']http:\/\/[^"']+["']/gi) || [];
  if (!isHttps || mixedAssets.length > 0) {
    addCheck(
      'TECH_SSL',
      'Technical & Theme',
      'HTTPS & Mixed-Content Asset Integrity',
      'fail',
      'critical',
      !isHttps
        ? `Page URL uses insecure protocol (${parsedUrl.protocol}).`
        : `Found ${mixedAssets.length} insecure http:// asset reference(s) on an HTTPS page.`,
      'Enforce HTTPS across the primary storefront domain and replace hardcoded http:// image or script URLs with https://.'
    );
  } else {
    addCheck(
      'TECH_SSL',
      'Technical & Theme',
      'HTTPS & Mixed-Content Asset Integrity',
      'pass',
      'critical',
      'Valid HTTPS origin with zero mixed-content HTTP assets.',
      'No fix required.'
    );
  }

  // 2. Duplicate Google Site Verification / Leftover Cloned Theme Ad Tags
  const verifyMetas: string[] = [];
  const verifyMetaRe =
    /<meta\b[^>]*\bname\s*=\s*["']google-site-verification["'][^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let vm: RegExpExecArray | null;
  while ((vm = verifyMetaRe.exec(html)) !== null) {
    if (vm[1].trim()) verifyMetas.push(vm[1].trim());
  }
  const uniqueVerify = [...new Set(verifyMetas)];
  const awTags = [...new Set(html.match(/\bAW-[A-Z0-9]{6,14}\b/g) || [])];

  if (uniqueVerify.length > 1) {
    addCheck(
      'TECH_DUP_VERIFY',
      'Technical & Theme',
      'Duplicate Google Site Verification Tags (Cloned Theme Risk)',
      'fail',
      'critical',
      `Detected ${uniqueVerify.length} distinct google-site-verification meta tags in head.`,
      'Remove leftover <meta name="google-site-verification"> tags copied from previous stores or duplicated themes; keep only the active GMC tag.'
    );
  } else if (awTags.length > 1) {
    addCheck(
      'TECH_DUP_VERIFY',
      'Technical & Theme',
      'Multiple Google Ads Conversion Tags Detected',
      'warn',
      'high',
      `Found multiple Google Ads conversion tags: ${awTags.join(', ')}.`,
      'Confirm none of these AW- tags belong to a previously suspended Google Ads or Merchant Center account.'
    );
  } else {
    addCheck(
      'TECH_DUP_VERIFY',
      'Technical & Theme',
      'Clean Google Verification & Tag Footprint',
      'pass',
      'critical',
      `Verification meta tags: ${uniqueVerify.length}; AW conversion tags: ${awTags.length}.`,
      'No fix required.'
    );
  }

  // 3. robots.txt Crawler Access
  const robotsTxt = typeof args.robotsTxt === 'string' ? args.robotsTxt : '';
  if (
    robotsTxt &&
    /User-agent:\s*(?:\*|Googlebot)/im.test(robotsTxt) &&
    /^Disallow:\s*\/(?:products|collections)?\s*$/im.test(robotsTxt)
  ) {
    addCheck(
      'TECH_ROBOTS',
      'Technical & Theme',
      'robots.txt Googlebot Product Crawl Access',
      'fail',
      'high',
      'robots.txt contains Disallow rules blocking root, /products, or /collections crawling.',
      'Update robots.txt so Googlebot and Googlebot-Image can crawl all /products/ and /collections/ paths.'
    );
  } else {
    addCheck(
      'TECH_ROBOTS',
      'Technical & Theme',
      'robots.txt Googlebot Product Crawl Access',
      'pass',
      'high',
      robotsTxt
        ? 'Supplied robots.txt permits Googlebot access to product routes.'
        : 'No restrictive robots.txt block supplied.',
      'No fix required.'
    );
  }

  // 4. Brand Favicon Presence
  const hasFavicon = /<link\b[^>]*\brel\s*=\s*["'][^"']*icon[^"']*["'][^>]*\bhref\s*=\s*["'][^"']+["']/i.test(
    html
  );
  if (!hasFavicon) {
    addCheck(
      'TECH_FAVICON',
      'Technical & Theme',
      'Brand Favicon Configured',
      'warn',
      'medium',
      'No <link rel="icon"> tag found in document head.',
      'Configure a brand favicon in theme settings; unbranded default icons correlate with unfinished storefront rejections.'
    );
  } else {
    addCheck(
      'TECH_FAVICON',
      'Technical & Theme',
      'Brand Favicon Configured',
      'pass',
      'medium',
      'Favicon link tag present in document head.',
      'No fix required.'
    );
  }

  // 5. Template Placeholders & Leaking .myshopify.com Links
  const placeholderHits: string[] = [];
  if (/lorem ipsum/i.test(bodyText)) placeholderHits.push('Lorem ipsum placeholder copy');
  if (/(?:example@example\.com|your@email\.com|insert your)/i.test(bodyText)) {
    placeholderHits.push('Template placeholder email/instruction');
  }
  if (/Share information about your brand with your customers|Talk about your brand/i.test(bodyText)) {
    placeholderHits.push('Unedited default Shopify theme text');
  }
  const isCustomDomain = !currentHost.endsWith('.myshopify.com');
  const leakingMyshopify = isCustomDomain
    ? allAnchors.filter((a) => /\.myshopify\.com\b/i.test(a.href))
    : [];

  if (placeholderHits.length > 0 || leakingMyshopify.length > 0) {
    addCheck(
      'TECH_PLACEHOLDERS',
      'Technical & Theme',
      'Zero Template Placeholders or Leaking Staging Links',
      'fail',
      'high',
      [
        ...placeholderHits,
        leakingMyshopify.length > 0
          ? `${leakingMyshopify.length} internal .myshopify.com link(s) on custom domain`
          : '',
      ]
        .filter(Boolean)
        .join('; '),
      'Remove all unedited theme placeholder text and rewrite .myshopify.com links to use the primary verified custom domain.'
    );
  } else {
    addCheck(
      'TECH_PLACEHOLDERS',
      'Technical & Theme',
      'Zero Template Placeholders or Leaking Staging Links',
      'pass',
      'high',
      'Zero unedited template placeholders or leaking .myshopify.com links detected.',
      'No fix required.'
    );
  }

  // =========================================================================
  // LAYER 2: JSON-LD SCHEMA VS. VISIBLE DOM & CATALOG PARITY (5 Checks)
  // =========================================================================

  const { products: productSchemas, parseErrors: jsonLdParseErrors } = extractJsonLdProducts(
    html,
    args.jsonLd
  );
  const isLikelyProductPage =
    /\/products?\//i.test(parsedUrl.pathname) || /action\s*=\s*["'][^"']*\/cart\/add/i.test(html);

  // 6. Product JSON-LD Presence & Syntax Validity
  if (jsonLdParseErrors > 0) {
    addCheck(
      'SCHEMA_PRODUCT',
      'Schema & Feed Parity',
      'Valid Product JSON-LD Structured Data',
      'fail',
      'critical',
      `Encountered ${jsonLdParseErrors} malformed application/ld+json block(s) with invalid JSON syntax.`,
      'Fix trailing commas or unescaped quotes in theme JSON-LD templates so structured data parses cleanly.'
    );
  } else if (isLikelyProductPage && productSchemas.length === 0) {
    addCheck(
      'SCHEMA_PRODUCT',
      'Schema & Feed Parity',
      'Product JSON-LD Schema Markup on Product Route',
      'fail',
      'critical',
      'URL/form indicates a product page, but zero schema.org/Product JSON-LD objects were found.',
      'Output valid schema.org/Product JSON-LD containing name, image, brand, sku/gtin, and offers (price, priceCurrency, availability).'
    );
  } else {
    addCheck(
      'SCHEMA_PRODUCT',
      'Schema & Feed Parity',
      'Product JSON-LD Schema Markup',
      'pass',
      'critical',
      productSchemas.length > 0
        ? `Parsed ${productSchemas.length} valid schema.org/Product JSON-LD block(s).`
        : 'Non-product landing page with zero malformed JSON-LD blocks.',
      'No fix required.'
    );
  }

  let schemaPrice: number | null = null;
  let schemaCurrency: string | null = null;
  let schemaAvailability: string | null = null;
  let hasBrand = false;
  let hasIdentifier = false;

  if (productSchemas.length > 0) {
    const primary = productSchemas[0];
    const brandVal = primary.brand as Record<string, unknown> | string | undefined;
    hasBrand = Boolean(
      brandVal &&
        (typeof brandVal === 'string'
          ? brandVal.trim().length > 0
          : typeof brandVal.name === 'string' && brandVal.name.trim().length > 0)
    );
    hasIdentifier = Boolean(
      primary.sku || primary.gtin || primary.gtin13 || primary.gtin12 || primary.gtin14 || primary.mpn
    );

    const offersField = primary.offers as Record<string, unknown> | Array<Record<string, unknown>> | undefined;
    const firstOffer = Array.isArray(offersField)
      ? offersField[0]
      : offersField && Array.isArray(offersField.offers)
        ? (offersField.offers[0] as Record<string, unknown>)
        : offersField;

    if (firstOffer && typeof firstOffer === 'object') {
      const rawPrice = firstOffer.price ?? firstOffer.lowPrice;
      if (rawPrice !== undefined && rawPrice !== null && String(rawPrice).trim() !== '') {
        const cleanedNum = String(rawPrice).replace(/[^0-9.-]/g, '');
        const num = parseFloat(cleanedNum);
        if (Number.isFinite(num)) schemaPrice = num;
      }
      if (typeof firstOffer.priceCurrency === 'string') {
        schemaCurrency = firstOffer.priceCurrency.trim().toUpperCase();
      }
      if (typeof firstOffer.availability === 'string') {
        schemaAvailability = firstOffer.availability.trim();
      }
    }
  }

  const domPrices = extractVisibleDomPrices(html);

  // 7. JSON-LD Offer Price vs. Visible DOM Price Parity
  if (productSchemas.length > 0) {
    if (schemaPrice === null) {
      addCheck(
        'SCHEMA_PRICE_PARITY',
        'Schema & Feed Parity',
        'JSON-LD Offer Price Attribute Present & Numeric',
        'fail',
        'critical',
        'Product JSON-LD exists, but offers.price is missing or non-numeric.',
        'Output offers.price as a plain numeric decimal string (e.g. "49.99") matching the visible buy-box price.'
      );
    } else if (schemaPrice <= 0) {
      addCheck(
        'SCHEMA_PRICE_PARITY',
        'Schema & Feed Parity',
        'JSON-LD Non-Zero Retail Price',
        'fail',
        'critical',
        `Product JSON-LD advertises a zero or negative price (${schemaPrice}). $0 items trigger GMC Misrepresentation flags.`,
        'Exclude $0.00 freebies/add-ons from Google Merchant Center feeds or assign a valid positive retail price.'
      );
    } else if (domPrices.length > 0 && !domPrices.some((dp) => Math.abs(dp - schemaPrice!) < 0.02)) {
      addCheck(
        'SCHEMA_PRICE_PARITY',
        'Schema & Feed Parity',
        'JSON-LD Offer Price vs. Visible Storefront Price Parity',
        'fail',
        'critical',
        `Price mismatch: JSON-LD offers.price is ${schemaPrice.toFixed(2)} ${schemaCurrency || ''}, whereas visible DOM price element(s) show [${domPrices.join(', ')}].`,
        'Ensure server-rendered JSON-LD offers.price matches the visible primary product price 1:1 without client-side JS price mutation.'
      );
    } else {
      addCheck(
        'SCHEMA_PRICE_PARITY',
        'Schema & Feed Parity',
        'JSON-LD Offer Price vs. Visible Storefront Price Parity',
        'pass',
        'critical',
        `JSON-LD Offer price (${schemaPrice.toFixed(2)} ${schemaCurrency || ''}) aligns with visible HTML pricing.`,
        'No fix required.'
      );
    }
  } else {
    addCheck(
      'SCHEMA_PRICE_PARITY',
      'Schema & Feed Parity',
      'Single-Product DOM vs. Schema Price Parity',
      'pass',
      'medium',
      'No single-product schema on this route; catalog pricing evaluated via productsJson.',
      'No fix required.'
    );
  }

  // 8. Currency Consistency Across Page & Structured Data
  const hasEuroInBody = /€\s*\d/.test(bodyText);
  const hasPoundInBody = /£\s*\d/.test(bodyText);
  if (schemaCurrency === 'USD' && (hasEuroInBody || hasPoundInBody)) {
    addCheck(
      'SCHEMA_CURRENCY',
      'Schema & Feed Parity',
      'Storefront & Structured Data Currency Consistency',
      'fail',
      'critical',
      `JSON-LD declares priceCurrency="USD", but visible HTML displays ${hasEuroInBody ? 'EUR (€)' : 'GBP (£)'} prices.`,
      'Disable automatic IP geolocation currency conversion scripts so crawlers always render the exact currency declared in JSON-LD and GMC feeds.'
    );
  } else {
    addCheck(
      'SCHEMA_CURRENCY',
      'Schema & Feed Parity',
      'Storefront & Structured Data Currency Consistency',
      'pass',
      'high',
      schemaCurrency
        ? `Consistent currency (${schemaCurrency}) across JSON-LD and visible storefront.`
        : 'No conflicting multi-currency symbols detected.',
      'No fix required.'
    );
  }

  // 9. Brand, GTIN/SKU & Availability Completeness
  if (productSchemas.length > 0 && (!hasBrand || !hasIdentifier || !schemaAvailability)) {
    const missing = [
      !hasBrand ? 'brand' : '',
      !hasIdentifier ? 'sku/gtin/mpn' : '',
      !schemaAvailability ? 'offers.availability' : '',
    ].filter(Boolean);
    addCheck(
      'SCHEMA_IDENTIFIERS',
      'Schema & Feed Parity',
      'Product Brand, SKU/GTIN & Availability Attributes',
      'warn',
      'high',
      `Product JSON-LD is missing recommended GMC attributes: ${missing.join(', ')}.`,
      'Populate brand, SKU or GTIN barcode, and schema.org/InStock (or OutOfStock) availability in Product JSON-LD.'
    );
  } else {
    addCheck(
      'SCHEMA_IDENTIFIERS',
      'Schema & Feed Parity',
      'Product Brand, SKU/GTIN & Availability Attributes',
      'pass',
      'high',
      productSchemas.length > 0
        ? 'Brand, product identifier, and stock availability are all present in JSON-LD.'
        : 'No incomplete product identifier blocks detected.',
      'No fix required.'
    );
  }

  // 10. Catalog Sweep (/products.json)
  let catalogProducts: ShopifyProductItem[] = [];
  if (Array.isArray(args.productsJson)) {
    catalogProducts = args.productsJson as ShopifyProductItem[];
  } else if (
    args.productsJson &&
    typeof args.productsJson === 'object' &&
    Array.isArray((args.productsJson as { products?: unknown }).products)
  ) {
    catalogProducts = (args.productsJson as { products: ShopifyProductItem[] }).products;
  }

  if (catalogProducts.length > 0) {
    let zeroPriceVariants = 0;
    let heavyDiscountVariants = 0;
    let totalVariants = 0;
    let missingImageProducts = 0;

    for (const prod of catalogProducts) {
      if (!Array.isArray(prod.images) || prod.images.length === 0) {
        missingImageProducts += 1;
      }
      for (const v of prod.variants || []) {
        totalVariants += 1;
        const pr = parseFloat(String(v.price ?? '0'));
        const cmp = v.compare_at_price ? parseFloat(String(v.compare_at_price)) : 0;
        if (!Number.isFinite(pr) || pr <= 0) zeroPriceVariants += 1;
        if (cmp > pr && pr > 0 && (cmp - pr) / cmp >= 0.5) heavyDiscountVariants += 1;
      }
    }

    if (zeroPriceVariants > 0 || missingImageProducts > 0) {
      addCheck(
        'CATALOG_SWEEP',
        'Schema & Feed Parity',
        'Catalog Sweep: Zero-Price Variants & Missing Product Images',
        'fail',
        'critical',
        `Audited ${catalogProducts.length} catalog products (${totalVariants} variants): ${zeroPriceVariants} $0.00 variant(s), ${missingImageProducts} imageless product(s).`,
        'Unpublish or exclude $0.00 add-on variants and imageless draft products before requesting GMC review.'
      );
    } else if (totalVariants >= 4 && heavyDiscountVariants / totalVariants >= 0.75) {
      addCheck(
        'CATALOG_SWEEP',
        'Schema & Feed Parity',
        'Catalog Sweep: Sitewide Inflated Compare-At Markdown Risk',
        'warn',
        'high',
        `${heavyDiscountVariants} of ${totalVariants} variants (${Math.round((heavyDiscountVariants / totalVariants) * 100)}%) advertise >=50% off compare_at_price markdowns.`,
        'Permanent sitewide 50%+ compare-at discounts trigger deceptive pricing reviews. Remove inflated compare_at_price values until genuine sale history exists.'
      );
    } else {
      addCheck(
        'CATALOG_SWEEP',
        'Schema & Feed Parity',
        'Catalog Sweep: Pricing & Asset Health',
        'pass',
        'high',
        `Audited ${catalogProducts.length} catalog products (${totalVariants} variants): zero $0 variants, all products have images, healthy discount distribution.`,
        'No fix required.'
      );
    }
  } else {
    addCheck(
      'CATALOG_SWEEP',
      'Schema & Feed Parity',
      'Catalog Payload Sweep (Optional productsJson)',
      'pass',
      'medium',
      'No productsJson catalog bundle supplied; evaluated single-page pricing.',
      'Pass Shopify /products.json in productsJson to audit catalog-wide $0 variants and compare-at markdown ratios.'
    );
  }

  // =========================================================================
  // LAYER 3: BUSINESS IDENTITY & FOOTER TRANSPARENCY (5 Checks)
  // =========================================================================

  // 11. Crawlable Physical Business Street Address in Footer
  const addressRegex =
    /\b\d{1,6}\s+[A-Za-z0-9.\s]{3,40}\b(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Way|Court|Ct|Suite|Ste|Parkway|Pkwy|Floor|Fl)\b/i;
  const postalRegex =
    /\b(?:[A-Z]{2}\s+\d{5}(?:-\d{4})?|[A-Z]\d[A-Z]\s?\d[A-Z]\d|[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2})\b/;
  const hasFooterAddress = addressRegex.test(footerText) || postalRegex.test(footerText);

  if (!hasFooterAddress) {
    addCheck(
      'ID_FOOTER_ADDRESS',
      'Identity & Footer',
      'Crawlable Physical Business Address in Footer',
      'fail',
      'critical',
      'No selectable street/postal business address text found inside <footer>.',
      'Publish the registered physical street address as plain text in the sitewide footer matching GMC Business Information character-for-character.'
    );
  } else {
    addCheck(
      'ID_FOOTER_ADDRESS',
      'Identity & Footer',
      'Crawlable Physical Business Address in Footer',
      'pass',
      'critical',
      'Selectable street/postal address detected inside sitewide footer.',
      'Verify character-level parity with Google Merchant Center Business Information.'
    );
  }

  // 12. Branded Custom-Domain Support Email
  const contactText = stripHtmlToText(policyPages.contact || '');
  const combinedContactText = `${footerText} ${bodyText} ${contactText}`;
  const foundEmails = extractEmails(combinedContactText);
  const freeWebmailHits = foundEmails.filter((e) =>
    /@(?:gmail|yahoo|hotmail|outlook|icloud|aol|protonmail|qq|163)\./i.test(e)
  );
  const trailingDotHits = foundEmails.filter((e) => e.endsWith('.'));

  if (foundEmails.length === 0) {
    addCheck(
      'ID_DOMAIN_EMAIL',
      'Identity & Footer',
      'Visible Branded Customer Support Email',
      'fail',
      'critical',
      'No visible customer support email address found in footer, page body, or Contact page.',
      `Publish a clickable branded email (e.g. support@${currentHost}) in the sitewide footer and Contact Us page.`
    );
  } else if (freeWebmailHits.length > 0 || trailingDotHits.length > 0) {
    addCheck(
      'ID_DOMAIN_EMAIL',
      'Identity & Footer',
      'Branded Domain Support Email (Zero Consumer Webmail)',
      'fail',
      'high',
      freeWebmailHits.length > 0
        ? `Consumer webmail support address detected (${freeWebmailHits.join(', ')}).`
        : `Support email contains a broken trailing period (${trailingDotHits.join(', ')}).`,
      `Replace consumer webmail addresses with a custom domain mailbox (@${currentHost}) and remove trailing periods.`
    );
  } else {
    addCheck(
      'ID_DOMAIN_EMAIL',
      'Identity & Footer',
      'Visible Branded Customer Support Email',
      'pass',
      'critical',
      `Verified custom-domain support email(s): ${foundEmails.slice(0, 3).join(', ')}.`,
      'No fix required.'
    );
  }

  // 13. Phone Number & Support Operating Hours
  const phoneRegex = /(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/;
  const hasPhone = phoneRegex.test(footerText) || phoneRegex.test(contactText);
  const hasHours =
    /\b(?:mon|monday|mon-fri|mon–fri|hours|9\s*am|8\s*am|5\s*pm|6\s*pm|pst|est|cst|utc|gmt)\b/i.test(
      combinedContactText
    );
  if (!hasPhone || !hasHours) {
    addCheck(
      'ID_PHONE_HOURS',
      'Identity & Footer',
      'Direct Phone Number & Support Operating Hours',
      !hasPhone ? 'fail' : 'warn',
      'high',
      `${hasPhone ? 'Phone present' : 'Missing callable phone number'}; ${hasHours ? 'Support hours present' : 'Missing support operating hours/timezone'}.`,
      'Display a working customer service phone number and explicit operating hours with timezone in the footer and Contact Us page.'
    );
  } else {
    addCheck(
      'ID_PHONE_HOURS',
      'Identity & Footer',
      'Direct Phone Number & Support Operating Hours',
      'pass',
      'high',
      'Callable business phone number and operating hours detected.',
      'No fix required.'
    );
  }

  // 14. Frictionless Cart & Footer Payment Method Badges
  const cartText = stripHtmlToText(policyPages.cart || '');
  const forcedTermsInCart = /agree\s+to\s+(?:the\s+)?terms|must\s+accept\s+terms/i.test(cartText);
  const hasPaymentIcons =
    /aria-labelledby\s*=\s*["']pi-|alt\s*=\s*["'][^"']*(?:Visa|Mastercard|PayPal|Apple Pay|Amex)[^"']*["']|class\s*=\s*["'][^"']*payment[-_]?icon/i.test(
      footerHtml || html
    );

  if (forcedTermsInCart) {
    addCheck(
      'ID_CART_PAYMENT',
      'Identity & Footer',
      'Frictionless Cart & Payment Disclosure',
      'warn',
      'high',
      'Cart page contains a mandatory "Agree to Terms" gate before checkout, blocking automated GMC checkout verification bots.',
      'Disable mandatory terms checkboxes on /cart so Google checkout crawlers can reach payment options unobstructed.'
    );
  } else if (!hasPaymentIcons) {
    addCheck(
      'ID_CART_PAYMENT',
      'Identity & Footer',
      'Footer Accepted Payment Badges',
      'warn',
      'medium',
      'No accepted payment method badges (Visa/Mastercard/PayPal) detected in footer HTML.',
      'Enable payment method icons in the storefront footer so accepted payment rails are transparent prior to checkout.'
    );
  } else {
    addCheck(
      'ID_CART_PAYMENT',
      'Identity & Footer',
      'Frictionless Cart & Payment Disclosure',
      'pass',
      'medium',
      'Footer discloses accepted payment icons with no forced cart terms gate.',
      'No fix required.'
    );
  }

  // 15. Cloaked / Hidden Same-Color or Zero-Font Text Check
  const cloakedStyleMatches =
    html.match(
      /style\s*=\s*["'][^"']*(?:font-size\s*:\s*0(?:px|rem|em)?\b|opacity\s*:\s*0\b|color\s*:\s*#fff(?:fff)?\s*;[^"']*background(?:-color)?\s*:\s*#fff(?:fff)?)/gi
    ) || [];
  if (cloakedStyleMatches.length > 0) {
    addCheck(
      'ID_HIDDEN_TEXT',
      'Identity & Footer',
      'Zero Cloaked or Hidden Inline Text Blocks',
      'fail',
      'high',
      `Detected ${cloakedStyleMatches.length} inline style block(s) using font-size:0, opacity:0, or white-on-white color cloaking.`,
      'Remove invisible keyword blocks or hidden text elements; search and GMC crawlers classify hidden text as deceptive cloaking.'
    );
  } else {
    addCheck(
      'ID_HIDDEN_TEXT',
      'Identity & Footer',
      'Zero Cloaked or Hidden Inline Text Blocks',
      'pass',
      'medium',
      'No cloaked inline text styles detected.',
      'No fix required.'
    );
  }

  // =========================================================================
  // LAYER 4: POLICY COMPLETENESS & CROSS-PAGE CONTRADICTION AUDIT (5 Checks)
  // =========================================================================

  const policyLinkMatchers: Array<{
    key: keyof PolicyPagesInput;
    label: string;
    regex: RegExp;
  }> = [
    { key: 'shipping', label: 'Shipping Policy', regex: /shipping|delivery/i },
    { key: 'refund', label: 'Refund / Return Policy', regex: /refund|return/i },
    { key: 'privacy', label: 'Privacy Policy', regex: /privacy/i },
    { key: 'terms', label: 'Terms of Service', regex: /terms/i },
    { key: 'contact', label: 'Contact Us', regex: /contact/i },
  ];

  const missingPolicyLinks: string[] = [];
  for (const item of policyLinkMatchers) {
    const linkedInDom = allAnchors.some(
      (a) => item.regex.test(a.href) || item.regex.test(a.text)
    );
    const suppliedInBundle =
      typeof policyPages[item.key] === 'string' &&
      stripHtmlToText(policyPages[item.key]!).length >= 80;
    if (!linkedInDom && !suppliedInBundle) {
      missingPolicyLinks.push(item.label);
    }
  }

  // 16. Core 5 Policy & Contact Pages Linked / Present
  if (missingPolicyLinks.length > 0) {
    addCheck(
      'POL_REACHABLE',
      'Policies & Conflicts',
      'All 5 Mandatory GMC Policy & Contact Pages Linked',
      'fail',
      'critical',
      `Missing visible links (and no substantive policyPages bundle entry) for: ${missingPolicyLinks.join(', ')}.`,
      'Publish dedicated Shipping Policy, Refund Policy, Privacy Policy, Terms of Service, and Contact Us pages and link all 5 in the sitewide footer.'
    );
  } else {
    addCheck(
      'POL_REACHABLE',
      'Policies & Conflicts',
      'All 5 Mandatory GMC Policy & Contact Pages Linked',
      'pass',
      'critical',
      'All 5 mandatory policy and contact links are discoverable.',
      'No fix required.'
    );
  }

  const shipTxt = stripHtmlToText(policyPages.shipping || '');
  const refTxt = stripHtmlToText(policyPages.refund || '');
  const privTxt = stripHtmlToText(policyPages.privacy || '');
  const termsTxt = stripHtmlToText(policyPages.terms || '');

  // 17. Granular Shipping Policy Clauses
  if (shipTxt.length > 0) {
    const shipMissing: string[] = [];
    if (!/cutoff|cut-off|before\s+\d{1,2}\s*(?:am|pm|:00)/i.test(shipTxt)) {
      shipMissing.push('daily order cutoff time');
    }
    if (!/handling|processing|dispatch/i.test(shipTxt)) {
      shipMissing.push('order handling/processing window');
    }
    if (!/transit|delivery\s+time|business\s+days/i.test(shipTxt)) {
      shipMissing.push('transit time in business days');
    }
    if (!/free\s+shipping|\$\d+|£\d+|€\d+|rate|cost|fee/i.test(shipTxt)) {
      shipMissing.push('explicit shipping cost / free-shipping threshold');
    }

    if (shipMissing.length > 0) {
      addCheck(
        'POL_SHIPPING_CLAUSES',
        'Policies & Conflicts',
        'Shipping Policy Granular Clauses (Cutoff, Handling & Transit)',
        'warn',
        'critical',
        `Shipping Policy is missing explicit disclosure of: ${shipMissing.join(', ')}.`,
        'State exact handling days, transit business days, daily order cutoff time with timezone, and shipping rates matching GMC Shipping Settings 1:1.'
      );
    } else {
      addCheck(
        'POL_SHIPPING_CLAUSES',
        'Policies & Conflicts',
        'Shipping Policy Granular Clauses (Cutoff, Handling & Transit)',
        'pass',
        'critical',
        'Shipping Policy discloses handling time, transit days, daily cutoff time, and shipping rates.',
        'No fix required.'
      );
    }
  } else {
    addCheck(
      'POL_SHIPPING_CLAUSES',
      'Policies & Conflicts',
      'Shipping Policy Granular Clause Inspection',
      'pass',
      'medium',
      'Shipping Policy text not supplied in policyPages.shipping (link presence checked above).',
      'Include policyPages.shipping to verify cutoff, handling, and transit clauses.'
    );
  }

  // 18. Granular Return & Refund Policy Clauses
  if (refTxt.length > 0) {
    const refMissing: string[] = [];
    if (!/\b\d{1,3}[-\s]?day/i.test(refTxt) && !/no\s+returns|final\s+sale/i.test(refTxt)) {
      refMissing.push('explicit return window in days');
    }
    if (!/restocking\s+fee|no\s+restocking/i.test(refTxt)) {
      refMissing.push('restocking fee disclosure (even if $0 / none)');
    }
    if (!/return\s+shipping|customer\s+pays|prepaid\s+label|we\s+cover/i.test(refTxt)) {
      refMissing.push('return shipping cost responsibility');
    }
    if (!/\b\d{1,2}\s*(?:-|–|to)?\s*\d{0,2}\s*business\s+days/i.test(refTxt)) {
      refMissing.push('refund turnaround in business days');
    }

    if (refMissing.length > 0) {
      addCheck(
        'POL_REFUND_CLAUSES',
        'Policies & Conflicts',
        'Return & Refund Policy Granular Clauses',
        'warn',
        'critical',
        `Refund Policy is missing explicit disclosure of: ${refMissing.join(', ')}.`,
        'Explicitly state return window in days, who pays return shipping, restocking fee ($0 if none), return address, and refund processing business days.'
      );
    } else {
      addCheck(
        'POL_REFUND_CLAUSES',
        'Policies & Conflicts',
        'Return & Refund Policy Granular Clauses',
        'pass',
        'critical',
        'Return window, return shipping responsibility, restocking fee, and refund turnaround are all stated.',
        'No fix required.'
      );
    }
  } else {
    addCheck(
      'POL_REFUND_CLAUSES',
      'Policies & Conflicts',
      'Return & Refund Policy Clause Inspection',
      'pass',
      'medium',
      'Refund Policy text not supplied in policyPages.refund (link presence checked above).',
      'Include policyPages.refund to verify return window and restocking fee disclosures.'
    );
  }

  // 19. Cross-Page Delivery Timeline Contradiction Check
  const shipRanges = extractDayRanges(shipTxt);
  const pageRanges = extractDayRanges(bodyText);
  if (
    shipRanges.length > 0 &&
    pageRanges.length > 0 &&
    !pageRanges.some((r) => shipRanges.includes(r))
  ) {
    addCheck(
      'POL_TIMELINE_CONFLICT',
      'Policies & Conflicts',
      'Cross-Page Shipping Timeline Consistency',
      'fail',
      'critical',
      `Delivery window contradiction: main page states [${pageRanges.join(', ')}], whereas Shipping Policy states [${shipRanges.join(', ')}].`,
      'Unify business-day delivery windows across product descriptions, announcement bars, FAQs, Shipping Policy, and GMC Shipping Settings.'
    );
  } else {
    addCheck(
      'POL_TIMELINE_CONFLICT',
      'Policies & Conflicts',
      'Cross-Page Shipping Timeline Consistency',
      'pass',
      'high',
      shipRanges.length > 0
        ? `Consistent shipping window(s): ${shipRanges.join(', ')}.`
        : 'No conflicting shipping day ranges detected.',
      'No fix required.'
    );
  }

  // 20. Foreign-Domain Copied Emails Inside Policy Pages
  const policyEmails = extractEmails(`${shipTxt} ${refTxt} ${privTxt} ${termsTxt}`);
  const foreignEmails = policyEmails.filter((e) => {
    const dom = e.split('@')[1]?.replace(/\.$/, '').toLowerCase() || '';
    return dom.length > 0 && dom !== currentHost && !/^(?:gmail|yahoo|hotmail|outlook|icloud)\./.test(dom);
  });
  if (foreignEmails.length > 0) {
    addCheck(
      'POL_EMAIL_MISMATCH',
      'Policies & Conflicts',
      'Zero Copied Foreign-Domain Emails in Policy Pages',
      'fail',
      'critical',
      `Policy copy contains foreign-domain email(s) [${foreignEmails.join(', ')}] that do not match storefront domain (${currentHost}).`,
      'Audit all policy pages for leftover company names or support emails copied from another store template.'
    );
  } else {
    addCheck(
      'POL_EMAIL_MISMATCH',
      'Policies & Conflicts',
      'Zero Copied Foreign-Domain Emails in Policy Pages',
      'pass',
      'critical',
      'Zero foreign-store email leaks found across supplied policy pages.',
      'No fix required.'
    );
  }

  // =========================================================================
  // LAYER 5: TRUST & DECEPTIVE URGENCY TRIGGERS (2 Combined High-Signal Checks)
  // =========================================================================

  // 21. Fake Countdown Timers & Artificial Scarcity Widgets
  const hasTimerWidget =
    /\b(?:class|id)\s*=\s*["'][^"']*(?:countdown|hurrify|scarcity|stock-counter)[^"']*["']/i.test(
      html
    );
  const hasScarcityCopy = /hurry!\s*only\s*\d+\s*left|sale\s+ends\s+in\s+\d{1,2}:\d{2}/i.test(
    bodyText
  );
  if (hasTimerWidget || hasScarcityCopy) {
    addCheck(
      'RISK_COUNTDOWN',
      'Trust & Risk Signals',
      'Zero Fake Countdown Timers or Artificial Scarcity',
      'fail',
      'high',
      'Detected evergreen countdown timer or artificial stock scarcity widget/copy.',
      'Remove fake countdown timers and random "Only X left!" stock bars; GMC classifies artificial urgency as deceptive Misrepresentation.'
    );
  } else {
    addCheck(
      'RISK_COUNTDOWN',
      'Trust & Risk Signals',
      'Zero Fake Countdown Timers or Artificial Scarcity',
      'pass',
      'high',
      'Zero countdown timer or fake stock scarcity widgets detected.',
      'No fix required.'
    );
  }

  // 22. Imported Supplier Reviews, Unsubstantiated Miracle Claims & Dead Social Links
  const hasReviewScraper = /\b(?:alireviews|ryviu|areviews|ali-reviews)\b/i.test(html);
  const miracleClaimMatch = bodyText.match(
    /\b(?:100%\s+guaranteed|miracle\s+cure|clinically\s+proven\s+to\s+cure|instant\s+pain\s+relief|get\s+rich\s+quick|risk[-\s]free\s+guarantee)\b/i
  );
  const deadSocialLinks = footerAnchors
    .map((a) => a.href.trim())
    .filter((h) =>
      /^https?:\/\/(?:www\.)?(?:facebook|instagram|tiktok|pinterest|x|twitter)\.com\/?$/i.test(h)
    );

  if (hasReviewScraper || miracleClaimMatch || deadSocialLinks.length > 0) {
    const reasons = [
      hasReviewScraper ? 'AliExpress review importer script footprint detected' : '',
      miracleClaimMatch ? `Prohibited absolute/medical claim "${miracleClaimMatch[0]}"` : '',
      deadSocialLinks.length > 0
        ? `${deadSocialLinks.length} blank root social media link(s) in footer`
        : '',
    ].filter(Boolean);
    addCheck(
      'RISK_TRUST_SIGNALS',
      'Trust & Risk Signals',
      'Clean Review Provenance, Factual Claims & Social Links',
      hasReviewScraper ? 'fail' : 'warn',
      'high',
      reasons.join('; '),
      'Remove scraped supplier reviews, replace absolute/miracle claims with factual specs + standard return policy, and remove unconfigured blank social icons.'
    );
  } else {
    addCheck(
      'RISK_TRUST_SIGNALS',
      'Trust & Risk Signals',
      'Clean Review Provenance, Factual Claims & Social Links',
      'pass',
      'high',
      'No supplier review scrapers, prohibited miracle claims, or dead root social links found.',
      'No fix required.'
    );
  }

  // Weighted GMC readiness score
  let score = 100;
  for (const c of checks) {
    if (c.status === 'fail') {
      score -= c.severity === 'critical' ? 14 : c.severity === 'high' ? 9 : 5;
    } else if (c.status === 'warn') {
      score -= c.severity === 'critical' ? 8 : c.severity === 'high' ? 5 : 3;
    }
  }
  score = Math.max(0, Math.min(100, score));

  const failCount = checks.filter((c) => c.status === 'fail').length;
  const warnCount = checks.filter((c) => c.status === 'warn').length;
  const passCount = checks.filter((c) => c.status === 'pass').length;
  const elapsedMs = Number((performance.now() - t0).toFixed(3));

  return {
    domain: currentHost,
    pageUrl: parsedUrl.href,
    score,
    readyForAppeal: failCount === 0 && score >= 88,
    counts: {
      fail: failCount,
      warn: warnCount,
      pass: passCount,
      total: checks.length,
    },
    extractedSchemaSummary: {
      productSchemasFound: productSchemas.length,
      jsonLdParseErrors,
      schemaPrice,
      schemaCurrency,
      visibleDomPrices: domPrices,
      hasBrand,
      hasIdentifier,
      schemaAvailability,
    },
    stats: { elapsedMs },
    checks,
  };
}
