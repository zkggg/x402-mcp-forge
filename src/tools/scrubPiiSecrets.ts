/**
 * EdgeGuard MCP Server — Deterministic PII & Secret Scrubbing + Lossless Re-hydration (`src/tools/scrubPiiSecrets.ts`)
 *
 * Adapted from sibling deterministic privacy engine `airgap-scrub` for stateless edge execution:
 *   - PEM Private Keys, DB Connection URIs, JWTs, Cloud/LLM API Keys, Quoted Secrets
 *   - Checksum-verified Luhn Payment Cards, ISO 7064 Mod-97-10 IBANs, GB 11643 PRC IDs, US SSNs
 *   - Emails, US/Intl/CN Phone Numbers, EN/ZH Contract Financial Amounts
 *   - Custom Confidential Glossary + Corporate Short-Name Coreference Alias Resolution
 *   - Deformation-tolerant placeholder re-hydration (`[ORG_1]`, `[ org_1 ]`, `【ORG_1】`, `[ORG_1]'s`)
 *   - Optional Web Crypto AES-256-GCM sealed stateless `vaultToken` (zero server-side PII retention)
 */

import type { Env, McpToolDefinition } from '../types.ts';
import { ToolParamsError } from './errors.ts';

const MAX_SCRUB_TEXT_CHARS = 200_000;
const MAX_GLOSSARY_ITEMS = 200;

export const DETERMINISTIC_CATEGORIES = [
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
] as const;

export const SCRUB_PII_SECRETS_TOOL: McpToolDefinition = {
  name: 'scrub_pii_secrets',
  description:
    'Deterministic, zero-Retention PII and credential redaction engine with lossless placeholder re-hydration. Detects PEM keys, API tokens, JWTs, DB URIs, Luhn-verified cards, Mod-97 IBANs, SSNs/PRC IDs, emails, phones, contract amounts, and custom confidential glossary terms (with automatic corporate short-name alias binding). Supports stateless re-hydration via vaultState or AES-256-GCM encrypted vaultToken.',
  inputSchema: {
    type: 'object',
    required: ['text'],
    properties: {
      mode: {
        type: 'string',
        enum: ['scrub', 'rehydrate'],
        default: 'scrub',
        description: '"scrub" redacts sensitive spans into [CATEGORY_N] placeholders; "rehydrate" restores placeholders back to original values.',
      },
      text: {
        type: 'string',
        minLength: 1,
        maxLength: MAX_SCRUB_TEXT_CHARS,
        description: 'Input text to redact (scrub mode) or AI response containing placeholders to restore (rehydrate mode).',
      },
      glossary: {
        type: 'array',
        maxItems: MAX_GLOSSARY_ITEMS,
        description: 'Optional custom confidential terms (company names, project codenames, client names). ORG terms automatically bind short-name aliases.',
        items: {
          type: 'object',
          required: ['term'],
          properties: {
            term: { type: 'string', minLength: 2 },
            category: { type: 'string', description: 'Placeholder tag prefix such as ORG, PROJECT, CLIENT, PERSON (defaults to PROJECT).' },
          },
          additionalProperties: false,
        },
      },
      categories: {
        type: 'array',
        items: { type: 'string' },
        description: 'Optional allowlist of built-in categories to enable (defaults to all 10 deterministic categories).',
      },
      exemptPlaceholders: {
        type: 'array',
        items: { type: 'string' },
        description: 'Optional list of placeholders (e.g. ["[EMAIL_1]"]) to leave unredacted in output.',
      },
      vaultState: {
        type: 'object',
        additionalProperties: { type: 'string' },
        description: 'Placeholder-to-canonical dictionary from a previous scrub call for multi-turn consistency or rehydrate mode.',
      },
      vaultToken: {
        type: 'string',
        description: 'AES-256-GCM encrypted stateless vault token returned by a previous scrub call (when server VAULT_SECRET is configured).',
      },
    },
    additionalProperties: false,
  },
  annotations: {
    title: 'Scrub & Rehydrate PII / Secrets',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

export function verifyLuhn(rawDigits: string): boolean {
  const digits = String(rawDigits || '').replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function verifyIbanMod97(rawIban: string): boolean {
  const clean = String(rawIban || '').replace(/\s+/g, '').toUpperCase();
  if (clean.length < 15 || clean.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;

  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      remainder = (remainder * 10 + (ch - 48)) % 97;
    } else if (ch >= 65 && ch <= 90) {
      const val = ch - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

const PRC_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const PRC_ID_CHECKS = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];

export function verifyPrcResidentId(rawId: string): boolean {
  const s = String(rawId || '').trim().toUpperCase();
  if (!/^[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dX]$/.test(s)) {
    return false;
  }
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    sum += (s.charCodeAt(i) - 48) * PRC_ID_WEIGHTS[i];
  }
  return PRC_ID_CHECKS[sum % 11] === s[17];
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

interface RawSpan {
  category: string;
  start: number;
  end: number;
  text: string;
  canonicalHint?: string;
  priority: number;
  source: 'glossary' | 'deterministic' | 'coref_alias';
  placeholder?: string;
}

function collectRegexSpans(
  text: string,
  regex: RegExp,
  category: string,
  priority: number,
  validator?: (val: string) => boolean,
  groupIndex: number = 0
): RawSpan[] {
  const out: RawSpan[] = [];
  regex.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const val = m[groupIndex] ?? m[0];
    let start = m.index;
    if (groupIndex > 0 && m[groupIndex] !== undefined) {
      const subOffset = m[0].lastIndexOf(m[groupIndex]);
      if (subOffset >= 0) start = m.index + subOffset;
    }
    const end = start + val.length;
    if (validator && !validator(val)) continue;
    out.push({
      category,
      start,
      end,
      text: val,
      priority,
      source: 'deterministic',
    });
  }
  return out;
}

export interface GlossaryEntry {
  term: string;
  category?: string;
}

function extractGlossarySpans(text: string, glossary: GlossaryEntry[]): RawSpan[] {
  if (!text || glossary.length === 0) return [];
  const validEntries = glossary
    .filter((item) => item && typeof item.term === 'string' && item.term.trim().length >= 2)
    .map((item) => ({
      term: item.term.trim(),
      category:
        String(item.category || 'PROJECT')
          .trim()
          .toUpperCase()
          .replace(/[^A-Z0-9_]/g, '') || 'PROJECT',
    }))
    .sort((a, b) => b.term.length - a.term.length);

  const spans: RawSpan[] = [];
  for (const entry of validEntries) {
    const escaped = escapeRegExp(entry.term);
    const isAsciiWord = /^[A-Za-z0-9_.-]+(?:\s+[A-Za-z0-9_.-]+)*$/.test(entry.term);
    const pattern = isAsciiWord
      ? new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, 'gi')
      : new RegExp(escaped, 'g');

    let m: RegExpExecArray | null;
    while ((m = pattern.exec(text)) !== null) {
      spans.push({
        category: entry.category,
        start: m.index,
        end: m.index + m[0].length,
        text: m[0],
        canonicalHint: entry.term,
        priority: 100,
        source: 'glossary',
      });
    }
  }
  return spans;
}

function extractBuiltInSpans(text: string, enabledCategories: Set<string>): RawSpan[] {
  const spans: RawSpan[] = [];

  if (enabledCategories.has('PRIVATE_KEY')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
        'PRIVATE_KEY',
        98
      )
    );
  }

  if (enabledCategories.has('DB_URI')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^\s"'<>`]+/gi,
        'DB_URI',
        96
      )
    );
  }

  if (enabledCategories.has('JWT')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/g,
        'JWT',
        95
      )
    );
  }

  if (enabledCategories.has('API_KEY')) {
    const apiKeyPatterns = [
      /\bsk-(?:proj-|live-|test-|ant-[A-Za-z0-9-]+-)?[A-Za-z0-9_-]{16,}\b/g,
      /\b(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
      /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
      /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
      /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      /\bAIza[0-9A-Za-z_-]{35}\b/g,
      /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    ];
    for (const pat of apiKeyPatterns) {
      spans.push(...collectRegexSpans(text, pat, 'API_KEY', 94));
    }

    spans.push(
      ...collectRegexSpans(
        text,
        /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|pwd)\s*[:=]\s*["']([^"'\s]{8,})["']/gi,
        'API_KEY',
        92,
        (val) => !/^\[[A-Z0-9_]+_\d+\]$/.test(val),
        1
      )
    );
  }

  if (enabledCategories.has('GOV_ID')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g,
        'GOV_ID',
        90,
        verifyPrcResidentId
      )
    );
    spans.push(
      ...collectRegexSpans(
        text,
        /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
        'GOV_ID',
        90
      )
    );
  }

  if (enabledCategories.has('IBAN')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
        'IBAN',
        89,
        verifyIbanMod97
      )
    );
  }

  if (enabledCategories.has('CARD')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,
        'CARD',
        88,
        (val) => {
          const cleanDigits = val.replace(/\D/g, '');
          if (cleanDigits.length === 18 && verifyPrcResidentId(cleanDigits)) return false;
          return verifyLuhn(cleanDigits);
        }
      )
    );
  }

  if (enabledCategories.has('EMAIL')) {
    spans.push(
      ...collectRegexSpans(
        text,
        /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b/g,
        'EMAIL',
        86
      )
    );
  }

  if (enabledCategories.has('PHONE')) {
    const phonePatterns = [
      /(?:\+?86[\s-]?)?(?<!\d)1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
      /(?<!\d)0\d{2,3}-\d{7,8}(?!\d)/g,
      /(?:\+\d{1,3}[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}(?!\d)/g,
      /(?:\+\d{1,3}[\s.-])(?:\d{2,4}[\s.-]){2,3}\d{3,4}(?!\d)/g,
      /(?<!\d)\d{3}[.-]\d{3}[.-]\d{4}(?!\d)/g,
    ];
    for (const pat of phonePatterns) {
      spans.push(...collectRegexSpans(text, pat, 'PHONE', 84));
    }
  }

  if (enabledCategories.has('AMOUNT')) {
    const amountPatterns = [
      /(?:USD|EUR|GBP|HKD|SGD|CAD|AUD)\s*[\d,]+(?:\.\d{1,2})?(?:\s*(?:million|billion|thousand|M|B|K))?\b/g,
      /(?:\$|€|£)\s?\d[\d,]*(?:\.\d{1,2})?(?:\s*(?:million|billion|thousand|M|B|K|USD))?/g,
      /(?:CNY|RMB)\s*[\d,]+(?:\.\d{1,2})?(?:\s*(?:万元|亿元|万|亿|元))?/g,
      /(?:¥|￥)\s?\d[\d,]*(?:\.\d{1,2})?(?:\s*(?:万元|亿元|万|亿|元))?/g,
      /(?<!\d)\d+(?:,\d{3})*(?:\.\d+)?\s*(?:万元|亿元|万美元|万欧元|元人民币|人民币)/g,
    ];
    for (const pat of amountPatterns) {
      spans.push(...collectRegexSpans(text, pat, 'AMOUNT', 82));
    }
  }

  return spans;
}

function arbitrateOverlappingSpans(rawSpans: RawSpan[]): RawSpan[] {
  const sorted = [...rawSpans].sort((a, b) => {
    const pDiff = b.priority - a.priority;
    if (Math.abs(pDiff) >= 15) return pDiff;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    if (pDiff !== 0) return pDiff;
    return a.start - b.start;
  });

  const accepted: RawSpan[] = [];
  for (const cand of sorted) {
    if (cand.end <= cand.start) continue;
    const conflict = accepted.some(
      (acc) => Math.max(cand.start, acc.start) < Math.min(cand.end, acc.end)
    );
    if (!conflict) {
      accepted.push(cand);
    }
  }

  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

const EN_CORP_STRIP_RE =
  /,?\s+\b(?:Inc\.?|LLC|L\.L\.C\.?|Ltd\.?|Limited|Corp\.?|Corporation|Company|Co\.?|LLP|L\.L\.P\.?|LP|GmbH|PLC|Holdings|Holding|Group)\s*$/i;

const ZH_CORP_STRIP_RE =
  /(?:（[\u4e00-\u9fff]{2,6}）|\([\u4e00-\u9fff]{2,6}\))?(?:科技|网络科技|信息科技|数字科技|生物医药|智能装备|企业管理|投资管理)?(?:股份有限公司|有限责任公司|集团有限公司|科技有限公司|有限公司|合伙企业|（有限合伙）|集团)$/;

const ZH_GENERIC_SHORT_STOP = new Set([
  '甲方', '乙方', '丙方', '公司', '集团', '银行', '医院', '中心', '科技',
  '本协议', '本合同', '供应商', '目标公司', '律师事务所', '会计师事务所',
]);

function normalizeLookupKey(str: string): string {
  return String(str || '').trim().replace(/\s+/g, ' ');
}

function makeCaseKey(str: string): string {
  const norm = normalizeLookupKey(str);
  if (/^(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|eyJ|-----BEGIN)/.test(norm)) {
    return norm;
  }
  return norm.toLowerCase();
}

function deriveEntityAliases(canonicalText: string, category: string): string[] {
  const aliases: string[] = [];
  const clean = normalizeLookupKey(canonicalText);
  if (category === 'ORG' || category === 'CLIENT') {
    const enShort = clean.replace(EN_CORP_STRIP_RE, '').trim();
    if (enShort && enShort !== clean && enShort.length >= 3) {
      aliases.push(enShort);
    }

    if (/[\u4e00-\u9fff]/.test(clean)) {
      const noParenAndSuf = clean
        .replace(/（[\u4e00-\u9fff]{2,6}）|\([\u4e00-\u9fff]{2,6}\)/g, '')
        .replace(/(?:股份有限公司|有限责任公司|集团有限公司|有限公司|合伙企业)$/, '')
        .trim();
      if (
        noParenAndSuf.length >= 2 &&
        noParenAndSuf !== clean &&
        !ZH_GENERIC_SHORT_STOP.has(noParenAndSuf)
      ) {
        aliases.push(noParenAndSuf);
      }

      const coreStem = clean.replace(ZH_CORP_STRIP_RE, '').trim();
      if (
        coreStem.length >= 2 &&
        coreStem !== clean &&
        coreStem !== noParenAndSuf &&
        !ZH_GENERIC_SHORT_STOP.has(coreStem)
      ) {
        aliases.push(coreStem);
      }
    }
  }
  return aliases;
}

interface VaultRecord {
  placeholder: string;
  canonical: string;
  category: string;
  aliases: Set<string>;
}

class EphemeralVault {
  readonly byPlaceholder = new Map<string, VaultRecord>();
  private readonly keyToPlaceholder = new Map<string, string>();
  private readonly counters = new Map<string, number>();

  constructor(initialState?: Record<string, string>) {
    if (initialState && typeof initialState === 'object') {
      for (const [rawPh, canonicalVal] of Object.entries(initialState)) {
        if (typeof canonicalVal !== 'string' || !canonicalVal) continue;
        const m = rawPh.trim().match(/^\[([A-Z0-9_]+)_(\d+)\]$/i);
        if (!m) continue;
        const category = m[1].toUpperCase();
        const num = parseInt(m[2], 10);
        const placeholder = `[${category}_${num}]`;
        const currentMax = this.counters.get(category) || 0;
        if (num > currentMax) this.counters.set(category, num);

        const aliases = new Set<string>([canonicalVal]);
        for (const al of deriveEntityAliases(canonicalVal, category)) {
          aliases.add(al);
        }
        this.byPlaceholder.set(placeholder, {
          placeholder,
          canonical: canonicalVal,
          category,
          aliases,
        });
        for (const al of aliases) {
          this.keyToPlaceholder.set(makeCaseKey(al), placeholder);
        }
      }
    }
  }

  resolvePlaceholder(surfaceText: string, category: string, canonicalHint?: string): string {
    const rawClean = normalizeLookupKey(canonicalHint || surfaceText);
    const surfaceKey = makeCaseKey(surfaceText);
    const hintKey = makeCaseKey(rawClean);

    const existingId =
      this.keyToPlaceholder.get(surfaceKey) || this.keyToPlaceholder.get(hintKey);
    if (existingId && this.byPlaceholder.has(existingId)) {
      const rec = this.byPlaceholder.get(existingId)!;
      if (
        surfaceText.length > rec.canonical.length &&
        category === rec.category &&
        surfaceText.toLowerCase().includes(rec.canonical.toLowerCase())
      ) {
        rec.canonical = surfaceText;
      }
      rec.aliases.add(surfaceText);
      return rec.placeholder;
    }

    const nextNum = (this.counters.get(category) || 0) + 1;
    this.counters.set(category, nextNum);
    const placeholder = `[${category}_${nextNum}]`;
    const canonical = canonicalHint || surfaceText;
    const aliases = new Set<string>([surfaceText, canonical]);
    const derived = deriveEntityAliases(canonical, category);
    for (const al of derived) aliases.add(al);

    this.byPlaceholder.set(placeholder, {
      placeholder,
      canonical,
      category,
      aliases,
    });
    this.keyToPlaceholder.set(surfaceKey, placeholder);
    this.keyToPlaceholder.set(hintKey, placeholder);
    for (const al of derived) {
      const alKey = makeCaseKey(al);
      if (!this.keyToPlaceholder.has(alKey)) {
        this.keyToPlaceholder.set(alKey, placeholder);
      }
    }
    return placeholder;
  }

  findAliasMentions(text: string, occupiedSpans: RawSpan[]): RawSpan[] {
    if (this.byPlaceholder.size === 0) return [];
    const candidates: Array<{ alias: string; category: string; placeholder: string }> = [];
    for (const rec of this.byPlaceholder.values()) {
      for (const alias of rec.aliases) {
        if (!alias || alias.length < 2) continue;
        candidates.push({ alias, category: rec.category, placeholder: rec.placeholder });
      }
    }
    candidates.sort((a, b) => b.alias.length - a.alias.length);

    const extraSpans: RawSpan[] = [];
    const allOccupied = [...occupiedSpans];
    const overlapsAny = (s: number, e: number): boolean =>
      allOccupied.some((sp) => Math.max(s, sp.start) < Math.min(e, sp.end));

    for (const cand of candidates) {
      const escaped = escapeRegExp(cand.alias);
      const isAscii = /^[\x00-\x7F]+$/.test(cand.alias);
      const re = isAscii
        ? new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, 'gi')
        : new RegExp(escaped, 'g');

      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const s = m.index;
        const e = s + m[0].length;
        if (overlapsAny(s, e)) continue;
        const sp: RawSpan = {
          category: cand.category,
          start: s,
          end: e,
          text: m[0],
          placeholder: cand.placeholder,
          priority: 70,
          source: 'coref_alias',
        };
        extraSpans.push(sp);
        allOccupied.push(sp);
      }
    }
    return extraSpans;
  }

  toVaultState(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [ph, rec] of this.byPlaceholder.entries()) {
      out[ph] = rec.canonical;
    }
    return out;
  }

  rehydrate(aiReplyText: string): {
    restoredText: string;
    restoredCount: number;
    unresolvedPlaceholders: string[];
  } {
    if (!aiReplyText || this.byPlaceholder.size === 0) {
      const unresolvedMatches = aiReplyText.match(/[\[【［]\s*[A-Za-z][A-Za-z0-9_]*_\d+\s*[\]】］]/g) || [];
      return {
        restoredText: aiReplyText,
        restoredCount: 0,
        unresolvedPlaceholders: [...new Set(unresolvedMatches)],
      };
    }

    const innerLookup = new Map<string, VaultRecord>();
    for (const [ph, rec] of this.byPlaceholder.entries()) {
      innerLookup.set(ph.slice(1, -1).toUpperCase(), rec);
    }

    const placeholderRegex = /[\[【［]\s*([A-Za-z][A-Za-z0-9_]*_\d+)\s*[\]】］]/g;
    let restoredText = '';
    let cursor = 0;
    let restoredCount = 0;
    const unresolved = new Set<string>();

    let m: RegExpExecArray | null;
    while ((m = placeholderRegex.exec(aiReplyText)) !== null) {
      const fullMatch = m[0];
      const innerKey = m[1].toUpperCase();
      const rec = innerLookup.get(innerKey);

      restoredText += aiReplyText.slice(cursor, m.index);
      if (rec) {
        restoredText += rec.canonical;
        restoredCount += 1;
      } else {
        restoredText += fullMatch;
        unresolved.add(fullMatch);
      }
      cursor = m.index + fullMatch.length;
    }

    restoredText += aiReplyText.slice(cursor);
    return {
      restoredText,
      restoredCount,
      unresolvedPlaceholders: Array.from(unresolved),
    };
  }
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(b64u: string): Uint8Array {
  const norm = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm + '='.repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveAesGcmKey(secret: string): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.digest('SHA-256', textEncoder.encode(secret));
  return crypto.subtle.importKey('raw', keyMaterial, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

export async function sealVaultToken(
  vaultState: Record<string, string>,
  secret: string
): Promise<string> {
  const key = await deriveAesGcmKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(vaultState));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext)
  );
  const combined = new Uint8Array(iv.length + ciphertext.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  return `egvt1.${bytesToBase64Url(combined)}`;
}

export async function unsealVaultToken(
  token: string,
  secret: string
): Promise<Record<string, string>> {
  if (!token.startsWith('egvt1.')) {
    throw new ToolParamsError('Malformed vaultToken prefix (expected "egvt1.").');
  }
  const raw = base64UrlToBytes(token.slice(6));
  if (raw.length < 29) {
    throw new ToolParamsError('Malformed vaultToken payload length.');
  }
  const iv = raw.slice(0, 12);
  const ciphertext = raw.slice(12);
  const key = await deriveAesGcmKey(secret);
  try {
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
    const parsed = JSON.parse(textDecoder.decode(plainBuf));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Invalid vault object');
    }
    return parsed as Record<string, string>;
  } catch {
    throw new ToolParamsError(
      'Failed to decrypt vaultToken. Ensure VAULT_SECRET matches the server that minted the token.'
    );
  }
}

export function validateScrubPiiArgs(rawArgs: Record<string, unknown> | undefined): void {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    throw new ToolParamsError('Arguments must be a JSON object with a non-empty "text" field.');
  }
  if (typeof rawArgs.text !== 'string' || rawArgs.text.length === 0) {
    throw new ToolParamsError('Parameter "text" is required and must be a non-empty string.');
  }
  if (rawArgs.text.length > MAX_SCRUB_TEXT_CHARS) {
    throw new ToolParamsError(
      `Parameter "text" exceeds maximum length of ${MAX_SCRUB_TEXT_CHARS} characters.`
    );
  }
  if (rawArgs.mode !== undefined && rawArgs.mode !== 'scrub' && rawArgs.mode !== 'rehydrate') {
    throw new ToolParamsError('Parameter "mode" must be either "scrub" or "rehydrate".');
  }
  if (rawArgs.glossary !== undefined) {
    if (!Array.isArray(rawArgs.glossary) || rawArgs.glossary.length > MAX_GLOSSARY_ITEMS) {
      throw new ToolParamsError(
        `Parameter "glossary" must be an array of at most ${MAX_GLOSSARY_ITEMS} items.`
      );
    }
  }
}

export async function runScrubPiiSecrets(
  rawArgs: Record<string, unknown> | undefined,
  env: Env
): Promise<Record<string, unknown>> {
  validateScrubPiiArgs(rawArgs);
  const args = rawArgs!;
  const t0 = performance.now();
  const mode = (args.mode as 'scrub' | 'rehydrate' | undefined) || 'scrub';
  const text = args.text as string;

  // Merge initial vault state from vaultToken (if provided) and explicit vaultState
  let mergedVaultState: Record<string, string> = {};
  if (typeof args.vaultToken === 'string' && args.vaultToken.trim().length > 0) {
    if (!env.VAULT_SECRET) {
      throw new ToolParamsError(
        'Server does not have VAULT_SECRET configured to decrypt vaultToken; pass vaultState instead.'
      );
    }
    mergedVaultState = await unsealVaultToken(args.vaultToken.trim(), env.VAULT_SECRET);
  }
  if (args.vaultState && typeof args.vaultState === 'object' && !Array.isArray(args.vaultState)) {
    mergedVaultState = {
      ...mergedVaultState,
      ...(args.vaultState as Record<string, string>),
    };
  }

  const vault = new EphemeralVault(mergedVaultState);

  if (mode === 'rehydrate') {
    if (vault.byPlaceholder.size === 0) {
      throw new ToolParamsError(
        'Mode "rehydrate" requires a non-empty "vaultState" object or "vaultToken" from a prior scrub call.'
      );
    }
    const result = vault.rehydrate(text);
    const elapsedMs = Number((performance.now() - t0).toFixed(3));
    return {
      mode: 'rehydrate',
      restoredText: result.restoredText,
      restoredCount: result.restoredCount,
      unresolvedPlaceholders: result.unresolvedPlaceholders,
      stats: { elapsedMs },
    };
  }

  const enabledCategories = new Set<string>(
    Array.isArray(args.categories) && args.categories.length > 0
      ? (args.categories as string[]).map((c) => String(c).toUpperCase())
      : DETERMINISTIC_CATEGORIES
  );

  const exemptSet = new Set<string>(
    Array.isArray(args.exemptPlaceholders)
      ? (args.exemptPlaceholders as string[]).map((p) => String(p).trim())
      : []
  );

  const glossary = Array.isArray(args.glossary) ? (args.glossary as GlossaryEntry[]) : [];
  const glossarySpans = extractGlossarySpans(text, glossary);
  const builtInSpans = extractBuiltInSpans(text, enabledCategories);

  const primaryAccepted = arbitrateOverlappingSpans([...glossarySpans, ...builtInSpans]);

  // Register longest canonical entities first so derived short-name aliases bind deterministically
  const byLengthDesc = [...primaryAccepted].sort(
    (a, b) => b.end - b.start - (a.end - a.start) || a.start - b.start
  );
  for (const sp of byLengthDesc) {
    sp.placeholder = vault.resolvePlaceholder(sp.text, sp.category, sp.canonicalHint);
  }

  const aliasSpans = vault.findAliasMentions(text, primaryAccepted);
  const allSpans = [...primaryAccepted, ...aliasSpans].sort((a, b) => a.start - b.start);

  let scrubbedText = '';
  let cursor = 0;
  let exemptedCount = 0;

  const entitySummaryMap = new Map<
    string,
    {
      placeholder: string;
      category: string;
      source: string;
      occurrences: number;
      exempt: boolean;
    }
  >();

  const outputSpans: Array<{
    category: string;
    placeholder: string;
    source: string;
    exempt: boolean;
    origStart: number;
    origEnd: number;
    outStart: number;
    outEnd: number;
  }> = [];

  for (const sp of allSpans) {
    const ph = sp.placeholder!;
    const isExempt = exemptSet.has(ph);
    scrubbedText += text.slice(cursor, sp.start);
    const outStart = scrubbedText.length;
    if (isExempt) {
      scrubbedText += sp.text;
      exemptedCount += 1;
    } else {
      scrubbedText += ph;
    }
    const outEnd = scrubbedText.length;
    cursor = sp.end;

    outputSpans.push({
      category: sp.category,
      placeholder: ph,
      source: sp.source,
      exempt: isExempt,
      origStart: sp.start,
      origEnd: sp.end,
      outStart,
      outEnd,
    });

    const existing = entitySummaryMap.get(ph);
    if (!existing) {
      entitySummaryMap.set(ph, {
        placeholder: ph,
        category: sp.category,
        source: sp.source,
        occurrences: 1,
        exempt: isExempt,
      });
    } else {
      existing.occurrences += 1;
    }
  }
  scrubbedText += text.slice(cursor);

  const vaultState = vault.toVaultState();
  const elapsedMs = Number((performance.now() - t0).toFixed(3));

  const responsePayload: Record<string, unknown> = {
    mode: 'scrub',
    originalLength: text.length,
    scrubbedLength: scrubbedText.length,
    scrubbedText,
    entities: Array.from(entitySummaryMap.values()),
    spans: outputSpans,
    stats: {
      totalOccurrences: outputSpans.length,
      uniqueEntities: entitySummaryMap.size,
      exemptedCount,
      elapsedMs,
    },
    vaultState,
  };

  if (env.VAULT_SECRET && Object.keys(vaultState).length > 0) {
    responsePayload.vaultToken = await sealVaultToken(vaultState, env.VAULT_SECRET);
  }

  return responsePayload;
}
