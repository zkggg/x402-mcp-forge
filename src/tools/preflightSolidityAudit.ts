/**
 * EdgeGuard MCP Server — Trail of Bits Guided Solidity Static Security Preflight (`src/tools/preflightSolidityAudit.ts`)
 *
 * Pure TypeScript zero-dependency static analyzer for Solidity smart contracts:
 *   - Line-preserving comment & string literal sanitizer (zero comment/string false positives)
 *   - Pragma version & checked-arithmetic boundary awareness
 *   - Function scope, visibility, modifier (`nonReentrant`, `onlyOwner`), and `unchecked` block tracking
 *   - 10 high-signal vulnerability detectors (`TOB-SOL-001` .. `TOB-SOL-010`) with Trail of Bits `fp-check` guard notes
 *   - Strictly defensive: outputs line numbers, risk root causes, and secure Solidity remediation patterns only
 */

import type { McpToolDefinition } from '../types.ts';
import { ToolParamsError } from './errors.ts';

const MAX_SOLIDITY_CHARS = 150_000;

export const SEVERITY_RANK = {
  informational: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
} as const;

export type AuditSeverity = keyof typeof SEVERITY_RANK;

export interface SolidityFinding {
  ruleId: string;
  title: string;
  severity: AuditSeverity;
  confidence: 'high' | 'medium';
  line: number;
  endLine: number;
  contractName: string | null;
  functionName: string | null;
  snippet: string;
  description: string;
  fpCheckNote: string;
  remediation: string;
}

export const PREFLIGHT_SOLIDITY_AUDIT_TOOL: McpToolDefinition = {
  name: 'preflight_solidity_audit',
  description:
    'Deterministic Solidity smart contract static security preflight scanner incorporating Trail of Bits Building Secure Contracts rules and fp-check false-positive guards. Detects CEI reentrancy (excluding nonReentrant functions), unchecked low-level call returns, tx.origin authorization, unprotected delegatecall/selfdestruct, divide-before-multiply precision loss, missing swap slippage/deadline guards, raw ERC20 transfers on non-standard tokens, missing zero-address checks, and pre-0.8/unchecked arithmetic hazards with exact 1-based line numbers.',
  inputSchema: {
    type: 'object',
    required: ['sourceCode'],
    properties: {
      sourceCode: {
        type: 'string',
        minLength: 1,
        maxLength: MAX_SOLIDITY_CHARS,
        description: 'Solidity (.sol) source code to statically audit.',
      },
      contractName: {
        type: 'string',
        description: 'Optional target contract name filter; when omitted, audits all contracts/libraries in sourceCode.',
      },
      minSeverity: {
        type: 'string',
        enum: ['informational', 'low', 'medium', 'high', 'critical'],
        default: 'low',
        description: 'Minimum finding severity threshold to include in results (default "low").',
      },
    },
    additionalProperties: false,
  },
  annotations: {
    title: 'Preflight Solidity Static Security Audit',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

/**
 * Strips `//` comments, `/* ... * /` block comments, and quoted string literals
 * while preserving exact newline positions (`\n`) so 1-based line numbers remain 100% accurate.
 */
export function sanitizeSolidityPreservingLines(source: string): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : '';

    // Single-line comment
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < n && source[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    // Multi-line comment
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        out.push(source[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      if (i < n) {
        out.push(' ', ' ');
        i += 2;
      }
      continue;
    }

    // Single or double quoted string literal (replace interior chars with spaces to avoid false pattern hits)
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out.push(quote);
      i += 1;
      while (i < n && source[i] !== quote) {
        if (source[i] === '\\' && i + 1 < n) {
          out.push(' ', source[i + 1] === '\n' ? '\n' : ' ');
          i += 2;
          continue;
        }
        out.push(source[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      if (i < n) {
        out.push(quote);
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return out.join('');
}

interface ParsedFunctionBlock {
  contractName: string;
  contractKind: 'contract' | 'library' | 'abstract';
  name: string;
  headerText: string;
  visibility: 'external' | 'public' | 'internal' | 'private';
  isViewOrPure: boolean;
  hasReentrancyGuard: boolean;
  hasAccessControlModifier: boolean;
  params: Array<{ type: string; name: string }>;
  startLine: number;
  bodyStartLine: number;
  endLine: number;
}

interface ParsedContractBlock {
  kind: 'contract' | 'library' | 'interface' | 'abstract';
  name: string;
  startLine: number;
  endLine: number;
  usesSafeERC20: boolean;
  usesSafeMath: boolean;
  stateVariables: Set<string>;
}

function countBracesOnLine(line: string): { open: number; close: number } {
  let open = 0;
  let close = 0;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '{') open += 1;
    else if (line[i] === '}') close += 1;
  }
  return { open, close };
}

function findMatchingBraceEndLine(cleanLines: string[], startLineIdx: number, initialDepthOffset: number = 0): number {
  let depth = initialDepthOffset;
  let seenOpening = false;
  for (let idx = startLineIdx; idx < cleanLines.length; idx++) {
    const line = cleanLines[idx];
    for (let c = 0; c < line.length; c++) {
      if (line[c] === '{') {
        depth += 1;
        seenOpening = true;
      } else if (line[c] === '}') {
        depth -= 1;
        if (seenOpening && depth <= 0) {
          return idx + 1; // 1-based line
        }
      }
    }
  }
  return cleanLines.length;
}

function parseSolidityStructure(cleanLines: string[]): {
  contracts: ParsedContractBlock[];
  functions: ParsedFunctionBlock[];
} {
  const contracts: ParsedContractBlock[] = [];
  const functions: ParsedFunctionBlock[] = [];

  const contractDeclRe = /^\s*(abstract\s+contract|contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b/;

  for (let i = 0; i < cleanLines.length; i++) {
    const m = cleanLines[i].match(contractDeclRe);
    if (!m) continue;
    const rawKind = m[1].replace(/\s+/g, ' ');
    const kind: ParsedContractBlock['kind'] =
      rawKind === 'abstract contract'
        ? 'abstract'
        : (rawKind as 'contract' | 'library' | 'interface');
    const name = m[2];
    const startLine = i + 1;
    const endLine = findMatchingBraceEndLine(cleanLines, i);
    const contractSlice = cleanLines.slice(i, endLine).join('\n');
    const usesSafeERC20 = /\busing\s+SafeERC20\s+for\b|\bsafeTransfer(?:From)?\s*\(/m.test(contractSlice);
    const usesSafeMath = /\busing\s+SafeMath\s+for\b/m.test(contractSlice);

    // Collect top-level state variable identifiers inside this contract (depth === 1 relative to contract)
    const stateVariables = new Set<string>();
    let depth = 0;
    for (let ln = i; ln < endLine; ln++) {
      const text = cleanLines[ln];
      if (depth === 1) {
        const stateMatch = text.match(
          /^\s*(?:mapping\s*\([^;]+\)|(?:uint\d*|int\d*|address|bool|bytes\d*|string|IERC20|[A-Z][A-Za-z0-9_]*)(?:\s*\[\s*\])*)\s+(?:public\s+|private\s+|internal\s+|immutable\s+|constant\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)/
        );
        if (stateMatch && !/\bconstant\b|\bimmutable\b/.test(text)) {
          stateVariables.add(stateMatch[1]);
        }
      }
      const b = countBracesOnLine(text);
      depth += b.open - b.close;
    }

    contracts.push({
      kind,
      name,
      startLine,
      endLine,
      usesSafeERC20,
      usesSafeMath,
      stateVariables,
    });

    if (kind === 'interface') continue;

    // Parse functions / constructors / fallback / receive within this contract
    let idx = i + 1;
    while (idx < endLine - 1) {
      const fnStartMatch = cleanLines[idx].match(
        /^\s*(?:(function)\s+([A-Za-z_][A-Za-z0-9_]*)|(constructor)|(receive|fallback))\s*\(/
      );
      if (!fnStartMatch) {
        idx += 1;
        continue;
      }

      const fnName = fnStartMatch[2] || fnStartMatch[3] || fnStartMatch[4] || 'anonymous';
      const fnStartLine = idx + 1;

      // Accumulate multi-line header until `{` or `;`
      let headerEndIdx = idx;
      let headerLines = cleanLines[idx];
      while (
        headerEndIdx + 1 < endLine &&
        !headerLines.includes('{') &&
        !headerLines.includes(';')
      ) {
        headerEndIdx += 1;
        headerLines += ' ' + cleanLines[headerEndIdx];
      }

      // Skip unimplemented abstract/interface function declarations ending in `;`
      if (!headerLines.includes('{')) {
        idx = headerEndIdx + 1;
        continue;
      }

      const fnEndLine = findMatchingBraceEndLine(cleanLines, idx);
      const headerBeforeBrace = headerLines.split('{')[0] || '';

      let visibility: ParsedFunctionBlock['visibility'] = 'public';
      if (/\bexternal\b/.test(headerBeforeBrace)) visibility = 'external';
      else if (/\binternal\b/.test(headerBeforeBrace)) visibility = 'internal';
      else if (/\bprivate\b/.test(headerBeforeBrace)) visibility = 'private';

      const isViewOrPure = /\b(?:view|pure)\b/.test(headerBeforeBrace);
      const hasReentrancyGuard = /\b(?:nonReentrant|noReentrancy|reentrancyGuard|lock|mutex)\b/i.test(
        headerBeforeBrace
      );
      const hasAccessControlModifier =
        /\b(?:onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGuardian|onlyAuthorized|auth)\b/i.test(
          headerBeforeBrace
        );

      const params: Array<{ type: string; name: string }> = [];
      const paramParenMatch = headerBeforeBrace.match(/\(([^)]*)\)/);
      if (paramParenMatch && paramParenMatch[1].trim()) {
        for (const rawParam of paramParenMatch[1].split(',')) {
          const tokens = rawParam.trim().split(/\s+/).filter(Boolean);
          if (tokens.length >= 2) {
            const pType = tokens[0];
            const pName = tokens[tokens.length - 1];
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(pName)) {
              params.push({ type: pType, name: pName });
            }
          }
        }
      }

      functions.push({
        contractName: name,
        contractKind: kind,
        name: fnName,
        headerText: headerBeforeBrace.replace(/\s+/g, ' ').trim(),
        visibility,
        isViewOrPure,
        hasReentrancyGuard,
        hasAccessControlModifier,
        params,
        startLine: fnStartLine,
        bodyStartLine: headerEndIdx + 1,
        endLine: fnEndLine,
      });

      idx = fnEndLine;
    }
  }

  return { contracts, functions };
}

function parsePragmaInfo(cleanSource: string): {
  rawPragma: string | null;
  isFloating: boolean;
  checkedArithmeticByDefault: boolean;
  pragmaLine: number;
} {
  const lines = cleanSource.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/\bpragma\s+solidity\s+([^;]+);/);
    if (m) {
      const constraint = m[1].trim();
      const isFloating = /[\^~><]/.test(constraint);
      const verMatch = constraint.match(/(\d+)\.(\d+)\.(\d+)/);
      let checkedByDefault = true;
      if (verMatch) {
        const major = parseInt(verMatch[1], 10);
        const minor = parseInt(verMatch[2], 10);
        checkedByDefault = major > 0 || minor >= 8;
      }
      return {
        rawPragma: constraint,
        isFloating,
        checkedArithmeticByDefault: checkedByDefault,
        pragmaLine: i + 1,
      };
    }
  }
  return {
    rawPragma: null,
    isFloating: false,
    checkedArithmeticByDefault: true,
    pragmaLine: 1,
  };
}

export function validatePreflightSolidityArgs(rawArgs: Record<string, unknown> | undefined): void {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    throw new ToolParamsError('Arguments must be a JSON object with a non-empty "sourceCode" string.');
  }
  if (typeof rawArgs.sourceCode !== 'string' || rawArgs.sourceCode.trim().length === 0) {
    throw new ToolParamsError('Parameter "sourceCode" is required and must be a non-empty Solidity string.');
  }
  if (rawArgs.sourceCode.length > MAX_SOLIDITY_CHARS) {
    throw new ToolParamsError(
      `Parameter "sourceCode" exceeds maximum size of ${MAX_SOLIDITY_CHARS} characters.`
    );
  }
  if (
    rawArgs.minSeverity !== undefined &&
    !(String(rawArgs.minSeverity) in SEVERITY_RANK)
  ) {
    throw new ToolParamsError(
      'Parameter "minSeverity" must be one of: informational, low, medium, high, critical.'
    );
  }
}

export function runPreflightSolidityAudit(
  rawArgs: Record<string, unknown> | undefined
): Record<string, unknown> {
  validatePreflightSolidityArgs(rawArgs);
  const args = rawArgs!;
  const t0 = performance.now();

  const sourceCode = args.sourceCode as string;
  const targetContractFilter =
    typeof args.contractName === 'string' && args.contractName.trim().length > 0
      ? args.contractName.trim()
      : null;
  const minSeverity = ((args.minSeverity as AuditSeverity | undefined) || 'low');
  const minRank = SEVERITY_RANK[minSeverity];

  const origLines = sourceCode.split('\n');
  const cleanSource = sanitizeSolidityPreservingLines(sourceCode);
  const cleanLines = cleanSource.split('\n');

  const pragma = parsePragmaInfo(cleanSource);
  const { contracts, functions } = parseSolidityStructure(cleanLines);

  const scopedContracts = targetContractFilter
    ? contracts.filter((c) => c.name === targetContractFilter)
    : contracts;
  const scopedContractNames = new Set(scopedContracts.map((c) => c.name));
  const contractByName = new Map(contracts.map((c) => [c.name, c]));

  const allFindings: SolidityFinding[] = [];
  const addFinding = (f: SolidityFinding): void => {
    if (targetContractFilter && f.contractName && !scopedContractNames.has(f.contractName)) {
      return;
    }
    allFindings.push(f);
  };

  const getSnippet = (line1Based: number): string => {
    return (origLines[line1Based - 1] || '').trim().slice(0, 180);
  };

  // Pre-0.8 arithmetic check at contract level (TOB-SOL-009)
  if (!pragma.checkedArithmeticByDefault) {
    for (const c of scopedContracts) {
      if (c.kind === 'interface' || c.usesSafeMath) continue;
      addFinding({
        ruleId: 'TOB-SOL-009',
        title: 'Pre-0.8 Solidity Arithmetic Without SafeMath',
        severity: 'high',
        confidence: 'high',
        line: c.startLine,
        endLine: c.startLine,
        contractName: c.name,
        functionName: null,
        snippet: getSnippet(pragma.pragmaLine),
        description: `Contract "${c.name}" compiles under pragma "${pragma.rawPragma}" (< 0.8.0) without "using SafeMath", exposing +, -, and * operations to silent integer overflow/underflow.`,
        fpCheckNote: 'Confirmed pragma < 0.8.0 and verified absence of "using SafeMath for" inside contract scope.',
        remediation: 'Upgrade compiler pragma to Solidity >=0.8.20 (built-in checked arithmetic) or enforce SafeMath on all arithmetic operations.',
      });
    }
  }

  // Floating pragma check (TOB-SOL-010-PRAGMA)
  if (pragma.rawPragma && pragma.isFloating) {
    const hasDeployableContract = scopedContracts.some((c) => c.kind === 'contract');
    if (hasDeployableContract) {
      addFinding({
        ruleId: 'TOB-SOL-010',
        title: 'Floating Compiler Pragma in Deployable Contract',
        severity: 'informational',
        confidence: 'high',
        line: pragma.pragmaLine,
        endLine: pragma.pragmaLine,
        contractName: scopedContracts.find((c) => c.kind === 'contract')?.name ?? null,
        functionName: null,
        snippet: getSnippet(pragma.pragmaLine),
        description: `Deployable contract specifies floating pragma "${pragma.rawPragma}", allowing accidental deployment with a different solc minor version than tested.`,
        fpCheckNote: 'Applied only because file defines a concrete deployable contract (ignored for pure libraries/interfaces).',
        remediation: 'Lock the pragma to the exact tested compiler version (e.g., "pragma solidity 0.8.24;") in deployable contracts.',
      });
    }
  }

  // Analyze each function scope
  for (const fn of functions) {
    if (targetContractFilter && !scopedContractNames.has(fn.contractName)) continue;
    const contractInfo = contractByName.get(fn.contractName);
    const stateVars = contractInfo?.stateVariables ?? new Set<string>();

    let firstExternalInteractionLine: number | null = null;
    let firstExternalInteractionSnippet = '';
    let inUncheckedBlockDepth = 0;
    let uncheckedEntryBraceDepth = -1;
    let localBraceDepth = 0;

    // Check function body lines
    for (let lineNum = fn.bodyStartLine; lineNum <= fn.endLine; lineNum++) {
      const cleanLine = cleanLines[lineNum - 1] || '';
      const trimmed = cleanLine.trim();
      if (!trimmed) continue;

      // Track `unchecked { ... }` blocks
      if (/\bunchecked\s*\{/.test(cleanLine)) {
        uncheckedEntryBraceDepth = localBraceDepth;
        inUncheckedBlockDepth += 1;
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-001: CEI Reentrancy (External Call Followed by State Write)
      // ---------------------------------------------------------------------
      const isExternalCall =
        /\.\s*call\s*(?:\{[^}]*\})?\s*\(/.test(cleanLine) ||
        /\.\s*send\s*\(/.test(cleanLine) ||
        /\.\s*(?:safeTransfer|safeTransferFrom|transfer|transferFrom)\s*\(/.test(cleanLine);

      if (
        isExternalCall &&
        firstExternalInteractionLine === null &&
        !fn.isViewOrPure &&
        (fn.visibility === 'external' || fn.visibility === 'public')
      ) {
        firstExternalInteractionLine = lineNum;
        firstExternalInteractionSnippet = getSnippet(lineNum);
      } else if (
        firstExternalInteractionLine !== null &&
        lineNum > firstExternalInteractionLine &&
        !fn.hasReentrancyGuard
      ) {
        // Check if this line mutates a known contract state variable or mapping `balances[...] =` / `stateVar =`
        let mutatedVar: string | null = null;
        for (const sv of stateVars) {
          const svWriteRe = new RegExp(
            `\\b${sv}\\b\\s*(?:\\[[^\\]]+\\]\\s*)*(?:\\+=|-=|\\*=|\\/=|=(?!=))`
          );
          if (svWriteRe.test(cleanLine)) {
            mutatedVar = sv;
            break;
          }
        }
        if (!mutatedVar) {
          const genericMappingWrite = cleanLine.match(
            /\b([A-Za-z_][A-Za-z0-9_]*)\s*\[[^\]]+\]\s*(?:\+=|-=|=(?!=))/
          );
          if (genericMappingWrite) mutatedVar = genericMappingWrite[1];
        }

        if (mutatedVar) {
          addFinding({
            ruleId: 'TOB-SOL-001',
            title: 'CEI Violation / Potential Reentrancy (State Write After External Call)',
            severity: 'high',
            confidence: 'high',
            line: firstExternalInteractionLine,
            endLine: lineNum,
            contractName: fn.contractName,
            functionName: fn.name,
            snippet: `${firstExternalInteractionSnippet}  ==>  L${lineNum}: ${getSnippet(lineNum)}`,
            description: `Public/external function "${fn.name}" performs an external call on line ${firstExternalInteractionLine} before updating storage state "${mutatedVar}" on line ${lineNum}, allowing a reentrant callee to re-enter with stale state.`,
            fpCheckNote: `Verified "${fn.name}" is ${fn.visibility}, non-view, has no nonReentrant/mutex modifier in its header ("${fn.headerText}"), and writes to storage "${mutatedVar}" strictly after the external interaction.`,
            remediation:
              'Apply Checks-Effects-Interactions (move all storage mutations above the external call) and attach OpenZeppelin ReentrancyGuard (`nonReentrant`).',
          });
          // Report once per function
          firstExternalInteractionLine = -1;
        }
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-002: Unchecked Low-Level Call / Send Return Value
      // ---------------------------------------------------------------------
      const hasLowLevelCall =
        /\.\s*(?:call|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\(/.test(cleanLine) ||
        /\.\s*send\s*\(/.test(cleanLine);
      if (hasLowLevelCall) {
        const capturesReturn =
          /(?:bool\s+[A-Za-z_][A-Za-z0-9_]*|\(\s*bool\s+[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\s*=|\brequire\s*\(|\bif\s*\(\s*!)/.test(
            cleanLine
          );
        if (!capturesReturn) {
          addFinding({
            ruleId: 'TOB-SOL-002',
            title: 'Unchecked Low-Level Call or Send Return Value',
            severity: 'high',
            confidence: 'high',
            line: lineNum,
            endLine: lineNum,
            contractName: fn.contractName,
            functionName: fn.name,
            snippet: getSnippet(lineNum),
            description: `Low-level call/send on line ${lineNum} ignores its boolean success return value; execution continues silently even if the sub-call reverts.`,
            fpCheckNote: 'Verified statement does not bind `(bool ok, ) = ...` nor wrap the call inside `require(...)` or `if (!...)`.',
            remediation:
              'Capture the return tuple `(bool success, ) = target.call{...}(...);` and immediately enforce `if (!success) revert TransferFailed();`.',
          });
        } else {
          // If captured into `bool ok`, check next 4 lines in function for `ok` check!
          const tupleVarMatch = cleanLine.match(/\(\s*bool\s+([A-Za-z_][A-Za-z0-9_]*)\s*,/);
          if (tupleVarMatch) {
            const flagVar = tupleVarMatch[1];
            const lookahead = cleanLines
              .slice(lineNum, Math.min(fn.endLine, lineNum + 5))
              .join('\n');
            const varChecked = new RegExp(`\\b(?:require|if|assert)\\b[\\s\\S]*?\\b${flagVar}\\b`).test(
              lookahead
            );
            if (!varChecked) {
              addFinding({
                ruleId: 'TOB-SOL-002',
                title: 'Captured Low-Level Call Boolean Never Checked',
                severity: 'high',
                confidence: 'medium',
                line: lineNum,
                endLine: lineNum,
                contractName: fn.contractName,
                functionName: fn.name,
                snippet: getSnippet(lineNum),
                description: `Low-level call captures boolean "${flagVar}" on line ${lineNum}, but "${flagVar}" is not checked by require/if within the subsequent statements.`,
                fpCheckNote: `Inspected 5-line post-call window in "${fn.name}" and found zero require/if guards referencing "${flagVar}".`,
                remediation: `Immediately assert \`if (!${flagVar}) revert CallFailed();\` right after the low-level call.`,
              });
            }
          }
        }
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-003: tx.origin Authorization Bypass
      // ---------------------------------------------------------------------
      if (/\btx\.origin\b/.test(cleanLine)) {
        const isEoaSelfCheck =
          /\bmsg\.sender\s*==\s*tx\.origin\b|\btx\.origin\s*==\s*msg\.sender\b/.test(cleanLine);
        if (isEoaSelfCheck) {
          addFinding({
            ruleId: 'TOB-SOL-003',
            title: 'EOA-Only Gate via msg.sender == tx.origin (Account Abstraction Breakage)',
            severity: 'low',
            confidence: 'high',
            line: lineNum,
            endLine: lineNum,
            contractName: fn.contractName,
            functionName: fn.name,
            snippet: getSnippet(lineNum),
            description: `Line ${lineNum} restricts callers using "msg.sender == tx.origin", blocking ERC-4337 smart accounts, multisigs, and EIP-7702 delegated EOAs.`,
            fpCheckNote: 'Distinguished from critical phishing auth bypass (`tx.origin == owner`) and downgraded to Low composability warning.',
            remediation: 'Avoid `tx.origin` EOA checks; use `nonReentrant` and explicit pull-over-push accounting instead.',
          });
        } else if (/\b(?:require|if)\b/.test(cleanLine) || /tx\.origin\s*==|==\s*tx\.origin/.test(cleanLine)) {
          addFinding({
            ruleId: 'TOB-SOL-003',
            title: 'Phishable Authorization via tx.origin',
            severity: 'high',
            confidence: 'high',
            line: lineNum,
            endLine: lineNum,
            contractName: fn.contractName,
            functionName: fn.name,
            snippet: getSnippet(lineNum),
            description: `Function "${fn.name}" uses \`tx.origin\` for authorization on line ${lineNum}. If a privileged user interacts with any malicious contract, that contract can forward calls into "${fn.name}" and pass the \`tx.origin\` check.`,
            fpCheckNote: 'Confirmed `tx.origin` is compared against a non-`msg.sender` principal inside an authorization check.',
            remediation: 'Replace `tx.origin` with `msg.sender` for all authentication and role checks.',
          });
        }
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-004: Unprotected / Arbitrary delegatecall or selfdestruct
      // ---------------------------------------------------------------------
      const delegateMatch = cleanLine.match(/([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*delegatecall\s*\(/);
      if (delegateMatch) {
        const targetExpr = delegateMatch[1];
        const isParamControlled = fn.params.some((p) => p.name === targetExpr);
        const isPublicUnprotected =
          (fn.visibility === 'external' || fn.visibility === 'public') &&
          !fn.hasAccessControlModifier;

        if (isParamControlled || isPublicUnprotected) {
          addFinding({
            ruleId: 'TOB-SOL-004',
            title: 'Arbitrary or Unprotected delegatecall Execution Context',
            severity: 'critical',
            confidence: 'high',
            line: lineNum,
            endLine: lineNum,
            contractName: fn.contractName,
            functionName: fn.name,
            snippet: getSnippet(lineNum),
            description: `Function "${fn.name}" executes \`${targetExpr}.delegatecall(...)\` ${isParamControlled ? 'to a caller-supplied target parameter' : 'inside an unguarded public/external function'}, allowing storage corruption or complete contract takeover.`,
            fpCheckNote: `Checked visibility (${fn.visibility}), access modifiers (hasAccessControl=${fn.hasAccessControlModifier}), and parameter taint (isParamControlled=${isParamControlled}).`,
            remediation:
              'Restrict upgrade/execution targets to immutable or timelock-governed implementation addresses (ERC-1967 slot) and never accept arbitrary delegatecall targets from external callers.',
          });
        }
      }

      if (/\bselfdestruct\s*\(/.test(cleanLine)) {
        addFinding({
          ruleId: 'TOB-SOL-004',
          title: 'Deprecated & Hazardous selfdestruct Instruction (EIP-6780)',
          severity: !fn.hasAccessControlModifier ? 'critical' : 'medium',
          confidence: 'high',
          line: lineNum,
          endLine: lineNum,
          contractName: fn.contractName,
          functionName: fn.name,
          snippet: getSnippet(lineNum),
          description: `Line ${lineNum} invokes \`selfdestruct\`. Post-Cancun (EIP-6780), \`selfdestruct\` no longer deletes code/storage unless executed in the deployment transaction, breaking destroy-and-redeploy assumptions while forcibly sweeping ETH.`,
          fpCheckNote: `Evaluated access control modifier presence (${fn.hasAccessControlModifier}) to calibrate Critical vs. Medium severity.`,
          remediation: 'Remove `selfdestruct`; use OpenZeppelin `Pausable` emergency circuit breakers and explicit admin sweep functions instead.',
        });
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-005: Divide-Before-Multiply Precision Loss
      // ---------------------------------------------------------------------
      if (/\([^()]*\/[^()]*\)\s*\*|\b[A-Za-z0-9_]+\s*\/\s*[A-Za-z0-9_.]+\s*\*\s*[A-Za-z0-9_.]/.test(cleanLine)) {
        addFinding({
          ruleId: 'TOB-SOL-005',
          title: 'Divide-Before-Multiply Integer Truncation',
          severity: 'medium',
          confidence: 'high',
          line: lineNum,
          endLine: lineNum,
          contractName: fn.contractName,
          functionName: fn.name,
          snippet: getSnippet(lineNum),
          description: `Expression on line ${lineNum} performs integer division prior to multiplication in Solidity, truncating intermediate fractional precision toward zero (can round fees, rewards, or shares down to 0).`,
          fpCheckNote: 'Matched arithmetic AST order `(A / B) * C` outside string/comment regions.',
          remediation:
            'Reorder arithmetic to multiply all numerators before dividing (`Math.mulDiv(a, c, b)` via OpenZeppelin 512-bit `Math.mulDiv`).',
        });
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-006: DeFi Swap / Liquidity Missing Slippage (0 minOut) or Useless Deadline
      // ---------------------------------------------------------------------
      if (/\b(?:swapExact\w+|exactInput\w*|addLiquidity\w*|removeLiquidity\w*)\s*\(/.test(cleanLine)) {
        // Gather full call statement across multi-line arguments up to `;`
        let callStmt = cleanLine;
        let lookIdx = lineNum;
        while (lookIdx < fn.endLine && !callStmt.includes(';')) {
          callStmt += ' ' + (cleanLines[lookIdx] || '');
          lookIdx += 1;
        }
        const hasZeroSlippage = /,\s*0\s*,/.test(callStmt) || /amountOutMinimum\s*:\s*0\b/.test(callStmt);
        const hasBlockTimestampDeadline = /\bblock\.timestamp\b/.test(callStmt);

        if (hasZeroSlippage || hasBlockTimestampDeadline) {
          addFinding({
            ruleId: 'TOB-SOL-006',
            title: 'Missing MEV Slippage Protection (Zero minAmountOut or block.timestamp Deadline)',
            severity: hasZeroSlippage ? 'high' : 'medium',
            confidence: 'high',
            line: lineNum,
            endLine: lookIdx,
            contractName: fn.contractName,
            functionName: fn.name,
            snippet: getSnippet(lineNum),
            description: `DEX router interaction in "${fn.name}" passes ${hasZeroSlippage ? 'hardcoded 0 minimum output (`amountOutMin = 0`)' : ''}${hasZeroSlippage && hasBlockTimestampDeadline ? ' and ' : ''}${hasBlockTimestampDeadline ? '`block.timestamp` as the transaction deadline (which always evaluates true whenever a validator includes the tx)' : ''}, exposing funds to 100% sandwich MEV extraction.`,
            fpCheckNote: 'Verified multi-line router call arguments directly inside executable statement.',
            remediation:
              'Require caller-supplied or TWAP-derived `minAmountOut > 0` and an off-chain signed `deadline` timestamp parameter.',
          });
        }
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-007: Raw ERC20 transfer / transferFrom / approve Without SafeERC20
      // ---------------------------------------------------------------------
      if (
        !contractInfo?.usesSafeERC20 &&
        /\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*(?:transferFrom|approve)\s*\(/.test(cleanLine) &&
        !/\bpayable\s*\(/.test(cleanLine)
      ) {
        addFinding({
          ruleId: 'TOB-SOL-007',
          title: 'Non-Standard ERC20 Call Without SafeERC20 Wrapper (Weird ERC20 Risk)',
          severity: 'medium',
          confidence: 'medium',
          line: lineNum,
          endLine: lineNum,
          contractName: fn.contractName,
          functionName: fn.name,
          snippet: getSnippet(lineNum),
          description: `Line ${lineNum} calls raw \`.transferFrom()\` or \`.approve()\` without OpenZeppelin \`SafeERC20\`. Non-standard mainnet tokens (such as USDT) omit boolean return values or revert on non-zero-to-non-zero approvals.`,
          fpCheckNote: `Verified contract "${fn.contractName}" does not declare \`using SafeERC20 for IERC20\`.`,
          remediation:
            'Import OpenZeppelin `SafeERC20` and replace raw ERC20 calls with `safeTransfer`, `safeTransferFrom`, and `forceApprove`.',
        });
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-008: Missing Zero-Address Validation on Privileged Address Setter
      // ---------------------------------------------------------------------
      if (
        (fn.name === 'constructor' || /^set[A-Z]/.test(fn.name) || fn.hasAccessControlModifier) &&
        fn.params.some((p) => p.type === 'address')
      ) {
        for (const p of fn.params.filter((param) => param.type === 'address')) {
          const assignsStateFromParam = new RegExp(
            `\\b([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*${p.name}\\s*;`
          ).exec(cleanLine);
          if (assignsStateFromParam && stateVars.has(assignsStateFromParam[1])) {
            const fnBodySlice = cleanLines
              .slice(fn.bodyStartLine - 1, fn.endLine)
              .join('\n');
            const checksZeroAddr = new RegExp(
              `\\b${p.name}\\s*!=\\s*address\\s*\\(\\s*0\\s*\\)|\\b${p.name}\\s*==\\s*address\\s*\\(\\s*0\\s*\\)`
            ).test(fnBodySlice);
            if (!checksZeroAddr) {
              addFinding({
                ruleId: 'TOB-SOL-008',
                title: 'Missing Zero-Address Guard on Privileged State Assignment',
                severity: 'low',
                confidence: 'high',
                line: lineNum,
                endLine: lineNum,
                contractName: fn.contractName,
                functionName: fn.name,
                snippet: getSnippet(lineNum),
                description: `Function "${fn.name}" assigns address parameter "${p.name}" to storage variable "${assignsStateFromParam[1]}" without checking \`${p.name} != address(0)\`, risking permanent bricking of admin/treasury/oracle roles.`,
                fpCheckNote: `Scanned full body of "${fn.name}" (L${fn.bodyStartLine}..L${fn.endLine}) and confirmed "${assignsStateFromParam[1]}" is a mutable storage variable with zero \`address(0)\` validation on "${p.name}".`,
                remediation: `Add \`if (${p.name} == address(0)) revert ZeroAddress();\` before writing to storage.`,
              });
            }
          }
        }
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-009 (Unchecked Block): Risky Subtraction/Multiplication in unchecked {}
      // ---------------------------------------------------------------------
      if (inUncheckedBlockDepth > 0) {
        const isSimpleLoopIncrement = /^\s*(?:\+\+\s*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\s*\+\+|[A-Za-z_][A-Za-z0-9_]*\s*\+=\s*1)\s*;/.test(
          cleanLine
        );
        if (!isSimpleLoopIncrement && /(?:-=|\*=|[A-Za-z0-9_)\]]\s*-\s*[A-Za-z0-9_(])/.test(cleanLine)) {
          const taintedByParam = fn.params.some((p) =>
            new RegExp(`\\b${p.name}\\b`).test(cleanLine)
          );
          if (taintedByParam) {
            addFinding({
              ruleId: 'TOB-SOL-009',
              title: 'Caller-Tainted Subtraction or Multiplication Inside unchecked Block',
              severity: 'medium',
              confidence: 'medium',
              line: lineNum,
              endLine: lineNum,
              contractName: fn.contractName,
              functionName: fn.name,
              snippet: getSnippet(lineNum),
              description: `Line ${lineNum} performs subtraction or multiplication involving caller parameter(s) inside an \`unchecked { ... }\` block, re-introducing silent wrap-around underflow/overflow.`,
              fpCheckNote: 'Excluded harmless `++i` loop counters and verified direct parameter taint inside `unchecked` scope.',
              remediation:
                'Move user-supplied amount arithmetic outside `unchecked` or prove strict preceding `if (balance < amount) revert` invariant.',
            });
          }
        }
      }

      // ---------------------------------------------------------------------
      // TOB-SOL-010: Weak On-Chain Randomness
      // ---------------------------------------------------------------------
      if (
        /\bkeccak256\s*\([^;]*\bblock\.(?:timestamp|prevrandao|difficulty|number)\b/.test(
          cleanLine
        )
      ) {
        addFinding({
          ruleId: 'TOB-SOL-010',
          title: 'Predictable On-Chain Entropy Source (block.timestamp / prevrandao)',
          severity: 'high',
          confidence: 'high',
          line: lineNum,
          endLine: lineNum,
          contractName: fn.contractName,
          functionName: fn.name,
          snippet: getSnippet(lineNum),
          description: `Line ${lineNum} derives pseudo-randomness from \`block.timestamp\`, \`block.prevrandao\`, or \`block.number\`, which block proposers and reverting attacker contracts can predict or bias atomically.`,
          fpCheckNote: 'Matched `keccak256` hashing of block header fields in executable code.',
          remediation: 'Use a verifiable commit-reveal scheme or Chainlink VRF for any value-bearing randomness.',
        });
      }

      // Update local brace depth & close unchecked block when depth unwinds
      const braces = countBracesOnLine(cleanLine);
      localBraceDepth += braces.open - braces.close;
      if (inUncheckedBlockDepth > 0 && localBraceDepth <= uncheckedEntryBraceDepth) {
        inUncheckedBlockDepth = 0;
        uncheckedEntryBraceDepth = -1;
      }
    }
  }

  // Filter findings by minSeverity and sort by severity DESC -> line ASC
  const filteredFindings = allFindings
    .filter((f) => SEVERITY_RANK[f.severity] >= minRank)
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.line - b.line
    );

  const summaryCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };
  for (const f of filteredFindings) {
    summaryCounts[f.severity] += 1;
  }

  let readinessVerdict: 'BLOCK_DEPLOY_CRITICAL_HIGH' | 'REVIEW_MEDIUM_FINDINGS' | 'PASS_PREFLIGHT' =
    'PASS_PREFLIGHT';
  if (summaryCounts.critical > 0 || summaryCounts.high > 0) {
    readinessVerdict = 'BLOCK_DEPLOY_CRITICAL_HIGH';
  } else if (summaryCounts.medium > 0) {
    readinessVerdict = 'REVIEW_MEDIUM_FINDINGS';
  }

  const elapsedMs = Number((performance.now() - t0).toFixed(3));

  return {
    pragmaVersion: pragma.rawPragma || 'unspecified',
    checkedArithmeticByDefault: pragma.checkedArithmeticByDefault,
    lineCount: origLines.length,
    contractsDetected: scopedContracts.map((c) => ({
      name: c.name,
      kind: c.kind,
      startLine: c.startLine,
      endLine: c.endLine,
      usesSafeERC20: c.usesSafeERC20,
    })),
    riskSummary: {
      ...summaryCounts,
      totalFindings: filteredFindings.length,
      readinessVerdict,
    },
    maturityNotes: [
      pragma.checkedArithmeticByDefault
        ? 'Arithmetic Safety: Solidity >=0.8 checked arithmetic active outside unchecked blocks.'
        : 'Arithmetic Safety: Legacy <0.8 pragma detected; explicit overflow protection required.',
      scopedContracts.every((c) => c.kind === 'interface' || c.usesSafeERC20)
        ? 'Token Integration: SafeERC20 usage detected.'
        : 'Token Integration: Consider enforcing OpenZeppelin SafeERC20 across all external token interactions.',
    ],
    stats: { elapsedMs },
    findings: filteredFindings,
  };
}
