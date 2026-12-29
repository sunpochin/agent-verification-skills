#!/usr/bin/env node
// 檔案用途：零相依 TypeScript 型別斷言檢查器（阻擋一般 as Type、放行 as const，支援 Git C-quoted diff 與結構化修復建議）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const TS_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts"]);
const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
  ".venv",
  "__pycache__",
]);

const UNICODE_ID_START_RE = /^[\p{ID_Start}$_]$/u;
const UNICODE_ID_PART_RE = /^[\p{ID_Continue}$_\u200C\u200D]$/u;

// 僅能出現在運算式起點或一元運算子位置的保留字；若位於 `/` 前方代表後續為正規表示式字面值而非除法。
const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "typeof",
  "void",
  "delete",
  "in",
  "instanceof",
  "new",
  "await",
  "yield",
  "of",
  "else",
  "do",
]);

// 僅保留真正的 JS 語句／運算子保留字（且未緊接在 `.` 或 `?.` 屬性存取之後）。
// 刻意排除 `type`、`from`、`module`、`async`、`readonly` 等上下文關鍵字，以免漏抓 `action.type as Kind` 或 `type as Kind`。
const NON_EXPR_END_RESERVED = new Set([
  "return",
  "throw",
  "case",
  "delete",
  "typeof",
  "void",
  "in",
  "instanceof",
  "new",
  "yield",
  "await",
  "else",
  "do",
  "function",
  "class",
  "import",
  "export",
  "as",
]);

const EXPR_END_PUNCT = new Set([")", "]", "}", "!", "++", "--"]);
const TYPE_START_PUNCT = new Set(["{", "[", "(", "|", "&", "-"]);
const STATEMENT_BOUNDARY_KEYWORDS = new Set([
  "const",
  "let",
  "var",
  "function",
  "class",
  "interface",
  "enum",
  "export",
  "return",
  "if",
  "for",
  "while",
  "switch",
  "try",
  "throw",
  "declare",
  "namespace",
]);

function canEndTypeAliasAtNewline(tok) {
  if (!tok) return false;
  if (
    tok.type === "number" ||
    tok.type === "string" ||
    tok.type === "tpl_tail"
  ) {
    return true;
  }
  if (tok.type === "punct") {
    return (
      tok.value === ")" ||
      tok.value === "]" ||
      tok.value === "}" ||
      tok.value === ">"
    );
  }
  if (tok.type === "ident") {
    return (
      tok.value !== "extends" &&
      tok.value !== "keyof" &&
      tok.value !== "typeof" &&
      tok.value !== "readonly" &&
      tok.value !== "infer" &&
      tok.value !== "in" &&
      tok.value !== "as"
    );
  }
  return false;
}
const CONTROL_HEADER_KEYWORDS = new Set(["if", "while", "for", "with"]);
const METHOD_MODIFIERS = new Set([
  "async",
  "public",
  "private",
  "protected",
  "static",
  "abstract",
  "override",
  "readonly",
  "get",
  "set",
  "declare",
]);
const OBJECT_EXPR_PRECEDING_PUNCT = new Set([
  "(",
  "[",
  ",",
  "?",
  "=",
  "+",
  "-",
  "*",
  "/",
  "%",
  "&&",
  "||",
  "??",
  "==",
  "===",
  "!=",
  "!==",
  "<",
  "<=",
  ">=",
  "&",
  "|",
  "^",
  "~",
  "!",
]);
const OBJECT_EXPR_PRECEDING_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "typeof",
  "void",
  "delete",
  "in",
  "instanceof",
  "new",
  "await",
  "yield",
  "of",
]);

const REMEDIATION_SINGLE_AS =
  "Narrow the value from its source type instead of asserting with `as`: check a discriminant (`if (item.kind === '...')`), write a user-defined type guard (`function isTarget(x: unknown): x is Target`), validate external input at the I/O boundary, use `.find()` / `.findIndex()` instead of asserting lookup results, or use `satisfies` / `as const` to preserve inference without overriding static type checks.";

const REMEDIATION_DOUBLE_AS =
  "Eliminate the double assertion (`as unknown as ...`): align producer and consumer contracts directly, or decode untrusted/external values through an explicit runtime boundary validator (schema decoder or type predicate) rather than routing incompatible types through `unknown`.";

const REMEDIATION_MALFORMED_ESCAPE =
  "Replace malformed or non-identifier Unicode backslash escapes with valid UTF-8 TypeScript identifiers so static type-assertion verification can tokenize the file unambiguously.";

const REMEDIATION_SYMLINK =
  "Replace the symlink inside the checked TypeScript tree with a real tracked source file, or check the canonical target directory directly so verification never crosses unintended filesystem links.";

function isValidIdentSymbol(sym, isStart) {
  if (sym.length === 1) {
    const code = sym.charCodeAt(0);
    if (code < 128) {
      return (
        (code >= 97 && code <= 122) ||
        (code >= 65 && code <= 90) ||
        code === 95 ||
        code === 36 ||
        (!isStart && code >= 48 && code <= 57)
      );
    }
  }
  const re = isStart ? UNICODE_ID_START_RE : UNICODE_ID_PART_RE;
  return re.test(sym);
}

function readIdentCharWidth(source, idx, isStart) {
  const cp = source.codePointAt(idx);
  if (cp === undefined) return 0;
  const sym = String.fromCodePoint(cp);
  return isValidIdentSymbol(sym, isStart) ? sym.length : 0;
}

/**
 * 讀取一般識別字字元或 ECMAScript `\uXXXX` / `\u{...}` 識別字跳脫；
 * 非法跳脫回傳 `{ ok: false, width }` 以強制 fail-closed，防止 `x \u0061s Foo` 繞過檢查。
 */
function readIdentUnit(source, idx, isStart) {
  if (source[idx] !== "\\") {
    const cp = source.codePointAt(idx);
    if (cp === undefined) return null;
    const sym = String.fromCodePoint(cp);
    return isValidIdentSymbol(sym, isStart)
      ? { ok: true, char: sym, width: sym.length, escaped: false }
      : null;
  }

  const n = source.length;
  if (source[idx + 1] !== "u") {
    const step = idx + 1 < n && source[idx + 1] !== "\n" && source[idx + 1] !== "\r" ? 2 : 1;
    return { ok: false, width: step };
  }

  if (source[idx + 2] === "{") {
    let k = idx + 3;
    while (k < n && source[k] !== "}" && source[k] !== "\n" && source[k] !== "\r") {
      k += 1;
    }
    if (k >= n || source[k] !== "}") {
      return { ok: false, width: Math.max(3, k - idx) };
    }
    const hex = source.slice(idx + 3, k);
    if (!/^[0-9a-fA-F]+$/.test(hex)) {
      return { ok: false, width: k + 1 - idx };
    }
    const cp = Number.parseInt(hex, 16);
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return { ok: false, width: k + 1 - idx };
    }
    const sym = String.fromCodePoint(cp);
    if (!isValidIdentSymbol(sym, isStart)) {
      return { ok: false, width: k + 1 - idx };
    }
    return { ok: true, char: sym, width: k + 1 - idx, escaped: true };
  }

  let end = idx + 2;
  while (end < Math.min(n, idx + 6) && source[end] !== "\n" && source[end] !== "\r") {
    end += 1;
  }
  const hex = source.slice(idx + 2, end);
  if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) {
    return { ok: false, width: Math.max(2, end - idx) };
  }
  const cp = Number.parseInt(hex, 16);
  if (cp >= 0xd800 && cp <= 0xdfff) {
    return { ok: false, width: 6 };
  }
  const sym = String.fromCodePoint(cp);
  if (!isValidIdentSymbol(sym, isStart)) {
    return { ok: false, width: 6 };
  }
  return { ok: true, char: sym, width: 6, escaped: true };
}

function canEndExpression(tokens, idx) {
  const tok = tokens[idx];
  if (!tok) return false;
  if (
    tok.type === "number" ||
    tok.type === "string" ||
    tok.type === "tpl_tail" ||
    tok.type === "regex"
  ) {
    return true;
  }
  if (tok.type === "punct") {
    if (tok.value === ")" && tok.closesControlHeader) return false;
    if (tok.value === "}" && tok.closesNonExprBlock) return false;
    return EXPR_END_PUNCT.has(tok.value);
  }
  if (tok.type === "ident") {
    // 任何緊接於 `.` 或 `?.` 之後的識別字皆為屬性存取（如 `action.type`、`obj.return`），一律可作為運算式結尾。
    const prev = tokens[idx - 1];
    if (
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.")
    ) {
      return true;
    }
    return !NON_EXPR_END_RESERVED.has(tok.value);
  }
  return false;
}

function canPrecedeRegex(tokens, prevIdx) {
  const prev = tokens[prevIdx];
  if (!prev) return true;
  if (prev.type === "punct" && prev.value === ")" && prev.closesControlHeader) {
    return true;
  }
  if (prev.type === "punct" && prev.value === "}" && prev.closesNonExprBlock) {
    return true;
  }
  const beforePrev = tokens[prevIdx - 1];
  const isMemberProp =
    beforePrev?.type === "punct" &&
    (beforePrev.value === "." || beforePrev.value === "?.");
  if (
    !isMemberProp &&
    prev.type === "ident" &&
    REGEX_PRECEDING_KEYWORDS.has(prev.value)
  ) {
    return true;
  }
  return !canEndExpression(tokens, prevIdx);
}

function canStartType(tok) {
  if (!tok) return false;
  if (
    tok.type === "ident" ||
    tok.type === "string" ||
    tok.type === "number" ||
    tok.type === "tpl_head"
  ) {
    return true;
  }
  return tok.type === "punct" && TYPE_START_PUNCT.has(tok.value);
}

/**
 * 在同一行內尋找正規表示式閉合 `/`，若同行無閉合斜線則退回一般除法運算子，避免跨行吞字。
 */
function scanRegexEnd(source, slashIdx) {
  const n = source.length;
  let i = slashIdx + 1;
  if (i >= n || source[i] === "\n" || source[i] === "\r") return -1;
  let inClass = false;
  while (i < n) {
    const ch = source[i];
    if (ch === "\n" || ch === "\r") return -1;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      i += 1;
      continue;
    }
    if (ch === "]" && inClass) {
      inClass = false;
      i += 1;
      continue;
    }
    if (ch === "/" && !inClass) {
      i += 1;
      while (i < n) {
        const w = readIdentCharWidth(source, i, false);
        if (w === 0) break;
        i += w;
      }
      return i;
    }
    i += 1;
  }
  return -1;
}

/**
 * 判斷 `{` 是否直接隸屬於 ESM import/export 具名清單（如 `import { a as b }`、`import Def, { a as b }`、`export type { A as B }`）。
 */
function isModuleSpecifierBraceAt(tokens, prevIdx) {
  const isUnescapedKeywordAtStmt = (idx, kw) => {
    const t = tokens[idx];
    const before = tokens[idx - 1];
    return (
      t?.type === "ident" &&
      !t.escaped &&
      t.value === kw &&
      before?.value !== "." &&
      before?.value !== "?."
    );
  };

  if (
    isUnescapedKeywordAtStmt(prevIdx, "import") ||
    isUnescapedKeywordAtStmt(prevIdx, "export")
  ) {
    return true;
  }
  if (
    tokens[prevIdx]?.type === "ident" &&
    !tokens[prevIdx].escaped &&
    tokens[prevIdx].value === "type" &&
    (isUnescapedKeywordAtStmt(prevIdx - 1, "import") ||
      isUnescapedKeywordAtStmt(prevIdx - 1, "export"))
  ) {
    return true;
  }
  if (
    tokens[prevIdx]?.type === "punct" &&
    tokens[prevIdx].value === "," &&
    tokens[prevIdx - 1]?.type === "ident" &&
    isUnescapedKeywordAtStmt(prevIdx - 2, "import")
  ) {
    return true;
  }
  if (
    tokens[prevIdx]?.type === "ident" &&
    !tokens[prevIdx].escaped &&
    tokens[prevIdx].value === "type" &&
    tokens[prevIdx - 1]?.type === "punct" &&
    tokens[prevIdx - 1].value === "," &&
    tokens[prevIdx - 2]?.type === "ident" &&
    isUnescapedKeywordAtStmt(prevIdx - 3, "import")
  ) {
    return true;
  }
  return false;
}

function isClassHeaderBeforeBrace(tokens, prevIdx) {
  let depthParen = 0;
  let depthBracket = 0;
  let depthAngle = 0;
  for (let k = prevIdx; k >= 0; k -= 1) {
    const t = tokens[k];
    if (t.type === "punct") {
      if (t.value === ")") depthParen += 1;
      else if (t.value === "(") {
        if (depthParen === 0) return false;
        depthParen -= 1;
      } else if (t.value === "]") depthBracket += 1;
      else if (t.value === "[") {
        if (depthBracket === 0) return false;
        depthBracket -= 1;
      } else if (t.value === ">") depthAngle += 1;
      else if (t.value === "<") {
        if (depthAngle > 0) depthAngle -= 1;
      } else if (
        depthParen === 0 &&
        depthBracket === 0 &&
        depthAngle === 0 &&
        (t.value === ";" || t.value === "{" || t.value === "}")
      ) {
        return false;
      }
      continue;
    }
    if (
      depthParen === 0 &&
      depthBracket === 0 &&
      depthAngle === 0 &&
      t.type === "ident" &&
      !t.escaped
    ) {
      if (
        t.value === "class" &&
        tokens[k - 1]?.value !== "." &&
        tokens[k - 1]?.value !== "?."
      ) {
        return true;
      }
      if (
        t.value === "function" ||
        t.value === "interface" ||
        t.value === "enum" ||
        t.value === "const" ||
        t.value === "let" ||
        t.value === "var" ||
        t.value === "return"
      ) {
        return false;
      }
    }
  }
  return false;
}

function isInterfaceHeaderBeforeBrace(tokens, prevIdx) {
  let depthAngle = 0;
  let depthBracket = 0;
  for (let k = prevIdx; k >= 0; k -= 1) {
    const t = tokens[k];
    if (t.type === "punct") {
      if (t.value === ">") depthAngle += 1;
      else if (t.value === "<") {
        if (depthAngle === 0) return false;
        depthAngle -= 1;
      } else if (t.value === "]") depthBracket += 1;
      else if (t.value === "[") {
        if (depthBracket === 0) return false;
        depthBracket -= 1;
      } else if (
        depthAngle === 0 &&
        depthBracket === 0 &&
        t.value !== "." &&
        t.value !== ","
      ) {
        return false;
      }
      continue;
    }
    if (depthAngle === 0 && depthBracket === 0 && t.type === "ident" && !t.escaped) {
      if (
        t.value === "interface" &&
        tokens[k - 1]?.value !== "." &&
        tokens[k - 1]?.value !== "?." &&
        tokens[k + 1]?.type === "ident" &&
        tokens[k + 1].line === t.line
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * 區分型別字面值（`type_body`）、模組匯入大括號（`module_specifiers`）、類別主體（`class_body`）、
 * 執行期物件字面值（`object_literal`）與一般語句區塊（`statement_block`），
 * 確保語句區塊 `}` 之後的 `/.../` 解析為正規表示式，且執行期計算屬性不會誤觸映射型別豁免。
 */
function classifyOpenBrace(tokens, enclosingBraceKind, activeTypeAlias) {
  const prevIdx = tokens.length - 1;
  const prev = tokens[prevIdx];
  if (!prev) return "statement_block";

  if (enclosingBraceKind === "type_body" || activeTypeAlias) {
    return "type_body";
  }
  if (isModuleSpecifierBraceAt(tokens, prevIdx)) {
    return "module_specifiers";
  }
  if (isInterfaceHeaderBeforeBrace(tokens, prevIdx)) {
    return "type_body";
  }
  if (isClassHeaderBeforeBrace(tokens, prevIdx)) {
    return "class_body";
  }

  const beforePrev = tokens[prevIdx - 1];
  const prevIsKeyword =
    prev.type === "ident" &&
    !prev.escaped &&
    beforePrev?.value !== "." &&
    beforePrev?.value !== "?.";

  if (
    prevIsKeyword &&
    (prev.value === "as" || prev.value === "satisfies" || prev.value === "extends")
  ) {
    return "type_body";
  }

  if (
    prev.type === "punct" &&
    prev.value === "<" &&
    (beforePrev?.type === "ident" || beforePrev?.value === ">")
  ) {
    return "type_body";
  }

  if (prev.type === "punct" && prev.value === ":") {
    // 直接讀取掛載於 `:` token 上的 isTernaryColon，避免在 `:` 與 `{` 隔著空白／註解的下一輪迴圈被區域變數重置。
    if (enclosingBraceKind === "object_literal" || prev.isTernaryColon === true) {
      return "object_literal";
    }
    // `case x: { ... }`、`default: { ... }` 與語句標籤 `label: { ... }` 為語句區塊，其餘 `:`（變數、參數、回傳型別註記）為型別字面值。
    if (beforePrev?.type === "ident" && !beforePrev.escaped && beforePrev.value === "default") {
      return "statement_block";
    }
    for (let k = prevIdx - 1; k >= 0; k -= 1) {
      const t = tokens[k];
      if (t.type === "punct" && (t.value === ";" || t.value === "{" || t.value === "}")) {
        break;
      }
      if (t.type === "ident" && !t.escaped && t.value === "case") {
        return "statement_block";
      }
    }
    if (
      beforePrev?.type === "ident" &&
      (enclosingBraceKind === null || enclosingBraceKind === "statement_block")
    ) {
      const beforeLabel = tokens[prevIdx - 2];
      if (
        !beforeLabel ||
        (beforeLabel.type === "punct" &&
          (beforeLabel.value === ";" ||
            beforeLabel.value === "{" ||
            beforeLabel.value === "}"))
      ) {
        return "statement_block";
      }
    }
    return "type_body";
  }

  if (prev.type === "tpl_head") {
    return "object_literal";
  }
  if (prev.type === "punct" && OBJECT_EXPR_PRECEDING_PUNCT.has(prev.value)) {
    return "object_literal";
  }
  if (prevIsKeyword && OBJECT_EXPR_PRECEDING_KEYWORDS.has(prev.value)) {
    return "object_literal";
  }
  if (
    prevIsKeyword &&
    prev.value === "default" &&
    beforePrev?.type === "ident" &&
    !beforePrev.escaped &&
    beforePrev.value === "export"
  ) {
    return "object_literal";
  }
  return "statement_block";
}

/**
 * 單趟詞法掃描：剝離註解與字串內容，解碼識別字 Unicode 跳脫，並保留控制流括號與區塊類別以精準消歧 `/` 與型別語境。
 */
export function tokenizeTypeScript(source) {
  const tokens = [];
  const templateBraceDepths = [];
  const parenStack = [];
  const bracketGroupStack = [];
  const braceKindStack = [];
  const n = source.length;
  let i = 0;
  let line = 1;
  let col = 1;
  let braceDepth = 0;
  let typeAliasHeaderState = 0; // 0: idle, 1: saw `type`, 2: saw `type Name`, 3: active after `=`
  let typeAliasAngleDepth = 0;
  let typeAliasBaseBraceDepth = 0;

  const currentGroupTop = () => {
    const pTop = parenStack[parenStack.length - 1];
    const bTop = bracketGroupStack[bracketGroupStack.length - 1];
    const cTop = braceKindStack[braceKindStack.length - 1];
    let best = null;
    for (const cand of [pTop, bTop, cTop]) {
      if (cand && (!best || cand.seq > best.seq)) best = cand;
    }
    return best;
  };
  let groupSeq = 0;
  let rootTernaryCount = 0;
  const incTernary = () => {
    const g = currentGroupTop();
    if (g) g.ternaryCount += 1;
    else rootTernaryCount += 1;
  };
  const consumeTernary = () => {
    const g = currentGroupTop();
    if (g) {
      if (g.ternaryCount > 0) {
        g.ternaryCount -= 1;
        return true;
      }
      return false;
    }
    if (rootTernaryCount > 0) {
      rootTernaryCount -= 1;
      return true;
    }
    return false;
  };

  const advanceUnits = (units) => {
    let end = Math.min(n, i + units);
    while (i < end) {
      if (source[i] === "\n") {
        line += 1;
        col = 1;
        i += 1;
      } else {
        const cp = source.codePointAt(i);
        const step = cp !== undefined && cp > 0xffff ? 2 : 1;
        i += step;
        col += 1;
      }
    }
  };

  const scanTemplateChunk = (startType) => {
    const startLine = line;
    const startCol = col;
    const startIdx = i;
    advanceUnits(1);
    while (i < n) {
      const ch = source[i];
      if (ch === "\\") {
        advanceUnits(2);
        continue;
      }
      if (ch === "`") {
        advanceUnits(1);
        const type = startType === "tpl_start" ? "string" : "tpl_tail";
        tokens.push({
          type,
          value: source.slice(startIdx, i),
          line: startLine,
          column: startCol,
          endLine: line,
        });
        return;
      }
      if (ch === "$" && source[i + 1] === "{") {
        advanceUnits(2);
        templateBraceDepths.push(braceDepth);
        tokens.push({
          type: "tpl_head",
          value: source.slice(startIdx, i),
          line: startLine,
          column: startCol,
          endLine: line,
        });
        return;
      }
      advanceUnits(1);
    }
    tokens.push({
      type: "string",
      value: source.slice(startIdx, i),
      line: startLine,
      column: startCol,
      endLine: line,
    });
  };

  while (i < n) {
    const ch = source[i];

    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      advanceUnits(1);
      continue;
    }

    if (ch === "/" && source[i + 1] === "/") {
      while (i < n && source[i] !== "\n") advanceUnits(1);
      continue;
    }

    if (ch === "/" && source[i + 1] === "*") {
      advanceUnits(2);
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        advanceUnits(1);
      }
      if (i < n) advanceUnits(2);
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      advanceUnits(1);
      while (i < n && source[i] !== quote && source[i] !== "\n") {
        advanceUnits(source[i] === "\\" ? 2 : 1);
      }
      if (i < n && source[i] === quote) advanceUnits(1);
      tokens.push({
        type: "string",
        value: source.slice(startIdx, i),
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "`") {
      scanTemplateChunk("tpl_start");
      continue;
    }

    if (
      ch === "}" &&
      templateBraceDepths.length > 0 &&
      braceDepth === templateBraceDepths[templateBraceDepths.length - 1]
    ) {
      templateBraceDepths.pop();
      scanTemplateChunk("tpl_resume");
      continue;
    }

    if (ch === "/") {
      if (canPrecedeRegex(tokens, tokens.length - 1)) {
        const regexEnd = scanRegexEnd(source, i);
        if (regexEnd !== -1) {
          const startLine = line;
          const startCol = col;
          const raw = source.slice(i, regexEnd);
          advanceUnits(regexEnd - i);
          tokens.push({
            type: "regex",
            value: raw,
            line: startLine,
            column: startCol,
            endLine: line,
          });
          continue;
        }
      }
    }

    if (ch >= "0" && ch <= "9") {
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      while (i < n) {
        const c = source[i];
        if ((c >= "0" && c <= "9") || c === ".") {
          advanceUnits(1);
          continue;
        }
        const w = readIdentCharWidth(source, i, false);
        if (w > 0) {
          advanceUnits(w);
          continue;
        }
        break;
      }
      tokens.push({
        type: "number",
        value: source.slice(startIdx, i),
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    const identStart = readIdentUnit(source, i, true);
    if (identStart !== null) {
      const startLine = line;
      const startCol = col;
      if (!identStart.ok) {
        const rawBad = source.slice(i, i + identStart.width);
        advanceUnits(identStart.width);
        tokens.push({
          type: "malformed_escape",
          value: rawBad,
          line: startLine,
          column: startCol,
          endLine: line,
        });
        continue;
      }

      let decoded = identStart.char;
      let hasEscape = identStart.escaped;
      let malformed = false;
      const startIdx = i;
      advanceUnits(identStart.width);
      while (i < n) {
        const part = readIdentUnit(source, i, false);
        if (part === null) break;
        if (!part.ok) {
          advanceUnits(part.width);
          malformed = true;
          break;
        }
        decoded += part.char;
        if (part.escaped) hasEscape = true;
        advanceUnits(part.width);
      }

      if (malformed) {
        tokens.push({
          type: "malformed_escape",
          value: source.slice(startIdx, i),
          line: startLine,
          column: startCol,
          endLine: line,
        });
        typeAliasHeaderState = 0;
        continue;
      }

      const prevTok = tokens[tokens.length - 1];
      if (
        typeAliasHeaderState === 3 &&
        braceDepth === typeAliasBaseBraceDepth &&
        parenStack.length === 0 &&
        bracketGroupStack.length === 0 &&
        typeAliasAngleDepth === 0 &&
        prevTok &&
        ((!hasEscape &&
          STATEMENT_BOUNDARY_KEYWORDS.has(decoded) &&
          prevTok.value !== "." &&
          prevTok.value !== "?.") ||
          (prevTok.endLine < startLine &&
            canEndTypeAliasAtNewline(prevTok) &&
            decoded !== "extends" &&
            decoded !== "keyof" &&
            decoded !== "in" &&
            decoded !== "as"))
      ) {
        typeAliasHeaderState = 0;
      }

      if (
        typeAliasHeaderState === 0 &&
        !hasEscape &&
        decoded === "type" &&
        prevTok?.value !== "." &&
        prevTok?.value !== "?." &&
        (!prevTok ||
          prevTok.endLine < startLine ||
          prevTok.value === ";" ||
          prevTok.value === "{" ||
          prevTok.value === "}" ||
          (prevTok.type === "ident" &&
            !prevTok.escaped &&
            (prevTok.value === "export" || prevTok.value === "declare")))
      ) {
        typeAliasHeaderState = 1;
        typeAliasAngleDepth = 0;
        typeAliasBaseBraceDepth = braceDepth;
      } else if (typeAliasHeaderState === 1 && typeAliasAngleDepth === 0) {
        typeAliasHeaderState = startLine === prevTok?.line ? 2 : 0;
      }

      tokens.push({
        type: "ident",
        value: decoded,
        escaped: hasEscape,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    const startLine = line;
    const startCol = col;
    const two = source.slice(i, i + 2);
    const three = source.slice(i, i + 3);
    if (three === "..." || three === "===" || three === "!==") {
      advanceUnits(3);
      tokens.push({
        type: "punct",
        value: three,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }
    if (
      two === "?." ||
      two === "++" ||
      two === "--" ||
      two === "=>" ||
      two === "==" ||
      two === "!=" ||
      two === "<=" ||
      two === ">=" ||
      two === "&&" ||
      two === "||" ||
      two === "??"
    ) {
      advanceUnits(2);
      tokens.push({
        type: "punct",
        value: two,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    const prevTok = tokens[tokens.length - 1];
    const prevPrevTok = tokens[tokens.length - 2];
    let colonIsTernary = false;
    if (ch === "?") {
      let look = i + 1;
      while (look < n && (source[look] === " " || source[look] === "\t")) look += 1;
      if (source[look] !== ":") {
        incTernary();
      }
    } else if (ch === ":") {
      colonIsTernary = consumeTernary();
    }

    if (typeAliasHeaderState === 2) {
      if (ch === "<") {
        typeAliasAngleDepth += 1;
      } else if (ch === ">" && typeAliasAngleDepth > 0) {
        typeAliasAngleDepth -= 1;
      } else if (ch === "=" && typeAliasAngleDepth === 0) {
        typeAliasHeaderState = 3;
      } else if (typeAliasAngleDepth === 0) {
        typeAliasHeaderState = 0;
      }
    } else if (typeAliasHeaderState === 1) {
      typeAliasHeaderState = 0;
    } else if (typeAliasHeaderState === 3) {
      if (ch === "<") typeAliasAngleDepth += 1;
      else if (ch === ">" && typeAliasAngleDepth > 0) typeAliasAngleDepth -= 1;
      else if (
        ch === ";" &&
        braceDepth === typeAliasBaseBraceDepth &&
        parenStack.length === 0 &&
        bracketGroupStack.length === 0
      ) {
        typeAliasHeaderState = 0;
      }
    }

    if (ch === "(") {
      const prevIsControlKw =
        prevTok?.type === "ident" &&
        !prevTok.escaped &&
        prevPrevTok?.value !== "." &&
        prevPrevTok?.value !== "?." &&
        (CONTROL_HEADER_KEYWORDS.has(prevTok.value) ||
          (prevTok.value === "await" &&
            prevPrevTok?.type === "ident" &&
            !prevPrevTok.escaped &&
            prevPrevTok.value === "for" &&
            tokens[tokens.length - 3]?.value !== "." &&
            tokens[tokens.length - 3]?.value !== "?."));
      groupSeq += 1;
      parenStack.push({
        isControlHeader: prevIsControlKw,
        ternaryCount: 0,
        seq: groupSeq,
      });
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "(",
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === ")") {
      const poppedParen = parenStack.pop();
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: ")",
        closesControlHeader: poppedParen?.isControlHeader === true,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "[") {
      groupSeq += 1;
      bracketGroupStack.push({ ternaryCount: 0, seq: groupSeq });
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "[",
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "]") {
      bracketGroupStack.pop();
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "]",
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "{") {
      const enclosingKind =
        braceKindStack.length > 0
          ? braceKindStack[braceKindStack.length - 1].kind
          : null;
      const braceKind = classifyOpenBrace(
        tokens,
        enclosingKind,
        typeAliasHeaderState === 3
      );
      braceDepth += 1;
      groupSeq += 1;
      braceKindStack.push({ kind: braceKind, ternaryCount: 0, seq: groupSeq });
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "{",
        braceKind,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "}") {
      if (braceDepth > 0) braceDepth -= 1;
      const poppedBrace = braceKindStack.pop();
      const closesNonExprBlock =
        poppedBrace !== undefined && poppedBrace.kind !== "object_literal";
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "}",
        closesNonExprBlock,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    advanceUnits(1);
    tokens.push({
      type: "punct",
      value: ch,
      ...(colonIsTernary ? { isTernaryColon: true } : {}),
      line: startLine,
      column: startCol,
      endLine: line,
    });
  }

  return tokens;
}

/**
 * 僅在 `{` 直接隸屬於 ESM import/export 具名清單時回傳 true（例如 `import { a as b }`、`import Def, { a as b }`、`export type { A as B }`）。
 * 不使用跨語句狀態旗標，徹底避免無分號 `import "reflect-metadata"` 或 `{ import: 1 }` 污染後續函式區塊。
 */
/**
 * 僅放行真正的 TypeScript 映射型別鍵名重映射 `{ [K in Constraint as NewKey]: Value }`：
 * 必須直接位於型別字面值 `type_body` 內，以 `[ [+|-]? [readonly]? <Ident> in` 開頭，
 * 且 `as` 位於括號頂層（非 `(...)` 或三元運算子 `?` 分支內），徹底阻擋 `{ ["k" in obj ? (raw as Evil) : "z"]: 1 }` 等執行期計算屬性繞過。
 */
function isMappedTypeRemap(tokens, asIdx, bracketStack, braceStack) {
  if (bracketStack.length === 0 || braceStack.length === 0) return false;
  if (braceStack[braceStack.length - 1] !== "type_body") return false;
  const top = bracketStack[bracketStack.length - 1];
  if (top.braceDepth !== braceStack.length) return false;

  const openIdx = top.openIdx;
  let cursor = openIdx + 1;
  if (
    tokens[cursor]?.type === "punct" &&
    (tokens[cursor].value === "+" || tokens[cursor].value === "-") &&
    tokens[cursor + 1]?.type === "ident" &&
    !tokens[cursor + 1].escaped &&
    tokens[cursor + 1].value === "readonly"
  ) {
    cursor += 2;
  } else if (
    tokens[cursor]?.type === "ident" &&
    !tokens[cursor].escaped &&
    tokens[cursor].value === "readonly"
  ) {
    cursor += 1;
  }

  const keyParam = tokens[cursor];
  const inTok = tokens[cursor + 1];
  if (
    keyParam?.type !== "ident" ||
    NON_EXPR_END_RESERVED.has(keyParam.value) ||
    inTok?.type !== "ident" ||
    inTok.escaped ||
    inTok.value !== "in"
  ) {
    return false;
  }

  const inIdx = cursor + 1;
  if (asIdx <= inIdx + 1) return false;

  let parenDepth = 0;
  let innerBracketDepth = 0;
  let innerBraceDepth = 0;
  let conditionalDepth = 0;
  let sawExtendsAtTop = false;
  for (let m = inIdx + 1; m < asIdx; m += 1) {
    const t = tokens[m];
    if (t.type === "punct") {
      if (t.value === "(") parenDepth += 1;
      else if (t.value === ")") {
        if (parenDepth === 0) return false;
        parenDepth -= 1;
      } else if (t.value === "[") innerBracketDepth += 1;
      else if (t.value === "]") {
        if (innerBracketDepth === 0) return false;
        innerBracketDepth -= 1;
      } else if (t.value === "{") innerBraceDepth += 1;
      else if (t.value === "}") {
        if (innerBraceDepth === 0) return false;
        innerBraceDepth -= 1;
      } else if (
        parenDepth === 0 &&
        innerBracketDepth === 0 &&
        innerBraceDepth === 0
      ) {
        if (t.value === "?") {
          if (!sawExtendsAtTop) return false;
          conditionalDepth += 1;
        } else if (t.value === ":") {
          if (conditionalDepth === 0) return false;
          conditionalDepth -= 1;
        } else if (t.value === ";" || t.value === "=") {
          return false;
        }
      }
    } else if (
      t.type === "ident" &&
      parenDepth === 0 &&
      innerBracketDepth === 0 &&
      innerBraceDepth === 0
    ) {
      if (t.value === "extends" && !t.escaped) sawExtendsAtTop = true;
      if (t.value === "as") return false; // 同一映射型別括號頂層僅能有一個重映射 `as`
    }
  }

  if (
    parenDepth !== 0 ||
    innerBracketDepth !== 0 ||
    innerBraceDepth !== 0 ||
    conditionalDepth !== 0
  ) {
    return false;
  }

  let depth = 1;
  for (let k = asIdx + 1; k < tokens.length; k += 1) {
    const t = tokens[k];
    if (t.type === "punct" && t.value === "[") depth += 1;
    else if (t.type === "punct" && t.value === "]") {
      depth -= 1;
      if (depth === 0) {
        const after = tokens[k + 1];
        const after2 = tokens[k + 2];
        if (!after || after.type !== "punct") return false;
        if (after.value === ":" || after.value === "?") return true;
        if (
          (after.value === "+" || after.value === "-") &&
          after2?.value === "?"
        ) {
          return true;
        }
        return false;
      }
    }
  }
  return false;
}

/**
 * 排除類別／物件／介面內以 `as` 命名的方法定義（如 `class C { async as(x: number) { ... } }`），
 * 同時確保 `const a = raw as (User)\n{ const b = 1; }` 等括號型別斷言後接 ASI 語句區塊不會被誤判為方法。
 */
function isMethodNamedAs(tokens, asIdx, braceStack) {
  const next = tokens[asIdx + 1];
  if (next?.type !== "punct" || next.value !== "(") return false;
  const enclosingBrace =
    braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
  if (
    enclosingBrace !== "class_body" &&
    enclosingBrace !== "object_literal" &&
    enclosingBrace !== "type_body"
  ) {
    return false;
  }

  // `as(...)` 若能走到此處，代表前方為同行修飾詞（如 `public async as(...)`）；往回掃描至成員邊界 `{` / `;` / `,` / `}` 必須全為合法成員修飾詞。
  let lead = asIdx - 1;
  while (
    lead >= 0 &&
    tokens[lead].type === "ident" &&
    !tokens[lead].escaped &&
    METHOD_MODIFIERS.has(tokens[lead].value)
  ) {
    lead -= 1;
  }
  const boundary = tokens[lead];
  if (
    !boundary ||
    boundary.type !== "punct" ||
    (boundary.value !== "{" &&
      boundary.value !== ";" &&
      boundary.value !== "," &&
      boundary.value !== "}")
  ) {
    return false;
  }

  let depth = 1;
  for (let k = asIdx + 2; k < tokens.length; k += 1) {
    if (tokens[k].type === "punct" && tokens[k].value === "(") depth += 1;
    else if (tokens[k].type === "punct" && tokens[k].value === ")") {
      depth -= 1;
      if (depth === 0) {
        const afterClose = tokens[k + 1];
        return (
          afterClose?.type === "punct" &&
          (afterClose.value === "{" || afterClose.value === ":")
        );
      }
    }
  }
  return false;
}

function summarizeAsTarget(tokens, asIdx) {
  const next = tokens[asIdx + 1];
  if (!next) return "Type";
  if (next.type === "ident") {
    let label = next.value;
    let cursor = asIdx + 2;
    while (
      tokens[cursor]?.value === "." &&
      tokens[cursor + 1]?.type === "ident"
    ) {
      label += `.${tokens[cursor + 1].value}`;
      cursor += 2;
    }
    return label;
  }
  return next.value;
}

export function scanSourceForTypeAssertions(
  source,
  filePath,
  { allowedLines = null, lineNumberMap = null } = {}
) {
  const lines = source.split(/\r?\n/);
  const tokens = tokenizeTypeScript(source);
  const violations = [];
  const braceStack = [];
  const bracketStack = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const prevPrev = tokens[i - 2];
    const next = tokens[i + 1];

    if (tok.type === "malformed_escape") {
      if (!allowedLines || allowedLines.has(tok.line)) {
        const realLine = lineNumberMap
          ? lineNumberMap.get(tok.line) ?? tok.line
          : tok.line;
        violations.push({
          rule: "malformed-identifier-escape",
          file: filePath,
          line: realLine,
          column: tok.column,
          snippet: (lines[tok.line - 1] ?? "").trim(),
          message: `Malformed Unicode escape sequence \`${tok.value}\` in TypeScript token stream.`,
          remediation: REMEDIATION_MALFORMED_ESCAPE,
        });
      }
      continue;
    }

    if (tok.type === "punct" && tok.value === "{") {
      braceStack.push(tok.braceKind ?? "statement_block");
      continue;
    }

    if (tok.type === "punct" && tok.value === "}") {
      if (braceStack.length > 0) braceStack.pop();
      continue;
    }

    if (tok.type === "punct" && tok.value === "[") {
      bracketStack.push({ openIdx: i, braceDepth: braceStack.length });
      continue;
    }

    if (tok.type === "punct" && tok.value === "]") {
      if (bracketStack.length > 0) bracketStack.pop();
      continue;
    }

    if (tok.type !== "ident" || tok.value !== "as") continue;

    if (prev?.value === "." || prev?.value === "?.") continue;
    if (prev?.value === "*") continue; // `import * as ns` 或 `export * as ns`
    if (braceStack[braceStack.length - 1] === "module_specifiers") continue;
    if (!canEndExpression(tokens, i - 1)) continue;
    if (prev.endLine !== tok.line) continue;
    if (!canStartType(next)) continue;
    if (isMappedTypeRemap(tokens, i, bracketStack, braceStack)) continue;
    if (isMethodNamedAs(tokens, i, braceStack)) continue;

    if (
      next.type === "ident" &&
      !next.escaped &&
      next.value === "const" &&
      tokens[i + 2]?.value !== "."
    ) {
      continue;
    }

    if (allowedLines && !allowedLines.has(tok.line)) continue;

    const realLine = lineNumberMap
      ? lineNumberMap.get(tok.line) ?? tok.line
      : tok.line;
    const targetPreview = summarizeAsTarget(tokens, i);
    const isDoubleCastLead =
      (next.type === "ident" &&
        (next.value === "unknown" || next.value === "any") &&
        tokens[i + 2]?.type === "ident" &&
        tokens[i + 2]?.value === "as") ||
      (prev?.type === "ident" &&
        (prev.value === "unknown" || prev.value === "any") &&
        prevPrev?.type === "ident" &&
        prevPrev.value === "as");

    violations.push({
      rule: isDoubleCastLead ? "no-double-type-assertion" : "no-type-assertion",
      file: filePath,
      line: realLine,
      column: tok.column,
      snippet: (lines[tok.line - 1] ?? "").trim(),
      message: `Disallowed TypeScript type assertion \`as ${targetPreview}\` bypasses static narrowing.`,
      remediation: isDoubleCastLead
        ? REMEDIATION_DOUBLE_AS
        : REMEDIATION_SINGLE_AS,
    });
  }

  return violations;
}

/**
 * 解碼 Git `core.quotepath` 的 C 風格跳脫路徑（例如 `"b/\344\270\255.ts"` -> `"b/中.ts"`）；遇到損壞引號或非法跳脫時直接拋錯以 fail-closed 退出。
 */
export function parseDiffHeaderPath(rawAfterPlusPlusPlus) {
  const trimmed = rawAfterPlusPlusPlus.trimStart();
  if (!trimmed.startsWith('"')) {
    return trimmed.split("\t")[0].trim();
  }

  const bytes = [];
  let i = 1;
  let closed = false;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === '"') {
      closed = true;
      i += 1;
      break;
    }
    if (ch !== "\\") {
      const encoded = Buffer.from(ch, "utf8");
      for (const b of encoded) bytes.push(b);
      i += 1;
      continue;
    }

    i += 1;
    if (i >= trimmed.length) {
      throw new Error(`Malformed escape in diff path header: ${rawAfterPlusPlusPlus}`);
    }
    const esc = trimmed[i];
    if (esc >= "0" && esc <= "7") {
      let oct = esc;
      i += 1;
      let digits = 1;
      while (
        digits < 3 &&
        i < trimmed.length &&
        trimmed[i] >= "0" &&
        trimmed[i] <= "7"
      ) {
        oct += trimmed[i];
        i += 1;
        digits += 1;
      }
      const val = Number.parseInt(oct, 8);
      if (val > 255) {
        throw new Error(`Octal escape out of byte range in diff path: \\${oct}`);
      }
      bytes.push(val);
      continue;
    }
    if (esc === "x") {
      const hex = trimmed.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
        throw new Error(`Malformed hex escape in diff path header: ${rawAfterPlusPlusPlus}`);
      }
      bytes.push(Number.parseInt(hex, 16));
      i += 3;
      continue;
    }
    const singleByteEscapes = {
      a: 0x07,
      b: 0x08,
      f: 0x0c,
      n: 0x0a,
      r: 0x0d,
      t: 0x09,
      v: 0x0b,
      "\\": 0x5c,
      '"': 0x22,
    };
    if (Object.prototype.hasOwnProperty.call(singleByteEscapes, esc)) {
      bytes.push(singleByteEscapes[esc]);
      i += 1;
      continue;
    }
    throw new Error(`Unsupported escape \\${esc} in diff path header: ${rawAfterPlusPlusPlus}`);
  }

  if (!closed) {
    throw new Error(`Unterminated quoted path in diff header: ${rawAfterPlusPlusPlus}`);
  }
  const rest = trimmed.slice(i);
  if (rest.length > 0 && rest[0] !== "\t" && rest[0] !== " ") {
    throw new Error(`Unexpected trailing characters after quoted diff path: ${rawAfterPlusPlusPlus}`);
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  return decoder.decode(Uint8Array.from(bytes));
}

/**
 * 解析 Unified Diff：依據 `@@ -old,count +new,count @@` 精確追蹤剩餘行數，
 * 避免將 hunk 內部的 `+++i;` / `+++ x;` 新增程式碼誤判為檔案標頭，並正確計入空白脈絡行。
 */
export function scanUnifiedDiff(diffText) {
  const rawLines = diffText.split(/\r?\n/);
  const hunks = [];
  let currentFile = "<diff>";
  let activeFileEligible = true;
  let currentHunk = null;

  const flushHunk = () => {
    if (currentHunk && currentHunk.lines.length > 0 && currentHunk.eligible) {
      hunks.push(currentHunk);
    }
    currentHunk = null;
  };

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const rawLine = rawLines[idx];
    const inCountedHunk =
      currentHunk !== null &&
      currentHunk.counted &&
      (currentHunk.remainingOld > 0 || currentHunk.remainingNew > 0);

    if (rawLine.startsWith("\\ No newline at end of file")) {
      continue;
    }

    if (inCountedHunk) {
      if (rawLine.startsWith("+") && currentHunk.remainingNew > 0) {
        currentHunk.lines.push(rawLine.slice(1));
        const syntheticIdx = currentHunk.lines.length;
        currentHunk.addedSyntheticLines.add(syntheticIdx);
        currentHunk.lineNumberMap.set(syntheticIdx, currentHunk.nextNewLine);
        currentHunk.nextNewLine += 1;
        currentHunk.remainingNew -= 1;
        continue;
      }
      if (rawLine.startsWith("-") && currentHunk.remainingOld > 0) {
        currentHunk.remainingOld -= 1;
        continue;
      }
      if (
        (rawLine.startsWith(" ") || rawLine === "") &&
        currentHunk.remainingOld > 0 &&
        currentHunk.remainingNew > 0
      ) {
        currentHunk.lines.push(rawLine.startsWith(" ") ? rawLine.slice(1) : "");
        const syntheticIdx = currentHunk.lines.length;
        currentHunk.lineNumberMap.set(syntheticIdx, currentHunk.nextNewLine);
        currentHunk.nextNewLine += 1;
        currentHunk.remainingOld -= 1;
        currentHunk.remainingNew -= 1;
        continue;
      }
    }

    if (rawLine.startsWith("diff --git ")) {
      flushHunk();
      continue;
    }
    if (rawLine.startsWith("--- ")) {
      flushHunk();
      continue;
    }
    if (rawLine.startsWith("+++ ")) {
      flushHunk();
      const target = parseDiffHeaderPath(rawLine.slice(4));
      if (target === "/dev/null") {
        activeFileEligible = false;
        continue;
      }
      const normalized = target.startsWith("b/") ? target.slice(2) : target;
      currentFile = normalized;
      const ext = path.extname(normalized);
      activeFileEligible = ext === "" || TS_EXTENSIONS.has(ext);
      continue;
    }

    const hunkMatch = rawLine.match(
      /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/
    );
    if (hunkMatch) {
      flushHunk();
      const oldCount =
        hunkMatch[2] !== undefined ? Number.parseInt(hunkMatch[2], 10) : 1;
      const newStart = Number.parseInt(hunkMatch[3], 10);
      const newCount =
        hunkMatch[4] !== undefined ? Number.parseInt(hunkMatch[4], 10) : 1;
      currentHunk = {
        file: currentFile,
        eligible: activeFileEligible,
        counted: true,
        remainingOld: oldCount,
        remainingNew: newCount,
        nextNewLine: newStart,
        lines: [],
        addedSyntheticLines: new Set(),
        lineNumberMap: new Map(),
      };
      continue;
    }

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      if (!currentHunk || currentHunk.counted) {
        flushHunk();
        currentHunk = {
          file: currentFile,
          eligible: activeFileEligible,
          counted: false,
          remainingOld: 0,
          remainingNew: 0,
          nextNewLine: 1,
          lines: [],
          addedSyntheticLines: new Set(),
          lineNumberMap: new Map(),
        };
      }
      currentHunk.lines.push(rawLine.slice(1));
      const syntheticIdx = currentHunk.lines.length;
      currentHunk.addedSyntheticLines.add(syntheticIdx);
      currentHunk.lineNumberMap.set(syntheticIdx, currentHunk.nextNewLine);
      currentHunk.nextNewLine += 1;
      continue;
    }

    if (rawLine.startsWith(" ") && currentHunk && !currentHunk.counted) {
      currentHunk.lines.push(rawLine.slice(1));
      const syntheticIdx = currentHunk.lines.length;
      currentHunk.lineNumberMap.set(syntheticIdx, currentHunk.nextNewLine);
      currentHunk.nextNewLine += 1;
    }
  }
  flushHunk();

  const touchedFiles = new Set();
  const violations = [];
  for (const hunk of hunks) {
    touchedFiles.add(hunk.file);
    const hunkViolations = scanSourceForTypeAssertions(
      hunk.lines.join("\n"),
      hunk.file,
      {
        allowedLines: hunk.addedSyntheticLines,
        lineNumberMap: hunk.lineNumberMap,
      }
    );
    violations.push(...hunkViolations);
  }
  return { checkedFiles: touchedFiles.size, violations };
}

function collectFiles(targets) {
  const files = [];
  const skippedSymlinks = [];
  const violations = [];

  const visit = (targetPath, explicit) => {
    let stat;
    try {
      stat = fs.lstatSync(targetPath);
    } catch {
      throw new Error(`Target path does not exist: ${targetPath}`);
    }

    if (stat.isSymbolicLink()) {
      skippedSymlinks.push(targetPath);
      violations.push({
        rule: "symlink-rejected",
        file: targetPath,
        line: 1,
        column: 1,
        snippet: "",
        message: "Symlinked file or directory is not followed during invariant scanning.",
        remediation: REMEDIATION_SYMLINK,
      });
      return;
    }

    if (stat.isDirectory()) {
      const entries = fs
        .readdirSync(targetPath, { withFileTypes: true })
        .sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        visit(path.join(targetPath, entry.name), false);
      }
      return;
    }

    if (stat.isFile()) {
      const ext = path.extname(targetPath);
      if (explicit || TS_EXTENSIONS.has(ext)) {
        files.push(targetPath);
      }
    }
  };

  for (const target of targets) {
    visit(target, true);
  }
  return { files, skippedSymlinks, violations };
}

function printHelp() {
  process.stdout.write(
    [
      "Usage: node ts-no-type-assertions.mjs [options] [files-or-dirs...]",
      "",
      "Flags general TypeScript `as <Type>` assertions while allowing `as const`.",
      "",
      "Options:",
      "  --diff <patch-file>   Scan added lines in a unified diff file",
      "  --stdin-diff          Scan added lines from unified diff on stdin",
      "  --json                Emit structured JSON with remediation hints",
      "  -h, --help            Show this help message",
      "",
      "Exit codes: 0 = pass, 1 = violations found, 2 = usage or path error.",
      "",
    ].join("\n")
  );
}

function parseArgs(argv) {
  const opts = {
    targets: [],
    diffFile: null,
    stdinDiff: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--stdin-diff") {
      opts.stdinDiff = true;
    } else if (arg === "--diff") {
      if (i + 1 >= argv.length) {
        throw new Error("Missing path after --diff");
      }
      opts.diffFile = argv[i + 1];
      i += 1;
    } else if (arg.startsWith("--diff=")) {
      opts.diffFile = arg.slice("--diff=".length);
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.targets.push(arg);
    }
  }

  if (opts.diffFile && opts.stdinDiff) {
    throw new Error("Cannot combine --diff and --stdin-diff.");
  }
  if ((opts.diffFile || opts.stdinDiff) && opts.targets.length > 0) {
    throw new Error(
      "Cannot combine positional file/directory targets with --diff or --stdin-diff."
    );
  }
  return opts;
}

function emitError(jsonMode, message) {
  if (jsonMode) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: false,
          invariant: "ts-no-type-assertions",
          error: message,
          violations: [],
        },
        null,
        2
      )}\n`
    );
  } else {
    process.stderr.write(`[ts-no-type-assertions] Error: ${message}\n`);
  }
  return 2;
}

function emitReport({ json, checkedFiles, skippedSymlinks, violations }) {
  const ok = violations.length === 0;
  if (json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok,
          invariant: "ts-no-type-assertions",
          checkedFiles,
          skippedSymlinks,
          violations,
        },
        null,
        2
      )}\n`
    );
    return ok ? 0 : 1;
  }

  if (ok) {
    process.stdout.write(
      `[ts-no-type-assertions] OK (${checkedFiles} file(s) checked, 0 disallowed type assertions).\n`
    );
    return 0;
  }

  for (const v of violations) {
    process.stderr.write(
      `${v.file}:${v.line}:${v.column} [${v.rule}] ${v.message}\n` +
        (v.snippet ? `  Snippet: ${v.snippet}\n` : "") +
        `  Remediation: ${v.remediation}\n`
    );
  }
  return 1;
}

function main() {
  const rawArgv = process.argv.slice(2);
  const wantsJson = rawArgv.includes("--json");
  let opts;
  try {
    opts = parseArgs(rawArgv);
  } catch (err) {
    return emitError(wantsJson, err.message);
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  if (!opts.stdinDiff && !opts.diffFile && opts.targets.length === 0) {
    return emitError(
      opts.json,
      "Specify at least one target file/directory, --diff <file>, or --stdin-diff."
    );
  }

  try {
    if (opts.stdinDiff || opts.diffFile) {
      const diffText = opts.stdinDiff
        ? fs.readFileSync(0, "utf8")
        : fs.readFileSync(opts.diffFile, "utf8");
      const { checkedFiles, violations } = scanUnifiedDiff(diffText);
      return emitReport({
        json: opts.json,
        checkedFiles,
        skippedSymlinks: [],
        violations,
      });
    }

    const { files, skippedSymlinks, violations } = collectFiles(opts.targets);
    for (const file of files) {
      const content = fs.readFileSync(file, "utf8");
      violations.push(...scanSourceForTypeAssertions(content, file));
    }
    return emitReport({
      json: opts.json,
      checkedFiles: files.length,
      skippedSymlinks,
      violations,
    });
  } catch (err) {
    return emitError(opts.json, err.message);
  }
}

function isDirectExecution() {
  if (!process.argv[1]) return false;
  const resolved = path.resolve(process.argv[1]);
  if (import.meta.url === pathToFileURL(resolved).href) return true;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(resolved)).href;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  process.exit(main());
}
