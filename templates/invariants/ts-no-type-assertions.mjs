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
// 上下文識別字 `of` 不列入此集合，改於 `for...of` 標頭語境精確標記 `isForOfKeyword`。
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
  "else",
  "do",
]);

// 僅保留真正的 JS 語句／運算子保留字（且未緊接在 `.` 或 `?.` 屬性存取之後）。
// 刻意排除 `type`、`from`、`module`、`async`、`readonly`、`as` 等上下文關鍵字，以免漏抓 `action.type as Kind`、`type as Kind` 或 `as as number`。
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
  "default",
]);

const EXPR_END_PUNCT = new Set([")", "]", "}", "!", "++", "--"]);
const TYPE_START_PUNCT = new Set(["{", "[", "(", "|", "&", "-", "<"]);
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
  "...",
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
]);
const EXPR_BODY_PRECEDING_KEYWORDS = new Set([
  ...OBJECT_EXPR_PRECEDING_KEYWORDS,
  "extends",
]);
// 回傳型別語境內這些前綴之後出現的 `{` 必為物件／映射型別字面值，而非函式主體。
const RETURN_TYPE_PREFIX_PUNCT = new Set([
  ":",
  "|",
  "&",
  "=>",
  "?",
  "<",
  ",",
  "=",
]);
const RETURN_TYPE_PREFIX_KEYWORDS = new Set([
  "is",
  "keyof",
  "readonly",
  "extends",
  "infer",
  "unique",
  "asserts",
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
// ECMAScript 行終止符號：除 LF/CR 外，U+2028 與 U+2029 在單行註解、正規表示式與識別字跳脫中也一律視為換行。
function isLineTerminator(ch) {
  return ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029";
}

function isPlatformSymlinkPrefix(candidatePath) {
  // macOS 將 /var、/tmp、/etc 設為指向 private/* 的系統符號連結；僅在非最終元件且目標符合系統約定時放行。
  if (process.platform !== "darwin") return false;
  if (
    candidatePath !== "/var" &&
    candidatePath !== "/tmp" &&
    candidatePath !== "/etc"
  ) {
    return false;
  }
  try {
    const target = fs.readlinkSync(candidatePath);
    const name = path.posix.basename(candidatePath);
    return target === `private/${name}` || target === `/private/${name}`;
  } catch {
    return false;
  }
}

function findSymlinkComponent(rawPath, baseDir = process.cwd()) {
  // 不先 realpath，逐層檢查使用者供應的每一段路徑元件，防止 `link/../real` 或 `ghost/../link` 繞過拒讀。
  const isAbs = path.isAbsolute(rawPath);
  const parsed = path.parse(rawPath);
  const rest = isAbs ? rawPath.slice(parsed.root.length) : rawPath;
  const parts = rest.split(/[\\/]+/).filter(Boolean);
  let cursor = isAbs ? parsed.root : baseDir;
  let lastEffectiveIdx = -1;
  for (let idx = 0; idx < parts.length; idx += 1) {
    if (parts[idx] !== "." && parts[idx] !== "..") {
      lastEffectiveIdx = idx;
    }
  }

  for (let idx = 0; idx < parts.length; idx += 1) {
    const part = parts[idx];
    if (part === ".") continue;
    cursor = path.join(cursor, part);
    if (part === "..") continue;
    const isFinal = idx === lastEffectiveIdx;
    let st;
    try {
      st = fs.lstatSync(cursor);
    } catch {
      // 遇不存在之中間元件不可提前返回 null，否則後續 `..` 折疊後會放行後段符號連結。
      continue;
    }
    if (st.isSymbolicLink()) {
      if (!isFinal && isPlatformSymlinkPrefix(cursor)) {
        continue;
      }
      return isAbs ? cursor : path.relative(baseDir, cursor) || part;
    }
  }
  if (parts.length > 0 && (parts[parts.length - 1] === "." || parts[parts.length - 1] === "..")) {
    try {
      if (fs.lstatSync(cursor).isSymbolicLink()) {
        return isAbs ? cursor : path.relative(baseDir, cursor) || cursor;
      }
    } catch {
      // 目標不存在交由後續存在性檢查處理。
    }
  }
  return null;
}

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
    const step = idx + 1 < n && !isLineTerminator(source[idx + 1]) ? 2 : 1;
    return { ok: false, width: step };
  }

  if (source[idx + 2] === "{") {
    let k = idx + 3;
    while (k < n && source[k] !== "}" && !isLineTerminator(source[k])) {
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
  while (end < Math.min(n, idx + 6) && !isLineTerminator(source[end])) {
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
    if (tok.isForOfKeyword === true) {
      return false;
    }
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
  if (prev.type === "ident" && prev.isForOfKeyword === true) {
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
  if (i >= n || isLineTerminator(source[i])) return -1;
  let inClass = false;
  while (i < n) {
    const ch = source[i];
    if (isLineTerminator(ch)) return -1;
    if (ch === "\\") {
      // ECMAScript 正規表示式禁止反斜線跳脫行終止符號或檔案結尾，提前退回除法以免跳過換行檢查。
      if (i + 1 >= n || isLineTerminator(source[i + 1])) return -1;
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

function findClassHeaderStart(tokens, prevIdx) {
  let depthParen = 0;
  let depthBracket = 0;
  let depthAngle = 0;
  for (let k = prevIdx; k >= 0; k -= 1) {
    const t = tokens[k];
    if (t.type === "punct") {
      if (t.value === ")") depthParen += 1;
      else if (t.value === "(") {
        if (depthParen === 0) return -1;
        depthParen -= 1;
      } else if (t.value === "]") depthBracket += 1;
      else if (t.value === "[") {
        if (depthBracket === 0) return -1;
        depthBracket -= 1;
      } else if (t.value === ">") {
        // 僅在頂層泛型參數外調整 depthAngle，避免 `extends getBase(1 > 0)` 內的比較運算子破壞 `<...>` 配對。
        if (depthParen === 0 && depthBracket === 0) depthAngle += 1;
      } else if (t.value === "<") {
        if (depthParen === 0 && depthBracket === 0) {
          // 頂層未配對 `<` 表示正位於泛型參數或 heritage 型別引數內（如 `class Foo<T extends { ... }>`），不得誤判為 `class_body`。
          if (depthAngle === 0) return -1;
          depthAngle -= 1;
        }
      } else if (
        depthParen === 0 &&
        depthBracket === 0 &&
        depthAngle === 0 &&
        (t.value === ";" ||
          t.value === "{" ||
          t.value === "}" ||
          t.value === ":" ||
          t.value === "?" ||
          t.value === "=>")
      ) {
        // 物件屬性鍵（如 `{ class: { x: 1 } }`）或三元冒號不會出現在類別標頭頂層，遇見即終止避免誤判 `class_body`。
        return -1;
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
        const nextTok = tokens[k + 1];
        // 合法類別標頭（`class {`、`class Foo ...`、`class \u0046oo ...`、`class extends ...`）後不會緊接 `(`、`<`、`:`；
        // 類別名稱允許 Unicode escape，僅 `class` 關鍵字本身必須未跳脫。
        if (nextTok !== undefined && nextTok.type !== "ident") {
          return -1;
        }
        return k;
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
        return -1;
      }
    }
  }
  return -1;
}

function isReturnTypePrefixToken(tokens, idx) {
  const tok = tokens[idx];
  if (!tok) return false;
  if (tok.type === "punct") {
    return RETURN_TYPE_PREFIX_PUNCT.has(tok.value);
  }
  if (tok.type === "ident" && !tok.escaped) {
    const prev = tokens[idx - 1];
    if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) {
      return false;
    }
    return RETURN_TYPE_PREFIX_KEYWORDS.has(tok.value);
  }
  return false;
}

function isExpressionPrecedingToken(tokens, idx, enclosingBraceKind) {
  const tok = tokens[idx];
  if (!tok) return false;
  if (tok.type === "tpl_head") return true;
  if (tok.type === "punct") {
    if (tok.value === ":") {
      return (
        enclosingBraceKind === "object_literal" || tok.isTernaryColon === true
      );
    }
    return tok.value === "=>" || OBJECT_EXPR_PRECEDING_PUNCT.has(tok.value);
  }
  if (tok.type === "ident") {
    const prev = tokens[idx - 1];
    if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) {
      return false;
    }
    if (tok.escaped) return false;
    return (
      EXPR_BODY_PRECEDING_KEYWORDS.has(tok.value) ||
      tok.isForOfKeyword === true
    );
  }
  return false;
}

function skipWsAndComments(source, startPos) {
  const n = source.length;
  let pos = startPos;
  while (pos < n) {
    const ch = source[pos];
    if (
      ch === " " ||
      ch === "\t" ||
      ch === "\r" ||
      ch === "\n" ||
      ch === "\u2028" ||
      ch === "\u2029" ||
      ch === "\f" ||
      ch === "\v"
    ) {
      pos += 1;
      continue;
    }
    if (ch === "/" && source[pos + 1] === "/") {
      pos += 2;
      while (pos < n && !isLineTerminator(source[pos])) pos += 1;
      continue;
    }
    if (ch === "/" && source[pos + 1] === "*") {
      const end = source.indexOf("*/", pos + 2);
      if (end === -1) return n;
      pos = end + 2;
      continue;
    }
    break;
  }
  return pos;
}

function skipStringLiteral(source, startPos, quote) {
  const n = source.length;
  let pos = startPos + 1;
  while (pos < n) {
    const ch = source[pos];
    if (ch === "\\") {
      pos += 2;
      continue;
    }
    if (ch === quote) return pos + 1;
    pos += 1;
  }
  return n;
}

/**
 * 判斷 `ident < { ... }` 中的 `{` 是否真為泛型型別引數（閉合 `}` 後緊接 `>`，或 `,` 且後續存在平衡 `>`），
 * 避免將 JS 比較式 `a < { b: 1 } as boolean` 或 `a < { b: 1 } / fetch(...) / 2` 誤判為 `type_body`。
 */
function isFollowedByGenericTypeArgEnd(source, openBraceIdx) {
  const n = source.length;
  let braceDepth = 1;
  const tplBraceStack = [];
  let pos = openBraceIdx + 1;

  while (pos < n && braceDepth > 0) {
    const ch = source[pos];
    if (ch === "/" && source[pos + 1] === "/") {
      pos += 2;
      while (pos < n && !isLineTerminator(source[pos])) pos += 1;
      continue;
    }
    if (ch === "/" && source[pos + 1] === "*") {
      const end = source.indexOf("*/", pos + 2);
      if (end === -1) return false;
      pos = end + 2;
      continue;
    }
    // 物件型別字面值 `{ ... }` 內不可能出現未加引號與註解的 `/`，遇見即代表實為正規表示式或除法。
    if (ch === "/") {
      return false;
    }
    if (ch === "'" || ch === '"') {
      pos = skipStringLiteral(source, pos, ch);
      continue;
    }
    if (ch === "`") {
      pos += 1;
      while (pos < n) {
        const tch = source[pos];
        if (tch === "\\") {
          pos += 2;
          continue;
        }
        if (tch === "`") {
          pos += 1;
          break;
        }
        if (tch === "$" && source[pos + 1] === "{") {
          tplBraceStack.push(braceDepth);
          braceDepth += 1;
          pos += 2;
          break;
        }
        pos += 1;
      }
      continue;
    }
    if (ch === "{") {
      braceDepth += 1;
      pos += 1;
      continue;
    }
    if (ch === "}") {
      braceDepth -= 1;
      pos += 1;
      if (
        tplBraceStack.length > 0 &&
        braceDepth === tplBraceStack[tplBraceStack.length - 1]
      ) {
        tplBraceStack.pop();
        while (pos < n) {
          const tch = source[pos];
          if (tch === "\\") {
            pos += 2;
            continue;
          }
          if (tch === "`") {
            pos += 1;
            break;
          }
          if (tch === "$" && source[pos + 1] === "{") {
            tplBraceStack.push(braceDepth);
            braceDepth += 1;
            pos += 2;
            break;
          }
          pos += 1;
        }
      }
      continue;
    }
    pos += 1;
  }

  if (braceDepth !== 0) return false;
  const after = skipWsAndComments(source, pos);
  const nextCh = source[after];
  if (nextCh === ">") return true;
  if (nextCh !== ",") return false;

  // 若為 `,`（例如 `Map<{ a: 1 }, string>`），須確認後續存在平衡閉合之 `>`，避免誤判 `f(a < { b: 1 }, c)`。
  let angleDepth = 1;
  let bDepth = 0;
  let pDepth = 0;
  let brDepth = 0;
  pos = after + 1;
  while (pos < n) {
    const ch = source[pos];
    if (ch === "/" && source[pos + 1] === "/") {
      pos += 2;
      while (pos < n && !isLineTerminator(source[pos])) pos += 1;
      continue;
    }
    if (ch === "/" && source[pos + 1] === "*") {
      const end = source.indexOf("*/", pos + 2);
      if (end === -1) return false;
      pos = end + 2;
      continue;
    }
    // 泛型型別引數內（字串與註解之外）不可能出現 `/`，遇見即代表實為除法或正規表示式。
    if (ch === "/") {
      return false;
    }
    if (ch === "'" || ch === '"') {
      pos = skipStringLiteral(source, pos, ch);
      continue;
    }
    if (ch === "`") {
      pos += 1;
      while (pos < n) {
        const tch = source[pos];
        if (tch === "\\") {
          pos += 2;
          continue;
        }
        if (tch === "`") {
          pos += 1;
          break;
        }
        if (tch === "$" && source[pos + 1] === "{") {
          return false;
        }
        pos += 1;
      }
      continue;
    }
    if (ch === "{") bDepth += 1;
    else if (ch === "}") {
      if (bDepth === 0) return false;
      bDepth -= 1;
    } else if (ch === "(") pDepth += 1;
    else if (ch === ")") {
      if (pDepth === 0) return false;
      pDepth -= 1;
    } else if (ch === "[") brDepth += 1;
    else if (ch === "]") {
      if (brDepth === 0) return false;
      brDepth -= 1;
    } else if (bDepth === 0 && pDepth === 0 && brDepth === 0) {
      if (ch === "<") angleDepth += 1;
      else if (ch === ">") {
        // 忽略箭頭函式型別 `=>` 中的 `>`，以免 `Map<{ a: 1 }, () => void>` 提早結束平衡。
        if (source[pos - 1] === "=") {
          pos += 1;
          continue;
        }
        angleDepth -= 1;
        if (angleDepth === 0) return true;
      } else if (ch === ";" || (ch === "=" && source[pos + 1] !== ">")) {
        return false;
      }
    }
    pos += 1;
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

function isLabelOrCaseColon(tokens, colonIdx, enclosingBraceKind) {
  const beforeColon = tokens[colonIdx - 1];
  if (
    beforeColon?.type === "ident" &&
    !beforeColon.escaped &&
    beforeColon.value === "default"
  ) {
    return true;
  }
  for (let k = colonIdx - 1; k >= 0; k -= 1) {
    const t = tokens[k];
    if (
      t.type === "punct" &&
      (t.value === ";" || t.value === "{" || t.value === "}")
    ) {
      break;
    }
    if (t.type === "ident" && !t.escaped && t.value === "case") {
      return true;
    }
  }
  if (
    beforeColon?.type === "ident" &&
    (enclosingBraceKind === null || enclosingBraceKind === "statement_block")
  ) {
    const beforeLabel = tokens[colonIdx - 2];
    if (
      !beforeLabel ||
      (beforeLabel.type === "punct" &&
        (beforeLabel.value === ";" ||
          beforeLabel.value === "{" ||
          beforeLabel.value === "}"))
    ) {
      return true;
    }
    const isDeclPrefix =
      beforeLabel.type === "ident" &&
      !beforeLabel.escaped &&
      (beforeLabel.value === "const" ||
        beforeLabel.value === "let" ||
        beforeLabel.value === "var" ||
        beforeLabel.value === "function" ||
        beforeLabel.value === "class" ||
        beforeLabel.value === "export" ||
        beforeLabel.value === "declare" ||
        beforeLabel.value === "public" ||
        beforeLabel.value === "private" ||
        beforeLabel.value === "protected" ||
        beforeLabel.value === "readonly" ||
        beforeLabel.value === "static" ||
        beforeLabel.value === "abstract");
    if (!isDeclPrefix && beforeLabel.endLine !== beforeColon.line) {
      return true;
    }
  }
  return false;
}

function isInsideAsOrSatisfiesTypeExpr(tokens, startIdx) {
  // 在型別運算子 `keyof` 內回溯複合型別（`|`、`&`、條件型別 `?`/`:`、`extends` 與成對括號），判斷是否受外層 `as`/`satisfies` 包圍。
  let depthParen = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  let depthAngle = 0;
  for (let k = startIdx; k >= 0; k -= 1) {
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
      } else if (t.value === "}") depthBrace += 1;
      else if (t.value === "{") {
        if (depthBrace === 0) return false;
        depthBrace -= 1;
      } else if (t.value === ">") {
        if (depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
          depthAngle += 1;
        }
      } else if (t.value === "<") {
        if (depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
          if (depthAngle === 0) return false;
          depthAngle -= 1;
        }
      } else if (
        depthParen === 0 &&
        depthBracket === 0 &&
        depthBrace === 0 &&
        depthAngle === 0 &&
        (t.value === ";" ||
          t.value === "," ||
          t.value === "=" ||
          t.value === "=>")
      ) {
        return false;
      }
      continue;
    }
    if (
      depthParen === 0 &&
      depthBracket === 0 &&
      depthBrace === 0 &&
      depthAngle === 0 &&
      t.type === "ident" &&
      !t.escaped
    ) {
      const prev = tokens[k - 1];
      if (prev?.value === "." || prev?.value === "?.") continue;
      if (t.value === "as" || t.value === "satisfies") {
        return true;
      }
      if (
        t.value === "return" ||
        t.value === "const" ||
        t.value === "let" ||
        t.value === "var" ||
        t.value === "type" ||
        t.value === "interface" ||
        t.value === "function" ||
        t.value === "class"
      ) {
        return false;
      }
    }
  }
  return false;
}

function classifyArrowBodyBrace(tokens, arrowIdx, enclosingBraceKind) {
  const beforeArrow = tokens[arrowIdx - 1];
  if (!beforeArrow || beforeArrow.type !== "punct" || beforeArrow.value !== ")") {
    // 單參數無括號箭頭函式（`x => { ... }`）或含回傳型別註記的箭頭函式（`(): T => { ... }`）必為執行期運算式主體。
    return { kind: "statement_block", isExprBody: true };
  }
  let parenDepth = 0;
  let openParenIdx = -1;
  for (let k = arrowIdx - 1; k >= 0; k -= 1) {
    const t = tokens[k];
    if (t.type === "punct") {
      if (t.value === ")") parenDepth += 1;
      else if (t.value === "(") {
        parenDepth -= 1;
        if (parenDepth === 0) {
          openParenIdx = k;
          break;
        }
      }
    }
  }
  if (openParenIdx === -1) {
    return { kind: "statement_block", isExprBody: true };
  }
  let headIdx = openParenIdx - 1;
  if (headIdx >= 0 && tokens[headIdx].type === "punct" && tokens[headIdx].value === ">") {
    let angleDepth = 0;
    for (let k = headIdx; k >= 0; k -= 1) {
      const t = tokens[k];
      if (t.type === "punct") {
        if (t.value === ">") angleDepth += 1;
        else if (t.value === "<") {
          angleDepth -= 1;
          if (angleDepth === 0) {
            headIdx = k - 1;
            break;
          }
        }
      }
    }
  }
  while (headIdx >= 0) {
    const t = tokens[headIdx];
    const beforeT = tokens[headIdx - 1];
    if (
      t.type === "ident" &&
      !t.escaped &&
      beforeT?.value !== "." &&
      beforeT?.value !== "?." &&
      (t.value === "new" || t.value === "abstract")
    ) {
      headIdx -= 1;
      continue;
    }
    break;
  }
  const headTok = tokens[headIdx];
  const beforeHead = tokens[headIdx - 1];
  const headIsKeyword =
    headTok !== undefined &&
    headTok.type === "ident" &&
    !headTok.escaped &&
    beforeHead?.value !== "." &&
    beforeHead?.value !== "?.";
  if (headIsKeyword && (headTok.value === "as" || headTok.value === "satisfies")) {
    return { kind: "type_body", isExprBody: true };
  }
  if (headIsKeyword && headTok.value === "extends") {
    return { kind: "type_body", isExprBody: false };
  }
  if (
    headTok?.type === "punct" &&
    headTok.value === ":" &&
    headTok.isTernaryColon !== true &&
    !(enclosingBraceKind === "object_literal" && beforeHead?.value !== ")") &&
    !isLabelOrCaseColon(tokens, headIdx, enclosingBraceKind)
  ) {
    return { kind: "type_body", isExprBody: false };
  }
  if (headTok?.type === "punct" && headTok.value === "=") {
    let aliasIdx = headIdx - 1;
    if (aliasIdx >= 0 && tokens[aliasIdx].type === "punct" && tokens[aliasIdx].value === ">") {
      let angleDepth = 0;
      for (let k = aliasIdx; k >= 0; k -= 1) {
        const t = tokens[k];
        if (t.type === "punct") {
          if (t.value === ">") angleDepth += 1;
          else if (t.value === "<") {
            angleDepth -= 1;
            if (angleDepth === 0) {
              aliasIdx = k - 1;
              break;
            }
          }
        }
      }
    }
    const aliasName = tokens[aliasIdx];
    const typeKw = tokens[aliasIdx - 1];
    const beforeTypeKw = tokens[aliasIdx - 2];
    const atTypeStmtBoundary =
      !beforeTypeKw ||
      (beforeTypeKw.type === "punct" &&
        (beforeTypeKw.value === ";" ||
          beforeTypeKw.value === "{" ||
          beforeTypeKw.value === "}")) ||
      (beforeTypeKw.type === "ident" &&
        !beforeTypeKw.escaped &&
        (beforeTypeKw.value === "export" || beforeTypeKw.value === "declare")) ||
      beforeTypeKw.endLine !== typeKw?.line;
    if (
      aliasName?.type === "ident" &&
      typeKw?.type === "ident" &&
      !typeKw.escaped &&
      typeKw.value === "type" &&
      aliasName.line === typeKw.endLine &&
      atTypeStmtBoundary
    ) {
      return { kind: "type_body", isExprBody: false };
    }
  }
  return { kind: "statement_block", isExprBody: true };
}

/**
 * 判斷 `{` 前方的 `>`（含連續 `>>`、`>>>`）是否閉合平衡的泛型型別參數／引數清單，
 * 且位於合法型別宣告回傳位置（如 `m(): Foo<Bar> { ... }`、`m(): Foo<Array<string>> { ... }`）。
 * 其餘運算式位置（如 `a > { ... }`、`a >> { ... }`、`a >>> { ... }`、`a < b > { ... }`）一律回傳 false 以視為執行期物件字面值。
 */
function isGenericClosingAngleBeforeBrace(tokens, prevIdx) {
  let angleDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let openAngleIdx = -1;
  for (let k = prevIdx; k >= 0; k -= 1) {
    const t = tokens[k];
    if (t.type !== "punct") continue;
    if (t.value === ")") parenDepth += 1;
    else if (t.value === "(") {
      if (parenDepth === 0) return false;
      parenDepth -= 1;
    } else if (t.value === "]") bracketDepth += 1;
    else if (t.value === "[") {
      if (bracketDepth === 0) return false;
      bracketDepth -= 1;
    } else if (t.value === "}") braceDepth += 1;
    else if (t.value === "{") {
      if (braceDepth === 0) return false;
      braceDepth -= 1;
    } else if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      if (t.value === ">") {
        angleDepth += 1;
      } else if (t.value === "<") {
        if (angleDepth === 0) return false;
        angleDepth -= 1;
        if (angleDepth === 0) {
          openAngleIdx = k;
          break;
        }
      } else if (t.value === ";") {
        return false;
      }
    }
  }
  if (openAngleIdx <= 0) return false;

  let skipAngle = 0;
  let skipParen = 0;
  let skipBracket = 0;
  let skipBrace = 0;
  for (let k = openAngleIdx - 1; k >= 0; k -= 1) {
    const t = tokens[k];
    if (t.type === "punct") {
      if (t.value === ")") skipParen += 1;
      else if (t.value === "(") {
        if (skipParen === 0) return false;
        skipParen -= 1;
      } else if (t.value === "]") skipBracket += 1;
      else if (t.value === "[") {
        if (skipBracket === 0) return false;
        skipBracket -= 1;
      } else if (t.value === "}") skipBrace += 1;
      else if (t.value === "{") {
        if (skipBrace === 0) return false;
        skipBrace -= 1;
      } else if (skipParen === 0 && skipBracket === 0 && skipBrace === 0) {
        if (t.value === ">") {
          skipAngle += 1;
        } else if (t.value === "<") {
          if (skipAngle === 0) return false;
          skipAngle -= 1;
        } else if (skipAngle === 0) {
          if (t.value === ":") {
            // 僅接受緊接在參數列 `)` 後且非三元冒號的回傳型別註記，避免誤判 `{ p: a < b > { ... } }` 或三元運算。
            return t.isTernaryColon !== true && tokens[k - 1]?.value === ")";
          }
          if (t.value !== "." && t.value !== "|" && t.value !== "&") {
            return false;
          }
        }
      }
      continue;
    }
    if (
      skipAngle === 0 &&
      skipParen === 0 &&
      skipBracket === 0 &&
      skipBrace === 0 &&
      t.type === "ident" &&
      !t.escaped &&
      (STATEMENT_BOUNDARY_KEYWORDS.has(t.value) ||
        t.value === "as" ||
        t.value === "satisfies")
    ) {
      return false;
    }
  }
  return false;
}

/**
 * 區分型別字面值（`type_body`）、模組匯入大括號（`module_specifiers`）、類別主體（`class_body`）、
 * 執行期物件字面值（`object_literal`）與一般語句區塊（`statement_block`），
 * 確保語句區塊 `}` 之後的 `/.../` 解析為正規表示式，且執行期計算屬性不會誤觸映射型別豁免。
 */
function classifyOpenBrace(
  tokens,
  enclosingBraceKind,
  activeTypeAlias,
  source,
  openBraceIdx
) {
  const prevIdx = tokens.length - 1;
  const prev = tokens[prevIdx];
  if (!prev) return { kind: "statement_block", isExprBody: false };

  if (enclosingBraceKind === "type_body" || activeTypeAlias) {
    return { kind: "type_body", isExprBody: false };
  }
  if (isModuleSpecifierBraceAt(tokens, prevIdx)) {
    return { kind: "module_specifiers", isExprBody: false };
  }
  if (isInterfaceHeaderBeforeBrace(tokens, prevIdx)) {
    return { kind: "type_body", isExprBody: false };
  }
  const classStartIdx = findClassHeaderStart(tokens, prevIdx);
  if (classStartIdx !== -1) {
    // 類別運算式維持 `class_body` 讓成員修飾詞判斷生效，並另標 `isExprBody` 使閉合 `}` 不阻斷後方 `as` 與 `/`。
    return {
      kind: "class_body",
      isExprBody: isExpressionPrecedingToken(
        tokens,
        classStartIdx - 1,
        enclosingBraceKind
      ),
    };
  }

  const beforePrev = tokens[prevIdx - 1];
  const prevIsKeyword =
    prev.type === "ident" &&
    !prev.escaped &&
    beforePrev?.value !== "." &&
    beforePrev?.value !== "?.";

  if (prevIsKeyword && (prev.value === "as" || prev.value === "satisfies")) {
    // 斷言或 satisfies 後的型別字面值仍位於運算式內，閉合 `}` 必須維持運算式語境以辨識後續 `as` 與 `/`。
    return { kind: "type_body", isExprBody: true };
  }
  if (prevIsKeyword && prev.value === "extends") {
    return { kind: "type_body", isExprBody: false };
  }
  if (prevIsKeyword && prev.value === "keyof") {
    return {
      kind: "type_body",
      isExprBody: isInsideAsOrSatisfiesTypeExpr(tokens, prevIdx - 1),
    };
  }
  if (prev.type === "punct" && prev.value === "=>") {
    return classifyArrowBodyBrace(tokens, prevIdx, enclosingBraceKind);
  }

  if (
    prev.type === "punct" &&
    prev.value === "<" &&
    (beforePrev?.type === "ident" || beforePrev?.value === ">")
  ) {
    if (isFollowedByGenericTypeArgEnd(source, openBraceIdx)) {
      return { kind: "type_body", isExprBody: false };
    }
    return { kind: "object_literal", isExprBody: false };
  }
  if (prev.type === "punct" && prev.value === ">") {
    // 比較／位移運算子 `>`、`>>`、`>>>` 後的 `{` 為執行期物件字面值，必須避免閉合 `}` 阻斷後方 `as` 或使內部 `:` 誤判為型別主體。
    if (!isGenericClosingAngleBeforeBrace(tokens, prevIdx)) {
      return { kind: "object_literal", isExprBody: false };
    }
    return { kind: "statement_block", isExprBody: false };
  }

  if (prev.type === "punct" && prev.value === ":") {
    // 直接讀取掛載於 `:` token 上的 isTernaryColon，避免在 `:` 與 `{` 隔著空白／註解的下一輪迴圈被區域變數重置；
    // 物件方法簽章 `m(): { ... }` 的 `:` 緊接 `)` 且非三元冒號，須維持視為型別註記而非執行期物件字面值。
    if (
      prev.isTernaryColon === true ||
      (enclosingBraceKind === "object_literal" && beforePrev?.value !== ")")
    ) {
      return { kind: "object_literal", isExprBody: false };
    }
    // `case x: { ... }`、`default: { ... }` 與語句標籤 `label: { ... }` 為語句區塊，其餘 `:`（變數、參數、回傳型別註記）為型別字面值。
    if (beforePrev?.type === "ident" && !beforePrev.escaped && beforePrev.value === "default") {
      return { kind: "statement_block", isExprBody: false };
    }
    for (let k = prevIdx - 1; k >= 0; k -= 1) {
      const t = tokens[k];
      if (t.type === "punct" && (t.value === ";" || t.value === "{" || t.value === "}")) {
        break;
      }
      if (t.type === "ident" && !t.escaped && t.value === "case") {
        return { kind: "statement_block", isExprBody: false };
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
        return { kind: "statement_block", isExprBody: false };
      }
    }
    return { kind: "type_body", isExprBody: false };
  }

  if (prev.type === "tpl_head") {
    return { kind: "object_literal", isExprBody: false };
  }
  if (prev.type === "punct" && OBJECT_EXPR_PRECEDING_PUNCT.has(prev.value)) {
    return { kind: "object_literal", isExprBody: false };
  }
  if (
    prevIsKeyword &&
    (OBJECT_EXPR_PRECEDING_KEYWORDS.has(prev.value) ||
      prev.isForOfKeyword === true)
  ) {
    return { kind: "object_literal", isExprBody: false };
  }
  if (
    prevIsKeyword &&
    prev.value === "default" &&
    beforePrev?.type === "ident" &&
    !beforePrev.escaped &&
    beforePrev.value === "export"
  ) {
    return { kind: "object_literal", isExprBody: false };
  }
  return { kind: "statement_block", isExprBody: false };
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
  // 前向追蹤 `function` 標頭狀態，精準區分複雜回傳型別的 `{` 與函式主體 `{`（避免反向猜測漏判型別謂詞／聯集／條件型別）。
  const pendingFuncHeaders = [];
  const n = source.length;
  let i = 0;
  let line = 1;
  let col = 1;
  let braceDepth = 0;
  let typeAliasHeaderState = 0; // 0: idle, 1: saw `type`, 2: saw `type Name`, 3: active after `=`
  let typeAliasAngleDepth = 0;
  let typeAliasBaseBraceDepth = 0;
  // 同時記錄進入 `type` 別名時的括號與中括號深度，避免回呼內的 `type Row = ...;` 永遠無法重置狀態。
  let typeAliasBaseParenDepth = 0;
  let typeAliasBaseBracketDepth = 0;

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
      const cur = source[i];
      if (cur === "\r") {
        // CRLF 視為單一換行，避免把 Windows 檔案的行號誤計成兩倍。
        line += 1;
        col = 1;
        i += source[i + 1] === "\n" ? 2 : 1;
      } else if (cur === "\n" || cur === "\u2028" || cur === "\u2029") {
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
          offset: startIdx,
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
          offset: startIdx,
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
      offset: startIdx,
      line: startLine,
      column: startCol,
      endLine: line,
    });
  };

  while (i < n) {
    const ch = source[i];

    if (ch === " " || ch === "\t" || isLineTerminator(ch)) {
      advanceUnits(1);
      continue;
    }

    if (ch === "/" && source[i + 1] === "/") {
      while (i < n && !isLineTerminator(source[i])) advanceUnits(1);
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
      // 單引號與雙引號字串在未跳脫 CR/LF 處必須停止；ES2019 起原始 U+2028/U+2029 可合法出現在字串內。
      while (i < n && source[i] !== quote && source[i] !== "\n" && source[i] !== "\r") {
        advanceUnits(source[i] === "\\" ? 2 : 1);
      }
      if (i < n && source[i] === quote) advanceUnits(1);
      tokens.push({
        type: "string",
        value: source.slice(startIdx, i),
        offset: startIdx,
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
          const startIdx = i;
          const raw = source.slice(i, regexEnd);
          advanceUnits(regexEnd - i);
          tokens.push({
            type: "regex",
            value: raw,
            offset: startIdx,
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
        offset: startIdx,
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
      const startIdx = i;
      if (!identStart.ok) {
        const rawBad = source.slice(i, i + identStart.width);
        advanceUnits(identStart.width);
        tokens.push({
          type: "malformed_escape",
          value: rawBad,
          offset: startIdx,
          line: startLine,
          column: startCol,
          endLine: line,
        });
        continue;
      }

      let decoded = identStart.char;
      let hasEscape = identStart.escaped;
      let malformed = false;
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
          offset: startIdx,
          line: startLine,
          column: startCol,
          endLine: line,
        });
        typeAliasHeaderState = 0;
        continue;
      }

      const prevTok = tokens[tokens.length - 1];
      const topFuncForIdent = pendingFuncHeaders[pendingFuncHeaders.length - 1];
      if (
        topFuncForIdent &&
        topFuncForIdent.sawParamsClose &&
        braceKindStack.length === topFuncForIdent.baseBraceDepth &&
        parenStack.length === topFuncForIdent.baseParenDepth &&
        bracketGroupStack.length === topFuncForIdent.baseBracketDepth &&
        !hasEscape &&
        STATEMENT_BOUNDARY_KEYWORDS.has(decoded) &&
        prevTok &&
        prevTok.endLine < startLine &&
        prevTok.value !== "." &&
        prevTok.value !== "?." &&
        !isReturnTypePrefixToken(tokens, tokens.length - 1)
      ) {
        // 處理省略分號之 overload／ambient 函式簽章後直接換行進入新陳述式的情況。
        pendingFuncHeaders.pop();
      }
      if (
        !hasEscape &&
        decoded === "function" &&
        prevTok?.value !== "." &&
        prevTok?.value !== "?."
      ) {
        let beforeFuncIdx = tokens.length - 1;
        if (
          prevTok?.type === "ident" &&
          !prevTok.escaped &&
          prevTok.value === "async" &&
          prevTok.endLine === startLine &&
          tokens[beforeFuncIdx - 1]?.value !== "." &&
          tokens[beforeFuncIdx - 1]?.value !== "?."
        ) {
          beforeFuncIdx -= 1;
        }
        const enclosingKindForFunc =
          braceKindStack.length > 0
            ? braceKindStack[braceKindStack.length - 1].kind
            : null;
        pendingFuncHeaders.push({
          isExpr: isExpressionPrecedingToken(
            tokens,
            beforeFuncIdx,
            enclosingKindForFunc
          ),
          baseBraceDepth: braceKindStack.length,
          baseParenDepth: parenStack.length,
          baseBracketDepth: bracketGroupStack.length,
          sawOpenParen: false,
          sawParamsClose: false,
          inReturnType: false,
          angleDepth: 0,
        });
      }
      if (
        typeAliasHeaderState === 3 &&
        braceDepth === typeAliasBaseBraceDepth &&
        parenStack.length === typeAliasBaseParenDepth &&
        bracketGroupStack.length === typeAliasBaseBracketDepth &&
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
        typeAliasBaseParenDepth = parenStack.length;
        typeAliasBaseBracketDepth = bracketGroupStack.length;
      } else if (typeAliasHeaderState === 1 && typeAliasAngleDepth === 0) {
        typeAliasHeaderState = startLine === prevTok?.line ? 2 : 0;
      }

      const topGroup = currentGroupTop();
      const topParen = parenStack[parenStack.length - 1];
      const isForOfKeyword =
        !hasEscape &&
        decoded === "of" &&
        topParen !== undefined &&
        topGroup === topParen &&
        topParen.isForHeader &&
        !topParen.hasSemicolon &&
        !topParen.hasAssignment &&
        !topParen.hasComma &&
        !topParen.hasForOfKeyword &&
        !topParen.hasInKeyword &&
        prevTok !== undefined &&
        !prevTok.isForOfKeyword &&
        ((prevTok.type === "ident" &&
          (prevTok.escaped ||
            (prevTok.value !== "const" &&
              prevTok.value !== "let" &&
              prevTok.value !== "var" &&
              prevTok.value !== "using" &&
              !NON_EXPR_END_RESERVED.has(prevTok.value)))) ||
          (prevTok.type === "punct" &&
            (prevTok.value === "]" || prevTok.value === "}")));
      if (isForOfKeyword) {
        topParen.hasForOfKeyword = true;
      }
      if (
        !hasEscape &&
        decoded === "in" &&
        topParen !== undefined &&
        topGroup === topParen
      ) {
        topParen.hasInKeyword = true;
      }

      tokens.push({
        type: "ident",
        value: decoded,
        escaped: hasEscape,
        ...(isForOfKeyword ? { isForOfKeyword: true } : {}),
        offset: startIdx,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    const startLine = line;
    const startCol = col;
    const startIdx = i;
    const two = source.slice(i, i + 2);
    const three = source.slice(i, i + 3);
    if (three === "..." || three === "===" || three === "!==") {
      advanceUnits(3);
      tokens.push({
        type: "punct",
        value: three,
        offset: startIdx,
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
        offset: startIdx,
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
        parenStack.length === typeAliasBaseParenDepth &&
        bracketGroupStack.length === typeAliasBaseBracketDepth
      ) {
        typeAliasHeaderState = 0;
      }
    }

    if (ch === ";") {
      const topParen = parenStack[parenStack.length - 1];
      if (topParen && currentGroupTop() === topParen) {
        topParen.hasSemicolon = true;
      }
    }
    if (ch === "=") {
      const topParen = parenStack[parenStack.length - 1];
      if (topParen && currentGroupTop() === topParen) {
        topParen.hasAssignment = true;
      }
    }
    if (ch === ",") {
      const topParen = parenStack[parenStack.length - 1];
      if (topParen && currentGroupTop() === topParen) {
        topParen.hasComma = true;
      }
    }

    while (pendingFuncHeaders.length > 0) {
      const h = pendingFuncHeaders[pendingFuncHeaders.length - 1];
      if (
        braceKindStack.length < h.baseBraceDepth ||
        parenStack.length < h.baseParenDepth ||
        bracketGroupStack.length < h.baseBracketDepth
      ) {
        pendingFuncHeaders.pop();
        continue;
      }
      break;
    }
    const activeFuncHdr = pendingFuncHeaders[pendingFuncHeaders.length - 1];
    if (
      activeFuncHdr &&
      braceKindStack.length === activeFuncHdr.baseBraceDepth &&
      parenStack.length === activeFuncHdr.baseParenDepth &&
      bracketGroupStack.length === activeFuncHdr.baseBracketDepth
    ) {
      if (!activeFuncHdr.sawOpenParen && !activeFuncHdr.sawParamsClose) {
        if (ch === "<") {
          activeFuncHdr.angleDepth += 1;
        } else if (ch === ">" && activeFuncHdr.angleDepth > 0) {
          activeFuncHdr.angleDepth -= 1;
        } else if (
          activeFuncHdr.angleDepth === 0 &&
          (ch === ":" || ch === ";" || ch === "=" || ch === ",")
        ) {
          // 排除 `{ function: 1 }` 或 `{ function, x }` 等物件屬性名稱誤觸函式標頭狀態。
          pendingFuncHeaders.pop();
        }
      } else if (activeFuncHdr.sawParamsClose) {
        if (!activeFuncHdr.inReturnType && ch === ":") {
          activeFuncHdr.inReturnType = true;
        } else if (
          ch === ";" ||
          (!activeFuncHdr.inReturnType && (ch === "=" || ch === ","))
        ) {
          pendingFuncHeaders.pop();
        }
      }
    }

    if (ch === "(") {
      const prevIsForKw =
        prevTok?.type === "ident" &&
        !prevTok.escaped &&
        prevPrevTok?.value !== "." &&
        prevPrevTok?.value !== "?." &&
        (prevTok.value === "for" ||
          (prevTok.value === "await" &&
            prevPrevTok?.type === "ident" &&
            !prevPrevTok.escaped &&
            prevPrevTok.value === "for" &&
            tokens[tokens.length - 3]?.value !== "." &&
            tokens[tokens.length - 3]?.value !== "?."));
      const prevIsControlKw =
        prevIsForKw ||
        (prevTok?.type === "ident" &&
          !prevTok.escaped &&
          prevPrevTok?.value !== "." &&
          prevPrevTok?.value !== "?." &&
          CONTROL_HEADER_KEYWORDS.has(prevTok.value));
      groupSeq += 1;
      parenStack.push({
        isControlHeader: prevIsControlKw,
        isForHeader: prevIsForKw,
        hasSemicolon: false,
        hasAssignment: false,
        hasComma: false,
        hasForOfKeyword: false,
        hasInKeyword: false,
        ternaryCount: 0,
        seq: groupSeq,
      });
      const topFuncForOpen = pendingFuncHeaders[pendingFuncHeaders.length - 1];
      if (
        topFuncForOpen &&
        braceKindStack.length === topFuncForOpen.baseBraceDepth &&
        parenStack.length - 1 === topFuncForOpen.baseParenDepth &&
        bracketGroupStack.length === topFuncForOpen.baseBracketDepth &&
        !topFuncForOpen.sawParamsClose
      ) {
        topFuncForOpen.sawOpenParen = true;
      }
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "(",
        offset: startIdx,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === ")") {
      const poppedParen = parenStack.pop();
      while (pendingFuncHeaders.length > 0) {
        const h = pendingFuncHeaders[pendingFuncHeaders.length - 1];
        if (parenStack.length < h.baseParenDepth) {
          pendingFuncHeaders.pop();
          continue;
        }
        if (
          h.sawOpenParen &&
          !h.sawParamsClose &&
          braceKindStack.length === h.baseBraceDepth &&
          parenStack.length === h.baseParenDepth &&
          bracketGroupStack.length === h.baseBracketDepth
        ) {
          h.sawParamsClose = true;
        }
        break;
      }
      if (
        typeAliasHeaderState !== 0 &&
        parenStack.length < typeAliasBaseParenDepth
      ) {
        typeAliasHeaderState = 0;
        typeAliasAngleDepth = 0;
      }
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: ")",
        closesControlHeader: poppedParen?.isControlHeader === true,
        offset: startIdx,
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
        offset: startIdx,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "]") {
      bracketGroupStack.pop();
      while (
        pendingFuncHeaders.length > 0 &&
        bracketGroupStack.length <
          pendingFuncHeaders[pendingFuncHeaders.length - 1].baseBracketDepth
      ) {
        pendingFuncHeaders.pop();
      }
      if (
        typeAliasHeaderState !== 0 &&
        bracketGroupStack.length < typeAliasBaseBracketDepth
      ) {
        typeAliasHeaderState = 0;
        typeAliasAngleDepth = 0;
      }
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "]",
        offset: startIdx,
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
      let braceInfo = null;
      const topFuncForBrace = pendingFuncHeaders[pendingFuncHeaders.length - 1];
      if (topFuncForBrace && topFuncForBrace.sawParamsClose) {
        const atBaseDepth =
          braceKindStack.length === topFuncForBrace.baseBraceDepth &&
          parenStack.length === topFuncForBrace.baseParenDepth &&
          bracketGroupStack.length === topFuncForBrace.baseBracketDepth;
        if (
          topFuncForBrace.inReturnType &&
          braceKindStack.length >= topFuncForBrace.baseBraceDepth &&
          (parenStack.length > topFuncForBrace.baseParenDepth ||
            bracketGroupStack.length > topFuncForBrace.baseBracketDepth)
        ) {
          // 回傳型別括號／元組內的 `{`（如 `(): ({ a: number })`）優先視為型別主體，避免受外層物件語境影響。
          braceInfo = { kind: "type_body", isExprBody: false };
        } else if (atBaseDepth) {
          if (
            topFuncForBrace.inReturnType &&
            isReturnTypePrefixToken(tokens, tokens.length - 1)
          ) {
            // 位於型別前綴 token（含條件型別之 `?` 與 `:`）後的 `{` 為回傳型別字面值，必須優先於 `object_literal` 與三元冒號判斷。
            braceInfo = { kind: "type_body", isExprBody: false };
          } else {
            pendingFuncHeaders.pop();
            braceInfo = {
              kind: "statement_block",
              isExprBody: topFuncForBrace.isExpr,
            };
          }
        }
      }
      if (braceInfo === null) {
        braceInfo = classifyOpenBrace(
          tokens,
          enclosingKind,
          typeAliasHeaderState === 3,
          source,
          startIdx
        );
      }
      braceDepth += 1;
      groupSeq += 1;
      braceKindStack.push({
        kind: braceInfo.kind,
        ...(braceInfo.isExprBody ? { isExprBody: true } : {}),
        ternaryCount: 0,
        seq: groupSeq,
      });
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "{",
        braceKind: braceInfo.kind,
        offset: startIdx,
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "}") {
      if (braceDepth > 0) braceDepth -= 1;
      if (
        typeAliasHeaderState !== 0 &&
        braceDepth < typeAliasBaseBraceDepth
      ) {
        typeAliasHeaderState = 0;
        typeAliasAngleDepth = 0;
      }
      const poppedBrace = braceKindStack.pop();
      while (
        pendingFuncHeaders.length > 0 &&
        braceKindStack.length <
          pendingFuncHeaders[pendingFuncHeaders.length - 1].baseBraceDepth
      ) {
        pendingFuncHeaders.pop();
      }
      const closesNonExprBlock =
        poppedBrace !== undefined &&
        poppedBrace.kind !== "object_literal" &&
        poppedBrace.isExprBody !== true;
      advanceUnits(1);
      tokens.push({
        type: "punct",
        value: "}",
        closesNonExprBlock,
        ...(poppedBrace?.kind ? { closedBraceKind: poppedBrace.kind } : {}),
        offset: startIdx,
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
      offset: startIdx,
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
  const enclosingBrace =
    braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
  if (
    enclosingBrace !== "class_body" &&
    enclosingBrace !== "object_literal" &&
    enclosingBrace !== "type_body"
  ) {
    return false;
  }

  // `as(...)` 或 `as<T>(...)` 若能走到此處，代表前方為同行修飾詞（如 `public async as<T>(...)`）；往回掃描至成員邊界 `{` / `;` / `,` / `}` 必須全為合法成員修飾詞。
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
  const hasExplicitMemberBoundary =
    boundary?.type === "punct" &&
    (boundary.value === "{" ||
      boundary.value === ";" ||
      boundary.value === "," ||
      boundary.value === "}");
  // 允許 class／型別主體內無分號成員換行（ASI）後的方法宣告，但拒絕前一行未結束之運算子或同行前綴運算元。
  const hasAsiMemberBoundary =
    (enclosingBrace === "class_body" || enclosingBrace === "type_body") &&
    boundary !== undefined &&
    boundary.endLine < tokens[lead + 1].line &&
    (boundary.type === "number" ||
      boundary.type === "string" ||
      boundary.type === "tpl_tail" ||
      boundary.type === "regex" ||
      (boundary.type === "punct" &&
        (boundary.value === ")" ||
          boundary.value === "]" ||
          boundary.value === ">" ||
          boundary.value === "!" ||
          boundary.value === "++" ||
          boundary.value === "--")) ||
      (boundary.type === "ident" &&
        (boundary.escaped ||
          (!NON_EXPR_END_RESERVED.has(boundary.value) &&
            boundary.value !== "as" &&
            boundary.value !== "extends" &&
            boundary.value !== "satisfies" &&
            boundary.value !== "keyof" &&
            boundary.value !== "infer"))));
  if (!hasExplicitMemberBoundary && !hasAsiMemberBoundary) {
    return false;
  }

  // 允許方法名稱與 `(` 之間存在泛型型別參數 `<T, ...>`，以免 `public async as<T>(x: T): T` 被誤判為 `as <...>` 斷言。
  let openParenIdx = asIdx + 1;
  if (
    tokens[openParenIdx]?.type === "punct" &&
    tokens[openParenIdx].value === "<"
  ) {
    let angleDepth = 1;
    let genericBraceDepth = 0;
    let genericParenDepth = 0;
    let k = openParenIdx + 1;
    while (k < tokens.length && angleDepth > 0) {
      const t = tokens[k];
      if (t.type === "punct") {
        if (t.value === "{") genericBraceDepth += 1;
        else if (t.value === "}") {
          if (genericBraceDepth === 0) return false;
          genericBraceDepth -= 1;
        } else if (t.value === "(") genericParenDepth += 1;
        else if (t.value === ")") {
          if (genericParenDepth === 0) return false;
          genericParenDepth -= 1;
        } else if (genericBraceDepth === 0 && genericParenDepth === 0) {
          if (t.value === "<") angleDepth += 1;
          else if (t.value === ">") angleDepth -= 1;
          else if (t.value === ";") return false;
        }
      }
      k += 1;
    }
    if (angleDepth !== 0) return false;
    openParenIdx = k;
  }

  if (
    tokens[openParenIdx]?.type !== "punct" ||
    tokens[openParenIdx].value !== "("
  ) {
    return false;
  }

  let depth = 1;
  for (let k = openParenIdx + 1; k < tokens.length; k += 1) {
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

function isImportOrExportStarAs(tokens, starIdx) {
  const starPrev = tokens[starIdx - 1];
  const isModuleKw = (idx) => {
    const t = tokens[idx];
    const before = tokens[idx - 1];
    return (
      t?.type === "ident" &&
      !t.escaped &&
      (t.value === "import" || t.value === "export") &&
      before?.value !== "." &&
      before?.value !== "?."
    );
  };
  if (isModuleKw(starIdx - 1)) return true;
  if (
    starPrev?.type === "ident" &&
    !starPrev.escaped &&
    starPrev.value === "type" &&
    isModuleKw(starIdx - 2)
  ) {
    return true;
  }
  if (
    starPrev?.type === "punct" &&
    starPrev.value === "," &&
    tokens[starIdx - 2]?.type === "ident" &&
    tokens[starIdx - 3]?.type === "ident" &&
    !tokens[starIdx - 3].escaped &&
    tokens[starIdx - 3].value === "import" &&
    tokens[starIdx - 4]?.value !== "." &&
    tokens[starIdx - 4]?.value !== "?."
  ) {
    return true;
  }
  return false;
}

export function scanSourceForTypeAssertions(
  source,
  filePath,
  { allowedLines = null, lineNumberMap = null, lineStartOffsets = null } = {}
) {
  // 在 Unified Diff 模式下改用 `\n` 切割，讓單行內嵌的裸 `\r`、U+2028 或 U+2029 與 diff 行號及 snippet 維持一對一對應。
  const lines = lineStartOffsets
    ? source.split("\n")
    : source.split(/\r\n|\r|\n|\u2028|\u2029/);
  const resolveSyntheticLine = (tok) => {
    if (!lineStartOffsets || typeof tok.offset !== "number") {
      return tok.line;
    }
    let lo = 0;
    let hi = lineStartOffsets.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStartOffsets[mid] <= tok.offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const tokens = tokenizeTypeScript(source);
  const violations = [];
  const braceStack = [];
  const bracketStack = [];
  // 記錄已確定屬於關鍵字／運算子／方法名稱而非一般識別字的 `as` token 索引，以便區分 `as as number` 與 `x as as | string`。
  const nonExprAsIndices = new Set();

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const prevPrev = tokens[i - 2];
    const next = tokens[i + 1];

    if (tok.type === "malformed_escape") {
      const synthLine = resolveSyntheticLine(tok);
      if (!allowedLines || allowedLines.has(synthLine)) {
        const realLine = lineNumberMap
          ? lineNumberMap.get(synthLine) ?? synthLine
          : synthLine;
        violations.push({
          rule: "malformed-identifier-escape",
          file: filePath,
          line: realLine,
          column: tok.column,
          snippet: (lines[synthLine - 1] ?? "").trim(),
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
    if (prev?.value === "*") {
      if (isImportOrExportStarAs(tokens, i - 1)) {
        nonExprAsIndices.add(i);
      }
      continue; // `import * as ns`、`export * as ns` 或 `10 * as` 中的首個 `as` 皆非型別斷言運算子
    }
    if (braceStack[braceStack.length - 1] === "module_specifiers") {
      nonExprAsIndices.add(i);
      continue;
    }
    if (!canEndExpression(tokens, i - 1) || nonExprAsIndices.has(i - 1)) continue;
    if (prev.endLine !== tok.line) continue;
    if (!canStartType(next)) continue;
    if (isMappedTypeRemap(tokens, i, bracketStack, braceStack)) {
      nonExprAsIndices.add(i);
      continue;
    }
    if (isMethodNamedAs(tokens, i, braceStack)) {
      nonExprAsIndices.add(i);
      continue;
    }

    nonExprAsIndices.add(i);

    if (
      next.type === "ident" &&
      !next.escaped &&
      next.value === "const" &&
      tokens[i + 2]?.value !== "."
    ) {
      continue;
    }

    const synthLine = resolveSyntheticLine(tok);
    if (allowedLines && !allowedLines.has(synthLine)) continue;

    const realLine = lineNumberMap
      ? lineNumberMap.get(synthLine) ?? synthLine
      : synthLine;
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
      snippet: (lines[synthLine - 1] ?? "").trim(),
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
      // 完整讀取 UTF-16 代理對字碼點並依實際 code-unit 寬度前進，避免 `core.quotePath=false` 的增補字元被拆成置換字元。
      const cp = trimmed.codePointAt(i);
      const sym = String.fromCodePoint(cp);
      const encoded = Buffer.from(sym, "utf8");
      for (const b of encoded) bytes.push(b);
      i += sym.length;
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
      const ext = path.extname(normalized).toLowerCase();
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
    // 預先計算以 `\n` 串接之 hunk 行起始 UTF-16 偏移，防止單行內裸 `\r`、U+2028 或 U+2029 使詞法行號脫鉤。
    const lineStartOffsets = [];
    let runningOffset = 0;
    for (const lineText of hunk.lines) {
      lineStartOffsets.push(runningOffset);
      runningOffset += lineText.length + 1;
    }
    const hunkViolations = scanSourceForTypeAssertions(
      hunk.lines.join("\n"),
      hunk.file,
      {
        allowedLines: hunk.addedSyntheticLines,
        lineNumberMap: hunk.lineNumberMap,
        lineStartOffsets,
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
      const ext = path.extname(targetPath).toLowerCase();
      if (explicit || TS_EXTENSIONS.has(ext)) {
        files.push(targetPath);
      }
    }
  };

  for (const target of targets) {
    const symlinkHit = findSymlinkComponent(target, process.cwd());
    if (symlinkHit !== null) {
      skippedSymlinks.push(symlinkHit);
      violations.push({
        rule: "symlink-rejected",
        file: symlinkHit,
        line: 1,
        column: 1,
        snippet: "",
        message: "Symlinked file, directory, or ancestor directory is not followed during invariant scanning.",
        remediation: REMEDIATION_SYMLINK,
      });
      continue;
    }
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
      if (opts.diffFile) {
        const symlinkHit = findSymlinkComponent(opts.diffFile, process.cwd());
        if (symlinkHit !== null) {
          return emitReport({
            json: opts.json,
            checkedFiles: 0,
            skippedSymlinks: [symlinkHit],
            violations: [
              {
                rule: "symlink-rejected",
                file: symlinkHit,
                line: 1,
                column: 1,
                snippet: "",
                message: `Refusing to read symlinked diff file or ancestor \`${symlinkHit}\`.`,
                remediation: REMEDIATION_SYMLINK,
              },
            ],
          });
        }
      }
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
