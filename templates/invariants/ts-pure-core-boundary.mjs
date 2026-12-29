#!/usr/bin/env node
// 檔案用途：零相依 TypeScript/ESM 純核心邊界檢查器（阻擋純核心模組直接或經跳脫字串引入 I/O 套件、動態載入、別名化或反射存取全域副作用 API）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);

// 在使用者明確指定的 --pure-dir 內僅跳過 VCS 與第三方快取目錄，不跳過名為 build/、dist/、coverage/ 的純領域子套件。
const IGNORED_DIRS = new Set([".git", "node_modules", "__pycache__"]);

const UNICODE_ID_START_RE = /^[\p{ID_Start}$_]$/u;
const UNICODE_ID_PART_RE = /^[\p{ID_Continue}$_\u200C\u200D]$/u;

const DEFAULT_FORBIDDEN_IMPORTS = [
  "node:fs",
  "fs",
  "node:child_process",
  "child_process",
  "node:http",
  "http",
  "node:https",
  "https",
  "node:http2",
  "http2",
  "node:net",
  "net",
  "node:tls",
  "tls",
  "node:dgram",
  "dgram",
  "node:dns",
  "dns",
  "node:os",
  "os",
  "node:worker_threads",
  "worker_threads",
  "node:cluster",
  "cluster",
  "node:readline",
  "readline",
  "node:vm",
  "vm",
  "node:sqlite",
  "sqlite",
  "node:process",
  "process",
  "node:module",
  "module",
  "node:inspector",
  "inspector",
  "node:repl",
  "repl",
  "node:wasi",
  "wasi",
  "node:v8",
  "v8",
  "node:perf_hooks",
  "perf_hooks",
  "node:async_hooks",
  "async_hooks",
  "node:trace_events",
  "trace_events",
];

// 預設攔截整個全域識別字參考（包含 `const f = fetch` 別名賦值），不僅限直接 `fetch(` 呼叫。
const DEFAULT_FORBIDDEN_GLOBALS = [
  "fetch",
  "process",
  "require",
  "eval",
  "Function",
  "Bun",
  "Deno",
  "XMLHttpRequest",
  "WebSocket",
];

const GLOBAL_RECEIVERS = new Set(["globalThis", "global", "window", "self"]);
const ALLOWED_CONFIG_KEYS = new Set([
  "pureDirs",
  "pureFiles",
  "forbiddenImports",
  "allowedImports",
  "forbiddenGlobals",
  "disallowParentEscape",
  "useDefaults",
]);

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

const CONTROL_HEADER_KEYWORDS = new Set(["if", "while", "for", "with"]);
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

// 僅保留不可結束運算式的保留字（與 ts-no-type-assertions.mjs 對齊）；排除 `type`、`as` 等上下文關鍵字，且 `.` / `?.` 後屬性存取仍可結束運算式。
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
  "const",
  "let",
  "var",
  "extends",
  "implements",
]);

const EXPR_END_PUNCT = new Set([")", "]", "}", "!", "++", "--"]);

const REMEDIATION_FORBIDDEN_IMPORT =
  "Keep the pure core deterministic and I/O-free (Functional Core, Imperative Shell): perform filesystem, network, subprocess, or database operations in an outer adapter/entrypoint and pass plain data values or narrow domain structs into the pure module.";

const REMEDIATION_DYNAMIC_NON_LITERAL =
  "Remove non-literal or malformed dynamic `import(...)` / `require(...)` from the pure core: dynamic runtime module loading cannot be statically verified pure. Pass pre-selected pure functions or data structs from the outer composition layer instead.";

const REMEDIATION_RELATIVE_ESCAPE =
  "Do not import parent/outer modules from inside `--pure-dir`: dependency arrows must point inward (outer shells import the pure core, never the reverse). Move shared pure types or helpers inside the pure directory.";

const REMEDIATION_FORBIDDEN_GLOBAL =
  "Remove ambient global I/O, dynamic code evaluation, or runtime state references from the pure core: pass pre-fetched responses, timestamps, or explicit configuration fields as function arguments instead of referencing `fetch`, `process`, `require`, `eval`, `Function`, `Bun`, `Deno`, or aliasing/destructuring/indexing `globalThis`.";

const REMEDIATION_MALFORMED_ESCAPE =
  "Replace malformed or non-identifier Unicode backslash escapes with valid UTF-8 TypeScript/ESM identifiers so static pure-boundary verification can tokenize every symbol unambiguously.";

const REMEDIATION_SYMLINK =
  "Replace the symlink inside the pure boundary with a real tracked source file so boundary checks cannot be bypassed via filesystem indirection.";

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
 * 解碼 ECMAScript 識別字中的 `\uXXXX` 與 `\u{...}` Unicode 跳脫，
 * 攔截 `\u0066etch`、`\u0070rocess`、`globalThis.\u0070rocess` 等詞法繞過；遇到損壞跳脫回傳 `ok: false` 以 fail-closed 舉報違規。
 */
// ECMAScript 行終止符號：除 LF/CR 外，U+2028 與 U+2029 在單行註解、正規表示式與識別字跳脫中也一律視為換行。
function isLineTerminator(ch) {
  return ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029";
}

class SymlinkRejectedError extends Error {
  constructor(linkPath, message) {
    super(message);
    this.name = "SymlinkRejectedError";
    this.linkPath = linkPath;
  }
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
  return !canEndExpression(tokens, prevIdx);
}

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
    if (ch === "[") inClass = true;
    else if (ch === "]" && inClass) inClass = false;
    else if (ch === "/" && !inClass) {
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
 * 完整解碼 JS/ESM 字串字面值跳脫序列（`\xHH`、`\uHHHH`、`\u{...}` 與跨行反斜線接續），
 * 防止以 `"node:\u0066s"` 或 `require("\x66s")` 繞過禁用清單；非法跳脫回傳 null 以觸發 fail-closed 違規。
 */
export function decodeJsStringLiteral(raw) {
  if (raw.length < 2) return null;
  const opener = raw[0];
  if (raw[raw.length - 1] !== opener) return null;
  const inner = raw.slice(1, -1);
  let out = "";
  let i = 0;

  while (i < inner.length) {
    const ch = inner[i];
    if (ch !== "\\") {
      out += ch;
      i += 1;
      continue;
    }
    i += 1;
    if (i >= inner.length) return null;
    const esc = inner[i];

    // ECMAScript LineContinuation
    if (esc === "\r") {
      i += inner[i + 1] === "\n" ? 2 : 1;
      continue;
    }
    if (esc === "\n" || esc === "\u2028" || esc === "\u2029") {
      i += 1;
      continue;
    }

    if (esc === "n") {
      out += "\n";
      i += 1;
    } else if (esc === "r") {
      out += "\r";
      i += 1;
    } else if (esc === "t") {
      out += "\t";
      i += 1;
    } else if (esc === "b") {
      out += "\b";
      i += 1;
    } else if (esc === "f") {
      out += "\f";
      i += 1;
    } else if (esc === "v") {
      out += "\v";
      i += 1;
    } else if (esc === "0") {
      if (i + 1 < inner.length && inner[i + 1] >= "0" && inner[i + 1] <= "9") {
        return null;
      }
      out += "\0";
      i += 1;
    } else if (esc >= "1" && esc <= "7") {
      return null;
    } else if (esc === "x") {
      const hex = inner.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) return null;
      out += String.fromCharCode(Number.parseInt(hex, 16));
      i += 3;
    } else if (esc === "u") {
      if (inner[i + 1] === "{") {
        const closeBrace = inner.indexOf("}", i + 2);
        if (closeBrace === -1) return null;
        const hex = inner.slice(i + 2, closeBrace);
        if (!/^[0-9a-fA-F]+$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if (cp > 0x10ffff) return null;
        out += String.fromCodePoint(cp);
        i = closeBrace + 1;
      } else {
        const hex = inner.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 5;
      }
    } else {
      out += esc;
      i += 1;
    }
  }
  return out;
}

function isModuleSpecifierBraceAt(tokens, prevIdx) {
  const isUnescapedKw = (idx, kw) => {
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
  if (isUnescapedKw(prevIdx, "import") || isUnescapedKw(prevIdx, "export")) {
    return true;
  }
  if (
    tokens[prevIdx]?.type === "ident" &&
    !tokens[prevIdx].escaped &&
    tokens[prevIdx].value === "type" &&
    (isUnescapedKw(prevIdx - 1, "import") || isUnescapedKw(prevIdx - 1, "export"))
  ) {
    return true;
  }
  if (
    tokens[prevIdx]?.type === "punct" &&
    tokens[prevIdx].value === "," &&
    tokens[prevIdx - 1]?.type === "ident" &&
    isUnescapedKw(prevIdx - 2, "import")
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
    isUnescapedKw(prevIdx - 3, "import")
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
        // 僅在頂層泛型參數外調整 depthAngle，避免 `extends Base(1 > 0)` 內的比較運算子破壞 `<...>` 配對。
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
 * 避免將 JS 比較式 `a < { b: 1 } / fetch(...) / 2` 誤判為 `type_body`。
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

function isTypeAliasEqualsBeforeBrace(tokens, prevIdx) {
  if (tokens[prevIdx]?.type !== "punct" || tokens[prevIdx].value !== "=") {
    return false;
  }
  let k = prevIdx - 1;
  if (tokens[k]?.type === "punct" && tokens[k].value === ">") {
    let depth = 1;
    k -= 1;
    while (k >= 0 && depth > 0) {
      if (tokens[k].type === "punct" && tokens[k].value === ">") depth += 1;
      else if (tokens[k].type === "punct" && tokens[k].value === "<") depth -= 1;
      k -= 1;
    }
  }
  const nameTok = tokens[k];
  const typeKw = tokens[k - 1];
  return (
    nameTok?.type === "ident" &&
    typeKw?.type === "ident" &&
    !typeKw.escaped &&
    typeKw.value === "type" &&
    nameTok.line === typeKw.line &&
    tokens[k - 2]?.value !== "." &&
    tokens[k - 2]?.value !== "?."
  );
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

function classifyOpenBrace(
  tokens,
  enclosingBraceKind,
  source,
  openBraceIdx
) {
  const prevIdx = tokens.length - 1;
  const prev = tokens[prevIdx];
  if (!prev) return { kind: "statement_block", isExprBody: false };

  if (enclosingBraceKind === "type_body") {
    return { kind: "type_body", isExprBody: false };
  }
  if (isModuleSpecifierBraceAt(tokens, prevIdx)) {
    return { kind: "module_specifiers", isExprBody: false };
  }
  if (isInterfaceHeaderBeforeBrace(tokens, prevIdx)) {
    return { kind: "type_body", isExprBody: false };
  }
  if (isTypeAliasEqualsBeforeBrace(tokens, prevIdx)) {
    return { kind: "type_body", isExprBody: false };
  }
  const classStartIdx = findClassHeaderStart(tokens, prevIdx);
  if (classStartIdx !== -1) {
    // 類別運算式維持 `class_body` 讓成員修飾詞判斷生效，並另標 `isExprBody` 使閉合 `}` 不阻斷後方運算子判定。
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
    // 比較／位移運算子 `>`、`>>`、`>>>` 後的 `{` 為執行期物件字面值，防止內部 `:` 屬性誤判為型別主體而漏抓副作用。
    if (!isGenericClosingAngleBeforeBrace(tokens, prevIdx)) {
      return { kind: "object_literal", isExprBody: false };
    }
    return { kind: "statement_block", isExprBody: false };
  }

  if (prev.type === "punct" && prev.value === ":") {
    // 直接讀取掛在 `:` token 上的 isTernaryColon，避免跨迴圈區域旗標在空白、換行或註解後於 `{` 抵達前被重置；
    // 物件方法簽章 `m(): { ... }` 的 `:` 緊接 `)` 且非三元冒號，須視為型別註記而非執行期物件字面值。
    if (
      prev.isTernaryColon === true ||
      (enclosingBraceKind === "object_literal" && beforePrev?.value !== ")")
    ) {
      return { kind: "object_literal", isExprBody: false };
    }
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

export function tokenizeModule(source) {
  const tokens = [];
  const templateBraceDepths = [];
  const parenStack = [];
  const bracketGroupStack = [];
  const braceKindStack = [];
  // 前向追蹤 `function` 標頭狀態，精準區分複雜回傳型別的 `{` 與函式主體 `{`。
  const pendingFuncHeaders = [];
  const n = source.length;
  let i = 0;
  let line = 1;
  let col = 1;
  let braceDepth = 0;

  let groupSeq = 0;
  let rootTernaryCount = 0;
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
    const end = Math.min(n, i + units);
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
        const raw = source.slice(startIdx, i);
        tokens.push({
          type: startType === "tpl_start" ? "string" : "tpl_tail",
          value: raw,
          literalValue:
            startType === "tpl_start" ? decodeJsStringLiteral(raw) : null,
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
          literalValue: null,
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
      literalValue: null,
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
        if (source[i] === "\\") {
          if (source[i + 1] === "\r" && source[i + 2] === "\n") {
            advanceUnits(3);
          } else {
            advanceUnits(2);
          }
        } else {
          advanceUnits(1);
        }
      }
      if (i < n && source[i] === quote) advanceUnits(1);
      const raw = source.slice(startIdx, i);
      tokens.push({
        type: "string",
        value: raw,
        literalValue: decodeJsStringLiteral(raw),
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
        continue;
      }
      const topGroup = currentGroupTop();
      const topParen = parenStack[parenStack.length - 1];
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
              !REGEX_PRECEDING_KEYWORDS.has(prevTok.value)))) ||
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
      two === "=>" ||
      two === "++" ||
      two === "--" ||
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
      while (
        pendingFuncHeaders.length > 0 &&
        bracketGroupStack.length <
          pendingFuncHeaders[pendingFuncHeaders.length - 1].baseBracketDepth
      ) {
        pendingFuncHeaders.pop();
      }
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
        braceInfo = classifyOpenBrace(tokens, enclosingKind, source, i);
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
        line: startLine,
        column: startCol,
        endLine: line,
      });
      continue;
    }

    if (ch === "}") {
      if (braceDepth > 0) braceDepth -= 1;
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

function parseGlobalRules(rawRules) {
  return rawRules
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((raw) => {
      let mode = "any";
      let body = raw;
      if (raw.endsWith("(")) {
        mode = "call";
        body = raw.slice(0, -1).trim();
      } else if (raw.endsWith(".")) {
        mode = "member";
        body = raw.slice(0, -1).trim();
      }
      const segments = body
        .split(".")
        .map((s) => s.trim())
        .filter(Boolean);
      return { raw, segments, ident: segments[0] ?? body, mode };
    });
}

function isPathOutsideRoot(rootDir, candidatePath) {
  const rel = path.relative(rootDir, candidatePath);
  return rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
}

function stripKnownSourceExt(p) {
  const ext = path.extname(p).toLowerCase();
  return SOURCE_EXTENSIONS.has(ext) ? p.slice(0, -ext.length) : p;
}

function isRelativeModuleSpecifier(slashPath) {
  return (
    slashPath === "." ||
    slashPath === ".." ||
    slashPath.startsWith("./") ||
    slashPath.startsWith("../")
  );
}

function normalizeRelativePosix(slashPath) {
  const norm = path.posix.normalize(slashPath);
  if (
    norm === "." ||
    norm === ".." ||
    norm.startsWith("../") ||
    norm.startsWith("./")
  ) {
    return norm;
  }
  // 保留前導 `./`，避免 `./pure/../adapters/db.js` 被正規化為無前綴字串後失配 `./adapters`。
  return `./${norm}`;
}

function normalizePackageOrSubpath(specifier, { minDepth = 0, prefix = "" } = {}) {
  const segs = specifier.split("/");
  if (!segs.some((seg) => seg === "" || seg === "." || seg === "..")) {
    return { ok: true, normalized: `${prefix}${specifier}` };
  }
  const stack = [];
  for (const seg of segs) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      if (stack.length <= minDepth) {
        return {
          ok: false,
          reason: "dot-segment traversal escaping package or subpath root is rejected",
        };
      }
      stack.pop();
      continue;
    }
    stack.push(seg);
  }
  if (stack.length === 0 || (minDepth > 0 && stack.length <= minDepth)) {
    return {
      ok: false,
      reason: "dot-segment traversal escaping package or subpath root is rejected",
    };
  }
  return { ok: true, normalized: `${prefix}${stack.join("/")}` };
}

function prepareModuleSpecifier(rawSpecifier) {
  if (rawSpecifier.includes("\0")) {
    return { ok: false, reason: "contains NUL byte" };
  }
  // WHATWG URL 解析會先剝除前後 C0 控制字元與空白（如 `" data:text/javascript,..."`），必須以剝除後字串檢查。
  const urlTrimmed = rawSpecifier.replace(
    /^[\u0000-\u0020]+|[\u0000-\u0020]+$/g,
    ""
  );
  const qIdx = urlTrimmed.indexOf("?");
  // Node.js package.json imports 別名以 `#` 開頭（如 `#adapters/db`），必須略過首字元再剝除 URL fragment。
  const hIdx = urlTrimmed.indexOf("#", urlTrimmed.startsWith("#") ? 1 : 0);
  let cut = urlTrimmed.length;
  if (qIdx !== -1 && qIdx < cut) cut = qIdx;
  if (hIdx !== -1 && hIdx < cut) cut = hIdx;
  const withoutQueryHash = urlTrimmed.slice(0, cut);

  const slashBeforeDecode = withoutQueryHash.replace(/\\/g, "/");
  const isFileScheme = /^file:/i.test(withoutQueryHash);
  const isNodeScheme = /^node:/i.test(withoutQueryHash);
  const hasPercent = withoutQueryHash.includes("%");
  const shouldDecodePercent =
    hasPercent &&
    (isRelativeModuleSpecifier(slashBeforeDecode) ||
      slashBeforeDecode.startsWith("/") ||
      isFileScheme ||
      isNodeScheme ||
      /^%2e/i.test(withoutQueryHash) ||
      /%2f|%5c|%00/i.test(withoutQueryHash));

  let decoded = withoutQueryHash;
  if (shouldDecodePercent) {
    if (/%5c/i.test(withoutQueryHash)) {
      return {
        ok: false,
        reason: "percent-encoded backslash traversal is rejected",
      };
    }
    try {
      decoded = decodeURIComponent(withoutQueryHash);
    } catch {
      return { ok: false, reason: "malformed percent-encoding" };
    }
    if (decoded.includes("\0")) {
      return { ok: false, reason: "decoded specifier contains NUL byte" };
    }
  }

  let normalized = decoded.replace(/\\/g, "/");
  const isRelative = isRelativeModuleSpecifier(normalized);
  if (isRelative) {
    normalized = normalizeRelativePosix(normalized);
  } else if (/^file:/i.test(normalized)) {
    const schemeRest = normalized.slice(5);
    if (schemeRest.startsWith("//")) {
      const afterSlashes = schemeRest.slice(2);
      const slashIdx = afterSlashes.indexOf("/");
      if (slashIdx !== -1) {
        const authority = afterSlashes.slice(0, slashIdx);
        const rawPath = afterSlashes.slice(slashIdx);
        normalized = `file://${authority}${path.posix.normalize(rawPath)}`;
      }
    } else {
      normalized = `file:${path.posix.normalize(schemeRest)}`;
    }
  } else if (/^node:/i.test(normalized)) {
    // 內建模組 `node:` 路徑絕不應含 `.`、`..` 或空片段（如 `node:path/../fs`、`node:./fs`），直接 fail-closed 拒收。
    const nodeRest = normalized.slice(5);
    const nodeSegs = nodeRest.split("/");
    if (
      nodeRest === "" ||
      nodeSegs.some((seg) => seg === "" || seg === "." || seg === "..")
    ) {
      return {
        ok: false,
        reason: "dot-segment or empty-segment traversal in node: specifier is rejected",
      };
    }
  } else if (normalized.startsWith("/")) {
    normalized = path.posix.normalize(normalized);
  } else if (normalized.startsWith("#")) {
    const subpathResult = normalizePackageOrSubpath(normalized.slice(1), {
      minDepth: 0,
      prefix: "#",
    });
    if (!subpathResult.ok) return subpathResult;
    normalized = subpathResult.normalized;
  } else if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(normalized)) {
    // 正規化 bare／scoped 套件子路徑的 `.`、`..` 與空片段（如 `fs/..//child_process`、`@app/pure/../infra`），
    // 若 `..` 企圖越出頂層或 `@scope` 根層則直接拒收。
    const pkgResult = normalizePackageOrSubpath(normalized, {
      minDepth: normalized.startsWith("@") ? 1 : 0,
    });
    if (!pkgResult.ok) return pkgResult;
    normalized = pkgResult.normalized;
  }

  return { ok: true, urlTrimmed, normalized, isRelative };
}

function matchesAllowedImport(normalizedSpec, allowedPatterns) {
  const slashSpec = normalizedSpec.replace(/\\/g, "/");
  for (const rawAllow of allowedPatterns) {
    let allow = rawAllow.trim().replace(/\\/g, "/");
    if (!allow) continue;
    if (allow.endsWith(":")) {
      if (slashSpec.toLowerCase().startsWith(allow.toLowerCase())) {
        return true;
      }
      continue;
    }
    if (isRelativeModuleSpecifier(allow)) {
      allow = normalizeRelativePosix(allow);
    }
    if (allow.length > 1 && allow.endsWith("/") && allow !== "./") {
      allow = allow.replace(/\/+$/, "");
    }
    if (slashSpec === allow || slashSpec.startsWith(`${allow}/`)) {
      return true;
    }
  }
  return false;
}

function matchesForbiddenImport(
  specifier,
  forbiddenPatterns,
  { allowedPatterns = [], filePath = null, boundaryRoot = null } = {}
) {
  const prepared = prepareModuleSpecifier(specifier);
  if (!prepared.ok) {
    return "malformed-specifier";
  }
  const { urlTrimmed, normalized: normalizedSpec, isRelative: specIsRelative } =
    prepared;
  if (matchesAllowedImport(normalizedSpec, allowedPatterns)) {
    return null;
  }

  const strippedSpec = normalizedSpec.startsWith("node:")
    ? normalizedSpec.slice("node:".length)
    : normalizedSpec;

  for (const rawPattern of forbiddenPatterns) {
    const slashPattern = rawPattern.trim().replace(/\\/g, "/");
    if (!slashPattern) continue;
    const patternIsRelative = isRelativeModuleSpecifier(slashPattern);
    const pattern = patternIsRelative
      ? path.posix.normalize(slashPattern)
      : slashPattern;

    // 解析相對路徑規則（如 `--forbidden-imports ./adapters` 或 `../adapters`），確保子目錄內的 `../adapters/db.js` 或 `../../adapters/db.js` 均無法繞過。
    if (patternIsRelative && specIsRelative && filePath !== null) {
      const anchor = boundaryRoot
        ? path.resolve(boundaryRoot)
        : path.dirname(path.resolve(filePath));
      const forbiddenTarget = stripKnownSourceExt(path.resolve(anchor, pattern));
      const specTarget = stripKnownSourceExt(
        path.resolve(path.dirname(path.resolve(filePath)), normalizedSpec)
      );
      if (
        specTarget === forbiddenTarget ||
        !isPathOutsideRoot(forbiddenTarget, specTarget)
      ) {
        return rawPattern;
      }
    } else if (
      patternIsRelative === specIsRelative &&
      (path.posix.normalize(normalizedSpec) === pattern ||
        path.posix.normalize(normalizedSpec).startsWith(`${pattern}/`))
    ) {
      return rawPattern;
    }

    if (
      pattern.startsWith("node:") &&
      !specIsRelative &&
      !normalizedSpec.startsWith("/")
    ) {
      const barePattern = pattern.slice("node:".length);
      if (
        strippedSpec === barePattern ||
        strippedSpec.startsWith(`${barePattern}/`)
      ) {
        return rawPattern;
      }
    }
    if (
      !patternIsRelative &&
      !pattern.startsWith("node:") &&
      normalizedSpec.startsWith("node:") &&
      (strippedSpec === pattern || strippedSpec.startsWith(`${pattern}/`))
    ) {
      return rawPattern;
    }
  }

  // 預設拒絕所有非 `node:` 的 URI scheme 模組路徑（如 `data:`、`file:`、`http:`、`https:`、`blob:`、`bun:`，含大小寫與前導空白變體）。
  const schemeMatch = urlTrimmed.match(/^([A-Za-z][A-Za-z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== "node" || !specifier.startsWith("node:")) {
      return `${scheme}:`;
    }
  }
  return null;
}

function escapesPureBoundary(filePath, normalizedSpecifier, boundaryRoot) {
  if (!boundaryRoot || !isRelativeModuleSpecifier(normalizedSpecifier)) {
    return false;
  }
  const resolvedRoot = path.resolve(boundaryRoot);
  const resolvedTarget = path.resolve(
    path.dirname(path.resolve(filePath)),
    normalizedSpecifier
  );
  // 使用 `rel === ".."` 或 `rel.startsWith(".." + path.sep)`，避免把純目錄內合法的 `..data/foo.ts` 子目錄誤判為逃逸。
  return isPathOutsideRoot(resolvedRoot, resolvedTarget);
}

function getGlobalReceiverChainNames(tokens, receiverIdx) {
  const names = [];
  let cur = receiverIdx;
  while (cur >= 0) {
    const tok = tokens[cur];
    if (tok?.type !== "ident" || !GLOBAL_RECEIVERS.has(tok.value)) {
      return null;
    }
    names.push(tok.value);
    const before = tokens[cur - 1];
    if (
      before?.type === "punct" &&
      (before.value === "." || before.value === "?.")
    ) {
      cur -= 2;
      continue;
    }
    names.reverse();
    return names;
  }
  return null;
}

function isGlobalReceiverChain(tokens, receiverIdx) {
  return getGlobalReceiverChainNames(tokens, receiverIdx) !== null;
}

function isAmbientGlobalReference(tokens, idx, braceStack = null) {
  const tok = tokens[idx];
  const prev = tokens[idx - 1];
  const next = tokens[idx + 1];

  if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) {
    return isGlobalReceiverChain(tokens, idx - 2);
  }
  const beforePrev = tokens[idx - 2];
  const prevIsMemberProp =
    beforePrev?.type === "punct" &&
    (beforePrev.value === "." || beforePrev.value === "?.");
  // 排除成員屬性（如 `action.type`、`obj.const`）與跨行 ASI（如 `const x = type\nfetch(...)`），避免後續全域參考被誤當作宣告名稱豁免。
  if (
    prev?.type === "ident" &&
    !prev.escaped &&
    !prevIsMemberProp &&
    prev.endLine === tok.line
  ) {
    if (
      prev.value === "function" ||
      prev.value === "const" ||
      prev.value === "let" ||
      prev.value === "var" ||
      prev.value === "class" ||
      prev.value === "interface" ||
      prev.value === "import"
    ) {
      return false;
    }
    const inModuleSpecifiers =
      Array.isArray(braceStack) &&
      braceStack[braceStack.length - 1] === "module_specifiers";
    const beforeBeforePrev = tokens[idx - 3];
    const beforePrevIsMemberProp =
      beforeBeforePrev?.type === "punct" &&
      (beforeBeforePrev.value === "." || beforeBeforePrev.value === "?.");
    if (prev.value === "type") {
      // `type` 為上下文關鍵字，僅在真正的型別宣告／匯入匯出標頭位置豁免，絕不放行 `const x = type`。
      if (
        !beforePrev ||
        (beforePrev.type === "punct" &&
          (beforePrev.value === ";" ||
            beforePrev.value === "{" ||
            beforePrev.value === "}" ||
            (beforePrev.value === "," && inModuleSpecifiers))) ||
        (beforePrev.type === "ident" &&
          !beforePrev.escaped &&
          !beforePrevIsMemberProp &&
          (beforePrev.value === "export" ||
            beforePrev.value === "declare" ||
            beforePrev.value === "import"))
      ) {
        return false;
      }
    }
    if (prev.value === "as") {
      // `as` 亦為上下文關鍵字，僅於模組具名／星號別名或可結束運算式之後（型別斷言目標）豁免。
      const isStarImportAlias =
        beforePrev?.type === "punct" &&
        beforePrev.value === "*" &&
        beforeBeforePrev?.type === "ident" &&
        !beforeBeforePrev.escaped &&
        (beforeBeforePrev.value === "import" ||
          beforeBeforePrev.value === "export") &&
        tokens[idx - 4]?.value !== "." &&
        tokens[idx - 4]?.value !== "?.";
      if (
        inModuleSpecifiers ||
        isStarImportAlias ||
        canEndExpression(tokens, idx - 2)
      ) {
        return false;
      }
    }
  }
  // 物件字面值鍵名 `{ fetch: stub }` 或型別屬性 `{ process?: string }`
  if (
    ((next?.type === "punct" && next.value === ":") ||
      (next?.type === "punct" &&
        next.value === "?" &&
        tokens[idx + 2]?.value === ":")) &&
    prev?.type === "punct" &&
    (prev.value === "{" ||
      prev.value === "," ||
      prev.value === ";" ||
      prev.value === "(")
  ) {
    return false;
  }
  return true;
}

function findMatchingCloseParen(tokens, openParenIdx) {
  let depth = 1;
  for (let k = openParenIdx + 1; k < tokens.length; k += 1) {
    if (tokens[k].type === "punct" && tokens[k].value === "(") depth += 1;
    else if (tokens[k].type === "punct" && tokens[k].value === ")") {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

/**
 * 僅在類別主體／物件字面值／型別主體成員起點（前方僅含成員修飾詞且緊接 `{` / `;` / `,` / `}`）才視為方法定義或簽章，
 * 避免 `fetch("x")\n{}` 等呼叫後接 ASI 區塊被誤判為方法而漏報。
 */
function isMethodSignatureOrDefinition(tokens, identIdx, openParenIdx, braceStack) {
  if (openParenIdx === -1) return false;
  // 可選鏈呼叫 `fetch?.("x")` 絕對不是方法定義。
  if (
    tokens[identIdx + 1]?.type === "punct" &&
    tokens[identIdx + 1].value === "?."
  ) {
    return false;
  }
  const enclosingBrace =
    braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
  if (
    enclosingBrace !== "class_body" &&
    enclosingBrace !== "object_literal" &&
    enclosingBrace !== "type_body"
  ) {
    return false;
  }

  let leadIdx = identIdx - 1;
  while (
    leadIdx >= 0 &&
    tokens[leadIdx].type === "ident" &&
    !tokens[leadIdx].escaped &&
    METHOD_MODIFIERS.has(tokens[leadIdx].value)
  ) {
    leadIdx -= 1;
  }
  if (tokens[leadIdx]?.type === "punct" && tokens[leadIdx].value === "*") {
    leadIdx -= 1;
    while (
      leadIdx >= 0 &&
      tokens[leadIdx].type === "ident" &&
      !tokens[leadIdx].escaped &&
      METHOD_MODIFIERS.has(tokens[leadIdx].value)
    ) {
      leadIdx -= 1;
    }
  }
  const leadTok = tokens[leadIdx];
  const hasExplicitMemberBoundary =
    leadTok?.type === "punct" &&
    (leadTok.value === "{" ||
      leadTok.value === ";" ||
      leadTok.value === "," ||
      leadTok.value === "}");
  // 允許 class／型別主體內無分號成員換行（ASI）後的方法宣告或簽章，但拒絕未結束運算子或同行前綴運算元。
  const hasAsiMemberBoundary =
    (enclosingBrace === "class_body" || enclosingBrace === "type_body") &&
    leadTok !== undefined &&
    leadTok.endLine < tokens[leadIdx + 1].line &&
    (leadTok.type === "number" ||
      leadTok.type === "string" ||
      leadTok.type === "tpl_tail" ||
      leadTok.type === "regex" ||
      (leadTok.type === "punct" &&
        (leadTok.value === ")" ||
          leadTok.value === "]" ||
          leadTok.value === ">" ||
          leadTok.value === "!" ||
          leadTok.value === "++" ||
          leadTok.value === "--")) ||
      (leadTok.type === "ident" &&
        (leadTok.escaped ||
          (!REGEX_PRECEDING_KEYWORDS.has(leadTok.value) &&
            leadTok.value !== "as" &&
            leadTok.value !== "extends" &&
            leadTok.value !== "satisfies" &&
            leadTok.value !== "keyof" &&
            leadTok.value !== "infer"))));
  if (!hasExplicitMemberBoundary && !hasAsiMemberBoundary) {
    return false;
  }

  const closeParenIdx = findMatchingCloseParen(tokens, openParenIdx);
  if (closeParenIdx === -1) return false;

  const afterClose = tokens[closeParenIdx + 1];
  return (
    afterClose?.type === "punct" &&
    (afterClose.value === "{" || afterClose.value === ":")
  );
}

function findCallParenIndex(tokens, identIdx) {
  let cursor = identIdx + 1;
  if (tokens[cursor]?.type === "punct" && tokens[cursor].value === "?.") {
    cursor += 1;
  }
  if (tokens[cursor]?.type === "punct" && tokens[cursor].value === "<") {
    let depth = 1;
    cursor += 1;
    while (cursor < tokens.length && depth > 0) {
      if (tokens[cursor].type === "punct" && tokens[cursor].value === "<") {
        depth += 1;
      } else if (
        tokens[cursor].type === "punct" &&
        tokens[cursor].value === ">"
      ) {
        depth -= 1;
      } else if (
        tokens[cursor].type === "punct" &&
        (tokens[cursor].value === ";" || tokens[cursor].value === "{")
      ) {
        return -1;
      }
      cursor += 1;
    }
  }
  if (tokens[cursor]?.type === "punct" && tokens[cursor].value === "(") {
    return cursor;
  }
  return -1;
}

function matchesDottedSegments(tokens, startIdx, segments) {
  let cursor = startIdx;
  for (let s = 0; s < segments.length; s += 1) {
    if (tokens[cursor]?.type !== "ident" || tokens[cursor].value !== segments[s]) {
      return -1;
    }
    if (s + 1 < segments.length) {
      const dot = tokens[cursor + 1];
      if (dot?.type !== "punct" || (dot.value !== "." && dot.value !== "?.")) {
        return -1;
      }
      cursor += 2;
    }
  }
  return cursor;
}

function canPrecedeInterfaceDeclaration(tokens, ifaceIdx, enclosingBraceKind) {
  if (
    enclosingBraceKind === "object_literal" ||
    enclosingBraceKind === "class_body" ||
    enclosingBraceKind === "module_specifiers"
  ) {
    return false;
  }
  const tok = tokens[ifaceIdx];
  const prev = tokens[ifaceIdx - 1];
  if (!prev) return true;
  if (
    prev.type === "punct" &&
    (prev.value === ";" || prev.value === "{" || prev.value === "}")
  ) {
    return true;
  }
  if (
    prev.type === "ident" &&
    !prev.escaped &&
    (prev.value === "export" || prev.value === "declare")
  ) {
    return canPrecedeInterfaceDeclaration(tokens, ifaceIdx - 1, enclosingBraceKind);
  }
  // ASI 換行語句邊界（前一行必須已結束完整語句，不可為 `.`、`=`、`(` 等未完運算子）。
  if (prev.endLine < tok.line) {
    if (
      prev.type === "punct" &&
      (prev.value === "." ||
        prev.value === "?." ||
        OBJECT_EXPR_PRECEDING_PUNCT.has(prev.value) ||
        prev.value === ":")
    ) {
      return false;
    }
    return true;
  }
  return false;
}

/**
 * 驗證 `interface` 後方是否為合法的 TypeScript 介面宣告標頭 `interface <Ident>[<...>][extends ...] {`，
 * 若成功則回傳介面本體 `{` 的索引，否則回傳 -1（阻擋 `{ interface: ... }` 與 `class C { interface = ... }` 誤吞執行期程式碼）。
 */
function findInterfaceBodyOpenBrace(tokens, ifaceIdx) {
  const ifaceTok = tokens[ifaceIdx];
  const nameTok = tokens[ifaceIdx + 1];
  if (
    nameTok?.type !== "ident" ||
    nameTok.line !== ifaceTok.line ||
    nameTok.value === "in" ||
    nameTok.value === "instanceof"
  ) {
    return -1;
  }

  let angleDepth = 0;
  let bracketDepth = 0;
  let sawExtends = false;
  for (let k = ifaceIdx + 2; k < tokens.length; k += 1) {
    const cur = tokens[k];
    if (cur.type === "punct") {
      if (cur.value === "<") {
        angleDepth += 1;
        continue;
      }
      if (cur.value === ">") {
        if (angleDepth === 0) return -1;
        angleDepth -= 1;
        continue;
      }
      if (angleDepth > 0) continue;

      if (cur.value === "[") {
        if (!sawExtends) return -1;
        bracketDepth += 1;
        continue;
      }
      if (cur.value === "]") {
        if (bracketDepth === 0) return -1;
        bracketDepth -= 1;
        continue;
      }
      if (bracketDepth > 0) continue;

      if (cur.value === "{") {
        return k;
      }
      if (sawExtends && (cur.value === "." || cur.value === ",")) {
        continue;
      }
      return -1;
    }

    if (angleDepth > 0 || bracketDepth > 0) continue;
    if (cur.type === "ident") {
      if (!cur.escaped && cur.value === "extends") {
        if (sawExtends) return -1;
        sawExtends = true;
        continue;
      }
      if (sawExtends) continue;
    }
    return -1;
  }
  return -1;
}

/**
 * 建立位於 `interface Name { ... }`、`import ... from "..."` 或 `export ... from "..."` 內部的 token 索引集合，
 * 避免純型別介面欄位（如 `interface Port { process: string }`）被誤判為讀取執行期全域變數。
 */
function computeTypeOnlyTokenIndices(tokens) {
  const typeOnly = new Set();
  const braceStack = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];

    if (tok.type === "punct" && tok.value === "{") {
      braceStack.push(tok.braceKind ?? "statement_block");
      continue;
    }
    if (tok.type === "punct" && tok.value === "}") {
      if (braceStack.length > 0) braceStack.pop();
      continue;
    }

    const enclosingBraceKind =
      braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;

    // `interface Foo ... { ... }`（僅限語句／export／declare 位置且緊接合法介面名稱與標頭）
    if (
      tok.type === "ident" &&
      !tok.escaped &&
      tok.value === "interface" &&
      canPrecedeInterfaceDeclaration(tokens, i, enclosingBraceKind)
    ) {
      const openBraceIdx = findInterfaceBodyOpenBrace(tokens, i);
      if (openBraceIdx !== -1) {
        for (let h = i + 1; h <= openBraceIdx; h += 1) {
          typeOnly.add(h);
        }
        let depth = 1;
        let k = openBraceIdx + 1;
        while (k < tokens.length && depth > 0) {
          if (tokens[k].type === "punct" && tokens[k].value === "{") depth += 1;
          else if (tokens[k].type === "punct" && tokens[k].value === "}") {
            depth -= 1;
          }
          typeOnly.add(k);
          k += 1;
        }
      }
    }

    // `import ... from "..."` 或 `export ... from "..."` 的匯入／轉出子句標頭（避免 `import { fetch } from "./pure.js"` 被誤判為全域 `fetch`，但保留無 `from` 的 `export { fetch }` 檢查，並對無分號 ASI 語句立即中止前瞻）
    if (
      tok.type === "ident" &&
      !tok.escaped &&
      (tok.value === "import" || tok.value === "export") &&
      prev?.value !== "." &&
      prev?.value !== "?." &&
      tokens[i + 1]?.value !== "(" &&
      tokens[i + 1]?.type !== "string" &&
      !(
        tok.value === "export" &&
        tokens[i + 1]?.type === "ident" &&
        !tokens[i + 1].escaped &&
        tokens[i + 1].value === "default"
      )
    ) {
      let braceDepth = 0;
      let fromIdx = -1;
      for (let k = i + 1; k < tokens.length; k += 1) {
        const cur = tokens[k];
        if (braceDepth > 0) {
          if (cur.type === "punct" && cur.value === "{") {
            // 合法匯入／轉出清單不存在巢狀 `{`，立即放棄前瞻以免跨入一般區塊。
            break;
          }
          if (cur.type === "punct" && cur.value === "}") {
            braceDepth -= 1;
            const afterClose = tokens[k + 1];
            if (
              afterClose?.type !== "ident" ||
              afterClose.escaped ||
              afterClose.value !== "from"
            ) {
              // 例如無分號 `export { fetch }\nimport { a } from "./b"`，`}` 後未緊接 `from` 即非 `from` 子句。
              break;
            }
            continue;
          }
          if (cur.type === "punct" && cur.value !== ",") {
            break;
          }
          continue;
        }

        if (cur.type === "ident" && !cur.escaped && cur.value === "from") {
          if (tokens[k + 1]?.type === "string") {
            fromIdx = k + 1;
          }
          break;
        }

        if (cur.type === "punct") {
          if (cur.value === "{") {
            braceDepth = 1;
            continue;
          }
          if (cur.value === "*" && (k === i + 1 || tokens[k - 1]?.value === "type" || tokens[k - 1]?.value === ",")) {
            const afterStar = tokens[k + 1];
            if (afterStar?.type === "ident" && !afterStar.escaped && afterStar.value === "from") {
              continue;
            }
            if (
              afterStar?.type === "ident" &&
              !afterStar.escaped &&
              afterStar.value === "as" &&
              (tokens[k + 2]?.type === "ident" || tokens[k + 2]?.type === "string") &&
              tokens[k + 3]?.type === "ident" &&
              !tokens[k + 3].escaped &&
              tokens[k + 3].value === "from"
            ) {
              k += 2;
              continue;
            }
            break;
          }
          if (cur.value === "," && tok.value === "import") {
            continue;
          }
          break;
        }

        if (cur.type === "ident") {
          if (
            k === i + 1 &&
            !cur.escaped &&
            cur.value === "type" &&
            (tokens[k + 1]?.value === "{" ||
              tokens[k + 1]?.value === "*" ||
              tokens[k + 1]?.type === "ident")
          ) {
            continue;
          }
          if (
            tok.value === "import" &&
            (tokens[k + 1]?.value === "," ||
              (tokens[k + 1]?.type === "ident" &&
                !tokens[k + 1].escaped &&
                tokens[k + 1].value === "from"))
          ) {
            continue;
          }
          break;
        }

        break;
      }
      if (fromIdx !== -1) {
        for (let m = i; m <= fromIdx; m += 1) {
          typeOnly.add(m);
        }
      }
    }
  }

  return typeOnly;
}

export function scanPureBoundarySource(
  source,
  filePath,
  {
    forbiddenImports = DEFAULT_FORBIDDEN_IMPORTS,
    allowedImports = [],
    forbiddenGlobals = DEFAULT_FORBIDDEN_GLOBALS,
    boundaryRoot = null,
    disallowParentEscape = false,
  } = {}
) {
  const lines = source.split(/\r\n|\r|\n|\u2028|\u2029/);
  const tokens = tokenizeModule(source);
  const typeOnlyIndices = computeTypeOnlyTokenIndices(tokens);
  const globalRules = parseGlobalRules(forbiddenGlobals);
  const isRequireBlockedByGlobalRule = (reqIdx) => {
    const prevTok = tokens[reqIdx - 1];
    const carrierTok =
      prevTok?.type === "punct" && (prevTok.value === "." || prevTok.value === "?.")
        ? tokens[reqIdx - 2]
        : null;
    const carrierName =
      carrierTok?.type === "ident" && GLOBAL_RECEIVERS.has(carrierTok.value)
        ? carrierTok.value
        : null;
    return globalRules.some((rule) => {
      if (rule.mode === "member") return false;
      if (rule.segments.length === 1 && rule.segments[0] === "require") {
        return true;
      }
      if (
        carrierName &&
        rule.segments.length === 1 &&
        rule.segments[0] === carrierName &&
        rule.mode !== "call"
      ) {
        return true;
      }
      if (
        carrierName &&
        rule.segments.length === 2 &&
        rule.segments[0] === carrierName &&
        rule.segments[1] === "require"
      ) {
        return true;
      }
      return false;
    });
  };
  const violations = [];
  const snippetAt = (lineNo) => (lines[lineNo - 1] ?? "").trim();

  const checkSpecifier = (specTok, kindLabel) => {
    const specifier = specTok.literalValue;
    if (typeof specifier !== "string") {
      violations.push({
        rule: "non-literal-dynamic-import",
        file: filePath,
        line: specTok.line,
        column: specTok.column,
        snippet: snippetAt(specTok.line),
        message: `${kindLabel} contains an undecodable or non-literal module specifier ${specTok.value}.`,
        remediation: REMEDIATION_DYNAMIC_NON_LITERAL,
      });
      return;
    }

    const prepared = prepareModuleSpecifier(specifier);
    if (!prepared.ok) {
      violations.push({
        rule: "forbidden-import",
        file: filePath,
        line: specTok.line,
        column: specTok.column,
        snippet: snippetAt(specTok.line),
        message: `Pure module uses malformed or unsafe ${kindLabel} \`${specifier}\` (${prepared.reason}).`,
        remediation: REMEDIATION_FORBIDDEN_IMPORT,
      });
      return;
    }

    if (
      disallowParentEscape &&
      escapesPureBoundary(filePath, prepared.normalized, boundaryRoot)
    ) {
      violations.push({
        rule: "relative-import-escape",
        file: filePath,
        line: specTok.line,
        column: specTok.column,
        snippet: snippetAt(specTok.line),
        message: `${kindLabel} \`${specifier}\` escapes the pure boundary directory.`,
        remediation: REMEDIATION_RELATIVE_ESCAPE,
      });
      return;
    }

    const matchedRule = matchesForbiddenImport(specifier, forbiddenImports, {
      allowedPatterns: allowedImports,
      filePath,
      boundaryRoot,
    });
    if (matchedRule) {
      violations.push({
        rule: "forbidden-import",
        file: filePath,
        line: specTok.line,
        column: specTok.column,
        snippet: snippetAt(specTok.line),
        message: `Pure module uses forbidden ${kindLabel} \`${specifier}\` (matched rule \`${matchedRule}\`).`,
        remediation: REMEDIATION_FORBIDDEN_IMPORT,
      });
    }
  };

  const braceStack = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const prevPrev = tokens[i - 2];
    const next = tokens[i + 1];

    if (tok.type === "punct" && tok.value === "{") {
      braceStack.push(tok.braceKind ?? "statement_block");
      continue;
    }

    if (tok.type === "punct" && tok.value === "}") {
      if (braceStack.length > 0) braceStack.pop();
      continue;
    }

    if (tok.type === "malformed_escape") {
      violations.push({
        rule: "malformed-identifier-escape",
        file: filePath,
        line: tok.line,
        column: tok.column,
        snippet: snippetAt(tok.line),
        message: `Malformed Unicode escape sequence \`${tok.value}\` in pure module token stream.`,
        remediation: REMEDIATION_MALFORMED_ESCAPE,
      });
      continue;
    }

    // 0. 阻擋 `globalThis[...]` 計算屬性反射，以及 `const { fetch: f } = globalThis` / `const g = globalThis` 等全域物件解構與別名繞過；
    // 僅在直接靜態點號存取（如 `globalThis.Math` 或 `globalThis.fetch`）時交由後方屬性 token 判定。
    if (
      tok.type === "ident" &&
      GLOBAL_RECEIVERS.has(tok.value) &&
      !typeOnlyIndices.has(i) &&
      isAmbientGlobalReference(tokens, i, braceStack)
    ) {
      const callParenIdx = findCallParenIndex(tokens, i);
      if (
        callParenIdx !== -1 &&
        isMethodSignatureOrDefinition(tokens, i, callParenIdx, braceStack)
      ) {
        continue;
      }

      const isDirectStaticPropAccess =
        next?.type === "punct" &&
        (next.value === "." || next.value === "?.") &&
        tokens[i + 2]?.type === "ident";

      if (!isDirectStaticPropAccess) {
        const bracketAfterGlobal =
          (next?.type === "punct" && next.value === "[") ||
          (next?.type === "punct" &&
            next.value === "?." &&
            tokens[i + 2]?.type === "punct" &&
            tokens[i + 2].value === "[");
        violations.push({
          rule: "forbidden-global",
          file: filePath,
          line: tok.line,
          column: tok.column,
          snippet: snippetAt(tok.line),
          message: bracketAfterGlobal
            ? `Computed bracket access on global object \`${tok.value}[...]\` cannot be statically verified pure.`
            : `Aliasing, destructuring, or passing global object \`${tok.value}\` as a value cannot be statically verified pure.`,
          remediation: REMEDIATION_FORBIDDEN_GLOBAL,
        });
        continue;
      }
    }

    // 1. 動態 `import(...)` 與靜態 `import ... from "..."` / `import "..."`
    if (
      tok.type === "ident" &&
      tok.value === "import" &&
      prev?.value !== "." &&
      prev?.value !== "?."
    ) {
      if (next?.type === "punct" && next.value === "(") {
        // 排除型別介面成員（`interface Port { import(name): unknown }`）與物件／類別方法定義（`{ import(name) {} }`）
        if (
          typeOnlyIndices.has(i) ||
          isMethodSignatureOrDefinition(tokens, i, i + 1, braceStack)
        ) {
          continue;
        }
        const argTok = tokens[i + 2];
        const closeTok = tokens[i + 3];
        if (
          argTok?.type === "string" &&
          argTok.literalValue !== null &&
          closeTok?.type === "punct" &&
          (closeTok.value === ")" || closeTok.value === ",")
        ) {
          checkSpecifier(argTok, "dynamic import()");
        } else {
          violations.push({
            rule: "non-literal-dynamic-import",
            file: filePath,
            line: tok.line,
            column: tok.column,
            snippet: snippetAt(tok.line),
            message:
              "Non-literal dynamic `import(...)` inside a pure module cannot be statically verified pure.",
            remediation: REMEDIATION_DYNAMIC_NON_LITERAL,
          });
        }
        continue;
      }

      if (next?.type === "string") {
        checkSpecifier(next, "side-effect import");
        continue;
      }

      let braceDepth = 0;
      for (let k = i + 1; k < tokens.length; k += 1) {
        const cur = tokens[k];
        if (cur.type === "punct" && cur.value === "{") braceDepth += 1;
        else if (cur.type === "punct" && cur.value === "}") {
          if (braceDepth > 0) braceDepth -= 1;
        } else if (
          braceDepth === 0 &&
          cur.type === "ident" &&
          cur.value === "from" &&
          tokens[k + 1]?.type === "string"
        ) {
          checkSpecifier(tokens[k + 1], "static import");
          break;
        } else if (
          braceDepth === 0 &&
          cur.type === "punct" &&
          (cur.value === ";" ||
            cur.value === "=" ||
            cur.value === ":" ||
            cur.value === "<")
        ) {
          break;
        }
      }
      continue;
    }

    // 2. Re-export `export ... from "<specifier>"`
    if (
      tok.type === "ident" &&
      tok.value === "export" &&
      prev?.value !== "." &&
      prev?.value !== "?."
    ) {
      let braceDepth = 0;
      for (let k = i + 1; k < tokens.length; k += 1) {
        const cur = tokens[k];
        if (cur.type === "punct" && cur.value === "{") braceDepth += 1;
        else if (cur.type === "punct" && cur.value === "}") {
          if (braceDepth > 0) braceDepth -= 1;
        } else if (
          braceDepth === 0 &&
          cur.type === "ident" &&
          cur.value === "from" &&
          tokens[k + 1]?.type === "string"
        ) {
          checkSpecifier(tokens[k + 1], "re-export");
          break;
        } else if (
          braceDepth === 0 &&
          ((cur.type === "punct" && cur.value === ";") ||
            (cur.type === "ident" &&
              (cur.value === "const" ||
                cur.value === "let" ||
                cur.value === "var" ||
                cur.value === "function" ||
                cur.value === "class" ||
                cur.value === "interface" ||
                cur.value === "enum")))
        ) {
          break;
        }
      }
      continue;
    }

    // 2.5. 偵測 `<globalReceiver>.module` 與裸全域 `module`（如 `module["require"]("fs")`、`const m = module`）；
    // 僅放行非可選鏈且未跳脫的靜態 `module.exports` 寫入／存取，`.require` / `?.require` 交由區段 3 統一報告。
    const isModuleBlockedByGlobalRule = (hasMemberAfter) =>
      globalRules.some((rule) => {
        if (rule.segments.length !== 1) return false;
        const seg = rule.segments[0];
        if (seg === "module") {
          if (rule.mode === "call") return false;
          return rule.mode === "member" ? hasMemberAfter : true;
        }
        if (seg === "require") {
          return rule.mode !== "member";
        }
        return false;
      });
    const globalModuleReceivers =
      tok.type === "ident" &&
      tok.value === "module" &&
      !typeOnlyIndices.has(i) &&
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.")
        ? getGlobalReceiverChainNames(tokens, i - 2)
        : null;
    if (globalModuleReceivers !== null) {
      const followedByStaticRequire =
        next?.type === "punct" &&
        (next.value === "." || next.value === "?.") &&
        tokens[i + 2]?.type === "ident" &&
        tokens[i + 2].value === "require";
      if (!followedByStaticRequire) {
        const hasMemberAfter =
          next?.type === "punct" &&
          (next.value === "." || next.value === "?." || next.value === "[");
        // `<globalReceiver>` 本身若在禁用清單中，區段 4 已會針對鏈上該接收者 token 舉報，此處僅處理 `module` 與 `require` 以避免重複違規。
        if (isModuleBlockedByGlobalRule(hasMemberAfter)) {
          violations.push({
            rule: "forbidden-global",
            file: filePath,
            line: tok.line,
            column: tok.column,
            snippet: snippetAt(tok.line),
            message: `Pure module accesses forbidden global \`${globalModuleReceivers.join(".")}.module\`.`,
            remediation: REMEDIATION_FORBIDDEN_GLOBAL,
          });
          continue;
        }
      }
    } else if (
      tok.type === "ident" &&
      tok.value === "module" &&
      !typeOnlyIndices.has(i) &&
      !(prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) &&
      isAmbientGlobalReference(tokens, i, braceStack)
    ) {
      const followedByStaticRequire =
        next?.type === "punct" &&
        (next.value === "." || next.value === "?.") &&
        tokens[i + 2]?.type === "ident" &&
        tokens[i + 2].value === "require";
      const isStaticModuleExports =
        next?.type === "punct" &&
        next.value === "." &&
        tokens[i + 2]?.type === "ident" &&
        !tokens[i + 2].escaped &&
        tokens[i + 2].value === "exports";
      if (!followedByStaticRequire && !isStaticModuleExports) {
        const hasMemberAfter =
          next?.type === "punct" &&
          (next.value === "." || next.value === "?." || next.value === "[");
        if (isModuleBlockedByGlobalRule(hasMemberAfter)) {
          violations.push({
            rule: "forbidden-global",
            file: filePath,
            line: tok.line,
            column: tok.column,
            snippet: snippetAt(tok.line),
            message:
              "Pure module accesses CommonJS `module` object (only `module.exports` is permitted).",
            remediation: REMEDIATION_FORBIDDEN_GLOBAL,
          });
          continue;
        }
      }
    }

    // 2.8. 保護 `import.meta`（含 `import?.meta`）免於計算屬性繞過與值別名外逸；
    // 僅允許直接靜態屬性讀取（如 `import.meta.url`），`.require` 仍交由區段 3 判定。
    if (
      tok.type === "ident" &&
      tok.value === "meta" &&
      !typeOnlyIndices.has(i) &&
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.") &&
      prevPrev?.type === "ident" &&
      prevPrev.value === "import" &&
      !typeOnlyIndices.has(i - 2) &&
      tokens[i - 3]?.value !== "." &&
      tokens[i - 3]?.value !== "?."
    ) {
      // 必須在跳過靜態屬性讀取（如 `import.meta.url` / `import.meta.env`）之前先檢查明確指定的 `import.meta*` 規則，
      // 避免預設放行靜態讀取的快路徑遮蔽使用者的 `--forbidden-globals import.meta` 或 `import.meta.env`。
      const importIdx = i - 2;
      let flaggedImportMetaRule = false;
      for (const rule of globalRules) {
        if (
          rule.segments.length < 2 ||
          rule.segments[0] !== "import" ||
          rule.segments[1] !== "meta"
        ) {
          continue;
        }
        const tailIdx = matchesDottedSegments(tokens, importIdx, rule.segments);
        if (tailIdx === -1) continue;
        const callParenIdx = findCallParenIndex(tokens, tailIdx);
        if (rule.mode === "call" && callParenIdx === -1) {
          continue;
        }
        const afterTail = tokens[tailIdx + 1];
        if (
          rule.mode === "member" &&
          !(
            afterTail?.type === "punct" &&
            (afterTail.value === "." ||
              afterTail.value === "?." ||
              afterTail.value === "[")
          )
        ) {
          continue;
        }
        violations.push({
          rule: "forbidden-global",
          file: filePath,
          line: tokens[importIdx].line,
          column: tokens[importIdx].column,
          snippet: snippetAt(tokens[importIdx].line),
          message: `Pure module accesses forbidden global \`${rule.raw}\`.`,
          remediation: REMEDIATION_FORBIDDEN_GLOBAL,
        });
        flaggedImportMetaRule = true;
        break;
      }

      const isDirectStaticPropAccess =
        next?.type === "punct" &&
        (next.value === "." || next.value === "?.") &&
        tokens[i + 2]?.type === "ident";

      if (isDirectStaticPropAccess && flaggedImportMetaRule) {
        continue;
      }

      if (!isDirectStaticPropAccess) {
        const bracketOpenIdx =
          next?.type === "punct" && next.value === "["
            ? i + 1
            : next?.type === "punct" &&
                next.value === "?." &&
                tokens[i + 2]?.type === "punct" &&
                tokens[i + 2].value === "["
              ? i + 2
              : -1;
        if (bracketOpenIdx !== -1) {
          if (!flaggedImportMetaRule) {
            violations.push({
              rule: "forbidden-global",
              file: filePath,
              line: tok.line,
              column: tok.column,
              snippet: snippetAt(tok.line),
              message:
                "Computed bracket access on `import.meta[...]` cannot be statically verified pure.",
              remediation: REMEDIATION_FORBIDDEN_GLOBAL,
            });
          }
          const keyTok = tokens[bracketOpenIdx + 1];
          const closeBracketTok = tokens[bracketOpenIdx + 2];
          if (
            keyTok?.type === "string" &&
            keyTok.literalValue === "require" &&
            closeBracketTok?.type === "punct" &&
            closeBracketTok.value === "]"
          ) {
            const callParenIdx = findCallParenIndex(tokens, bracketOpenIdx + 2);
            if (callParenIdx !== -1) {
              const argTok = tokens[callParenIdx + 1];
              const closeTok = tokens[callParenIdx + 2];
              if (
                argTok?.type === "string" &&
                argTok.literalValue !== null &&
                closeTok?.type === "punct" &&
                (closeTok.value === ")" || closeTok.value === ",")
              ) {
                checkSpecifier(argTok, "import.meta.require()");
              } else {
                violations.push({
                  rule: "non-literal-require",
                  file: filePath,
                  line: tok.line,
                  column: tok.column,
                  snippet: snippetAt(tok.line),
                  message:
                    'Non-literal `import.meta["require"](...)` inside a pure module cannot be statically verified pure.',
                  remediation: REMEDIATION_DYNAMIC_NON_LITERAL,
                });
              }
            }
          }
          continue;
        }

        if (flaggedImportMetaRule) {
          continue;
        }

        const isImportMetaBlockedByGlobalRule = globalRules.some((rule) => {
          if (rule.mode === "call" || rule.mode === "member") return false;
          if (rule.segments.length === 1 && rule.segments[0] === "require") {
            return true;
          }
          return (
            rule.segments.length === 2 &&
            rule.segments[0] === "import" &&
            rule.segments[1] === "meta"
          );
        });
        if (isImportMetaBlockedByGlobalRule) {
          violations.push({
            rule: "forbidden-global",
            file: filePath,
            line: tok.line,
            column: tok.column,
            snippet: snippetAt(tok.line),
            message:
              "Aliasing, destructuring, or passing `import.meta` as a value cannot be statically verified pure.",
            remediation: REMEDIATION_FORBIDDEN_GLOBAL,
          });
          continue;
        }
      }
    }

    // 3. CommonJS `require(...)`、`require?.(...)`、`globalThis.require(...)`、`module.require(...)`、`globalThis.module.require(...)` 與 `import.meta.require(...)`
    const isModuleRequire =
      tok.type === "ident" &&
      tok.value === "require" &&
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.") &&
      prevPrev?.type === "ident" &&
      prevPrev.value === "module" &&
      ((tokens[i - 3]?.value !== "." && tokens[i - 3]?.value !== "?.") ||
        ((tokens[i - 3]?.value === "." || tokens[i - 3]?.value === "?.") &&
          isGlobalReceiverChain(tokens, i - 4)));

    const isImportMetaRequire =
      tok.type === "ident" &&
      tok.value === "require" &&
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.") &&
      prevPrev?.type === "ident" &&
      prevPrev.value === "meta" &&
      tokens[i - 3]?.type === "punct" &&
      (tokens[i - 3].value === "." || tokens[i - 3].value === "?.") &&
      tokens[i - 4]?.type === "ident" &&
      tokens[i - 4].value === "import" &&
      tokens[i - 5]?.value !== "." &&
      tokens[i - 5]?.value !== "?.";

    if (
      tok.type === "ident" &&
      tok.value === "require" &&
      !typeOnlyIndices.has(i) &&
      (isAmbientGlobalReference(tokens, i, braceStack) ||
        isModuleRequire ||
        isImportMetaRequire)
    ) {
      const reqParenIdx = findCallParenIndex(tokens, i);
      if (
        reqParenIdx !== -1 &&
        !isMethodSignatureOrDefinition(tokens, i, reqParenIdx, braceStack)
      ) {
        const argTok = tokens[reqParenIdx + 1];
        const closeTok = tokens[reqParenIdx + 2];
        if (
          argTok?.type === "string" &&
          argTok.literalValue !== null &&
          closeTok?.type === "punct" &&
          (closeTok.value === ")" || closeTok.value === ",")
        ) {
          const prevViolationCount = violations.length;
          checkSpecifier(
            argTok,
            isImportMetaRequire ? "import.meta.require()" : "require()"
          );
          const specifierFlagged = violations.length > prevViolationCount;
          if (
            !specifierFlagged &&
            (isModuleRequire || isRequireBlockedByGlobalRule(i))
          ) {
            // 即使載入相對路徑（如 `require("./a.js")`、`globalThis.require("./a.js")`、`module.require("./helper")` 或 `import.meta.require("./helper")`），只要未在 checkSpecifier 報錯仍須遵循禁止全域 require 規則。
            violations.push({
              rule: "forbidden-global",
              file: filePath,
              line: tok.line,
              column: tok.column,
              snippet: snippetAt(tok.line),
              message: isModuleRequire
                ? "Pure module accesses CommonJS `module.require(...)`."
                : isImportMetaRequire
                  ? "Pure module accesses forbidden `import.meta.require(...)`."
                  : "Pure module accesses forbidden global `require(...)`.",
              remediation: REMEDIATION_FORBIDDEN_GLOBAL,
            });
          }
        } else {
          violations.push({
            rule: "non-literal-require",
            file: filePath,
            line: tok.line,
            column: tok.column,
            snippet: snippetAt(tok.line),
            message: isImportMetaRequire
              ? "Non-literal `import.meta.require(...)` inside a pure module cannot be statically verified pure."
              : "Non-literal `require(...)` inside a pure module cannot be statically verified pure.",
            remediation: REMEDIATION_DYNAMIC_NON_LITERAL,
          });
        }
        continue;
      }

      if (isModuleRequire) {
        violations.push({
          rule: "forbidden-global",
          file: filePath,
          line: tok.line,
          column: tok.column,
          snippet: snippetAt(tok.line),
          message: "Pure module references CommonJS `module.require`.",
          remediation: REMEDIATION_FORBIDDEN_GLOBAL,
        });
        continue;
      }

      if (isImportMetaRequire && isRequireBlockedByGlobalRule(i)) {
        violations.push({
          rule: "forbidden-global",
          file: filePath,
          line: tok.line,
          column: tok.column,
          snippet: snippetAt(tok.line),
          message: "Pure module references forbidden `import.meta.require`.",
          remediation: REMEDIATION_FORBIDDEN_GLOBAL,
        });
        continue;
      }
    }

    // 4. 禁止的全域副作用 API 與別名參考（例如 `fetch`、`const g = fetch`、`process`、`eval`、`Function`、`Bun`、`Deno`）
    if (
      tok.type === "ident" &&
      !typeOnlyIndices.has(i) &&
      isAmbientGlobalReference(tokens, i, braceStack)
    ) {
      for (const rule of globalRules) {
        const tailIdx = matchesDottedSegments(tokens, i, rule.segments);
        if (tailIdx === -1) continue;
        const callParenIdx = findCallParenIndex(tokens, tailIdx);
        if (
          callParenIdx !== -1 &&
          rule.segments.length === 1 &&
          isMethodSignatureOrDefinition(tokens, i, callParenIdx, braceStack)
        ) {
          continue;
        }
        if (rule.mode === "call" && callParenIdx === -1) {
          continue;
        }
        const afterTail = tokens[tailIdx + 1];
        if (
          rule.mode === "member" &&
          !(
            afterTail?.type === "punct" &&
            (afterTail.value === "." ||
              afterTail.value === "?." ||
              afterTail.value === "[")
          )
        ) {
          continue;
        }
        violations.push({
          rule: "forbidden-global",
          file: filePath,
          line: tok.line,
          column: tok.column,
          snippet: snippetAt(tok.line),
          message: `Pure module accesses forbidden global \`${rule.raw}\`.`,
          remediation: REMEDIATION_FORBIDDEN_GLOBAL,
        });
        break;
      }
    }
  }

  return violations;
}

function splitListArg(raw) {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function collectPureTargets(pureDirs, pureFiles) {
  const entries = [];
  const skippedSymlinks = [];
  const violations = [];

  const visit = (targetPath, boundaryRoot, explicitFile) => {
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
        message: "Symlinked file or directory inside pure boundary is rejected (not followed).",
        remediation: REMEDIATION_SYMLINK,
      });
      return;
    }

    if (stat.isDirectory()) {
      if (explicitFile) {
        throw new Error(`Target --pure-files path is a directory, not a file: ${targetPath}`);
      }
      const rootForChildren = boundaryRoot ?? targetPath;
      const children = fs
        .readdirSync(targetPath, { withFileTypes: true })
        .sort((a, b) => a.name.localeCompare(b.name));
      for (const child of children) {
        if (IGNORED_DIRS.has(child.name)) continue;
        visit(path.join(targetPath, child.name), rootForChildren, false);
      }
      return;
    }

    if (stat.isFile()) {
      if (!explicitFile && boundaryRoot === targetPath) {
        throw new Error(`Target --pure-dir path is not a directory: ${targetPath}`);
      }
      // 大寫副檔名（如 `.TS`／`.TSX`／`.MJS`）仍視為原始碼檔，避免在目錄掃描時繞過邊界檢查。
      const ext = path.extname(targetPath).toLowerCase();
      if (explicitFile || SOURCE_EXTENSIONS.has(ext)) {
        entries.push({
          file: targetPath,
          boundaryRoot: boundaryRoot ?? path.dirname(targetPath),
        });
      }
    }
  };

  for (const dirEntry of pureDirs) {
    const rawPath = typeof dirEntry === "string" ? dirEntry : dirEntry.rawPath;
    const baseDir =
      typeof dirEntry === "string" ? process.cwd() : dirEntry.baseDir;
    const targetPath =
      typeof dirEntry === "string" ? dirEntry : dirEntry.targetPath;
    const symlinkHit = findSymlinkComponent(rawPath, baseDir);
    if (symlinkHit !== null) {
      skippedSymlinks.push(symlinkHit);
      violations.push({
        rule: "symlink-rejected",
        file: symlinkHit,
        line: 1,
        column: 1,
        snippet: "",
        message: "Symlinked directory or ancestor directory inside pure boundary is rejected (not followed).",
        remediation: REMEDIATION_SYMLINK,
      });
      continue;
    }
    visit(targetPath, targetPath, false);
  }
  for (const fileEntry of pureFiles) {
    const rawPath = typeof fileEntry === "string" ? fileEntry : fileEntry.rawPath;
    const baseDir =
      typeof fileEntry === "string" ? process.cwd() : fileEntry.baseDir;
    const targetPath =
      typeof fileEntry === "string" ? fileEntry : fileEntry.targetPath;
    const symlinkHit = findSymlinkComponent(rawPath, baseDir);
    if (symlinkHit !== null) {
      skippedSymlinks.push(symlinkHit);
      violations.push({
        rule: "symlink-rejected",
        file: symlinkHit,
        line: 1,
        column: 1,
        snippet: "",
        message: "Symlinked file or ancestor directory inside pure boundary is rejected (not followed).",
        remediation: REMEDIATION_SYMLINK,
      });
      continue;
    }
    visit(targetPath, path.dirname(targetPath), true);
  }
  return { entries, skippedSymlinks, violations };
}

function parseArgs(argv) {
  const opts = {
    pureDirs: [],
    pureFiles: [],
    forbiddenImports: [],
    allowedImports: [],
    forbiddenGlobals: [],
    noDefaults: false,
    disallowParentEscape: false,
    configPath: null,
    json: false,
    help: false,
  };

  const readVal = (idx, flag) => {
    if (idx + 1 >= argv.length) throw new Error(`Missing value after ${flag}`);
    return argv[idx + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") opts.help = true;
    else if (arg === "--json") opts.json = true;
    else if (arg === "--no-defaults") opts.noDefaults = true;
    else if (arg === "--disallow-parent-escape") opts.disallowParentEscape = true;
    else if (arg === "--pure-dir") {
      opts.pureDirs.push(...splitListArg(readVal(i, arg)));
      i += 1;
    } else if (arg.startsWith("--pure-dir=")) {
      opts.pureDirs.push(...splitListArg(arg.slice("--pure-dir=".length)));
    } else if (arg === "--pure-files" || arg === "--pure-file") {
      opts.pureFiles.push(...splitListArg(readVal(i, arg)));
      i += 1;
    } else if (
      arg.startsWith("--pure-files=") ||
      arg.startsWith("--pure-file=")
    ) {
      opts.pureFiles.push(...splitListArg(arg.slice(arg.indexOf("=") + 1)));
    } else if (arg === "--forbidden-imports") {
      opts.forbiddenImports.push(...splitListArg(readVal(i, arg)));
      i += 1;
    } else if (arg.startsWith("--forbidden-imports=")) {
      opts.forbiddenImports.push(
        ...splitListArg(arg.slice("--forbidden-imports=".length))
      );
    } else if (arg === "--allowed-imports") {
      opts.allowedImports.push(...splitListArg(readVal(i, arg)));
      i += 1;
    } else if (arg.startsWith("--allowed-imports=")) {
      opts.allowedImports.push(
        ...splitListArg(arg.slice("--allowed-imports=".length))
      );
    } else if (arg === "--forbidden-globals") {
      opts.forbiddenGlobals.push(...splitListArg(readVal(i, arg)));
      i += 1;
    } else if (arg.startsWith("--forbidden-globals=")) {
      opts.forbiddenGlobals.push(
        ...splitListArg(arg.slice("--forbidden-globals=".length))
      );
    } else if (arg === "--config") {
      opts.configPath = readVal(i, arg);
      i += 1;
    } else if (arg.startsWith("--config=")) {
      opts.configPath = arg.slice("--config=".length);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

function assertStringArray(value, keyName) {
  if (!Array.isArray(value)) {
    throw new Error(`Config field "${keyName}" must be an array of strings.`);
  }
  for (const item of value) {
    if (typeof item !== "string" || item.trim() === "") {
      throw new Error(
        `Config field "${keyName}" must contain only non-empty strings.`
      );
    }
  }
}

function loadConfig(opts) {
  let useDefaults = !opts.noDefaults;
  let disallowParentEscape = opts.disallowParentEscape;
  const pureDirs = opts.pureDirs.map((p) => ({
    rawPath: p,
    baseDir: process.cwd(),
    targetPath: p,
  }));
  const pureFiles = opts.pureFiles.map((p) => ({
    rawPath: p,
    baseDir: process.cwd(),
    targetPath: p,
  }));
  const extraImports = [...opts.forbiddenImports];
  const allowedImports = [...opts.allowedImports];
  const extraGlobals = [...opts.forbiddenGlobals];

  if (opts.configPath) {
    const symlinkHit = findSymlinkComponent(opts.configPath, process.cwd());
    if (symlinkHit !== null) {
      throw new SymlinkRejectedError(
        symlinkHit,
        `Refusing to load symlinked config file or ancestor \`${symlinkHit}\`.`
      );
    }
    const raw = JSON.parse(fs.readFileSync(opts.configPath, "utf8"));
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("Configuration JSON root must be an object.");
    }
    for (const key of Object.keys(raw)) {
      if (!ALLOWED_CONFIG_KEYS.has(key)) {
        throw new Error(`Unknown configuration field "${key}".`);
      }
    }
    const cfgDir = path.dirname(path.resolve(opts.configPath));
    // 設定檔內的相對路徑一律相對於設定檔所在目錄解析，同時保留 rawPath 以免 `link/../real` 在 resolve 時消去符號連結。
    const toCfgEntry = (p) => ({
      rawPath: p,
      baseDir: path.isAbsolute(p) ? process.cwd() : cfgDir,
      targetPath: path.isAbsolute(p) ? p : path.resolve(cfgDir, p),
    });

    if (raw.useDefaults !== undefined) {
      if (typeof raw.useDefaults !== "boolean") {
        throw new Error('Config field "useDefaults" must be a boolean.');
      }
      if (raw.useDefaults === false) useDefaults = false;
    }
    if (raw.disallowParentEscape !== undefined) {
      if (typeof raw.disallowParentEscape !== "boolean") {
        throw new Error('Config field "disallowParentEscape" must be a boolean.');
      }
      if (raw.disallowParentEscape === true) disallowParentEscape = true;
    }
    if (raw.pureDirs !== undefined) {
      assertStringArray(raw.pureDirs, "pureDirs");
      pureDirs.push(...raw.pureDirs.map(toCfgEntry));
    }
    if (raw.pureFiles !== undefined) {
      assertStringArray(raw.pureFiles, "pureFiles");
      pureFiles.push(...raw.pureFiles.map(toCfgEntry));
    }
    if (raw.forbiddenImports !== undefined) {
      assertStringArray(raw.forbiddenImports, "forbiddenImports");
      extraImports.push(...raw.forbiddenImports);
    }
    if (raw.allowedImports !== undefined) {
      assertStringArray(raw.allowedImports, "allowedImports");
      allowedImports.push(...raw.allowedImports);
    }
    if (raw.forbiddenGlobals !== undefined) {
      assertStringArray(raw.forbiddenGlobals, "forbiddenGlobals");
      extraGlobals.push(...raw.forbiddenGlobals);
    }
  }

  return {
    pureDirs,
    pureFiles,
    disallowParentEscape,
    allowedImports,
    forbiddenImports: [
      ...(useDefaults ? DEFAULT_FORBIDDEN_IMPORTS : []),
      ...extraImports,
    ],
    forbiddenGlobals: [
      ...(useDefaults ? DEFAULT_FORBIDDEN_GLOBALS : []),
      ...extraGlobals,
    ],
  };
}

function emitError(jsonMode, message) {
  if (jsonMode) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: false,
          invariant: "ts-pure-core-boundary",
          error: message,
          violations: [],
        },
        null,
        2
      )}\n`
    );
  } else {
    process.stderr.write(`[ts-pure-core-boundary] Error: ${message}\n`);
  }
  return 2;
}

function printHelp() {
  process.stdout.write(
    [
      "Usage: node ts-pure-core-boundary.mjs --pure-dir <dir> [options]",
      "",
      "Enforces a zero-I/O pure core boundary for TypeScript/ESM modules.",
      "",
      "Options:",
      "  --pure-dir <dirs>            Comma-separated or repeatable pure directories",
      "  --pure-files <files>         Comma-separated or repeatable pure file paths",
      "  --forbidden-imports <list>   Additional forbidden module specifiers or prefixes",
      "  --allowed-imports <list>     Explicitly allowed module specifiers or scheme prefixes",
      "  --forbidden-globals <list>   Additional forbidden globals (e.g. fetch, process, Date.now()",
      "  --disallow-parent-escape     Reject relative imports escaping --pure-dir",
      "  --no-defaults                Use only explicitly configured import/global rules",
      "  --config <file.json>         Load boundary configuration from JSON",
      "  --json                       Emit structured JSON with remediation hints",
      "  -h, --help                   Show this help message",
      "",
      "Exit codes: 0 = pass, 1 = violations found, 2 = usage or config error.",
      "",
    ].join("\n")
  );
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

  let cfg;
  try {
    cfg = loadConfig(opts);
  } catch (err) {
    if (err instanceof SymlinkRejectedError) {
      const violation = {
        rule: "symlink-rejected",
        file: err.linkPath,
        line: 1,
        column: 1,
        snippet: "",
        message: err.message,
        remediation: REMEDIATION_SYMLINK,
      };
      if (opts.json) {
        process.stdout.write(
          `${JSON.stringify(
            {
              ok: false,
              invariant: "ts-pure-core-boundary",
              checkedFiles: 0,
              skippedSymlinks: [err.linkPath],
              violations: [violation],
            },
            null,
            2
          )}\n`
        );
      } else {
        process.stderr.write(
          `${violation.file}:1:1 [${violation.rule}] ${violation.message}\n` +
            `  Remediation: ${violation.remediation}\n`
        );
      }
      return 1;
    }
    return emitError(opts.json, err.message);
  }

  if (cfg.pureDirs.length === 0 && cfg.pureFiles.length === 0) {
    return emitError(
      opts.json,
      "Specify at least one --pure-dir, --pure-files, or --config with targets."
    );
  }

  try {
    const { entries, skippedSymlinks, violations } = collectPureTargets(
      cfg.pureDirs,
      cfg.pureFiles
    );

    for (const entry of entries) {
      const source = fs.readFileSync(entry.file, "utf8");
      violations.push(
        ...scanPureBoundarySource(source, entry.file, {
          forbiddenImports: cfg.forbiddenImports,
          allowedImports: cfg.allowedImports,
          forbiddenGlobals: cfg.forbiddenGlobals,
          boundaryRoot: entry.boundaryRoot,
          disallowParentEscape: cfg.disallowParentEscape,
        })
      );
    }

    const ok = violations.length === 0;
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify(
          {
            ok,
            invariant: "ts-pure-core-boundary",
            checkedFiles: entries.length,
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
        `[ts-pure-core-boundary] OK (${entries.length} pure module(s) checked, 0 boundary violations).\n`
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
