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
]);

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

const EXPR_END_PUNCT = new Set([")", "]", "}", "!", "++", "--"]);

const REMEDIATION_FORBIDDEN_IMPORT =
  "Keep the pure core deterministic and I/O-free (Functional Core, Imperative Shell): perform filesystem, network, subprocess, or database operations in an outer adapter/entrypoint and pass plain data values or narrow domain structs into the pure module.";

const REMEDIATION_DYNAMIC_NON_LITERAL =
  "Remove non-literal or malformed dynamic `import(...)` / `require(...)` from the pure core: dynamic runtime module loading cannot be statically verified pure. Pass pre-selected pure functions or data structs from the outer composition layer instead.";

const REMEDIATION_RELATIVE_ESCAPE =
  "Do not import parent/outer modules from inside `--pure-dir`: dependency arrows must point inward (outer shells import the pure core, never the reverse). Move shared pure types or helpers inside the pure directory.";

const REMEDIATION_FORBIDDEN_GLOBAL =
  "Remove ambient global I/O, dynamic code evaluation, or runtime state references from the pure core: pass pre-fetched responses, timestamps, or explicit configuration fields as function arguments instead of referencing `fetch`, `process`, `require`, `eval`, `Function`, `Bun`, `Deno`, or indexing `globalThis[...]`.";

const REMEDIATION_SYMLINK =
  "Replace the symlink inside the pure boundary with a real tracked source file so boundary checks cannot be bypassed via filesystem indirection.";

function readIdentCharWidth(source, idx, isStart) {
  const code = source.charCodeAt(idx);
  if (code < 128) {
    const ok =
      (code >= 97 && code <= 122) ||
      (code >= 65 && code <= 90) ||
      code === 95 ||
      code === 36 ||
      (!isStart && code >= 48 && code <= 57);
    return ok ? 1 : 0;
  }
  const cp = source.codePointAt(idx);
  if (cp === undefined) return 0;
  const sym = String.fromCodePoint(cp);
  const re = isStart ? UNICODE_ID_START_RE : UNICODE_ID_PART_RE;
  return re.test(sym) ? sym.length : 0;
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
  if (tok.type === "punct") return EXPR_END_PUNCT.has(tok.value);
  if (tok.type === "ident") {
    const prev = tokens[idx - 1];
    if (
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.")
    ) {
      return true;
    }
    return !REGEX_PRECEDING_KEYWORDS.has(tok.value);
  }
  return false;
}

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

export function tokenizeModule(source) {
  const tokens = [];
  const templateBraceDepths = [];
  const n = source.length;
  let i = 0;
  let line = 1;
  let col = 1;
  let braceDepth = 0;

  const advanceUnits = (units) => {
    const end = Math.min(n, i + units);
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
        const raw = source.slice(startIdx, i);
        tokens.push({
          type: startType === "tpl_start" ? "string" : "tpl_tail",
          value: raw,
          literalValue:
            startType === "tpl_start" ? decodeJsStringLiteral(raw) : null,
          line: startLine,
          column: startCol,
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
      if (!canEndExpression(tokens, tokens.length - 1)) {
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
      });
      continue;
    }
    const startWidth = readIdentCharWidth(source, i, true);
    if (startWidth > 0) {
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      advanceUnits(startWidth);
      while (i < n) {
        const partWidth = readIdentCharWidth(source, i, false);
        if (partWidth === 0) break;
        advanceUnits(partWidth);
      }
      tokens.push({
        type: "ident",
        value: source.slice(startIdx, i),
        line: startLine,
        column: startCol,
      });
      continue;
    }

    const startLine = line;
    const startCol = col;
    const two = source.slice(i, i + 2);
    if (two === "?." || two === "=>" || two === "++" || two === "--") {
      advanceUnits(2);
      tokens.push({
        type: "punct",
        value: two,
        line: startLine,
        column: startCol,
      });
      continue;
    }
    if (ch === "{") braceDepth += 1;
    else if (ch === "}" && braceDepth > 0) braceDepth -= 1;
    advanceUnits(1);
    tokens.push({
      type: "punct",
      value: ch,
      line: startLine,
      column: startCol,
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
  const ext = path.extname(p);
  return SOURCE_EXTENSIONS.has(ext) ? p.slice(0, -ext.length) : p;
}

function matchesForbiddenImport(
  specifier,
  forbiddenPatterns,
  { filePath = null, boundaryRoot = null } = {}
) {
  const slashSpec = specifier.replace(/\\/g, "/");
  const normalizedSpec = slashSpec.startsWith(".")
    ? path.posix.normalize(slashSpec)
    : slashSpec;
  const strippedSpec = normalizedSpec.startsWith("node:")
    ? normalizedSpec.slice("node:".length)
    : normalizedSpec;

  for (const rawPattern of forbiddenPatterns) {
    const slashPattern = rawPattern.trim().replace(/\\/g, "/");
    if (!slashPattern) continue;
    const pattern = slashPattern.startsWith(".")
      ? path.posix.normalize(slashPattern)
      : slashPattern;

    if (
      normalizedSpec === pattern ||
      normalizedSpec.startsWith(`${pattern}/`)
    ) {
      return rawPattern;
    }

    // 解析相對路徑規則（如 `--forbidden-imports ../adapters`），確保子目錄內的 `../../adapters/db.js` 或 `./../adapters/db.js` 均無法繞過。
    if (
      pattern.startsWith(".") &&
      normalizedSpec.startsWith(".") &&
      filePath !== null
    ) {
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
    }

    if (
      pattern.startsWith("node:") &&
      !normalizedSpec.startsWith(".") &&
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
      !pattern.startsWith(".") &&
      !pattern.startsWith("node:") &&
      normalizedSpec.startsWith("node:") &&
      (strippedSpec === pattern || strippedSpec.startsWith(`${pattern}/`))
    ) {
      return rawPattern;
    }
  }
  return null;
}

function escapesPureBoundary(filePath, specifier, boundaryRoot) {
  if (!boundaryRoot || !specifier.startsWith(".")) return false;
  const resolvedRoot = path.resolve(boundaryRoot);
  const resolvedTarget = path.resolve(
    path.dirname(path.resolve(filePath)),
    specifier
  );
  // 使用 `rel === ".."` 或 `rel.startsWith(".." + path.sep)`，避免把純目錄內合法的 `..data/foo.ts` 子目錄誤判為逃逸。
  return isPathOutsideRoot(resolvedRoot, resolvedTarget);
}

function isAmbientGlobalReference(tokens, idx) {
  const prev = tokens[idx - 1];
  const prevPrev = tokens[idx - 2];
  const next = tokens[idx + 1];

  if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) {
    return (
      prevPrev?.type === "ident" &&
      GLOBAL_RECEIVERS.has(prevPrev.value) &&
      tokens[idx - 3]?.value !== "." &&
      tokens[idx - 3]?.value !== "?."
    );
  }
  if (
    prev?.type === "ident" &&
    (prev.value === "function" ||
      prev.value === "const" ||
      prev.value === "let" ||
      prev.value === "var" ||
      prev.value === "class" ||
      prev.value === "interface" ||
      prev.value === "type" ||
      prev.value === "import" ||
      prev.value === "as")
  ) {
    return false;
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

function isMethodSignatureOrDefinition(tokens, identIdx, openParenIdx) {
  if (openParenIdx === -1) return false;
  const closeParenIdx = findMatchingCloseParen(tokens, openParenIdx);
  if (closeParenIdx === -1) return false;

  const afterClose = tokens[closeParenIdx + 1];
  if (afterClose?.type === "punct" && afterClose.value === "{") {
    return true;
  }

  let leadIdx = identIdx - 1;
  while (
    leadIdx >= 0 &&
    tokens[leadIdx].type === "ident" &&
    METHOD_MODIFIERS.has(tokens[leadIdx].value)
  ) {
    leadIdx -= 1;
  }
  const leadTok = tokens[leadIdx];
  if (
    afterClose?.type === "punct" &&
    afterClose.value === ":" &&
    leadTok?.type === "punct" &&
    (leadTok.value === "{" || leadTok.value === ";" || leadTok.value === ",")
  ) {
    return true;
  }
  return false;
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

/**
 * 建立位於 `interface Name { ... }`、`import type { ... }` 或 `export type { ... }` 內部的 token 索引集合，
 * 避免純型別介面欄位（如 `interface Port { process: string }`）被誤判為讀取執行期全域變數。
 */
function computeTypeOnlyTokenIndices(tokens) {
  const typeOnly = new Set();

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];

    // `interface Foo ... { ... }`
    if (
      tok.type === "ident" &&
      tok.value === "interface" &&
      prev?.value !== "." &&
      prev?.value !== "?."
    ) {
      let k = i + 1;
      while (
        k < tokens.length &&
        !(tokens[k].type === "punct" && tokens[k].value === "{") &&
        !(tokens[k].type === "punct" && tokens[k].value === ";")
      ) {
        typeOnly.add(k);
        k += 1;
      }
      if (tokens[k]?.type === "punct" && tokens[k].value === "{") {
        let depth = 1;
        typeOnly.add(k);
        k += 1;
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

    // `import ... from "..."` 或 `export ... from "..."` 的匯入／轉出子句標頭（避免 `import { fetch } from "./pure.js"` 被誤判為全域 `fetch`，但保留無 `from` 的 `export { fetch };` 檢查）
    if (
      tok.type === "ident" &&
      (tok.value === "import" || tok.value === "export") &&
      prev?.value !== "." &&
      prev?.value !== "?." &&
      tokens[i + 1]?.value !== "("
    ) {
      let braceDepth = 0;
      let fromIdx = -1;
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
          fromIdx = k + 1;
          break;
        } else if (
          braceDepth === 0 &&
          ((cur.type === "punct" && (cur.value === ";" || cur.value === "=")) ||
            (tok.value === "export" &&
              cur.type === "ident" &&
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
    forbiddenGlobals = DEFAULT_FORBIDDEN_GLOBALS,
    boundaryRoot = null,
    disallowParentEscape = false,
  } = {}
) {
  const lines = source.split(/\r?\n/);
  const tokens = tokenizeModule(source);
  const typeOnlyIndices = computeTypeOnlyTokenIndices(tokens);
  const globalRules = parseGlobalRules(forbiddenGlobals);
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

    if (
      disallowParentEscape &&
      escapesPureBoundary(filePath, specifier, boundaryRoot)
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

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const prevPrev = tokens[i - 2];
    const next = tokens[i + 1];

    // 0. 阻擋 `globalThis[...]`、`global?.[...]` 等計算屬性反射繞過。
    if (
      tok.type === "ident" &&
      GLOBAL_RECEIVERS.has(tok.value) &&
      prev?.value !== "." &&
      prev?.value !== "?."
    ) {
      const bracketAfterGlobal =
        (next?.type === "punct" && next.value === "[") ||
        (next?.type === "punct" &&
          next.value === "?." &&
          tokens[i + 2]?.type === "punct" &&
          tokens[i + 2].value === "[");
      if (bracketAfterGlobal) {
        violations.push({
          rule: "forbidden-global",
          file: filePath,
          line: tok.line,
          column: tok.column,
          snippet: snippetAt(tok.line),
          message: `Computed bracket access on global object \`${tok.value}[...]\` cannot be statically verified pure.`,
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
          (cur.value === ";" || cur.value === "=")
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

    // 3. CommonJS `require(...)`、`require?.(...)`、`globalThis.require(...)` 與 `module.require(...)`
    const isModuleRequire =
      tok.type === "ident" &&
      tok.value === "require" &&
      prev?.type === "punct" &&
      (prev.value === "." || prev.value === "?.") &&
      prevPrev?.type === "ident" &&
      prevPrev.value === "module" &&
      tokens[i - 3]?.value !== "." &&
      tokens[i - 3]?.value !== "?.";

    if (
      tok.type === "ident" &&
      tok.value === "require" &&
      !typeOnlyIndices.has(i) &&
      (isAmbientGlobalReference(tokens, i) || isModuleRequire)
    ) {
      const reqParenIdx = findCallParenIndex(tokens, i);
      if (
        reqParenIdx !== -1 &&
        !isMethodSignatureOrDefinition(tokens, i, reqParenIdx)
      ) {
        const argTok = tokens[reqParenIdx + 1];
        const closeTok = tokens[reqParenIdx + 2];
        if (
          argTok?.type === "string" &&
          argTok.literalValue !== null &&
          closeTok?.type === "punct" &&
          (closeTok.value === ")" || closeTok.value === ",")
        ) {
          checkSpecifier(argTok, "require()");
          if (isModuleRequire) {
            // 即使 `module.require("./helper")` 載入相對路徑，純核心亦不應依賴 CommonJS `module.require` 物件。
            const alreadyFlagged = violations.some(
              (v) => v.line === argTok.line && v.column === argTok.column
            );
            if (!alreadyFlagged) {
              violations.push({
                rule: "forbidden-global",
                file: filePath,
                line: tok.line,
                column: tok.column,
                snippet: snippetAt(tok.line),
                message: "Pure module accesses CommonJS `module.require(...)`.",
                remediation: REMEDIATION_FORBIDDEN_GLOBAL,
              });
            }
          }
        } else {
          violations.push({
            rule: "non-literal-require",
            file: filePath,
            line: tok.line,
            column: tok.column,
            snippet: snippetAt(tok.line),
            message:
              "Non-literal `require(...)` inside a pure module cannot be statically verified pure.",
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
    }

    // 4. 禁止的全域副作用 API 與別名參考（例如 `fetch`、`const g = fetch`、`process`、`eval`、`Function`、`Bun`、`Deno`）
    if (
      tok.type === "ident" &&
      !typeOnlyIndices.has(i) &&
      isAmbientGlobalReference(tokens, i)
    ) {
      for (const rule of globalRules) {
        const tailIdx = matchesDottedSegments(tokens, i, rule.segments);
        if (tailIdx === -1) continue;
        const callParenIdx = findCallParenIndex(tokens, tailIdx);
        if (
          callParenIdx !== -1 &&
          rule.segments.length === 1 &&
          isMethodSignatureOrDefinition(tokens, i, callParenIdx)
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
      const ext = path.extname(targetPath);
      if (explicitFile || SOURCE_EXTENSIONS.has(ext)) {
        entries.push({
          file: targetPath,
          boundaryRoot: boundaryRoot ?? path.dirname(targetPath),
        });
      }
    }
  };

  for (const dir of pureDirs) visit(dir, dir, false);
  for (const file of pureFiles) visit(file, path.dirname(file), true);
  return { entries, skippedSymlinks, violations };
}

function parseArgs(argv) {
  const opts = {
    pureDirs: [],
    pureFiles: [],
    forbiddenImports: [],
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
  const pureDirs = [...opts.pureDirs];
  const pureFiles = [...opts.pureFiles];
  const extraImports = [...opts.forbiddenImports];
  const extraGlobals = [...opts.forbiddenGlobals];

  if (opts.configPath) {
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
    // 設定檔內的相對路徑一律相對於設定檔所在目錄解析，若不存在則由後續 lstat 直接 fail-closed 回傳 exit 2。
    const resolveCfgPath = (p) =>
      path.isAbsolute(p) ? p : path.resolve(cfgDir, p);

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
      pureDirs.push(...raw.pureDirs.map(resolveCfgPath));
    }
    if (raw.pureFiles !== undefined) {
      assertStringArray(raw.pureFiles, "pureFiles");
      pureFiles.push(...raw.pureFiles.map(resolveCfgPath));
    }
    if (raw.forbiddenImports !== undefined) {
      assertStringArray(raw.forbiddenImports, "forbiddenImports");
      extraImports.push(...raw.forbiddenImports);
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
