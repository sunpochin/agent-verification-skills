#!/usr/bin/env node
// 檔案用途：零相依 TypeScript/ESM 純核心邊界檢查器（阻擋純核心模組直接引入 I/O 套件、動態載入或呼叫全域副作用 API）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。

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
];

const DEFAULT_FORBIDDEN_GLOBALS = [
  "fetch(",
  "process.",
  "XMLHttpRequest",
  "WebSocket",
];

const GLOBAL_RECEIVERS = new Set(["globalThis", "global", "window", "self"]);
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
  "Remove non-literal dynamic `import(...)` / `require(...)` from the pure core: dynamic runtime module loading cannot be statically verified pure. Pass pre-selected pure functions or data structs from the outer composition layer instead.";

const REMEDIATION_RELATIVE_ESCAPE =
  "Do not import parent/outer modules from inside `--pure-dir`: dependency arrows must point inward (outer shells import the pure core, never the reverse). Move shared pure types or helpers inside the pure directory.";

const REMEDIATION_FORBIDDEN_GLOBAL =
  "Remove ambient global I/O or runtime state access from the pure core: pass pre-fetched responses, timestamps, or explicit configuration fields as function arguments instead of calling `fetch(...)` or reading `process.*` directly.";

const REMEDIATION_SYMLINK =
  "Replace the symlink inside the pure boundary with a real tracked source file so boundary checks cannot be bypassed via filesystem indirection.";

function isIdentStart(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    ch === "_" ||
    ch === "$"
  );
}

function isIdentPart(ch) {
  return isIdentStart(ch) || (ch >= "0" && ch <= "9");
}

function canEndExpression(tok) {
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
  return tok.type === "ident" && !REGEX_PRECEDING_KEYWORDS.has(tok.value);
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
      while (i < n && isIdentPart(source[i])) i += 1;
      return i;
    }
    i += 1;
  }
  return -1;
}

/**
 * 為了保持每個標準件完全獨立可單檔複製（不跨檔 import 鄰近腳本），內建精簡詞法掃描器以排除註解與字串干擾。
 */
export function tokenizeModule(source) {
  const tokens = [];
  const templateBraceDepths = [];
  const n = source.length;
  let i = 0;
  let line = 1;
  let col = 1;
  let braceDepth = 0;

  const advance = (count = 1) => {
    for (let k = 0; k < count && i < n; k += 1) {
      if (source[i] === "\n") {
        line += 1;
        col = 1;
      } else {
        col += 1;
      }
      i += 1;
    }
  };

  const scanTemplateChunk = (startType) => {
    const startLine = line;
    const startCol = col;
    const startIdx = i;
    advance(1);
    while (i < n) {
      const ch = source[i];
      if (ch === "\\") {
        advance(2);
        continue;
      }
      if (ch === "`") {
        advance(1);
        const raw = source.slice(startIdx, i);
        tokens.push({
          type: startType === "tpl_start" ? "string" : "tpl_tail",
          value: raw,
          literalValue: startType === "tpl_start" ? unquoteLiteral(raw) : null,
          line: startLine,
          column: startCol,
        });
        return;
      }
      if (ch === "$" && source[i + 1] === "{") {
        advance(2);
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
      advance(1);
    }
  };

  while (i < n) {
    const ch = source[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      advance(1);
      continue;
    }
    if (ch === "/" && source[i + 1] === "/") {
      while (i < n && source[i] !== "\n") advance(1);
      continue;
    }
    if (ch === "/" && source[i + 1] === "*") {
      advance(2);
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) advance(1);
      if (i < n) advance(2);
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      advance(1);
      while (i < n && source[i] !== quote && source[i] !== "\n") {
        advance(source[i] === "\\" ? 2 : 1);
      }
      if (i < n && source[i] === quote) advance(1);
      const raw = source.slice(startIdx, i);
      tokens.push({
        type: "string",
        value: raw,
        literalValue: unquoteLiteral(raw),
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
      const prev = tokens[tokens.length - 1];
      if (!canEndExpression(prev)) {
        const regexEnd = scanRegexEnd(source, i);
        if (regexEnd !== -1) {
          const startLine = line;
          const startCol = col;
          const raw = source.slice(i, regexEnd);
          advance(regexEnd - i);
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
      while (
        i < n &&
        ((source[i] >= "0" && source[i] <= "9") ||
          isIdentPart(source[i]) ||
          source[i] === ".")
      ) {
        advance(1);
      }
      tokens.push({
        type: "number",
        value: source.slice(startIdx, i),
        line: startLine,
        column: startCol,
      });
      continue;
    }
    if (isIdentStart(ch)) {
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      while (i < n && isIdentPart(source[i])) advance(1);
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
      advance(2);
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
    advance(1);
    tokens.push({
      type: "punct",
      value: ch,
      line: startLine,
      column: startCol,
    });
  }

  return tokens;
}

function unquoteLiteral(raw) {
  if (raw.length < 2) return raw;
  return raw.slice(1, -1).replace(/\\(.)/g, "$1");
}

function parseGlobalRules(rawRules) {
  return rawRules
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((raw) => {
      if (raw.endsWith("(")) {
        return { raw, ident: raw.slice(0, -1).trim(), mode: "call" };
      }
      if (raw.endsWith(".")) {
        return { raw, ident: raw.slice(0, -1).trim(), mode: "member" };
      }
      return { raw, ident: raw, mode: "any" };
    });
}

function matchesForbiddenImport(specifier, forbiddenPatterns) {
  const normalizedSpec = specifier.replace(/\\/g, "/");
  const strippedSpec = normalizedSpec.startsWith("node:")
    ? normalizedSpec.slice("node:".length)
    : normalizedSpec;

  for (const rawPattern of forbiddenPatterns) {
    const pattern = rawPattern.trim().replace(/\\/g, "/");
    if (!pattern) continue;
    if (
      normalizedSpec === pattern ||
      normalizedSpec.startsWith(`${pattern}/`)
    ) {
      return rawPattern;
    }
    // 當規則指定 `node:fs` 時，同步攔截省略前綴的 `fs` 與 `fs/promises`（但相對路徑 `./fs` 不會誤判）。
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
  const resolvedTarget = path.resolve(path.dirname(filePath), specifier);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  return rel.startsWith("..") || path.isAbsolute(rel);
}

/**
 * 檢查是否為宣告位置或一般物件屬性名稱，避免把區域函式宣告或 `obj.fetch` 誤判為全域 `fetch(`。
 */
function isAmbientGlobalReference(tokens, idx) {
  const prev = tokens[idx - 1];
  const prevPrev = tokens[idx - 2];
  const next = tokens[idx + 1];

  if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) {
    return (
      prevPrev?.type === "ident" &&
      GLOBAL_RECEIVERS.has(prevPrev.value) &&
      tokens[idx - 3]?.value !== "."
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
      prev.value === "type")
  ) {
    return false;
  }
  // 物件字面值鍵名 `{ fetch: ... }` 不是讀取全域變數。
  if (
    next?.type === "punct" &&
    next.value === ":" &&
    prev?.type === "punct" &&
    (prev.value === "{" || prev.value === ",")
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
 * 區分型別介面／類別／物件字面值的方法宣告（如 `interface Port { fetch(k: string): string }` 或 `{ fetch() {} }`）
 * 與實際呼叫全域 `fetch(url)`，避免純核心定義 Port 介面時產生誤報。
 */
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
  const globalRules = parseGlobalRules(forbiddenGlobals);
  const violations = [];
  const snippetAt = (lineNo) => (lines[lineNo - 1] ?? "").trim();

  const checkSpecifier = (specTok, kindLabel) => {
    const specifier = specTok.literalValue;
    if (typeof specifier !== "string") return;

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

    const matchedRule = matchesForbiddenImport(specifier, forbiddenImports);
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
    const next = tokens[i + 1];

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

      // 向後尋找屬於本條 import 語句的 `from "<specifier>"` 或 TypeScript `import x = require("<specifier>")`。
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

    // 3. CommonJS `require(...)` 或 `globalThis.require(...)`
    if (
      tok.type === "ident" &&
      tok.value === "require" &&
      isAmbientGlobalReference(tokens, i) &&
      next?.type === "punct" &&
      next.value === "("
    ) {
      const argTok = tokens[i + 2];
      const closeTok = tokens[i + 3];
      if (
        argTok?.type === "string" &&
        argTok.literalValue !== null &&
        closeTok?.type === "punct" &&
        (closeTok.value === ")" || closeTok.value === ",")
      ) {
        checkSpecifier(argTok, "require()");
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

    // 4. 禁止的全域副作用 API（例如 `fetch(`、`process.`）
    if (tok.type === "ident" && isAmbientGlobalReference(tokens, i)) {
      for (const rule of globalRules) {
        if (tok.value !== rule.ident) continue;
        const callParenIdx = findCallParenIndex(tokens, i);
        if (rule.mode === "call" && callParenIdx === -1) {
          continue;
        }
        if (
          callParenIdx !== -1 &&
          isMethodSignatureOrDefinition(tokens, i, callParenIdx)
        ) {
          continue;
        }
        if (
          rule.mode === "member" &&
          !(
            next?.type === "punct" &&
            (next.value === "." || next.value === "?." || next.value === "[")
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

function loadConfig(opts) {
  let useDefaults = !opts.noDefaults;
  let disallowParentEscape = opts.disallowParentEscape;
  const pureDirs = [...opts.pureDirs];
  const pureFiles = [...opts.pureFiles];
  const extraImports = [...opts.forbiddenImports];
  const extraGlobals = [...opts.forbiddenGlobals];

  if (opts.configPath) {
    const raw = JSON.parse(fs.readFileSync(opts.configPath, "utf8"));
    const cfgDir = path.dirname(path.resolve(opts.configPath));
    const resolveCfgPath = (p) => {
      if (path.isAbsolute(p)) return p;
      const fromCfg = path.join(cfgDir, p);
      return fs.existsSync(fromCfg) ? fromCfg : p;
    };
    if (raw.useDefaults === false) useDefaults = false;
    if (raw.disallowParentEscape === true) disallowParentEscape = true;
    if (Array.isArray(raw.pureDirs)) {
      pureDirs.push(...raw.pureDirs.map(resolveCfgPath));
    }
    if (Array.isArray(raw.pureFiles)) {
      pureFiles.push(...raw.pureFiles.map(resolveCfgPath));
    }
    if (Array.isArray(raw.forbiddenImports)) {
      extraImports.push(...raw.forbiddenImports);
    }
    if (Array.isArray(raw.forbiddenGlobals)) {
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
      "  --forbidden-globals <list>   Additional forbidden globals (e.g. fetch(, process.)",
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
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`[ts-pure-core-boundary] Argument error: ${err.message}\n`);
    return 2;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  let cfg;
  try {
    cfg = loadConfig(opts);
  } catch (err) {
    process.stderr.write(`[ts-pure-core-boundary] Config error: ${err.message}\n`);
    return 2;
  }

  if (cfg.pureDirs.length === 0 && cfg.pureFiles.length === 0) {
    process.stderr.write(
      "[ts-pure-core-boundary] Specify at least one --pure-dir, --pure-files, or --config with targets.\n"
    );
    return 2;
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
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: false,
            invariant: "ts-pure-core-boundary",
            error: err.message,
            violations: [],
          },
          null,
          2
        )}\n`
      );
    } else {
      process.stderr.write(`[ts-pure-core-boundary] Error: ${err.message}\n`);
    }
    return 2;
  }
}

function isDirectExecution() {
  if (!process.argv[1]) return false;
  const resolved = path.resolve(process.argv[1]);
  if (import.meta.url === pathToFileURL(resolved).href) return true;
  try {
    // macOS 的 /tmp 會解析至 /private/tmp，需比對 realpath 以確保複製到暫存或其他目錄後仍能直接執行。
    return import.meta.url === pathToFileURL(fs.realpathSync(resolved)).href;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  process.exit(main());
}
