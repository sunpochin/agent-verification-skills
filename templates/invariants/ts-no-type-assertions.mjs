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

const REMEDIATION_SINGLE_AS =
  "Narrow the value from its source type instead of asserting with `as`: check a discriminant (`if (item.kind === '...')`), write a user-defined type guard (`function isTarget(x: unknown): x is Target`), validate external input at the I/O boundary, use `.find()` / `.findIndex()` instead of asserting lookup results, or use `satisfies` / `as const` to preserve inference without overriding static type checks.";

const REMEDIATION_DOUBLE_AS =
  "Eliminate the double assertion (`as unknown as ...`): align producer and consumer contracts directly, or decode untrusted/external values through an explicit runtime boundary validator (schema decoder or type predicate) rather than routing incompatible types through `unknown`.";

const REMEDIATION_SYMLINK =
  "Replace the symlink inside the checked TypeScript tree with a real tracked source file, or check the canonical target directory directly so verification never crosses unintended filesystem links.";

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
  if (tok.type === "punct") {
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
 * 單趟詞法掃描：剝離註解與字串內容，支援 Unicode 識別字並保留樣板字串 `${...}` 內嵌運算式 token。
 */
export function tokenizeTypeScript(source) {
  const tokens = [];
  const templateBraceDepths = [];
  const n = source.length;
  let i = 0;
  let line = 1;
  let col = 1;
  let braceDepth = 0;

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

    if (ch === "{") braceDepth += 1;
    else if (ch === "}" && braceDepth > 0) braceDepth -= 1;

    advanceUnits(1);
    tokens.push({
      type: "punct",
      value: ch,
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
function isModuleSpecifierBrace(tokens, braceIdx) {
  const isKeywordAtStmt = (idx, kw) => {
    const t = tokens[idx];
    const before = tokens[idx - 1];
    return (
      t?.type === "ident" &&
      t.value === kw &&
      before?.value !== "." &&
      before?.value !== "?."
    );
  };

  if (isKeywordAtStmt(braceIdx - 1, "import") || isKeywordAtStmt(braceIdx - 1, "export")) {
    return true;
  }
  if (
    tokens[braceIdx - 1]?.type === "ident" &&
    tokens[braceIdx - 1].value === "type" &&
    (isKeywordAtStmt(braceIdx - 2, "import") || isKeywordAtStmt(braceIdx - 2, "export"))
  ) {
    return true;
  }
  // `import DefaultBinding, { a as b } from "..."`
  if (
    tokens[braceIdx - 1]?.type === "punct" &&
    tokens[braceIdx - 1].value === "," &&
    tokens[braceIdx - 2]?.type === "ident" &&
    isKeywordAtStmt(braceIdx - 3, "import")
  ) {
    return true;
  }
  // `import DefaultBinding, type { A as B } from "..."`
  if (
    tokens[braceIdx - 1]?.type === "ident" &&
    tokens[braceIdx - 1].value === "type" &&
    tokens[braceIdx - 2]?.type === "punct" &&
    tokens[braceIdx - 2].value === "," &&
    tokens[braceIdx - 3]?.type === "ident" &&
    isKeywordAtStmt(braceIdx - 4, "import")
  ) {
    return true;
  }
  return false;
}

function isMappedTypeRemap(tokens, asIdx, bracketStack) {
  if (bracketStack.length === 0) return false;
  const top = bracketStack[bracketStack.length - 1];
  if (!top.hasIn) return false;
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
 * 排除以 `as` 命名的方法定義（如 `class C { async as(x: number) { ... } }`）；TypeScript 型別括號 `expr as (T)` 之後絕不會緊接 `{`。
 */
function isMethodNamedAs(tokens, asIdx) {
  const next = tokens[asIdx + 1];
  if (next?.type !== "punct" || next.value !== "(") return false;
  let depth = 1;
  for (let k = asIdx + 2; k < tokens.length; k += 1) {
    if (tokens[k].type === "punct" && tokens[k].value === "(") depth += 1;
    else if (tokens[k].type === "punct" && tokens[k].value === ")") {
      depth -= 1;
      if (depth === 0) {
        return tokens[k + 1]?.type === "punct" && tokens[k + 1].value === "{";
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

    if (tok.type === "punct" && tok.value === "{") {
      braceStack.push(
        isModuleSpecifierBrace(tokens, i) ? "module_specifiers" : "normal_block"
      );
      continue;
    }

    if (tok.type === "punct" && tok.value === "}") {
      if (braceStack.length > 0) braceStack.pop();
      continue;
    }

    if (tok.type === "punct" && tok.value === "[") {
      bracketStack.push({ hasIn: false, braceDepth: braceStack.length });
      continue;
    }

    if (tok.type === "punct" && tok.value === "]") {
      if (bracketStack.length > 0) bracketStack.pop();
      continue;
    }

    if (
      tok.type === "ident" &&
      tok.value === "in" &&
      bracketStack.length > 0 &&
      bracketStack[bracketStack.length - 1].braceDepth === braceStack.length
    ) {
      bracketStack[bracketStack.length - 1].hasIn = true;
    }

    if (tok.type !== "ident" || tok.value !== "as") continue;

    if (prev?.value === "." || prev?.value === "?.") continue;
    if (prev?.value === "*") continue; // `import * as ns` 或 `export * as ns`
    if (braceStack[braceStack.length - 1] === "module_specifiers") continue;
    if (!canEndExpression(tokens, i - 1)) continue;
    if (prev.endLine !== tok.line) continue;
    if (!canStartType(next)) continue;
    if (isMappedTypeRemap(tokens, i, bracketStack)) continue;
    if (isMethodNamedAs(tokens, i)) continue;

    if (
      next.type === "ident" &&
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
