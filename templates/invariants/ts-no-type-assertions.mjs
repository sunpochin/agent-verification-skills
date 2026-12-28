#!/usr/bin/env node
// 檔案用途：零相依 TypeScript 型別斷言檢查器（阻擋一般 as Type、放行 as const，輸出結構化修復建議）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。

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

// 僅能出現在運算式開頭或語句起點的關鍵字；若位於 `/` 前方代表後續為正規表示式字面值而非除法。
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

// 不可作為運算式結尾的關鍵字；刻意保留 `const` 不在此集合，才能繼續攔截 `([1] as const) as Foo` 或 `[1] as const as Foo`。
const NON_EXPR_END_KEYWORDS = new Set([
  "import",
  "export",
  "from",
  "function",
  "class",
  "interface",
  "type",
  "enum",
  "namespace",
  "module",
  "declare",
  "let",
  "var",
  "return",
  "throw",
  "case",
  "typeof",
  "keyof",
  "void",
  "delete",
  "in",
  "instanceof",
  "new",
  "await",
  "yield",
  "extends",
  "implements",
  "infer",
  "readonly",
  "async",
  "public",
  "private",
  "protected",
  "static",
  "abstract",
  "override",
  "satisfies",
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
  if (tok.type === "punct") {
    return EXPR_END_PUNCT.has(tok.value);
  }
  if (tok.type === "ident") {
    return !NON_EXPR_END_KEYWORDS.has(tok.value);
  }
  return false;
}

function canPrecedeRegex(prev) {
  if (!prev) return true;
  if (prev.type === "ident" && REGEX_PRECEDING_KEYWORDS.has(prev.value)) {
    return true;
  }
  return !canEndExpression(prev);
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
 * 在同一行內嘗試尋找正規表示式的閉合 `/`，若同行無閉合斜線則退回一般除法運算子，避免異常語法吞掉跨行程式碼。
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
      while (i < n && isIdentPart(source[i])) i += 1;
      return i;
    }
    i += 1;
  }
  return -1;
}

/**
 * 單趟詞法掃描：剝離單行/多行註解與字串文字，同時保留樣板字串 `${...}` 內嵌運算式的 token 串流。
 */
export function tokenizeTypeScript(source) {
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
    advance(1); // 跳過開頭 ` 或重返樣板的 }
    while (i < n) {
      const ch = source[i];
      if (ch === "\\") {
        advance(2);
        continue;
      }
      if (ch === "`") {
        advance(1);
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
        advance(2);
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
      advance(1);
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
      advance(1);
      continue;
    }

    // 跳過單行註解，避免註解內的英文介系詞 `as Foo` 造成誤報。
    if (ch === "/" && source[i + 1] === "/") {
      while (i < n && source[i] !== "\n") advance(1);
      continue;
    }

    // 跳過多行區塊註解，保留真實行號供後續違規定位。
    if (ch === "/" && source[i + 1] === "*") {
      advance(2);
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        advance(1);
      }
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
        if (source[i] === "\\") {
          advance(2);
        } else {
          advance(1);
        }
      }
      if (i < n && source[i] === quote) advance(1);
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
      const prev = tokens[tokens.length - 1];
      if (canPrecedeRegex(prev)) {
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
        endLine: line,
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
        endLine: line,
      });
      continue;
    }

    const startLine = line;
    const startCol = col;
    const two = source.slice(i, i + 2);
    const three = source.slice(i, i + 3);
    if (three === "..." || three === "===" || three === "!==") {
      advance(3);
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
      advance(2);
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

    advance(1);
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
 * 判斷目前 `[` 區段是否為 TypeScript Mapped Type Key Remapping：`[K in keyof T as NewKey]: V`。
 */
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

/**
 * 掃描單一檔案文字內容的型別斷言違規；若提供 allowedLines 則僅回報落於指定行號（如 diff 新增行）的違規。
 */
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
  let inImportHeader = false;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const prevPrev = tokens[i - 2];
    const next = tokens[i + 1];

    if (
      tok.type === "ident" &&
      tok.value === "import" &&
      prev?.value !== "." &&
      prev?.value !== "?." &&
      next?.value !== "(" &&
      next?.value !== "."
    ) {
      inImportHeader = true;
    } else if (
      inImportHeader &&
      ((tok.type === "punct" && (tok.value === ";" || tok.value === "=")) ||
        (prev?.type === "ident" &&
          prev.value === "from" &&
          tok.type === "string"))
    ) {
      inImportHeader = false;
    }

    if (tok.type === "punct" && tok.value === "{") {
      // 區分 `import { a as b }` / `export { a as b }` 與一般物件或區塊，避免把匯入匯出別名誤判為型別斷言。
      const isExportSpecifiers =
        (prev?.type === "ident" &&
          prev.value === "export" &&
          prevPrev?.value !== ".") ||
        (prev?.type === "ident" &&
          prev.value === "type" &&
          prevPrev?.type === "ident" &&
          prevPrev.value === "export");
      const kind =
        inImportHeader || isExportSpecifiers
          ? "module_specifiers"
          : "normal_block";
      braceStack.push(kind);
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
    if (!canEndExpression(prev)) continue;
    // TypeScript 語法規定 `[no LineTerminator here] as Type`，換行後的 `as(...)` 為獨立函式呼叫而非型別斷言。
    if (prev.endLine !== tok.line) continue;
    if (!canStartType(next)) continue;
    if (isMappedTypeRemap(tokens, i, bracketStack)) continue;

    // 唯一安全例外：`as const` 收窄為唯讀字面值型別，不屬於覆寫編譯器推導的強制轉型。
    if (
      next.type === "ident" &&
      next.value === "const" &&
      tokens[i + 2]?.value !== "."
    ) {
      continue;
    }

    if (allowedLines && !allowedLines.has(tok.line)) continue;

    const realLine = lineNumberMap ? lineNumberMap.get(tok.line) ?? tok.line : tok.line;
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
 * 解析 Unified Diff：將每個 hunk 的脈絡行（` `）與新增行（`+`）合併送入詞法掃描，
 * 讓 hunk 內跨行的區塊註解正確生效，但只回報落在 `+` 新增行上的斷言違規。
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

  for (const rawLine of rawLines) {
    if (rawLine.startsWith("diff --git ")) {
      flushHunk();
      continue;
    }
    if (rawLine.startsWith("--- ")) {
      continue;
    }
    if (rawLine.startsWith("+++ ")) {
      flushHunk();
      // 相容 `git diff` 與在檔名後附帶 `\t<timestamp>` 的傳統 POSIX `diff -u` 標頭。
      const target = rawLine.slice(4).split("\t")[0].trim();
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

    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch) {
      flushHunk();
      currentHunk = {
        file: currentFile,
        eligible: activeFileEligible,
        nextNewLine: Number.parseInt(hunkMatch[1], 10),
        lines: [],
        addedSyntheticLines: new Set(),
        lineNumberMap: new Map(),
      };
      continue;
    }

    if (rawLine.startsWith("\\ No newline at end of file")) {
      continue;
    }

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      if (!currentHunk) {
        currentHunk = {
          file: currentFile,
          eligible: activeFileEligible,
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

    if (rawLine.startsWith(" ") && currentHunk) {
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

    // 先以 lstat 攔截符號連結，絕不跟隨讀取外部檔案並以 fail-closed 方式回報違規。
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
  return opts;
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
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`[ts-no-type-assertions] Argument error: ${err.message}\n`);
    return 2;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  if (!opts.stdinDiff && !opts.diffFile && opts.targets.length === 0) {
    process.stderr.write(
      "[ts-no-type-assertions] Specify at least one target file/directory, --diff <file>, or --stdin-diff.\n"
    );
    return 2;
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
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: false,
            invariant: "ts-no-type-assertions",
            error: err.message,
            violations: [],
          },
          null,
          2
        )}\n`
      );
    } else {
      process.stderr.write(`[ts-no-type-assertions] Error: ${err.message}\n`);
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
