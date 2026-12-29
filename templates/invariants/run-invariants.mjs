#!/usr/bin/env node
// 檔案用途：零外部相依、零跨檔匯入的多語言不變量批次執行器（以 shell:false 安全調度已複製到專案內的單檔標準件，攔截符號連結與路徑逃逸，彙整結構化 remediation 報告）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ALLOWED_ROOT_KEYS = new Set(['steps', 'defaultTimeoutMs']);
const ALLOWED_STEP_KEYS = new Set(['id', 'runtime', 'script', 'args', 'cwd', 'timeoutMs']);
const ALLOWED_RUNTIMES = new Set(['node', 'python3', 'python']);
const NODE_SCRIPT_EXTENSIONS = new Set(['.mjs', '.js', '.cjs']);
const PYTHON_SCRIPT_EXTENSIONS = new Set(['.py']);
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 300_000;
const DEFAULT_STEP_TIMEOUT_MS = 60_000;
const MAX_CHILD_BUFFER_BYTES = 16 * 1024 * 1024;

const REMEDIATION_SYMLINK =
  'Replace symlinks in invariant configs, scripts, or working directories with real tracked files inside the repository boundary; invariant runners never dereference symlinks.';

const REMEDIATION_STEP_FAILURE =
  'Inspect the failing invariant step message above and fix the underlying source type, module import boundary, or caller signature rather than weakening or removing the invariant step.';

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenProtoKey(obj) {
  return Object.hasOwn(obj, '__proto__') || Object.hasOwn(obj, 'constructor') || Object.hasOwn(obj, 'prototype');
}

function toPosixRelative(targetPath, baseDir) {
  const rel = path.relative(baseDir, targetPath);
  if (!rel || rel === '') return '.';
  return rel.split(path.sep).join('/');
}

function isPathOutsideBase(relPath) {
  return (
    relPath === '..' ||
    relPath.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relPath)
  );
}

// macOS 將 /var、/tmp、/etc 設為指向 private/* 的系統符號連結；僅正規化系統前綴，不展開使用者目錄下的任何符號連結。
function stripMacPlatformPrefix(absPath) {
  if (process.platform !== 'darwin') return absPath;
  for (const prefix of ['/var', '/tmp', '/etc']) {
    if (absPath === prefix || absPath.startsWith(`${prefix}/`)) {
      try {
        const target = fs.readlinkSync(prefix);
        const name = prefix.slice(1);
        if (target === `private/${name}` || target === `/private/${name}`) {
          return `/private${absPath}`;
        }
      } catch {
        return absPath;
      }
    }
  }
  return absPath;
}

function isPlatformSymlinkPrefix(candidatePath) {
  // macOS 將 /var、/tmp、/etc 設為指向 private/* 的系統符號連結；僅在非最終元件且目標符合系統約定時放行。
  if (process.platform !== 'darwin') return false;
  if (
    candidatePath !== '/var' &&
    candidatePath !== '/tmp' &&
    candidatePath !== '/etc'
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
  // 不先 realpath/resolve，逐層檢查使用者供應的每一段路徑元件，防止 `link/sub`、`link/../real` 或 `ghost/../link` 繞過拒讀。
  const isAbs = path.isAbsolute(rawPath);
  const parsed = path.parse(rawPath);
  const rest = isAbs ? rawPath.slice(parsed.root.length) : rawPath;
  const parts = rest.split(/[\\/]+/).filter(Boolean);
  let cursor = isAbs ? parsed.root : baseDir;
  let lastEffectiveIdx = -1;
  for (let idx = 0; idx < parts.length; idx += 1) {
    if (parts[idx] !== '.' && parts[idx] !== '..') {
      lastEffectiveIdx = idx;
    }
  }

  for (let idx = 0; idx < parts.length; idx += 1) {
    const part = parts[idx];
    if (part === '.') continue;
    cursor = path.join(cursor, part);
    if (part === '..') continue;
    const isFinal = idx === lastEffectiveIdx;
    let st;
    try {
      st = fs.lstatSync(cursor);
    } catch {
      // 遇不存在之中間元件不可提前返回 null，否則後續 `..` 經 path.resolve 折疊後會放行後段符號連結。
      continue;
    }
    if (st.isSymbolicLink()) {
      if (!isFinal && isPlatformSymlinkPrefix(cursor)) {
        continue;
      }
      return isAbs ? cursor : toPosixRelative(cursor, baseDir) || part;
    }
  }
  if (parts.length > 0 && (parts[parts.length - 1] === '.' || parts[parts.length - 1] === '..')) {
    try {
      if (fs.lstatSync(cursor).isSymbolicLink()) {
        return isAbs ? cursor : toPosixRelative(cursor, baseDir) || cursor;
      }
    } catch {
      // 目標不存在交由後續存在性檢查處理。
    }
  }
  return null;
}

// 逐層以 lstatSync 檢查自 baseDir 至 targetPath 的每一段是否包含符號連結，且確認不逃逸 baseDir 邊界（同時放行如 `..data` 等合法前綴名稱）。
function inspectBoundaryPath(targetPath, baseDir) {
  const resolvedBase = fs.realpathSync(baseDir);
  const absTarget = path.resolve(baseDir, targetPath);
  const relToAbsBase = path.relative(path.resolve(baseDir), absTarget);
  if (isPathOutsideBase(relToAbsBase)) {
    return { kind: 'escaped', display: toPosixRelative(absTarget, baseDir), absPath: absTarget };
  }

  const segments = relToAbsBase === '' ? [] : relToAbsBase.split(path.sep);
  let cursor = path.resolve(baseDir);
  const baseStat = fs.lstatSync(cursor);
  if (baseStat.isSymbolicLink()) {
    return { kind: 'symlink', display: '.', absPath: cursor };
  }

  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    let st;
    try {
      st = fs.lstatSync(cursor);
    } catch {
      return { kind: 'missing', display: toPosixRelative(cursor, baseDir), absPath: cursor };
    }
    if (st.isSymbolicLink()) {
      return { kind: 'symlink', display: toPosixRelative(cursor, baseDir), absPath: cursor };
    }
  }

  const finalStat = fs.lstatSync(absTarget);
  const realTarget = fs.realpathSync(absTarget);
  const realRel = path.relative(resolvedBase, realTarget);
  if (isPathOutsideBase(realRel)) {
    return { kind: 'escaped', display: toPosixRelative(absTarget, baseDir), absPath: absTarget };
  }
  return {
    kind: 'ok',
    display: toPosixRelative(absTarget, baseDir),
    absPath: absTarget,
    stat: finalStat,
  };
}

function emitReport({ asJson, ok, checkedFiles, skippedSymlinks, steps, violations, configError }) {
  if (asJson) {
    const payload = {
      ok,
      invariant: 'run-invariants',
      checkedFiles,
      skippedSymlinks,
      steps,
      violations,
    };
    if (configError !== undefined) {
      payload.error = configError;
    }
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }

  if (configError !== undefined) {
    process.stderr.write(`[run-invariants] Config/usage error: ${configError}\n`);
    return;
  }

  if (ok) {
    process.stdout.write(
      `[run-invariants] OK (${steps.length} step(s), ${checkedFiles} file(s) checked, 0 violations).\n`,
    );
    return;
  }

  for (const v of violations) {
    process.stderr.write(
      `[run-invariants] ${v.file}:${v.line}:${v.column} [${v.rule}] ${v.message}\n` +
        `  Remediation: ${v.remediation}\n`,
    );
  }
}

function printHelp() {
  process.stdout.write(
    [
      'Usage: node run-invariants.mjs --config <invariants.json> [--base-dir <dir>] [--json]',
      '',
      'Options:',
      '  --config <path>     JSON suite manifest listing local invariant scripts to run.',
      '  --base-dir <dir>    Workspace boundary root (defaults to the config file directory).',
      '  --json              Emit aggregated JSON report with violations and remediation hints.',
      '  -h, --help          Show this help text and exit.',
      '',
    ].join('\n'),
  );
}

function parseCliArgs(argv) {
  let configPath = null;
  let baseDir = null;
  let asJson = false;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--json') {
      asJson = true;
    } else if (token === '-h' || token === '--help') {
      help = true;
    } else if (token === '--config') {
      if (i + 1 >= argv.length) {
        return { error: 'Missing value after `--config`.', asJson };
      }
      configPath = argv[i + 1];
      i += 1;
    } else if (token === '--base-dir') {
      if (i + 1 >= argv.length) {
        return { error: 'Missing value after `--base-dir`.', asJson };
      }
      baseDir = argv[i + 1];
      i += 1;
    } else {
      return { error: `Unrecognized argument: ${token}`, asJson };
    }
  }
  return { configPath, baseDir, asJson, help };
}

function normalizeChildViolation(raw, fallbackFile, stepId) {
  if (!isPlainObject(raw)) {
    return {
      rule: `${stepId}:malformed-violation`,
      file: fallbackFile,
      line: 1,
      column: 1,
      snippet: '',
      message: `Step \`${stepId}\` reported a non-object violation entry.`,
      remediation: REMEDIATION_STEP_FAILURE,
    };
  }
  const rule = typeof raw.rule === 'string' && raw.rule.trim() ? raw.rule.trim() : `${stepId}:violation`;
  const file = typeof raw.file === 'string' && raw.file.trim() ? raw.file.trim() : fallbackFile;
  const line = Number.isInteger(raw.line) && raw.line >= 1 ? raw.line : 1;
  const column = Number.isInteger(raw.column) && raw.column >= 1 ? raw.column : 1;
  const snippet = typeof raw.snippet === 'string' ? raw.snippet : '';
  const message =
    typeof raw.message === 'string' && raw.message.trim()
      ? raw.message.trim()
      : `Invariant violation reported by step \`${stepId}\`.`;
  const remediation =
    typeof raw.remediation === 'string' && raw.remediation.trim().length >= 24
      ? raw.remediation.trim()
      : REMEDIATION_STEP_FAILURE;

  return { rule, file, line, column, snippet, message, remediation };
}

export function main(argv = process.argv.slice(2)) {
  const parsed = parseCliArgs(argv);
  if (parsed.error) {
    emitReport({
      asJson: parsed.asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: parsed.error,
    });
    return 2;
  }

  if (parsed.help) {
    printHelp();
    return 0;
  }

  const asJson = Boolean(parsed.asJson);
  if (!parsed.configPath) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: 'Specify `--config <invariants.json>`.',
    });
    return 2;
  }

  const configSymlink = findSymlinkComponent(parsed.configPath, process.cwd());
  if (configSymlink !== null) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [configSymlink],
      steps: [],
      violations: [
        {
          rule: 'symlink-rejected',
          file: configSymlink,
          line: 1,
          column: 1,
          snippet: '',
          message: `Refusing to read symlinked config file or ancestor \`${configSymlink}\`.`,
          remediation: REMEDIATION_SYMLINK,
        },
      ],
    });
    return 1;
  }

  if (parsed.baseDir) {
    const baseSymlink = findSymlinkComponent(parsed.baseDir, process.cwd());
    if (baseSymlink !== null) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [baseSymlink],
        steps: [],
        violations: [
          {
            rule: 'symlink-rejected',
            file: baseSymlink,
            line: 1,
            column: 1,
            snippet: '',
            message: `Refusing to use symlinked base directory or ancestor \`${baseSymlink}\`.`,
            remediation: REMEDIATION_SYMLINK,
          },
        ],
      });
      return 1;
    }
  }

  const absConfig = path.resolve(process.cwd(), parsed.configPath);
  const resolvedBaseDir = parsed.baseDir
    ? path.resolve(process.cwd(), parsed.baseDir)
    : path.dirname(absConfig);

  let baseLstat;
  try {
    baseLstat = fs.lstatSync(resolvedBaseDir);
  } catch {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: `Base directory does not exist: ${resolvedBaseDir}`,
    });
    return 2;
  }

  if (baseLstat.isSymbolicLink()) {
    const relBase = toPosixRelative(resolvedBaseDir, process.cwd());
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [relBase],
      steps: [],
      violations: [
        {
          rule: 'symlink-rejected',
          file: relBase,
          line: 1,
          column: 1,
          snippet: '',
          message: `Refusing to use symlinked base directory \`${relBase}\`.`,
          remediation: REMEDIATION_SYMLINK,
        },
      ],
    });
    return 1;
  }

  if (!baseLstat.isDirectory()) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: `Base path is not a directory: ${resolvedBaseDir}`,
    });
    return 2;
  }

  // 先驗證所選 baseDir 內的每一層設定檔父目錄皆不含符號連結且未逃逸邊界，再讀取 manifest；不會誤殺工作區外層的系統目錄符號連結（如 /var -> /private/var）。
  const realBaseDir = fs.realpathSync(resolvedBaseDir);
  const relConfigFromAbs = path.relative(path.resolve(resolvedBaseDir), absConfig);
  const relConfigFromReal = path.relative(realBaseDir, absConfig);
  const relConfigFromPrefix = path.relative(realBaseDir, stripMacPlatformPrefix(absConfig));
  const configRelForBoundary = !isPathOutsideBase(relConfigFromAbs)
    ? relConfigFromAbs
    : !isPathOutsideBase(relConfigFromReal)
      ? relConfigFromReal
      : !isPathOutsideBase(relConfigFromPrefix)
        ? relConfigFromPrefix
        : null;

  const configCheck =
    configRelForBoundary === null
      ? { kind: 'escaped', display: toPosixRelative(absConfig, resolvedBaseDir), absPath: absConfig }
      : inspectBoundaryPath(configRelForBoundary, resolvedBaseDir);

  if (configCheck.kind === 'missing') {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: `Config file does not exist: ${parsed.configPath}`,
    });
    return 2;
  }
  if (configCheck.kind === 'escaped') {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: `Config path escapes baseDir boundary: ${parsed.configPath}`,
    });
    return 2;
  }
  if (configCheck.kind === 'symlink') {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [configCheck.display],
      steps: [],
      violations: [
        {
          rule: 'symlink-rejected',
          file: configCheck.display,
          line: 1,
          column: 1,
          snippet: '',
          message: `Refusing to load symlinked invariant suite config \`${configCheck.display}\`.`,
          remediation: REMEDIATION_SYMLINK,
        },
      ],
    });
    return 1;
  }

  if (!configCheck.stat.isFile()) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: `Config path is not a regular file: ${parsed.configPath}`,
    });
    return 2;
  }

  let rawConfig;
  try {
    rawConfig = JSON.parse(fs.readFileSync(absConfig, 'utf8'));
  } catch (err) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: `Failed to parse JSON config: ${err instanceof Error ? err.message : String(err)}`,
    });
    return 2;
  }

  if (!isPlainObject(rawConfig) || hasForbiddenProtoKey(rawConfig)) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: 'Config root must be a plain JSON object.',
    });
    return 2;
  }

  for (const key of Object.keys(rawConfig)) {
    if (!ALLOWED_ROOT_KEYS.has(key)) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Unknown root config key \`${key}\`.`,
      });
      return 2;
    }
  }

  let defaultTimeoutMs = DEFAULT_STEP_TIMEOUT_MS;
  if (Object.hasOwn(rawConfig, 'defaultTimeoutMs')) {
    if (
      !Number.isInteger(rawConfig.defaultTimeoutMs) ||
      rawConfig.defaultTimeoutMs < MIN_TIMEOUT_MS ||
      rawConfig.defaultTimeoutMs > MAX_TIMEOUT_MS
    ) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `\`defaultTimeoutMs\` must be an integer in [${MIN_TIMEOUT_MS}, ${MAX_TIMEOUT_MS}].`,
      });
      return 2;
    }
    defaultTimeoutMs = rawConfig.defaultTimeoutMs;
  }

  if (!Array.isArray(rawConfig.steps) || rawConfig.steps.length === 0) {
    emitReport({
      asJson,
      ok: false,
      checkedFiles: 0,
      skippedSymlinks: [],
      steps: [],
      violations: [],
      configError: '`steps` must be a non-empty array of step definitions.',
    });
    return 2;
  }

  const seenStepIds = new Set();
  const validatedSteps = [];
  const skippedSymlinks = [];
  const allViolations = [];

  for (let idx = 0; idx < rawConfig.steps.length; idx++) {
    const step = rawConfig.steps[idx];
    if (!isPlainObject(step) || hasForbiddenProtoKey(step)) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step #${idx + 1} must be a plain JSON object.`,
      });
      return 2;
    }

    for (const k of Object.keys(step)) {
      if (!ALLOWED_STEP_KEYS.has(k)) {
        emitReport({
          asJson,
          ok: false,
          checkedFiles: 0,
          skippedSymlinks: [],
          steps: [],
          violations: [],
          configError: `Unknown key \`${k}\` in step #${idx + 1}.`,
        });
        return 2;
      }
    }

    if (typeof step.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(step.id)) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step #${idx + 1} \`id\` must be 1..64 ASCII identifier chars ([A-Za-z0-9._-]).`,
      });
      return 2;
    }
    if (seenStepIds.has(step.id)) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Duplicate step \`id\`: ${step.id}`,
      });
      return 2;
    }
    seenStepIds.add(step.id);

    if (typeof step.runtime !== 'string' || !ALLOWED_RUNTIMES.has(step.runtime)) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` \`runtime\` must be one of: node, python3, python.`,
      });
      return 2;
    }

    // 強制 script 為相對路徑且不得以 `-` 開頭，防止將 `-e` / `-c` / `-m` 偽裝成腳本路徑注入任意內嵌程式碼。
    if (
      typeof step.script !== 'string' ||
      !step.script.trim() ||
      step.script.includes('\0') ||
      step.script.trim().startsWith('-') ||
      path.isAbsolute(step.script)
    ) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` \`script\` must be a relative workspace path not starting with \`-\`.`,
      });
      return 2;
    }

    const ext = path.extname(step.script).toLowerCase();
    const validExt =
      step.runtime === 'node'
        ? NODE_SCRIPT_EXTENSIONS.has(ext)
        : PYTHON_SCRIPT_EXTENSIONS.has(ext);
    if (!validExt) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` script extension \`${ext || '(none)'}\` does not match runtime \`${step.runtime}\`.`,
      });
      return 2;
    }

    let stepArgs = [];
    if (Object.hasOwn(step, 'args')) {
      if (
        !Array.isArray(step.args) ||
        !step.args.every((a) => typeof a === 'string' && !a.includes('\0'))
      ) {
        emitReport({
          asJson,
          ok: false,
          checkedFiles: 0,
          skippedSymlinks: [],
          steps: [],
          violations: [],
          configError: `Step \`${step.id}\` \`args\` must be an array of NUL-free strings.`,
        });
        return 2;
      }
      stepArgs = [...step.args];
    }

    let stepTimeoutMs = defaultTimeoutMs;
    if (Object.hasOwn(step, 'timeoutMs')) {
      if (
        !Number.isInteger(step.timeoutMs) ||
        step.timeoutMs < MIN_TIMEOUT_MS ||
        step.timeoutMs > MAX_TIMEOUT_MS
      ) {
        emitReport({
          asJson,
          ok: false,
          checkedFiles: 0,
          skippedSymlinks: [],
          steps: [],
          violations: [],
          configError: `Step \`${step.id}\` \`timeoutMs\` must be an integer in [${MIN_TIMEOUT_MS}, ${MAX_TIMEOUT_MS}].`,
        });
        return 2;
      }
      stepTimeoutMs = step.timeoutMs;
    }

    let stepCwdRel = '.';
    if (Object.hasOwn(step, 'cwd')) {
      if (typeof step.cwd !== 'string' || !step.cwd.trim() || step.cwd.includes('\0') || path.isAbsolute(step.cwd)) {
        emitReport({
          asJson,
          ok: false,
          checkedFiles: 0,
          skippedSymlinks: [],
          steps: [],
          violations: [],
          configError: `Step \`${step.id}\` \`cwd\` must be a non-empty relative directory inside baseDir.`,
        });
        return 2;
      }
      stepCwdRel = step.cwd;
    }

    const scriptCheck = inspectBoundaryPath(step.script, resolvedBaseDir);
    if (scriptCheck.kind === 'escaped') {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` script escapes baseDir boundary: ${step.script}`,
      });
      return 2;
    }
    if (scriptCheck.kind === 'missing') {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` script does not exist: ${step.script}`,
      });
      return 2;
    }
    if (scriptCheck.kind === 'symlink') {
      skippedSymlinks.push(scriptCheck.display);
      allViolations.push({
        rule: 'symlink-rejected',
        file: scriptCheck.display,
        line: 1,
        column: 1,
        snippet: '',
        message: `Step \`${step.id}\` script path \`${scriptCheck.display}\` contains a symlink.`,
        remediation: REMEDIATION_SYMLINK,
      });
      continue;
    }
    if (!scriptCheck.stat.isFile()) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` script is not a regular file: ${step.script}`,
      });
      return 2;
    }

    const cwdCheck = inspectBoundaryPath(stepCwdRel, resolvedBaseDir);
    if (cwdCheck.kind === 'escaped' || cwdCheck.kind === 'missing') {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` cwd is missing or escapes baseDir: ${stepCwdRel}`,
      });
      return 2;
    }
    if (cwdCheck.kind === 'symlink') {
      skippedSymlinks.push(cwdCheck.display);
      allViolations.push({
        rule: 'symlink-rejected',
        file: cwdCheck.display,
        line: 1,
        column: 1,
        snippet: '',
        message: `Step \`${step.id}\` cwd \`${cwdCheck.display}\` contains a symlink.`,
        remediation: REMEDIATION_SYMLINK,
      });
      continue;
    }
    if (!cwdCheck.stat.isDirectory()) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: 0,
        skippedSymlinks: [],
        steps: [],
        violations: [],
        configError: `Step \`${step.id}\` cwd is not a directory: ${stepCwdRel}`,
      });
      return 2;
    }

    validatedSteps.push({
      id: step.id,
      runtime: step.runtime,
      scriptAbs: scriptCheck.absPath,
      scriptDisplay: scriptCheck.display,
      args: stepArgs,
      cwdAbs: cwdCheck.absPath,
      timeoutMs: stepTimeoutMs,
    });
  }

  let totalCheckedFiles = 0;
  const stepSummaries = [];

  for (const step of validatedSteps) {
    const executable = step.runtime === 'node' ? process.execPath : step.runtime;
    let finalArgs = step.args;
    if (!step.args.includes('--json')) {
      const dashDashIdx = step.args.indexOf('--');
      // 若包含 `--` 參數分隔符，須將 `--json` 插入其前方，以免被子腳本當作位置參數。
      finalArgs =
        dashDashIdx === -1
          ? [...step.args, '--json']
          : [
              ...step.args.slice(0, dashDashIdx),
              '--json',
              ...step.args.slice(dashDashIdx),
            ];
    }
    // 固定將絕對腳本路徑置於首位並設 shell: false，避免執行期選項注入或 shell 展開；
    // 逾時時改以不可被忽略的 SIGKILL 終止，防止子行程攔截 SIGTERM 導致整個 runner 無限阻塞。
    const proc = spawnSync(executable, [step.scriptAbs, ...finalArgs], {
      cwd: step.cwdAbs,
      encoding: 'utf8',
      shell: false,
      timeout: step.timeoutMs,
      killSignal: 'SIGKILL',
      maxBuffer: MAX_CHILD_BUFFER_BYTES,
    });

    if (proc.error) {
      emitReport({
        asJson,
        ok: false,
        checkedFiles: totalCheckedFiles,
        skippedSymlinks: [...new Set(skippedSymlinks)].sort(),
        steps: stepSummaries,
        violations: allViolations,
        configError: `Step \`${step.id}\` failed to execute (${proc.error.message}).`,
      });
      return 2;
    }

    if (proc.signal !== null || proc.status === null || proc.status >= 2) {
      const detail = proc.signal
        ? `terminated by signal ${proc.signal}`
        : `exited with configuration/runtime code ${proc.status}`;
      const errTail = (proc.stderr || proc.stdout || '').trim().slice(0, 240);
      emitReport({
        asJson,
        ok: false,
        checkedFiles: totalCheckedFiles,
        skippedSymlinks: [...new Set(skippedSymlinks)].sort(),
        steps: stepSummaries,
        violations: allViolations,
        configError: `Step \`${step.id}\` ${detail}${errTail ? `: ${errTail}` : ''}`,
      });
      return 2;
    }

    let childPayload = null;
    const rawOut = (proc.stdout || '').trim();
    if (rawOut) {
      try {
        const parsedOut = JSON.parse(rawOut);
        if (isPlainObject(parsedOut)) {
          childPayload = parsedOut;
        }
      } catch {
        childPayload = null;
      }
    }

    if (childPayload !== null) {
      if (Number.isInteger(childPayload.checkedFiles) && childPayload.checkedFiles >= 0) {
        totalCheckedFiles += childPayload.checkedFiles;
      }
      if (Array.isArray(childPayload.skippedSymlinks)) {
        for (const sym of childPayload.skippedSymlinks) {
          if (typeof sym === 'string' && sym.trim()) {
            skippedSymlinks.push(sym.trim());
          }
        }
      }
    }

    const hasValidViolationsArray = childPayload !== null && Array.isArray(childPayload.violations);
    const childViolations = hasValidViolationsArray
      ? childPayload.violations.map((v) => normalizeChildViolation(v, step.scriptDisplay, step.id))
      : [];

    const stepPassed =
      proc.status === 0 &&
      childPayload !== null &&
      childPayload.ok === true &&
      hasValidViolationsArray &&
      childViolations.length === 0;

    if (!stepPassed && childViolations.length === 0) {
      const detailReason =
        proc.status === 0 && !hasValidViolationsArray
          ? 'returned malformed JSON payload (missing array `violations`)'
          : `failed (exit ${proc.status}) without structured violation entries`;
      allViolations.push({
        rule: `${step.id}:step-failed`,
        file: step.scriptDisplay,
        line: 1,
        column: 1,
        snippet: '',
        message: `Invariant step \`${step.id}\` ${detailReason}.`,
        remediation: REMEDIATION_STEP_FAILURE,
      });
    } else {
      allViolations.push(...childViolations);
    }

    stepSummaries.push({
      id: step.id,
      invariant:
        childPayload !== null && typeof childPayload.invariant === 'string'
          ? childPayload.invariant
          : step.id,
      ok: stepPassed,
      exitCode: proc.status,
      checkedFiles:
        childPayload !== null &&
        Number.isInteger(childPayload.checkedFiles) &&
        childPayload.checkedFiles >= 0
          ? childPayload.checkedFiles
          : 0,
      violationCount: stepPassed ? 0 : Math.max(1, childViolations.length),
    });
  }

  const dedupedSymlinks = [...new Set(skippedSymlinks)].sort();
  const ok = allViolations.length === 0;
  emitReport({
    asJson,
    ok,
    checkedFiles: totalCheckedFiles,
    skippedSymlinks: dedupedSymlinks,
    steps: stepSummaries,
    violations: allViolations,
  });
  return ok ? 0 : 1;
}

const isDirectRun =
  typeof process.argv[1] === 'string' &&
  (() => {
    try {
      return fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url));
    } catch {
      return false;
    }
  })();

if (isDirectRun) {
  process.exitCode = main();
}
