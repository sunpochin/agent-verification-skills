<!-- 檔案用途：跨專案語言／型別／邊界／呼叫圖標準件快速採用索引。所在層：可複製標準件（templates/invariants）。主要關聯：ts-no-type-assertions.mjs、ts-pure-core-boundary.mjs、py-import-boundary.py、py-call-graph-impact.py、run-invariants.mjs、call-graph-checklist.md。 -->
# Copyable Invariant Templates

Standalone, vendor-neutral starter checks for language-level type safety, pure-core zero-I/O module boundaries, and pre-refactor call-graph verification.

Every file in this directory has **zero external package dependencies** and **zero cross-file runtime imports**. Copy only the single file your repository needs.

## Template Index

| Template | Runtime | What It Enforces |
| --- | --- | --- |
| [ts-no-type-assertions.mjs](ts-no-type-assertions.mjs) | Node.js >= 18 | Flags general TypeScript `as SomeType` and `as unknown as Target` assertions across files or unified diffs while allowing `as const`, module import/export aliases, comments, and string literals |
| [ts-pure-core-boundary.mjs](ts-pure-core-boundary.mjs) | Node.js >= 18 | Verifies pure TypeScript/ESM directories or files do not import I/O modules (`node:fs`, `node:child_process`, `node:https`, escaped specifiers, custom adapters), call dynamic non-literal `import()`/`require()`, index `globalThis[...]`, or reference ambient globals (`fetch`, `process`, `eval`, `Function`, `Bun`, `Deno`) |
| [py-import-boundary.py](py-import-boundary.py) | Python >= 3.10 | Parses Python AST bytes without executing target code to block forbidden modules (`subprocess`, `os`, `sys`, `pathlib`, `io`, `pickle`, `urllib`), direct or aliased dangerous builtins (`eval`, `exec`, `open`, `__builtins__`), relative-import boundary escapes, and symlinks |
| [py-call-graph-impact.py](py-call-graph-impact.py) | Python >= 3.10 | Builds a zero-execution static Python AST symbol, re-export, and call-graph index to catch positional/keyword/positional-only `/` signature mismatches, deleted `from ... import` bindings, stale `mock.patch("pkg.mod.sym")` strings, and unreviewed incoming callers in unified diffs |
| [run-invariants.mjs](run-invariants.mjs) | Node.js >= 18 | Optional standalone JSON-configured batch runner (`shell: false`, runtime allowlist `node`/`python3`/`python`, workspace path & symlink boundary checks) that executes any subset of copied invariant scripts and aggregates violations into one report |
| [call-graph-checklist.md](call-graph-checklist.md) | Markdown (any tool) | 5-step caller/callee/contract impact checklist and PR receipt template for LSP, compiler references, tree-sitter, or semantic code navigation |

## Quick Copy & Run

Copy a single starter into your target project (replace `/path/to/project` with your repository path):

```sh
mkdir -p /path/to/project/scripts/invariants /path/to/project/docs

# Pick only what your stack uses:
cp templates/invariants/ts-no-type-assertions.mjs /path/to/project/scripts/invariants/
cp templates/invariants/ts-pure-core-boundary.mjs /path/to/project/scripts/invariants/
cp templates/invariants/py-import-boundary.py /path/to/project/scripts/invariants/
cp templates/invariants/py-call-graph-impact.py /path/to/project/scripts/invariants/
cp templates/invariants/run-invariants.mjs /path/to/project/scripts/invariants/
cp templates/invariants/call-graph-checklist.md /path/to/project/docs/
```

Run directly in local hooks or CI without installing any packages:

```sh
# 1. Scan TypeScript source tree or git diff for disallowed `as` assertions
node scripts/invariants/ts-no-type-assertions.mjs src/
git diff --unified=3 HEAD | node scripts/invariants/ts-no-type-assertions.mjs --stdin-diff --json

# 2. Enforce zero-I/O pure core in TypeScript / ESM
node scripts/invariants/ts-pure-core-boundary.mjs \
  --pure-dir src/core \
  --forbidden-imports ../adapters \
  --disallow-parent-escape

# 3. Enforce zero-I/O pure core in Python (static AST only, never executes code)
python3 scripts/invariants/py-import-boundary.py \
  --pure-dir src/domain \
  --forbid-module app.infra \
  --json

# 4. Verify Python cross-module call signatures, re-exports, mock targets & diff caller coverage
python3 scripts/invariants/py-call-graph-impact.py \
  --scan-dir src \
  --scan-dir tests \
  --json

# 5. Or run multiple copied starters together from an explicit suite manifest
node scripts/invariants/run-invariants.mjs --config scripts/invariants/invariants.json --base-dir . --json
```

## Exit Code & JSON Remediation Contract

All executable templates share the same CLI exit contract and `--json` output shape:

- `0`: All checked files passed with zero violations.
- `1`: One or more invariant violations were found (including rejected symlinks or unparseable Python syntax).
- `2`: Usage, configuration, or missing target path error (fail closed).

When `--json` is passed, every item in `violations` includes a non-empty `remediation` string instructing coding agents *how* to fix the root type or architectural boundary rather than disabling the check:

```json
{
  "ok": false,
  "invariant": "ts-no-type-assertions",
  "checkedFiles": 1,
  "skippedSymlinks": [],
  "violations": [
    {
      "rule": "no-type-assertion",
      "file": "src/parser.ts",
      "line": 12,
      "column": 21,
      "snippet": "const user = raw as User;",
      "message": "Disallowed TypeScript type assertion `as User` bypasses static narrowing.",
      "remediation": "Narrow the value from its source type instead of asserting with `as`: check a discriminant (`if (item.kind === '...')`), write a user-defined type guard (`function isTarget(x: unknown): x is Target`), validate external input at the I/O boundary, use `.find()` / `.findIndex()` instead of asserting lookup results, or use `satisfies` / `as const` to preserve inference without overriding static type checks."
    }
  ]
}
```

## Scope Limits

- `ts-no-type-assertions.mjs` and `ts-pure-core-boundary.mjs` use zero-dependency lexical tokenization rather than the full TypeScript compiler AST; see `docs/INVARIANT_TEMPLATES.md` in the source collection for exact lexical boundaries and when to pair with `@typescript-eslint/consistent-type-assertions` or `tsc --noEmit`.
- `py-import-boundary.py` inspects static Python AST (`ast.parse`) and never executes code; it cannot observe runtime string indirection performed outside the pure directory.
- Symlinks inside checked boundaries are never followed and fail closed (`symlink-rejected`).
