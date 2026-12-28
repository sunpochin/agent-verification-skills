<!-- 檔案用途：說明如何將語言、型別、純核心匯入邊界與呼叫圖標準件複製導入任意專案，並誠實界定靜態檢查邊界。所在層：公開教學。主要關聯：../templates/invariants/README.md、ADOPTION.md、VALIDATION.md。 -->
# Language, Type, Boundary & Call-Graph Invariant Templates

Behavioral playbooks tell an AI coding agent *how* to investigate and verify a change, while **mechanical language invariants** turn architectural rules—no unsafe type assertions, pure zero-I/O domain cores, inward-only import graphs, and caller impact checks—into deterministic local pass/fail gates with built-in repair guidance.

Every template under [`templates/invariants/`](../templates/invariants/README.md) is a **single, standalone file** with **zero third-party dependencies** and **zero project lock-in**. You can copy one script or checklist into an existing TypeScript, Python, or polyglot repository in under a minute without adopting a new package manager, linter ecosystem, or workflow runner.

## Quick Adoption (Copy Only What You Need)

1. Inspect a reviewed commit of this repository (see [Adoption & Updates](ADOPTION.md)).
2. Copy the **individual template file** that matches your stack into a local scripts or docs folder in your repository (replace `/path/to/project` with your checkout):

```sh
mkdir -p /path/to/project/scripts/invariants

# TypeScript: forbid `as SomeType` while allowing `as const`
test ! -e /path/to/project/scripts/invariants/ts-no-type-assertions.mjs && \
  cp templates/invariants/ts-no-type-assertions.mjs /path/to/project/scripts/invariants/

# TypeScript / ESM: enforce zero-I/O pure core directory
test ! -e /path/to/project/scripts/invariants/ts-pure-core-boundary.mjs && \
  cp templates/invariants/ts-pure-core-boundary.mjs /path/to/project/scripts/invariants/

# Python 3.10+: enforce AST import & call boundary without executing code
test ! -e /path/to/project/scripts/invariants/py-import-boundary.py && \
  cp templates/invariants/py-import-boundary.py /path/to/project/scripts/invariants/

# Any language: pre-refactor caller/callee impact checklist
test ! -e /path/to/project/docs/call-graph-checklist.md && \
  cp templates/invariants/call-graph-checklist.md /path/to/project/docs/
```

3. Wire the copied command into your repository's existing test target, CI workflow, or agent verification instructions (`Makefile`, `package.json`, `pyproject.toml`, or GitHub Actions). No file in `templates/invariants/` imports another file from this repository.

## Available Starter Templates & Usage

### 1. TypeScript Zero-`as` Type Assertion Check ([`ts-no-type-assertions.mjs`](../templates/invariants/ts-no-type-assertions.mjs))

Prevents agents from silencing compiler errors with `payload as User` or `value as unknown as Target`, while preserving safe `as const` literal narrowing, ESM `import * as ns` / `import { a as b }` / `export { a as b }` binding aliases, and mapped-type key remapping (`[K in keyof T as NewKey]: ...`).

```sh
# Full directory or explicit file scan
node scripts/invariants/ts-no-type-assertions.mjs src/

# Incremental adoption on legacy codebases: check only added lines in a unified diff
git diff --unified=3 origin/main...HEAD | \
  node scripts/invariants/ts-no-type-assertions.mjs --stdin-diff --json
```

### 2. TypeScript Pure-Core Zero-I/O Boundary ([`ts-pure-core-boundary.mjs`](../templates/invariants/ts-pure-core-boundary.mjs))

Enforces a Functional Core / Imperative Shell split by scanning pure modules for Node/runtime I/O builtins (`node:fs`, `node:child_process`, `node:http`, `node:https`, `node:net`, `node:sqlite`, etc.), custom adapter paths, dynamic `import(...)`, CommonJS `require(...)`, and ambient side-effect globals (`fetch(`, `process.`).

```sh
# CLI flags
node scripts/invariants/ts-pure-core-boundary.mjs \
  --pure-dir src/domain/pure \
  --forbidden-imports ../adapters,@app/infra \
  --forbidden-globals "fetch(,process.,Date.now(" \
  --disallow-parent-escape \
  --json
```

You can also check a JSON policy file into your repository (`--config boundary.json`):

```json
{
  "pureDirs": ["src/domain/pure"],
  "forbiddenImports": ["../adapters", "@app/infra"],
  "forbiddenGlobals": ["Date.now("],
  "disallowParentEscape": true,
  "useDefaults": true
}
```

### 3. Python AST Import & Call Boundary ([`py-import-boundary.py`](../templates/invariants/py-import-boundary.py))

Uses Python's standard-library `ast.parse` (**never** importing or executing target modules) to keep pure domain packages free of OS/network/database imports (`subprocess`, `os`, `urllib`, `socket`, `sqlite3`, `importlib`, etc.), dynamic execution or file builtins (`eval`, `exec`, `compile`, `__import__`, `open`), and `from .. import ...` relative imports that escape `--pure-dir`. Pure standard-library modules such as `json`, `dataclasses`, `typing`, `enum`, `math`, and `collections` remain allowed by default.

```sh
# CLI flags
python3 scripts/invariants/py-import-boundary.py \
  --pure-dir src/core \
  --forbid-module app.adapters,app.db \
  --forbid-call custom_rpc.send \
  --json

# Or load from JSON config
python3 scripts/invariants/py-import-boundary.py --config scripts/invariants/py-boundary.json
```

```json
{
  "pureDirs": ["src/core"],
  "forbidModules": ["app.adapters", "app.db"],
  "allowModules": [],
  "forbidCalls": ["custom_rpc.send"],
  "useDefaults": true
}
```

### 4. Pre-Refactor Call-Graph Impact Checklist ([`call-graph-checklist.md`](../templates/invariants/call-graph-checklist.md))

A concise five-step protocol and copyable PR impact receipt for tracing incoming callers, dynamic dispatch/registry indirection, outgoing layer dependencies, and test coverage before cross-file signature or contract changes. Works with LSP (`findReferences`, `incomingCalls`, `outgoingCalls`), compiler checks, tree-sitter, semantic symbol tools (such as Serena), or scoped text search.

## Why Machine-Readable `remediation` Hints Matter for Agents

Two complementary engineering ideas shape these templates:

1. **The programming language as an agent harness** (as articulated in Lauren Tan's `pstack` architecture note, *"Your Programming Language Is an Agent Harness"*): static types, explicit pure-core vs. imperative-shell boundaries, and inspectable call graphs provide immediate, deterministic, zero-token feedback whenever generated code drifts across an invariant.
2. **Mechanical invariants with embedded repair instructions** (as practiced in OpenAI's Codex harness engineering workflows): when a custom check emits only `"error: forbidden import"` or `"error: unexpected as"`, an automated agent frequently takes the shortest path to silence the failure—widening types to `any`, routing through `unknown`, moving files outside the checked folder, or weakening assertions. Embedding an explicit `remediation` recipe in every diagnostic redirects the agent toward fixing the **source type or architectural boundary**.

All three executable starters emit a uniform exit code (`0` pass, `1` invariant violation, `2` usage/configuration error) and a consistent `--json` payload where every violation carries a non-empty `remediation` field:

| Field | Type | Meaning |
| --- | --- | --- |
| `ok` | `boolean` | `true` only when zero violations occurred |
| `invariant` | `string` | Identifier of the checker (`ts-no-type-assertions`, `ts-pure-core-boundary`, `py-import-boundary`) |
| `checkedFiles` | `number` | Count of non-symlink files or diff targets scanned |
| `skippedSymlinks` | `string[]` | Symlink paths encountered and refused without dereferencing |
| `violations[].rule` | `string` | Stable machine rule ID (`no-type-assertion`, `no-double-type-assertion`, `forbidden-import`, `forbidden-global`, `forbidden-call`, `relative-import-escape`, `symlink-rejected`, etc.) |
| `violations[].remediation` | `string` | Concrete architectural or type-narrowing fix instructions for agents and humans |

## Honest Scope Limits & Upgrade Paths

These templates intentionally trade full compiler dependencies for zero-install portability. Understand what each check proves—and where to pair or upgrade it—before relying on it as a sole gate:

| Starter Template | What It Reliably Catches | Known Blind Spots & Limits | Full-Stack Upgrade / Companion |
| --- | --- | --- | --- |
| [`ts-no-type-assertions.mjs`](../templates/invariants/ts-no-type-assertions.mjs) | `expr as Type`, `expr as unknown as Target`, same-line `as const` mixed with `as Foo`, `${x as Foo}` inside template expressions; ignores `//`, `/* */`, string literals, `as const`, `import`/`export` aliases | Lexical scanner, not `tsc` AST: legacy `<Type>expr` angle-bracket assertions are not scanned (to avoid JSX ambiguity without a full parser), unquoted English prose inside `.tsx` JSX text nodes (e.g. `<span>Save file as PDF</span>`) can resemble `ident as Ident`, and in `--diff` / `--stdin-diff` mode an unclosed block comment or template literal opened *above* the visible hunk context cannot be seen | `@typescript-eslint/consistent-type-assertions` (`assertionStyle: "never"`) + `tsc --noEmit` with `strict: true` |
| [`ts-pure-core-boundary.mjs`](../templates/invariants/ts-pure-core-boundary.mjs) | Static `import`/`export ... from`, side-effect `import`, literal & non-literal dynamic `import()`, `require()`, forbidden globals (`fetch(`, `process.`), optional parent-directory escapes, symlinks | Lexical token check does not resolve TypeScript `tsconfig.json` `paths` aliases or workspace package exports unless those prefixes are listed in `--forbidden-imports`; cannot detect impure callbacks passed in at runtime or mutation of shared arguments | `eslint-plugin-boundaries` / Nx or Turborepo module boundary rules + `tsc --noEmit` |
| [`py-import-boundary.py`](../templates/invariants/py-import-boundary.py) | `import`, `from ... import`, PEP 328 relative escapes above `--pure-dir`, banned direct/aliased calls (`eval`, `exec`, `open`, `__import__`), syntax errors, symlinks—without executing target code | Static `ast.parse` only: cannot detect indirect runtime attribute reflection (`getattr(obj, dynamic_name)`), monkey-patching performed by outer packages at import time, C-extension side effects, or impure callables injected into pure functions | `import-linter` / Tach layered architecture contracts + `pyright` or `mypy --strict` |
| [`call-graph-checklist.md`](../templates/invariants/call-graph-checklist.md) | Guides systematic enumeration of direct callers, barrel re-exports, registries, serialization schemas, mock paths, and test targets | Human/agent workflow checklist, not an automated whole-program verifier: LSP and static search miss cross-repository consumers, string-built dynamic dispatch, and semantic behavioral drift when types stay identical | Whole-workspace compiler builds, contract/schema tests, and [Validation & Limits](VALIDATION.md) review practices |

Passing these local invariant templates establishes structural compliance on the scanned files; it does not certify runtime absence of side effects, business correctness, or independent code review.
