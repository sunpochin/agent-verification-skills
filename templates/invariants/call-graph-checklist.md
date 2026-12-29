<!-- 檔案用途：跨檔案重構前的呼叫圖與型別影響追蹤清單（適用於 LSP、編譯器參照、AST 或語意檢索工具）。所在層：可複製標準件（templates/invariants）。主要關聯：README.md。 -->
# Pre-Refactor Call-Graph & Type Impact Checklist

Copy this single Markdown file into any repository (for example, `docs/call-graph-checklist.md` or `.github/call-graph-checklist.md`) and point coding agents or reviewers to it before changing shared signatures, domain types, error contracts, or module boundaries.

It requires no specific IDE, vendor, or paid service. Complete the trace with whichever reference tool your repository already supports: compiler checks (`tsc --noEmit`, `pyright`, `mypy`, `cargo check`, `go test ./...`), Language Server Protocol queries (`findReferences`, `incomingCalls`, `outgoingCalls`), tree-sitter / AST search, semantic symbol tools (such as Serena or `ctags`), or scoped text search when no symbol index exists.

## When to Run This Checklist

Run all five steps before committing any change that:

- Adds, removes, reorders, or retypes parameters or return values on a non-private symbol.
- Narrows or widens nullability, union variants, thrown exceptions, or result envelopes.
- Moves logic across an architectural boundary (for example, between a pure domain module and an I/O adapter).
- Renames, splits, or deletes an exported function, class, type, CLI flag, or serialized field.

Skip this checklist for strictly file-local private helpers whose inputs, outputs, and module imports do not cross file boundaries.

## 5-Step Call-Graph & Contract Trace

### 1. Pin the Exact Contract Delta

Write down the concrete before/after contract before editing callers:

- **Target symbol & file**: exact module path and exported symbol name.
- **Input change**: parameter types, defaults, preconditions, or unit changes.
- **Output / side-effect change**: return shape, async/sync transition, error/exception contract, or mutation behavior.

### 2. Enumerate Direct Incoming Callers (`incomingCalls` / `findReferences`)

Query every direct reference to the target symbol across production code, scripts, and tests:

- Inspect **every** call site rather than sampling the first match.
- Classify each caller explicitly:
  - **Updated**: call site migrated to the new contract.
  - **Adapter-bridged**: intentionally wrapped at an outer compatibility boundary (record why and when the bridge expires).
  - **Unchanged (verified safe)**: existing call arguments and return handling already satisfy the new contract.
- Watch for structural typing traps: optional object properties, positional tuple unpacking, variadic `*args` / `...rest`, and ignored return promises (`void fn()`).

### 3. Check Indirect & Dynamic Edges Missed by Static References

Static `findReferences` often misses indirection. Explicitly search for:

- **Barrel re-exports**: `export * from ...`, `__all__`, package entrypoint maps (`package.json` `exports`), or public index modules.
- **Dispatch & registry tables**: string-keyed command maps, framework route/controller conventions, event buses, queue consumers, and dependency-injection bindings.
- **Serialization & schema boundaries**: JSON payloads, database column mappings, OpenAPI/GraphQL/Protobuf schemas, persisted cache keys, and CLI `--json` contracts.
- **Reflection & metaprogramming**: `getattr`, `importlib`, dynamic `import(...)`, decorator wrappers, or mock `patch("pkg.mod.symbol")` string paths in test suites.

### 4. Verify Outgoing Callees & Layer Direction (`outgoingCalls`)

Inspect what the refactored symbol now calls or imports:

- Confirm pure domain modules did not pick up filesystem, subprocess, network, clock, randomness, or environment-variable dependencies.
- Confirm dependency arrows still point inward (outer adapters import pure core modules, never the reverse) and no circular import cycle was introduced.

### 5. Map Verification Evidence & Remove Dead Shims

Tie every affected caller cluster to an executed check:

- Run the project's full static typechecker or compiler reference pass across **all** packages/workspaces (not only the edited file).
- Run unit and boundary integration tests covering both normal and failure/cancellation paths of updated callers.
- Delete orphaned helper types, unused imports, and temporary migration wrappers that have zero remaining callers.

## Copyable Impact Receipt (for PRs or Review Handoffs)

Paste and fill this summary when handing off a cross-file refactor:

```markdown
### Call-Graph Impact Receipt
- **Target symbol(s)**: `<path/to/module>::<symbol>`
- **Contract delta**: `<old signature/behavior>` -> `<new signature/behavior>`
- **Reference tool used**: `<LSP incomingCalls | tsc --noEmit | pyright | tree-sitter | grep fallback>`
- **Direct callers inspected**: `<N updated, M unchanged-safe, K bridged>`
- **Indirect edges checked**: `<re-exports, test mock strings, registries, JSON/CLI schemas>`
- **Boundary check**: `<pure/impure import direction preserved | invariant script run>`
- **Verification commands executed**: `<exact commands and pass/fail counts>`
```

## Honest Limits

- **Static indices miss runtime string dispatch**: LSP, tree-sitter, and compiler reference lists cannot prove absence of dynamically constructed attribute lookups, external webhooks, or unindexed downstream repositories.
- **Typecheck pass is not behavioral proof**: A clean compiler run confirms arity and static type compatibility at checked sites, not ordering invariants, concurrency safety, latency, or business semantics.
- **Text-search fallback has higher false negatives**: When neither a compiler nor an LSP index is available, plain text search can miss aliased imports (`import { fn as localFn }`) unless aliases are traced recursively from every module import statement.
