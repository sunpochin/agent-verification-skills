<!-- 檔案用途：維護共用方法的入口，不是使用者專案的憲法。所在層：維護規則。主要關聯：TECHNICAL.md、docs/VALIDATION.md。 -->
# Maintaining this collection

Read README.md and the relevant skill before changing it. Shared skills provide task methods, not universal project policy or new authorization.

## Identity and real scope

This repository is **Layer 1** (portable, text-only verification playbooks under `skills/awm-*` plus the zero-dependency supply-chain checker `scripts/check.py`) of a **host-attached, cross-vendor governance suite** for **low/medium-throughput, high-defense** workflows. It is **not** an agent runtime host, **not** a compiler or linter replacement, and **not** a high-throughput autonomous software factory.

## Do not expand into (anti-bloat redlines)

<!-- 記錄「不應該膨脹」的硬紅線，讓後續 agent 在提議新目錄或跨層工具前先自我審查。 -->
1. **No runtime-host reinvention**: Do not build OS sandboxes (`sandbox-exec`, `bwrap`, Landlock), `PreToolUse` hook engines, inference loops, or compaction/memory daemons here. Rely on the host CLI/IDE or CI runner.
2. **No generic static-analyzer or compiler-replacement templates**: Do not maintain hand-rolled lexers, AST linters, or polyglot runners (such as the removed `templates/invariants/*`). High-leverage invariants grow inside each adopting project from real failures using its native compiler, linter, and CI (`tsc`, ESLint, `pyright`, `import-linter`, `pytest`).
3. **No `.md`-layer over-engineering**: Natural-language instructions sit near the bottom of the reliability hierarchy (below API/architecture design, native static analysis, and real execution verification). Do not add `.md` token-tax analyzers, synthetic `.md`/model-routing benchmarks, or new skills beyond the five `skills/awm-*` playbooks unless a recurring real-world gap cannot be solved in existing skills or native tooling.
4. **No new offline synthetic replica benchmarks or metric conflation**: Do not add more synthetic Python replicas of sibling repositories. Existing frozen suites under `benchmarks/` verify deterministic **process-gate invariants** only — never present process-gate pass rates as product-code anti-slop quality, live LLM compliance, or runtime verification.
5. **No conflating outer-loop governance with inner-loop verification**: External session discovery (`session-radar`) and fail-closed PR merge latches (`reviewlatch`) do not replace real execution verification (running the actual app, hidden acceptance tests, or an independent non-self-grading evaluator). Any future runtime-verification work must stay outside `skills/awm-*`, test real execution on non-ceiling tasks, and never re-introduce host OS sandboxes.

## Scaffold decay and pre-expansion gate

- **Declare retirement conditions**: Every non-skill script, tool, or benchmark must record an explicit **retirement condition** (what host, CI, or model capability makes it obsolete) in `TECHNICAL.md` and be deleted once subsumed.
- **Stop and challenge before adding code**: Before creating any new top-level directory (`tools/`, `templates/`, new `benchmarks/*`), new script, new skill, or diff adding `> 300` lines of non-doc code, stop, check against the redlines above, verify native host/project tooling cannot cover it, and obtain explicit maintainer sign-off on an issue first.

## Core maintenance rules

- Keep each skill independently copyable with references, LICENSE and NOTICE.md. Do not link to another checkout, another skill, or maintainer configuration. Preserve the five existing `skills/awm-*` IDs for downstream lockfile compatibility.
- Keep product rules and personal preferences outside shared instructions. Do not assume a package manager, branch model, output language, framework or vendor.
- Use concise Traditional Chinese file-purpose headers and comments for non-obvious implementation decisions. Explain usage before technical details in documentation.
- Update TECHNICAL.md for design changes and record honest validation limits. Structural checks are not independent behavioral review.
- Use a task branch and reviewable PR; preserve unrelated work. Run README checks and inspect the full diff before committing and pushing. Do not merge, tag or publish without authorization covering that action.

This file governs collection maintenance. It is not installed with individual skills and does not override an adopting repository's instructions.
