<!-- 檔案用途：先解釋使用方法，再記錄邊界與取捨。所在層：設計文件。主要關聯：README.md、docs/ADOPTION.md、docs/AI_WORKFLOWS.md、docs/VALIDATION.md。 -->
# 設計與取捨 / Design decisions

> Repository identity is **Agent Verification Skills** (`sunpochin/agent-verification-skills`). The five `skills/awm-*` directory names and skill IDs remain unchanged so downstream consumer lockfiles and pinned copies do not break.

## 怎麼用、為什麼有效

像拿一本只教做法的小手冊：挑這次需要的方法，把整個資料夾帶進自己的專案，再照自己的規則操作。手冊提醒你找入口、重現問題、留下證據，但不決定產品怎麼部署或誰能合併。

每個資料夾都有完整參考與授權，單取一個也不缺頁。固定版本讓你知道目前採用了哪套方法，更新時能先看差異。

## Packaging and policy

Five text-only skills use standard `SKILL.md` frontmatter and one-level, skill-local references. Short instructions route to reasoning and examples on demand. Each includes LICENSE and NOTICE.md so an individual copy preserves its distribution context; this small duplication of legal text is intentional.

Root documentation supports adoption and maintenance, not mandatory consumer rules. There is no installer, plugin, remote fetch, global symlink, auto-update or executable skill helper. Branch targets, push policy, language, framework, storage contracts, acceptance thresholds and publication authority stay local.

Provenance records the MIT baseline. Methods are rewritten from that source, rather than copied from later product-specific derivatives. No application, database, deployment, incident or credential material is imported.

## Validation

Run `python3 scripts/check.py --json` to read one report from stdout. A clean bundle returns `{"ok": true, "errors": []}` and exits with status 0. A failed check exits with status 1. Each error has a relative `path` and a `category`, such as `missing-file`. A path that matches a sensitive pattern becomes `null`. If the checker cannot read the bundle or parse its metadata, it reports `validation-error` with a null path. The default command keeps its human-readable output.

`scripts/check.py`, `tests/test_bundle.py` and `tests/test_supply_chain_hardening.py` use Python's standard library. The checker validates the narrow frontmatter used here (JSON-quoted YAML scalars), required files, names, independent links, unsafe paths and common accidental disclosures. It only exempts lowercase `.png` files directly inside top-level `assets/` (`assets/*.png`, no subdirectories) that start with the PNG signature so repository preview images work without opening `skills/` or other paths to arbitrary binaries. It is not a general YAML parser or proof of trustworthy instructions. The skill-authoring validator also checks frontmatter during initial preparation; it is not a consumer dependency.

Supply-chain hardening in `scripts/check.py` covers three threat layers while keeping `validate_skill` self-contained:
- **Markdown/HTML link smuggling & traversal normalization**: validates inline, nested outer, reference-style, shortcut image, autolink, and HTML (`a`, `img`, `link`, `area`, `source`, `audio`, `video`, `track`) link attributes after HTML entity unescaping and multi-round URL decoding; rejects active HTML tags (`script`, `iframe`, `svg`, etc.), HTML external links, non-portable backslashes, control characters in links, and external images inside skills (`external-image`) while allowing external badges in root documents.
- **Unicode Trojan Source & control-character defense**: scans file paths before reading, file contents, and JSON-decoded frontmatter scalars for Bidi overrides/isolates (`bidi-control`), zero-width/Unicode Tag characters (`invisible-unicode`), and non-whitespace terminal control characters (`control-character`); `--json` redacts any sensitive or Bidi-spoofed path to `null`.
- **Expanded credentials, protected files & executable droppers**: rejects case-insensitive secret files (`.env`, `.npmrc`, `.netrc`, `id_rsa`, `credentials.json`, `.pem`/`.key`/`.p8`), common cloud/AI/VCS/DB credentials, POSIX and Windows personal home paths, and scripts or execute-bit binaries (`executable-file`) inside text-only skill directories.

Tests copy individual skills into unrelated synthetic layouts. Negative cases remove a reference, add escaped paths (inline, reference, HTML, backslash, double-URL-encoded), symlinks, active HTML, Unicode Bidi/Tag payloads, executable droppers, source-product dependencies, and synthetic secrets. Maintainer walkthroughs inspect realistic tasks; they do not measure agent effectiveness. See [validation](docs/VALIDATION.md).

## Rejected alternatives

- **Adding third-party Markdown, HTML, or YAML parser packages to `scripts/check.py`**: *Rejected.* Keeping verification strictly on Python 3.10+ standard library preserves zero-install portability and avoids expanding the verifier's own dependency supply chain, while giving deterministic, fail-closed error categories for the narrow formats used here.
- **Duplicating deterministic PR enforcement inside `awm-review-evidence`**: *Rejected.* `awm-review-evidence` stays a portable, text-only behavioral playbook (guidance for how an agent should tie evidence to a revision). Deterministic fail-closed GitHub PR gating, check-app pinning, merge-head locking, and read-only merged-history auditing belong in [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch).
- **Renaming `skills/awm-*` directories during repository rebrand**: *Rejected.* Renaming folder paths or frontmatter `name` fields would break downstream lockfiles and pinned consumer references.

- A full archive would carry unrelated assumptions; only five concrete workflows are included.
- Live shared rules or cross-repository links create external-state dependencies. Complete pinned copies preserve independent operation.
- An installer/synchronizer needs more permissions and conflict handling than this version requires. Adoption uses explicit copies and reviewed updates.
- A universal constitution turns local choices into rules for strangers. This collection is a selectable library of methods.

## Evaluate existing capabilities before adding a runtime

Issue #3 records [a pinned comparison, trial recommendation and workspace evidence](docs/TOOL_EVALUATION.md). Source inspection of Superpowers v7.0.1, BMad Method v6.12.4 and Spec Kit v1.2.6 supports trying Spec Kit's official Lean preset first. Its small artifact sequence and optional Git/agent-context extensions appear to require fewer changes to the existing product workflow. This is an inference from text, not measured compatibility or adoption; extra spec/plan/task maintenance may outweigh its benefit. Other workspace/orchestration products are deferred until an observed need.

Product-specific rules establish a need to check configuration and acceptance, not a need for an AWM layer. Existing workflows already cover planning, tasks, implementation, checks, review and handoff. First inspect their configuration, templates and extensions against the owning AGENTS.md, tests and PR rules. No new task contract, workflow, adapter, executable helper or skill is a required deliverable.

Acceptable outcomes are direct adoption, configuration only, a small custom supplement, or keeping the current workflow. AWM may retain only the decision, pinned versions and necessary project notes; no new shared process is also a valid result. Adapter, Strategy and Facade are not assumed architecture. A second integration or repeated settings alone do not justify shared code. Consider custom work only for recurring, reproduced gaps that configuration and feasible upstream improvements cannot resolve, with a separately reviewed scope and maintenance cost.

Source inspection distinguishes instructions, existing customization keys, execution evidence and unknowns. Superpowers' inline path still includes final review and workspace cleanup; BMad's release-specific overrides do not by themselves prove local no-push/dispatch conflicts resolved. Spec Kit Lean is not the core plan, which instructs research-agent dispatch. A constitution should point to the product's AGENTS.md as authority, without duplicating policy. The initial source-comparison pass installed no candidate and performed no complete installer/hook audit.

The later Dance Stamp #249 / PR #250 pilot used Spec Kit v1.2.6 with official Lean v1.0.0, local settings and explicit generated-skill loading. It completed a diagnostic-message fix through existing checks and PR rules, but those boundaries remained product/tool/manual responsibilities. Extra spec/plan/tasks and evidence exceeded the tiny code change; no causal time or cost saving was demonstrated. Keep the native workflow for similar small fixes. The comparison links the exact head, CI, preserved fixture-isolation failure and subsequent merge separately. Generated activation files were removed; no shared adapter, runtime, dependency update or product migration follows from this single sample. jia-jian-log and larger-task value remain untested.

The comparison separately records jia-jian-log PR #1401 at its exact head/base: confirmed task-clone support and synthetic independent-clone/submodule tests remain in an open, unmerged product PR. CI success and a completed bot summary coexist with a pending review status. This does not change staging policy or establish candidate execution, linked-worktree/submodule support, arbitrary desktop clone attachment or Mission Control acceptance. The two products' v0.1.0 lock manifests match; their 33 upstream files were not rehashed in this pass.

Submodules can replace a manual per-file version manifest with a Git commit pin, but initialization, source/commit availability, dirty-tree detection, integrity checks, CI and public scanning still need product-specific review. Relaxing workspace policy supplies a clone alternative; it does not fix linked worktrees with submodules. Keep pinned copies for now and decide how much shared AWM content is useful before changing distribution. Use only necessary synthetic cases before an authorized product trial; no new test framework is a prerequisite. Package checks establish documentation/bundle structure, not independent behavioral review or adoption benefits.

## AI workflows, skills, and framework inventory

<!-- 說明為何建立專門清單：記錄參考與評估過的工作流與框架（Spec Kit、pstack、gstack、gbrain、AWM 等），釐清選型邊界與未實測限制，避免將個別產品政策混入共用方法。 -->
For a consolidated inventory of workflows, skills, and frameworks evaluated or referenced alongside this collection (including GitHub Spec Kit, pstack, gstack, gbrain, Superpowers, BMad Method, Serena, and a scoped downstream two-tier example), see [AI Workflows & Frameworks](docs/AI_WORKFLOWS.md).

### Design decisions and rejected alternatives

- **Verification-First and Thin Adapters over Heavy Runtimes**: We rejected incorporating heavy autonomous multi-agent orchestration frameworks (such as BMad or Superpowers' default runtime) into the shared core. These introduce unwanted assumptions (e.g., hardcoded `npm install` or destructive `rm -rf` operations) that conflict with adopting projects' local safety policies and package-manager baselines. Instead, we keep the core `skills/awm-*` methods purely text-based and zero-dependency, adhering to the Agent Skills specification.
- **Pragmatic Borrowing from pstack**: Rather than taking on pstack as an all-or-nothing external plugin dependency, we borrow its core engineering concepts—specifically deep root-cause inspection before editing, minimal blast radius, and verifying against running behavior ("Prove It Works"). This informs `awm-debugging` and `awm-review-evidence`.
- **Borrowing Role Review from gstack and Graph Navigation from gbrain**: Garry Tan's `gstack` models role-based engineering reviews, while `gbrain` models persistent cross-session memory and call-graph traversal (`code-callers`). We reference these conceptual checks without requiring external database daemons (Postgres/PGLite) or a suite of custom slash commands; repositories keep versioned Git receipts and Markdown records (`TECHNICAL.md`) locally.
- **Spec Kit Lean Trial Limits (Larger Tasks Remain Untested)**: As recorded in Dance Stamp #249 / PR #250, structured spec-driven development (`spec.md` -> `plan.md` -> `tasks.md`) had high documentation overhead for a small patch without demonstrated speed or token savings, so similar small fixes stay on native lightweight workflows. Larger multi-component or cross-team workflows remain **untested** and are treated only as candidates for a separately authorized evaluation rather than established suitability.
- **Host-Specific Context Handoff Stays Outside Core Skills (`Compaction Guard`)**: Long-session SHA-256 external handoff anchors (`~/.antigravity-anchors`) paired with opt-in `auto_continue: true` (`--automatic --mode continue`, with callers/adapters selecting `--mode idle` at 3-round blocking review stop-loss or human-authorization gates and `handoff_session.py` defaulting to `idle`) avoid both lossy built-in compaction and heavy external memory daemons (`gbrain`). We rejected packaging this rule as a sixth `skills/awm-*` skill because `handoff_session.py` relies on Antigravity's local `ConversationService` RPC; keeping it in host-level configuration, the ReviewLatch Antigravity plugin adapter, and [AI Workflows & Frameworks](docs/AI_WORKFLOWS.md) preserves vendor neutrality and keeps downstream 33-file AWM lock manifests stable.

## Offline synthetic agentic benchmark

`benchmarks/synthetic-harness/` adds a standalone, pure-stdlib Python benchmark comparing simulated naive single-pass heuristics (`baseline.py`) against faithful pure-Python replicas of 3-Piece Harness invariants (`harness.py`) across 23 targeted landmines (`9` Delivery Gate, `7` Context Compaction & Handoff, `7` Session Resume & Replay) and 13 paired benign controls (`5` Delivery Gate, `4` Context Compaction & Handoff, `4` Session Resume & Replay).

### Design decisions

- **Pure stdlib & isolated fixtures**: Matches the existing `ubuntu-24.04` Python CI runtime with zero new dependencies, zero network access, zero secrets, and fictitious identities/paths only. Nothing under `skills/awm-*` references the benchmark, preserving independent skill copyability.
- **Standalone Python replicas instead of cross-repo imports**: Importing live ReviewLatch (TypeScript), Compaction Guard, or Session Radar checkouts would break offline portability and leak local paths. `harness.py` encodes the deterministic invariants directly from those three designs; `tests/test_synthetic_benchmark.py` includes negative mutations against benign controls so verifiers cannot pass by hardcoding scenario IDs.
- **Paired benign controls alongside landmines**: Without clean controls (`DG-C1..C5`, `CH-C1..C4`, `SR-C1..C4`), fail-closed rules could score 100% by rejecting everything. Controls capture real historical false-positive risks (`.gemini/` paths, benign `"quota"` and quoted `"daily quota exceeded"` prose, valid paired CRLF, reactivated parent sessions).
- **Non-contradictory baseline**: In `SR-01` vs `SR-C1`, the baseline checks `if outgoing: return "block"` (catching the superseded parent while falsely blocking the reactivated parent), avoiding strawman inversions. In `CH-01`, it models blind `text[:budget]` slicing that drops Section 5 while confirming only the opening header.
- **Determinism check excludes hardware latency**: `run_benchmark.py --check` compares `deterministic_projection()` (verdicts, reason codes, confusion matrix, F1) against committed `results.json` so CI stays stable across CPU speeds.
- **Safe ASCII escaping in Markdown reports**: Invisible Unicode control chars (`U+200B`, `U+202E`) and Cyrillic homoglyphs live only as JSON `\uXXXX` escapes inside `fixtures/delivery_gate.json`, keeping `REPORT.md` free of raw bidi characters.

### Validation limits

The benchmark verifies modeled deterministic invariants on synthetic JSON snapshots — it does not run live LLMs, measure token consumption, invoke GitHub APIs, perform real merges, exercise OS `flock` races, or certify coverage beyond the 23 modeled landmines and 13 controls. Latency figures reflect local warmed Python execution only.

## Cross-Harness Lifecycle & AST Mutation Arena

Separately from `benchmarks/synthetic-harness/` (36 cases), `benchmarks/lifecycle-mutation-arena/` runs an isolated stdlib-only stateful multi-turn simulator paired with a single-site Python AST mutation engine (`BoundaryComparisonMutator`, `EqualityPredicateMutator`, `BooleanConjunctionMutator`, `AggregationSwapMutator`, `DefenseBypassMutator`) across `50` traces (`34` chaos + `16` paired controls) and `195` AST mutants. See [the arena guide](benchmarks/lifecycle-mutation-arena/README.md) and [the generated benchmark report](benchmarks/lifecycle-mutation-arena/REPORT.md).

### Design decisions & attribution boundaries

- **Strict 4-bucket mutant & seam attribution**: The 3 self-built suite repositories (`Layer 1: Agent Verification Skills` = `25` mutants, `Layer 2: Session Radar` = `43` mutants, `Layer 3: ReviewLatch` = `93` mutants) are reported separately from `Optional External Interop: Compaction Guard` (`34` mutants). Compaction Guard is treated strictly as optional host-level handoff interop, never as a 4th suite repository, a 6th `awm-*` skill, or part of Layer 1 AVS.
- **Mutually exclusive mutation kill attribution**: `REPORT.md` and `results.json` separately report `chaos_only` (`90`), `killed_by_both` (`62`), `control_only` (`43`), and `exception_only_killed` (`0`, counted as survived) so callers never mistake overlapping kills (`killed_by_chaos=152`) for disjoint sets.
- **Honest baseline false-positive separation**: `naive_stack.py` populates comparable diagnostic fields (`authoritative_round`, `seams.session_radar.categories`, `seams.session_radar.enrich`), and `run_arena.py` splits benign control failures into blocking false positives (`final_verdict != "clean_allowed"`, `3/16 = 18.75%`), non-blocking behavioral mismatches (`2/16 = 12.5%`), and missing-schema assertion mismatches (`0/16 = 0.0%`).
- **Stateful dispatch persistence, CommonMark fences, and complete linear-time PEM/PGP redaction**: Successful resumes persist per-source and per-worktree timestamps via `record_dispatch_lock()` (on a deep-copied `lock_state`) so consecutive scans enforce the 30s cooldown (`S2-C03`); closing Markdown fences in both `strip_markdown_fences_and_code()` and `_active_markdown_lines()` require matching run length and whitespace-only trailing suffixes per CommonMark §4.5; `_redact_private_key_blocks()` uses a two-pass O(n) index/line scanner with pre-indexed `END` queues—Pass 1 redacts only complete paired `BEGIN...END` blocks so unterminated outer markers cannot swallow inner complete keys on the same or prefixed lines (`log2: `, `> `, `- `), and Pass 2 scrubs remaining unterminated PEM payloads and RFC 4880 PGP blocks (allowing the single armor-header blank line with optional blockquote/bullet prefixes and stopping at any subsequent `BEGIN` marker or line-start Markdown heading)—leaving zero residue without quadratic regex backtracking, verified against `S1-C01`'s `forbidden_redacted_substrings` assertion, smuggling regression cases, and adversarial timing tests.
- **Rejected alternative**: Importing live sibling repositories inside CI unit tests was rejected because sibling checkouts are external to this bundle; instead, an opt-in `--verify-live-siblings` differential runner executes locally on demand while CI runs the deterministic offline suite and `scripts/check.py` bundle validation.

## Read-only token-tax analyzer & layering benchmark

`scripts/token_tax_audit.py` provides the single-source-of-truth stdlib analyzer and deterministic synthetic benchmark engine; `benchmarks/token-tax/run_benchmark.py` is a thin CLI wrapper exposing `--check` and `--write`.

### Design decisions

- **Single source of truth without code duplication**: Keeping parser, symlink guard, path redaction, read-cap check, and synthetic benchmark generation in `scripts/token_tax_audit.py` lets both CLI (`--audit`, `--benchmark`, `--check`) and `benchmarks/token-tax/run_benchmark.py` share identical logic without adding files under `skills/`.
- **Symlink-first rejection & path redaction**: `is_symlink()` is checked before any `is_file()` or `read_bytes()` call on `AGENTS.md`, `skills/`, subdirectories, and `SKILL.md`, recording `skipped_symlink: true` and `full_bytes: 0`. Output paths are converted to relative POSIX paths and scrubbed against POSIX/Windows home prefixes.
- **Byte-exact Markdown section breakdown**: `split_sections_bytes()` operates on raw UTF-8 `splitlines(keepends=True)` chunks (ignoring headings inside fenced code blocks) so `sum(section["bytes"]) == total_bytes` holds for CRLF, preamble text, and invalid UTF-8 inputs.
- **Obligation-aware routing & read-cap hazard checks**: Informed by live cross-vendor findings in Issue #28 Comment 0, the benchmark evaluates both surface-only routing (`0/4` implied cross-cutting domains caught) and obligation-aware routing (`4/4` caught), alongside a read-cap truncation check flagging mandatory redlines that appear only past `read_cap_bytes` (`F06_redline_pushed_past_read_cap`).
- **Orthogonal redline keywords & drift guard**: The synthetic core keeps each redline group's markers disjoint so single-site fault injections (`F01`–`F06`) cannot be masked by neighboring bullets. `run_benchmark.py --check` compares `deterministic_projection()` against committed `results.json` and exits non-zero on drift or failed safety checks.

### Validation limits

Measured metrics cover exact UTF-8 byte/char/non-ASCII counts, section sums, frontmatter parsing statuses, symlink skips, read-cap overflow, and deterministic gate counts. Token counts (`chars/4`, `bytes/4`, CJK-weighted), resend factors, and context-window shares are modeled estimates only — real BPE tokenizers, live LLM adherence/recall, prompt-cache billing discounts, and OS filesystem limits remain unmeasured.

## Copyable Invariant Templates (`templates/invariants/`)

<!-- 說明為何提供零外部依賴、可單檔複製的靜態不變量範本，以及離線詞法／AST 掃描的驗證邊界。 -->
`templates/invariants/` ships five standalone, zero-dependency static invariant checkers (`ts-no-type-assertions.mjs`, `ts-pure-core-boundary.mjs`, `py-import-boundary.py`, `py-call-graph-impact.py`, and `run-invariants.mjs`) plus a review checklist (`call-graph-checklist.md`), documented in [the invariant templates guide](docs/INVARIANT_TEMPLATES.md) and tested in `tests/test_invariant_templates.py`.

### Design decisions & rejected alternatives

- **Zero-dependency lexical/AST scanning over mandatory `tsc`/`eslint`/`pyright`/`import-linter` installation**: *Rejected requiring external toolchains in starter templates.* Requiring `node_modules` or third-party Python packages prevents drop-in adoption into clean repositories; starter templates rely purely on Node built-ins and Python `ast` while existing `package.json`/CI linters remain authoritative where configured.
- **Zero-execution Python AST call-graph & arity inspection over runtime import/tracing**: *Rejected `importlib` execution.* Importing untrusted repository modules executes top-level side effects; `py-call-graph-impact.py` inspects `ast` definitions, call sites, and mock patch strings without importing target code.
- **Containment-hardened `run-invariants.mjs` (`shell: false`, `node`/`python3` runtime allowlist, symlink rejection)**: Prevents flag-injection (`-e`), arbitrary shell commands, or `../` path escapes in `invariants.json` step definitions.
- **Source-aware `--config` path resolution**: CLI `--scan-dir`/`--file`/`--diff` flags always resolve relative to `cwd` (with `display_base=cwd` for diff path matching), while config-declared `scanDirs`/`files`/`diffFile` resolve relative to the config file directory.

### Validation limits

- `ts-no-type-assertions.mjs` and `ts-pure-core-boundary.mjs` use comment/string-aware lexical scanning (including ECMAScript `\r`/`\n`/`\u2028`/`\u2029` line terminators, `\uXXXX`/`\u{...}` identifier escape decoding, and control-flow/block regex disambiguation) rather than full TypeScript type checking (`tsc`); `ts-pure-core-boundary.mjs` also strips `?query`/`#hash`, percent-decodes relative/path/`file:`/`node:` specifiers (failing closed on malformed `%`, NUL, or `%5c` traversal), normalizes relative paths before allowlist matching, and enforces forbidden global `require` on local and global-receiver calls when not already reported as `forbidden-import`. All four standalone checkers reject symlinked `--config`, `--diff`, and ancestor directory components (with macOS `/var`/`/tmp`/`/etc` root-prefix exemptions only for non-final segments). Complex cross-file type aliases or runtime dynamic `import()` expressions still require `tsc`/ESLint for complete soundness.
- `py-import-boundary.py` inspects static `import` / `from ... import` statements (including restricted root module bindings such as `import os.path` under `--allow-module os.path` and forbidden `importlib` imports by default) plus direct or aliased dangerous builtins without parsing dynamic `importlib.import_module(...)` string targets; `py-call-graph-impact.py` inspects static module/re-export definitions, visible call sites, and literal dotted `unittest.mock.patch(...)` / single-string `monkeypatch.setattr("pkg.mod.attr", ...)` mock targets without cross-module runtime dispatch or metaclass evaluation.

## Independent runtime evaluator contract (`benchmarks/live-eval/`)

<!-- 說明 PR #24 收斂回 Phase 1 離線合約驗證的設計邊界，排除 OS 沙盒與天花板小任務並記錄退場條件。 -->
Phase 1 (`Issue #22`, rescoped per `Issue #33`) delivers a zero-dependency, Python 3.10+ stdlib contract and statistical comparator in [`benchmarks/live-eval/`](benchmarks/live-eval/README.md) (`schema.py`, `evaluator.py`, `compare.py`, `__init__.py`, `fixtures/`) paired with [LIVE_EVAL_SPEC.md](docs/LIVE_EVAL_SPEC.md) and core tests in `tests/test_live_eval.py`.

### Design decisions

- **Generator ≠ Evaluator separation**: Grading never trusts `generator_claim.summary` or `generator_claim.verdict`; passing requires distinct normalized `evaluator_context_id != generator_claim.context_id`, exact candidate `head_sha` binding, SHA-256 artifact digests (non-zero), chronological freshness (`commit_ts <= observed_at <= finished_at`), post-commit verification command execution, UI `error`/`cancel`/`retry` recovery checkpoints on verified UI runtime artifacts, and zero `policy_violations`.
- **Strict parsing & Unicode hygiene**: `schema.py` rejects duplicate JSON keys, `NaN`/`Infinity`, overflow floats, integers exceeding `2^53 - 1`, boolean-masquerading counts, malformed UTC timestamps, and invisible/bidi/control Unicode characters.
- **Honest paired A/B statistics**: `compare.py` re-grades every trajectory through `evaluator.evaluate_trajectory`, reports Wilson 95% confidence intervals, McNemar exact two-sided binomial $p$-value, paired bootstrap 95% CI, `unmeasured` revert rate when `reverted` is `null`, `insufficient_sample` whenever paired `N < 20`, and `synthetic_contract_only` quarantine banners on offline fixtures.

### Non-goals, validation limits & Scaffold Decay

- **No OS sandboxing or host runtime reinvention**: Custom `sandbox-exec` / `bwrap` / `sys.addaudithook` runners, Chrome CDP drivers, single-file ceiling mini-tasks, and stale archived bundles are intentionally excluded from this PR. Real inner-loop execution on non-ceiling tasks belongs in `#29` (Tracks 1–2) and `#30`, relying on host CLI/IDE or CI runner isolation.
- **Offline contract verification only**: Synthetic fixtures under `benchmarks/live-eval/fixtures/` validate deterministic schema, anti-gaming rules, and statistical math — no live LLM or browser runs are executed by this package.
- **Retirement condition (Scaffold Decay)**: Delete this custom evaluator contract scaffolding once host-native or CI evaluation provides equivalent independent, non-self-grading, revision-pinned grading with paired statistical reporting.
