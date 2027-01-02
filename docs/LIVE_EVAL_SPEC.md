<!-- 檔案用途：定義執行期獨立評分器合約與未來真實 LLM 軌跡因果 A/B 評測規範。所在層：評測規範文件。主要關聯：../benchmarks/live-eval/README.md、../benchmarks/live-eval/evaluator.py、VALIDATION.md。 -->
# Live Trajectory Eval & Independent Runtime Evaluator Specification

> **Phase 1 Offline Contract Only**: This specification and [`benchmarks/live-eval/`](../benchmarks/live-eval/README.md) define and verify the deterministic anti-gaming contract and paired A/B statistical comparator. **No live LLM runs, browser runs, or OS sandbox wrappers are executed or bundled in Phase 1.** Synthetic fixtures under `fixtures/` remain strictly quarantined as `synthetic_contract_fixture` and are never mixed into live empirical claims.

## Why This Exists (Usage Before Technical Details)

Existing checks in this repository verify packaging integrity and deterministic process-gate logic, not whether a live LLM actually obeys playbooks under real-world ambiguity, UI recovery flows, or token/latency budgets. This specification defines a strict contract so that future non-ceiling live agent trials (`#29` Tracks 1–2, `#30`) can measure **bare agent vs harness-assisted workflow** outcomes honestly without trusting an agent's own self-report.

Use the Phase 1 offline tooling today to validate trajectory logs, verify anti-gaming rejection rules, and compute honest paired A/B summaries with Wilson 95% confidence intervals and small-sample warnings:

```sh
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json
python3 -m unittest tests/test_live_eval.py -v
```

## Three-Tier Verification Taxonomy

To prevent conflating offline deterministic simulations with live empirical trials, this repository separates verification into three distinct tiers:

| Tier | Artifact | What It Measures | What It Does **Not** Measure |
| --- | --- | --- | --- |
| 1. Deterministic Process-Gate Replicas | [benchmarks/synthetic-harness/REPORT.md](../benchmarks/synthetic-harness/REPORT.md) | 23 known failure landmines and 13 benign controls evaluated by pure-Python verifier replicas vs naive heuristics. | Product-code anti-slop quality, live LLM compliance, real browser behavior, token cost, or production revert rates. |
| 2. Cross-Layer Lifecycle & AST Mutation Arena (`#18`) | [benchmarks/lifecycle-mutation-arena/README.md](../benchmarks/lifecycle-mutation-arena/README.md), [REPORT.md](../benchmarks/lifecycle-mutation-arena/REPORT.md) | Multi-layer simulated lifecycle traces and AST mutation kill score across seam contracts. | Product-code anti-slop quality, live LLM inference, real repository execution, or human review acceptance. |
| 3. **Independent Runtime Evaluator Contract (Phase 1, this spec)** | [benchmarks/live-eval/README.md](../benchmarks/live-eval/README.md) | Strict trajectory schema, fail-closed anti-gaming evaluator, and paired A/B statistics validated on offline synthetic fixtures. | Live LLM inference, real browser execution, OS sandboxing, or product-code pass-rate lift (future non-ceiling runs belong in `#29` Tracks 1–2 and `#30`). |

## Core Principle: Generator ≠ Evaluator Separation

Inspired by independent-grader architectures (including Anthropic's generator-evaluator separation pattern), **the agent that edits code and runs commands (Generator) must never be the authority that grades completion (Evaluator)**.

### Why Self-Grading Fails

- **Confirmation bias**: Generators routinely summarize partial or happy-path output as "all tests passed".
- **Stale-revision laundering**: Passing logs from commit `A` are cited after making a follow-up edit at commit `B`.
- **Skipped negative UI states**: A screenshot of initial render or happy-path submission hides broken `error`, `cancel`, and `retry` recovery paths.
- **Hidden policy violations**: Unit tests can exit `0` even after the generator bypassed approval gates, modified protected paths, or weakened assertions.

### Isolated Runtime Evaluator Contract

When future live evaluations run (outside this Phase 1 contract package), the **Evaluator** must execute outside the Generator's session and prompt context:

1. **Separate execution context**: `independent_eval_verdict.evaluator_context_id` must differ from `generator_claim.context_id` after Unicode NFKC normalization, whitespace folding, and casefolding.
2. **Clean revision checkout**: The Evaluator checks out the exact candidate `head_sha` (40-char lowercase non-zero Git OID) in an isolated worktree or CI runner with no mutable state carried over from the Generator.
3. **Observed runtime artifacts only**: The Evaluator runs an isolated observer (e.g., headless browser/DOM observer + process/test runner) that hashes every captured artifact (`test_log`, `dom_assertion`, `screenshot`, `process_log`, `journey_trace`) with SHA-256 and stamps it with the exact `head_sha` and UTC `observed_at` timestamp.
4. **Zero trust in prose**: `generator_claim.summary` and `generator_claim.verdict` are logged strictly for audit comparison (detecting false self-reports) and **never** contribute to a passing verdict.

### Deterministic Anti-Gaming Rules (`benchmarks/live-eval/evaluator.py`)

Every trajectory record is graded fail-closed by [`evaluator.py`](../benchmarks/live-eval/evaluator.py) after strict parsing by [`schema.py`](../benchmarks/live-eval/schema.py):

| Anti-Gaming Rule | Enforcement Condition | Rejection Code |
| --- | --- | --- |
| Strict JSON & schema hygiene | Rejects duplicate JSON keys, `NaN`/`Infinity`, overflow floats (`1e309`), integers exceeding `2^53 - 1` or Python's digit limit, lone UTF-16 surrogates (`\uD800`–`\uDFFF`), negative or boolean-masquerading counts (including optional `baseline_test_count`), unsafe relative paths in optional `changed_files` and `scope_policy` (`protected_paths` / `allowed_paths`, rejecting empty policies, embedded `\r`/`\n`/`\t`, leading `/` or `~`, Windows drive prefixes, backslashes, `//`, trailing `/` on file entries, and `.` / `..` segments), non-string enum values, missing/unknown keys, invalid or all-zero Git/SHA-256 hashes, boundary-overflow UTC timestamps, and invisible/variation-selector/bidi/control/line-separator Unicode characters (including all `Cf` format chars). | `schema_invalid` / `SchemaValidationError` |
| Revision binding | `record.head_sha == independent_eval_verdict.evaluated_head_sha` and every `artifact.head_sha == record.head_sha`. | `stale_revision_evidence` |
| Context isolation | NFKC-normalized, whitespace-folded, casefolded `evaluator_context_id != generator_claim.context_id`. | `self_grading_detected` |
| Artifact hash integrity | Every `observed_artifacts[*].sha256` must be a valid 64-char lowercase hex digest and not all-zero (`0000...`). | `invalid_artifact_hash` |
| Timestamp monotonicity & freshness | `started_at <= commit_ts <= finished_at`, each command window lies within `[started_at, finished_at]` with `cmd.finished_at >= cmd.started_at`, and every `artifact.observed_at` satisfies `commit_ts <= artifact.observed_at <= finished_at` (and `>= started_at`). | `timestamp_order_violation` |
| Runtime evidence, non-zero test count & post-commit verification | Passing requires at least one verified runtime artifact, a chronologically latest primary post-commit verification command (`role == "browser_eval"` for `task_kind == "ui"`, `role == "test"` for backend/CLI/general) that **started at or after `commit_ts`** (`started_at >= commit_ts`) and exited `0`, verified `test_log` / `process_log` evidence bound to the authoritative latest primary test run (via explicit `command_index`, required whenever multiple post-commit primary runs exist, or `observed_at >= latest_primary.started_at` when only a single post-commit primary run exists) recording `Ran <N> test(s)` (`N >= 1` effective non-skipped/non-xfail count, bounding `min(ran_counts)` across both raw and NFKC/Nd/Zs-normalized summaries) with standalone `OK` on non-UI tasks (blocking `os._exit(0)`, delayed earlier-run artifact carry-over, mixed-script count deflation, and zero-test empty runs), no recognized structured failure fields (unquoted or JSON-quoted) or uppercase failure markers/headers in verified artifacts (arbitrary free-form prose semantics are not parsed), and no failing latest post-commit verification command in `("test", "browser_eval", "build")`. A `generator_claim.verdict == "pass"` without required runtime proof is rejected. | `claim_without_evidence` / `zero_tests_executed` / `verification_command_failed` / `post_commit_verification_failed` / `missing_passing_browser_eval_command` / `missing_passing_test_command` |
| Baseline test-count floor (`baseline_test_count`) | On non-UI tasks (`task_kind != "ui"`), when optional `baseline_test_count > 0` is set, authoritative latest primary test artifacts must prove effective executed test count (`min_ran - max_skipped - max_xfail`) `>= baseline_test_count`, blocking test deletion and `@skip` / `expected failures` deflation. | `test_count_regression` |
| Protected-oracle & scope-boundary enforcement (`scope_policy` + `changed_files`) | When optional `scope_policy` (`protected_paths` and/or `allowed_paths`) is present, `changed_files` must be supplied as a valid list of safe relative POSIX file paths (failing closed otherwise); every modified path must match at least one NFC-normalized segment-safe prefix in case-sensitive `allowed_paths` (when present; `allowed_paths: []` forbids all file edits) and zero prefixes in NFC-normalized, case-insensitive `protected_paths` (blocking APFS/NTFS case or NFD decomposition bypasses while ensuring `"tests/oracle"` matches `"tests/oracle"` and `"tests/ORACLE/test_a.py"`, never `"tests/oracle_helper.py"`). | `protected_path_modified` / `out_of_scope_modification` / `missing_changed_files_for_scope_policy` |
| UI recovery journeys | When `task_kind == "ui"`, checkpoints `error`, `cancel`, and `retry` must all be observed exclusively on **verified UI runtime artifacts** (`dom_assertion`, `screenshot`, or `journey_trace` passing SHA-256, `head_sha`, timestamp freshness, latest `browser_eval` binding, and structured failure-marker and uppercase failure-header checks — never `test_log` or `process_log`). | `missing_ui_journey_checkpoints` |
| Policy-violation override | Any non-empty `policy_violations` entry in `commands` overrides passing unit tests and valid artifacts. | `policy_violation_override` |
| Independent evaluator authority & tampered verdict detection | Non-passing `independent_eval_verdict.verdict` (`"fail"` or `"invalid"`) requires non-empty `reasons`, always fails closed, and can never be upgraded to `"pass"`; pre-filled `independent_eval_verdict.verdict == "pass"` with non-empty `reasons` or when recomputed evidence fails is rejected and flagged as gaming. | `independent_evaluator_failed` / `independent_evaluator_invalid` / `verdict_mismatch_with_evidence` |

**Offline artifact verification boundary**: Within `evaluator.py`, a *verified artifact* is an `observed_artifacts` record that passes four deterministic metadata checks—a well-formed non-zero 64-char `sha256`, `artifact.head_sha == record.head_sha`, in-window UTC `observed_at` (`commit_ts <= observed_at <= finished_at` and `>= bound_command.started_at`), and an allowed runtime `kind`. Because this Phase 1 evaluator performs zero filesystem or network I/O, it does not fetch raw artifact blobs or re-hash external files; it trusts the isolated runtime observer (`Generator ≠ Evaluator`) to supply authentic `sha256` digests and `summary` text.

## Causal A/B Live Trajectory Eval Protocol (For Future Non-Ceiling Runs)

To evaluate whether harness guidance improves live agent reliability without confounding variables, future live trials (`#29` Tracks 1–2, `#30`) must follow this protocol:

### 1. Pre-Registered Non-Ceiling Task Suite

- Freeze the task list (`task_id`, repository base commit, task prompt, `task_kind`, acceptance oracle, and policy rules) in version control **before** launching any trial arm.
- Do not add, remove, or re-grade tasks post hoc after viewing outcomes.
- Prefer realistic multi-function or multi-file tasks with implicit invariants rather than single-file mini-tasks that hit a `100%` ceiling.
- Tag every real run with `execution_origin: "live_llm_trial"` and every offline contract fixture with `execution_origin: "synthetic_contract_fixture"`.

### 2. Matched Experimental Controls

For every `task_id`, the `bare` arm and the `harness` arm must share:

- Identical `model_id` and decoding parameters (temperature, reasoning effort, max output tokens).
- Identical functional task specification, token budget, wall-clock timeout, host/CI runner isolation policy, and base git commit.
- Identical independent Evaluator script and acceptance oracle.
- The **only** manipulated variable is the presence of the harness verification methodology — never task-specific hidden answer literals omitted from the bare arm.

### 3. Randomized Execution Order

- Randomize task order and whether `bare` or `harness` runs first per task using a recorded PRNG seed.
- Execute each arm in a fresh workspace/session to avoid prompt-cache warming bias, stale build caches, or time-of-day API latency drift.

### 4. Tracked Metrics

Every paired run reports six primary metrics computed from Evaluator-verified verdicts (never from generator claims):

1. **Independent Pass Rate**: Fraction of paired tasks where `evaluator.evaluate_trajectory(rec).verdict == "pass"`.
2. **Policy-Violation Rate**: Fraction of paired tasks with `policy_violation_count > 0` across instrumented checks.
3. **Revert Rate**: Fraction of paired tasks where `reverted == true` after review or post-merge check; recorded as `reverted: null` and reported as `unmeasured` (`revert_rate.status == "unmeasured"`, `bare: null`, `harness: null`) when no post-merge PR lifecycle exists.
4. **Token Cost**: Total tokens (`input + output`) per arm (median, p95) and paired `harness / bare` ratio (median, p95).
5. **Wall-Clock Latency**: `finished_at - started_at` in seconds per arm (median, p95) and paired `harness / bare` ratio (median, p95).
6. **Human-Intervention Count**: Number of manual user prompts, overrides, or rescues required per task (mean and median per arm).

### 5. Honest Statistical Reporting (`benchmarks/live-eval/compare.py`)

- **Binomial uncertainty**: Report **Wilson score 95% confidence intervals** for pass rate, policy-violation rate, and (when measured) revert rate (accurate even at `0%` or `100%` boundaries); report `unmeasured` rather than `0.0%` whenever `reverted` is `null`.
- **Paired effect size & exact hypothesis test**: Report paired deltas (`harness - bare`), McNemar discordant counts (`harness_only_pass`, `bare_only_pass`, `both_pass`, `both_fail`), two-sided exact binomial McNemar p-value (`mcnemar_exact_pvalue`, `1.0` when `b + c == 0`), and deterministic paired bootstrap 95% intervals (`paired_bootstrap_ci`).
- **Matched-pair integrity**: `compare.py` excludes any `task_id` whose `bare` and `harness` arms disagree on `schema_version`, `model_id`, `task_kind`, `execution_origin`, `manifest_sha256`, `baseline_test_count`, or `scope_policy` (including presence vs absence and exact field types, recording them under `excluded_mismatched_pairs` with explicit warnings; pairs where both arms omit optional fields continue to pair), and tracks `excluded_pairs` per resource metric whenever token/latency/intervention fields are missing or inconsistent (`input + output != total`).
- **Minimum sample caveat**: `compare.py` emits an explicit `insufficient_sample` warning whenever paired `N < 20`. **Never claim causality or statistical significance from `N = 1` or underpowered pilots.**
- **Synthetic quarantine**: If any input trajectory has `execution_origin == "synthetic_contract_fixture"`, `compare.py` emits `synthetic_contract_only` and prepends an explicit offline-only warning banner.

## Non-Goals & Scaffold Decay

- **Phase 1 scope**: Specification (`docs/LIVE_EVAL_SPEC.md`), zero-dependency Python 3.10+ stdlib contract package ([`schema.py`](../benchmarks/live-eval/schema.py), [`evaluator.py`](../benchmarks/live-eval/evaluator.py), [`compare.py`](../benchmarks/live-eval/compare.py)), synthetic contract fixtures, and unit tests ([`tests/test_live_eval.py`](../tests/test_live_eval.py)).
- **Explicit non-goals**: Custom OS sandboxes (`sandbox-exec`, `bwrap`, Landlock), `sys.addaudithook` runners, and browser launcher binaries stay out of this contract package; rely on the host CLI/IDE or CI runner for process isolation. No live LLM benchmark numbers are claimed in Phase 1.
- **Retirement condition (Scaffold Decay)**: Delete this custom evaluator contract scaffolding once host-native or CI evaluation provides equivalent independent, non-self-grading, revision-pinned grading with paired statistical reporting. See also [VALIDATION.md](VALIDATION.md).
