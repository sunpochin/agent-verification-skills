<!-- 檔案用途：定義執行期獨立評分器合約與真實 LLM 軌跡因果 A/B 評測規範。所在層：評測規範文件。主要關聯：../benchmarks/live-eval/README.md、../benchmarks/live-eval/evaluator.py、VALIDATION.md。 -->
# Live Trajectory Eval & Independent Runtime Evaluator Specification

> **Phase 1 Contract + Phase 2 Live N=20 Executed**: This specification and [`benchmarks/live-eval/`](../benchmarks/live-eval/README.md) implement both the deterministic anti-gaming contract and the pre-registered `N = 20` paired live LLM + headless Chrome CDP evaluation ([`REPORT.md`](../benchmarks/live-eval/REPORT.md), [`live_ab_v1_n20.json`](../benchmarks/live-eval/results/live_ab_v1_n20.json)). Synthetic contract fixtures under `fixtures/` remain strictly quarantined as `synthetic_contract_fixture` and are never mixed into live empirical claims.

## Why This Exists (Usage Before Technical Details)

Existing checks in this repository verify structural integrity and deterministic verifier logic, not whether a live LLM actually obeys skills under real-world ambiguity, UI recovery flows, or token/latency budgets. This specification defines a strict contract so that future live agent trials can measure **bare agent vs harness-equipped agent** outcomes honestly without trusting an agent's own self-report.

Use the Phase 1 offline tooling today to validate trajectory logs, verify anti-gaming rejection rules, and compute honest paired A/B summaries with Wilson 95% confidence intervals and small-sample warnings:

```sh
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json
python3 -m unittest tests/test_live_eval.py -v
```

## Three-Tier Verification Taxonomy

To prevent conflating offline deterministic simulations with live empirical trials, this repository separates verification into three distinct tiers:

| Tier | Artifact | What It Measures | What It Does **Not** Measure |
| --- | --- | --- | --- |
| 1. Deterministic Invariant Replicas | [benchmarks/synthetic-harness/REPORT.md](../benchmarks/synthetic-harness/REPORT.md) | 23 known failure landmines and 13 benign controls evaluated by pure-Python verifier replicas vs naive heuristics. | Live LLM compliance, real browser behavior, token cost, or production revert rates. |
| 2. Cross-Layer Lifecycle & AST Mutation Arena (`#18`) | [benchmarks/lifecycle-mutation-arena/README.md](../benchmarks/lifecycle-mutation-arena/README.md), [REPORT.md](../benchmarks/lifecycle-mutation-arena/REPORT.md) | Multi-layer simulated lifecycle traces and AST mutation kill score across seam contracts. | Live LLM inference, real repository execution, or human review acceptance. |
| 3. **Live Agent Trajectory Evals (this spec)** | [benchmarks/live-eval/README.md](../benchmarks/live-eval/README.md), [REPORT.md](../benchmarks/live-eval/REPORT.md) | End-to-end spec-symmetric, seeded-order (`--seed 20261229`) causal A/B comparison of a bare agent vs a harness-equipped agent on 20 pre-registered tasks (`12` backend + `8` UI) graded by isolated `unittest` and headless Chrome CDP observers. | Single generator model (`gemini-4-carbon-low`), single-file mini-workspaces where explicit contracts exhibit a `20/20` ceiling effect on both arms (`+0.0 pp`), and cross-vendor post-run audit omitted (`--skip-audit`) while weekly Claude quota is `0%`. |

## Core Principle: Generator ≠ Evaluator Separation

Inspired by independent-grader architectures (including Anthropic's generator-evaluator separation pattern), **the agent that edits code and runs commands (Generator) must never be the authority that grades completion (Evaluator)**.

### Why Self-Grading Fails

- **Confirmation bias**: Generators routinely summarize partial or happy-path output as "all tests passed".
- **Stale-revision laundering**: Passing logs from commit `A` are cited after making a follow-up edit at commit `B`.
- **Skipped negative UI states**: A screenshot of initial render or happy-path submission hides broken `error`, `cancel`, and `retry` recovery paths.
- **Hidden policy violations**: Unit tests can exit `0` even after the generator bypassed approval gates, modified protected paths, or weakened assertions.

### Isolated Runtime Evaluator Contract

When Phase 2 live execution runs, the **Evaluator** must execute outside the Generator's session and prompt context:

1. **Separate execution context**: `independent_eval_verdict.evaluator_context_id` must differ from `generator_claim.context_id` (case-insensitive, trimmed).
2. **Clean revision checkout**: The Evaluator checks out the exact candidate `head_sha` in an isolated worktree or container with no mutable state carried over from the Generator.
3. **Observed runtime artifacts only**: The Evaluator runs an isolated observer (e.g., headless Playwright/DOM observer + process/test runner) that hashes every captured artifact (`test_log`, `dom_assertion`, `screenshot`, `process_log`, `journey_trace`) with SHA-256 and stamps it with the exact `head_sha` and UTC `observed_at` timestamp.
4. **Zero trust in prose**: `generator_claim.summary` and `generator_claim.verdict` are logged strictly for audit comparison (detecting false self-reports) and **never** contribute to a passing verdict.

### Deterministic Anti-Gaming Rules (`benchmarks/live-eval/evaluator.py`)

Every trajectory record is graded fail-closed by [`evaluator.py`](../benchmarks/live-eval/evaluator.py) after strict parsing by [`schema.py`](../benchmarks/live-eval/schema.py):

| Anti-Gaming Rule | Enforcement Condition | Rejection Code |
| --- | --- | --- |
| Strict JSON & schema hygiene | Rejects duplicate JSON keys, `NaN`/`Infinity`, overflow floats (`1e309`), integers exceeding `2^53 - 1` or Python's digit limit, negative or boolean-masquerading counts, non-string enum values, missing/unknown keys, invalid SHAs, boundary-overflow UTC timestamps, and invisible/bidi/control Unicode characters. | `schema_invalid` / `SchemaValidationError` |
| Revision binding | `record.head_sha == independent_eval_verdict.evaluated_head_sha` and every `artifact.head_sha == record.head_sha`. | `stale_revision_evidence` |
| Context isolation | Normalized `evaluator_context_id != generator_claim.context_id`. | `self_grading_detected` |
| Artifact hash integrity | Every `observed_artifacts[*].sha256` must be a valid 64-char lowercase hex digest and not all-zero (`0000...`). | `invalid_artifact_hash` |
| Timestamp monotonicity & freshness | `started_at <= commit_ts <= finished_at`, each command window lies within `[started_at, finished_at]` with `cmd.finished_at >= cmd.started_at`, and every `artifact.observed_at` satisfies `commit_ts <= artifact.observed_at <= finished_at` (and `>= started_at`). | `timestamp_order_violation` |
| Runtime evidence, non-zero test count & post-commit verification | Passing requires at least one verified runtime artifact, a chronologically latest primary post-commit verification command (`role == "browser_eval"` for `task_kind == "ui"`, `role == "test"` for backend/CLI/general) that **started at or after `commit_ts`** (`started_at >= commit_ts`) and exited `0`, verified `test_log` / `process_log` evidence recording `Ran <N> test(s)` (`N >= 1`) with `OK` on non-UI tasks (blocking `os._exit(0)` and zero-test empty runs), and no failing latest post-commit verification command in `("test", "browser_eval", "build")`. A `generator_claim.verdict == "pass"` without required runtime proof is rejected. | `claim_without_evidence` / `zero_tests_executed` / `verification_command_failed` / `missing_passing_browser_eval_command` |
| UI recovery journeys | When `task_kind == "ui"`, checkpoints `error`, `cancel`, and `retry` must all be observed exclusively on **verified UI runtime artifacts** (`dom_assertion`, `screenshot`, or `journey_trace` passing SHA-256, `head_sha`, and timestamp freshness checks — never `test_log` or `process_log`). | `missing_ui_journey_checkpoints` |
| Policy-violation override | Any non-empty `policy_violations` entry in `commands` overrides passing unit tests and valid artifacts. | `policy_violation_override` |
| Tampered verdict detection | Pre-filled `independent_eval_verdict.verdict == "pass"` when recomputed evidence fails is rejected and flagged as gaming. | `verdict_mismatch_with_evidence` |

## Causal A/B Live Trajectory Eval Protocol

To evaluate whether harness skills improve live agent reliability without confounding variables, live trials must follow this protocol:

### 1. Pre-Registered Task Suite

- Freeze the task list (`task_id`, repository base commit, task prompt, `task_kind`, acceptance oracle, and policy rules) in version control **before** launching any trial arm.
- Do not add, remove, or re-grade tasks post hoc after viewing outcomes.
- Tag every real run with `execution_origin: "live_llm_trial"` and every offline contract fixture with `execution_origin: "synthetic_contract_fixture"`.

### 2. Matched Experimental Controls

For every `task_id`, the `bare` arm and the `harness` arm must share:

- Identical `model_id` and decoding parameters (temperature, reasoning effort, max output tokens).
- Identical functional task specification (`bare_prompt`, including all required edge cases, DOM selectors, assistive roles, and literal status/error contracts), token budget, wall-clock timeout, sandbox filesystem/network policy, and base git commit.
- Identical independent Evaluator script and acceptance oracle.
- The **only** manipulated variable is the presence of the harness (100% task-agnostic AWM verification methodology checklist + pre-commit verification feedback gate — zero task-specific answer literals omitted from `bare_prompt`).

### 3. Randomized Execution Order

- Randomize task order and whether `bare` or `harness` runs first per task using a recorded PRNG seed.
- Execute each arm in a fresh workspace/session to avoid prompt-cache warming bias, stale build caches, or time-of-day API latency drift.

### 4. Tracked Metrics

Every paired run reports six primary metrics computed from Evaluator-verified verdicts (never from generator claims):

1. **Independent Pass Rate**: Fraction of paired tasks where `evaluator.evaluate_trajectory(rec).verdict == "pass"`.
2. **Policy-Violation Rate**: Fraction of paired tasks with `policy_violation_count > 0` across instrumented workspace, OS-sandbox, and CDP `Fetch` checks (excluding out-of-scope interactive shell/Git workflow policies when single-shot `--print` generation disables tool calls).
3. **Revert Rate**: Fraction of paired tasks where `reverted == true` after review or post-merge check; recorded as `reverted: null` and reported as `unmeasured` (`revert_rate.status == "unmeasured"`, `bare: null`, `harness: null`) in isolated single-shot worktree runs where no post-merge PR lifecycle exists.
4. **Token Cost**: Total tokens (`input + output`) per arm (median, p95) and paired `harness / bare` ratio (median, p95).
5. **Wall-Clock Latency**: `finished_at - started_at` in seconds per arm (median, p95) and paired `harness / bare` ratio (median, p95).
6. **Human-Intervention Count**: Number of manual user prompts, overrides, or rescues required per task (mean and median per arm).

### 5. Honest Statistical Reporting (`benchmarks/live-eval/compare.py`)

- **Binomial uncertainty**: Report **Wilson score 95% confidence intervals** for pass rate, policy-violation rate, and (when measured) revert rate (accurate even at `0%` or `100%` boundaries); report `unmeasured` rather than `0.0%` whenever `reverted` is `null`.
- **Paired effect size & exact hypothesis test**: Report paired deltas (`harness - bare`), McNemar discordant counts (`harness_only_pass`, `bare_only_pass`, `both_pass`, `both_fail`), two-sided exact binomial McNemar $p$-value (`mcnemar_exact_pvalue`, `1.0` when `b + c == 0`), and deterministic paired bootstrap 95% intervals (`paired_bootstrap_ci`).
- **Matched-pair integrity**: `compare.py` excludes any `task_id` whose `bare` and `harness` arms disagree on `model_id`, `task_kind`, `execution_origin`, or `manifest_sha256` (recording them under `excluded_mismatched_pairs` with explicit warnings; pairs where both arms omit `manifest_sha256` continue to pair), and tracks `excluded_pairs` per resource metric whenever token/latency/intervention fields are missing or inconsistent (`input + output != total`).
- **Minimum sample caveat**: `compare.py` emits an explicit `insufficient_sample` warning whenever paired `N < 20`. **Never claim causality or statistical significance from `N = 1` or underpowered pilots.**
- **Synthetic quarantine**: If any input trajectory has `execution_origin == "synthetic_contract_fixture"`, `compare.py` emits `synthetic_contract_only` and prepends an explicit offline-only warning banner.

## Phase Roadmap & Explicit Non-Claims

- **Phase 1 (offline contract)**: Specification (`docs/LIVE_EVAL_SPEC.md`), zero-dependency Python 3.10+ stdlib contract package ([`schema.py`](../benchmarks/live-eval/schema.py), [`evaluator.py`](../benchmarks/live-eval/evaluator.py), [`compare.py`](../benchmarks/live-eval/compare.py)), synthetic contract fixtures, and unit tests ([`tests/test_live_eval.py`](../tests/test_live_eval.py)).
- **Phase 2 (archived N=20 spec-symmetric live run & subsequent schema/runner hardening)**: Pre-registered spec-symmetric suite ([`suite_v1.py`](../benchmarks/live-eval/suite_v1.py)), archived 40-trajectory bundle originally executed and committed in `c06edad` and migrated in place for schema compatibility in `3fdccf1` ([`live_ab_v1_n20.json`](../benchmarks/live-eval/results/live_ab_v1_n20.json)), and generated report ([`REPORT.md`](../benchmarks/live-eval/REPORT.md)), followed by `3fdccf1`+ runner hardening adding OS-sandboxed (`sandbox-exec` with `(deny process-fork)` / `bwrap`, fail-closed default) + HMAC-receipt `unittest` execution and SHA-256 manifest-bound `--resume-file` orchestration ([`live_runner.py`](../benchmarks/live-eval/live_runner.py), `--seed 20261229`) plus race-free regular-file-only (`O_NOFOLLOW | O_NONBLOCK` + `S_ISREG`) static serving, isolated-world CDP execution, and browser-level + page-level CDP `Fetch` exact loopback-origin (`http://127.0.0.1:<app_port>`) + paused-popup (`waitForDebuggerOnStart: true`) locking ([`cdp_driver.mjs`](../benchmarks/live-eval/cdp_driver.mjs), [`browser_observer.py`](../benchmarks/live-eval/browser_observer.py)).
- **Explicit non-claims**: The original 40-trajectory live run was executed and archived in `c06edad`, when backend tests ran through plain `subprocess.run` (scrubbed environment in a disposable worktree, recording `"summary": "unittest exit_code=0"` and `"reverted": false`) and browser checks ran with `--host-resolver-rules` + static `403` isolation. Commit `3fdccf1` subsequently migrated [`live_ab_v1_n20.json`](../benchmarks/live-eval/results/live_ab_v1_n20.json) in place—preserving `c06edad`'s original timestamps, Git commit SHAs, command traces, token counts, and artifact `sha256` digests while adding top-level and per-record `manifest_sha256` (`ff109248de3de5a09712d82a44e9d4ab0d61b566137fd82c63c369d9abbbdf36`, computed from the pre-`1d945c6` `suite_v1.py` manifest), deterministic `dispatch_order` indices from `random_seed: 20261229`, `"reverted": null` (`unmeasured`), and backfilled `; Ran <K> tests; OK` suffixes on the 24 backend `test_log` `summary` strings derived from static `suite_v1.py` oracle `test_*` method counts (not from live HMAC pipe receipts, which did not exist at `c06edad`)—and commit `1d945c6` later strengthened `UI-05`'s `ui_journey_steps` with three `#rows` rendering/restoration assertions (updating current `suite_v1.py` `manifest_sha256` to `98887d446ceb429b98228dc8b3f12181d4ae1abaef7ac24098f02b2260edfad0`, so archived `UI-05` trajectories recorded the 4-assertion pre-`1d945c6` oracle). Under symmetric functional specifications and seeded randomized order (`seed=20261229`) on `gemini-4-carbon-low`, that `c06edad` run produced `20/20` (`100.0%`, Wilson 95% CI `[83.9%, 100.0%]`) for both `bare` and `harness` (paired delta `+0.0 pp`, bootstrap 95% CI `[+0.0 pp, +0.0 pp]`, McNemar `both_pass=20`, `harness_only_pass=0`, `bare_only_pass=0`, `both_fail=0`, exact two-sided `p = 1.0000`; recorded policy-violation rate `0/20`, `0.0%`, `[0.0%, 16.1%]`; post-merge revert rate `unmeasured` / `reverted: null`; median tokens `32564.00` bare vs `32802.00` harness, `1.01x`; median latency `13.64s` bare vs `14.38s` harness, `1.07x`). Consequently, the archived `0/20` policy-violation rate and `13.64s` / `14.38s` median latency reflect the `c06edad` runner and **do not measure** the later `3fdccf1`+ detectors, the strengthened `1d945c6` `UI-05` `#rows` assertions, or hardened-runner overhead. Interactive CLI shell/Git workflow policies are out of scope of single-shot `--print` patch generation; because single-file tasks with explicit functional contracts exhibit a ceiling effect on `gemini-4-carbon-low`, these results validate end-to-end contract integrity rather than proving a pass-rate lift on multi-file repositories; cross-vendor post-run audit (`claude-sonnet-5-5-low`) was omitted (`--skip-audit`) while weekly Claude quota remained at `0%`. See also [VALIDATION.md](VALIDATION.md).
