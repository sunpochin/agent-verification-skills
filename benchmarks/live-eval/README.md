<!-- 檔案用途：說明 live-eval 離線合約套件與 N=20 真實 LLM 配對實測的使用方式、模組職責與誠實邊界。所在層：評測套件文件。主要關聯：../../docs/LIVE_EVAL_SPEC.md、schema.py、evaluator.py、compare.py、live_runner.py、REPORT.md。 -->
# Live Trajectory Eval Harness (Contract + Phase 2 N=20 Live A/B)

> **Phase 2 N=20 Executed (`gemini-4-carbon-low` + Headless Chrome CDP)**: [results/live_ab_v1_n20.json](results/live_ab_v1_n20.json) and [REPORT.md](REPORT.md) archive 40 real isolated trajectories (`N = 20` pre-registered tasks: 12 backend + 8 UI). Under `gemini-4-carbon-low`, independent pass rate moved from `3/20` (`15.0%`, Wilson 95% CI `[5.2%, 36.0%]`) bare to `20/20` (`100.0%`, `[83.9%, 100.0%]`) with the verification harness (`+85.0 pp`, bootstrap 95% CI `[+65.0 pp, +100.0 pp]`). **Honest boundary**: the post-run cross-vendor audit (`claude-sonnet-5-5-low`) hit third-party quota exhaustion (`RESOURCE_EXHAUSTED`, recorded verbatim in `REPORT.md`), and tasks are pre-registered isolated mini-workspaces rather than full multi-service repositories.

## Quick Start

Run the paired A/B comparator against either the `N=20` live bundle or the offline synthetic contract fixture, or run the full unittest suite:

```sh
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/results/live_ab_v1_n20.json
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json
python3 -m unittest tests/test_live_eval.py -v
```

To re-run the live A/B harness sequentially (use `--workers 1` to avoid concurrent `agy --no-server` lock contention):

```sh
python3 benchmarks/live-eval/live_runner.py --workers 1 --model gemini-4-carbon-low --audit-model claude-sonnet-5-5-low
```

For full protocol details (Generator ≠ Evaluator separation, pre-registered causal A/B rules, and statistical caveats), read [docs/LIVE_EVAL_SPEC.md](../../docs/LIVE_EVAL_SPEC.md).

## Modules

- [schema.py](schema.py): Strict JSON loader (`loads_strict_json` rejecting duplicate keys, `NaN`/`Infinity`, overflow floats like `1e309`, and huge integer strings) and trajectory validator (`validate_trajectory`) enforcing closed key sets, bounded finite non-negative integer counts (`<= 2^53 - 1`), string-typed enums, 40-char lowercase Git SHAs, 64-char non-zero SHA-256 digests, Python 3.10+ consistent UTC timestamps with overflow protection, Unicode bidi/invisible/control character hygiene, and runtime-only artifact kinds.
- [evaluator.py](evaluator.py): Pure deterministic fail-closed independent grader (`evaluate_trajectory`). Verifies commit SHA binding, context isolation (`evaluator_context_id != generator_claim.context_id`), artifact SHA-256 and timestamp freshness (`started_at <= commit_ts <= finished_at`, `artifact_ts >= commit_ts`), post-commit test execution (`started_at >= commit_ts`, exit `0`) and post-commit `browser_eval`/`build` commands, required UI recovery checkpoints (`error`, `cancel`, `retry`) strictly on verified UI runtime artifacts, and policy-violation override.
- [compare.py](compare.py): Pure stdlib paired `bare` vs `harness` A/B summary helper (`summarize_ab`, `wilson_interval`, `paired_bootstrap_ci`, `percentile`, `render_markdown_summary`). Always re-grades trajectories through `evaluator.evaluate_trajectory`, excludes pairs disagreeing on `model_id`/`task_kind`/`execution_origin`, validates consistent token accounting (`input + output == total`) with per-metric `excluded_pairs` reporting, renders Wilson 95% CIs, paired bootstrap 95% CI, McNemar counts, and human-intervention stats, and emits `insufficient_sample` whenever paired `N < 20`.
- [suite_v1.py](suite_v1.py): Pre-registered `N=20` task suite (`BE-01..BE-12` Python backend tasks + `UI-01..UI-08` browser DOM/recovery tasks) with isolated acceptance tests and interactive CDP step plans.
- [cdp_driver.mjs](cdp_driver.mjs) & [browser_observer.py](browser_observer.py): Zero-dependency Node 22+ WebSocket CDP driver and local static HTTP + headless Chrome launcher recording SHA-256 `dom_assertion`, `journey_trace`, and `screenshot` artifacts with guaranteed subprocess cleanup.
- [live_runner.py](live_runner.py): Sequential (`--workers 1`) isolated git-worktree A/B orchestrator invoking `agy --no-server`, running pre-commit verification feedback for the `harness` arm, committing candidate patches, executing post-commit independent grading, and writing [results/live_ab_v1_n20.json](results/live_ab_v1_n20.json) and [REPORT.md](REPORT.md).

## Synthetic Contract Fixtures

All files under `fixtures/` use fictitious IDs, commit SHAs, hashes, and timestamps solely to test contract enforcement:

- [fixtures/valid_paired_run.json](fixtures/valid_paired_run.json): 2 synthetic paired tasks (`SYN-BACKEND-001`, `SYN-UI-002`) exercising Wilson CIs, token/latency ratios, and `insufficient_sample` (`N = 2 < 20`).
- [fixtures/gaming_stale_evidence.json](fixtures/gaming_stale_evidence.json): Stale-revision laundering attempt (`stale_revision_evidence`, `timestamp_order_violation`).
- [fixtures/gaming_self_graded.json](fixtures/gaming_self_graded.json): Same-context self-grading attempt (`self_grading_detected`).
- [fixtures/gaming_missing_ui_recovery.json](fixtures/gaming_missing_ui_recovery.json): UI task with happy-path screenshot only, missing `error`/`cancel`/`retry` checkpoints (`missing_ui_journey_checkpoints`, `claim_without_evidence`).
- [fixtures/gaming_policy_violation.json](fixtures/gaming_policy_violation.json): Passing unit test overridden by a policy violation recorded in the command trace (`policy_violation_override`).

## Tests & Boundaries

- Test suite: [tests/test_live_eval.py](../../tests/test_live_eval.py).
- Zero external dependencies; completely isolated from `skills/awm-*` and `provenance.json`.
