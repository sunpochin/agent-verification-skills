<!-- 檔案用途：說明 live-eval 離線合約套件的使用方式、模組職責與 Phase 1 誠實邊界。所在層：評測套件文件。主要關聯：../../docs/LIVE_EVAL_SPEC.md、schema.py、evaluator.py、compare.py。 -->
# Live Trajectory Eval Harness (Phase 1 — Offline Contract & Anti-Gaming)

> **No Live LLM Runs Executed**: Everything in this directory uses Python 3.10+ standard library only with offline synthetic contract fixtures (`execution_origin: "synthetic_contract_fixture"`). No live LLM API calls, real repository mutations, or real Playwright browser sessions have been executed here.

## Quick Start

Run the paired A/B comparator against the synthetic paired fixture or run the full unittest suite:

```sh
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json --json
python3 -m unittest tests/test_live_eval.py -v
```

For full protocol details (Generator ≠ Evaluator separation, pre-registered causal A/B rules, and statistical caveats), read [docs/LIVE_EVAL_SPEC.md](../../docs/LIVE_EVAL_SPEC.md).

## Modules

- [schema.py](schema.py): Strict JSON loader (`loads_strict_json` rejecting duplicate keys, `NaN`/`Infinity`, overflow floats like `1e309`, and huge integer strings) and trajectory validator (`validate_trajectory`) enforcing closed key sets, bounded finite non-negative integer counts (`<= 2^53 - 1`), string-typed enums, 40-char lowercase Git SHAs, 64-char non-zero SHA-256 digests, Python 3.10+ consistent UTC timestamps with overflow protection, Unicode bidi/invisible/control character hygiene, and runtime-only artifact kinds.
- [evaluator.py](evaluator.py): Pure deterministic fail-closed independent grader (`evaluate_trajectory`). Verifies commit SHA binding, context isolation (`evaluator_context_id != generator_claim.context_id`), artifact SHA-256 and timestamp freshness (`started_at <= commit_ts <= finished_at`, `artifact_ts >= commit_ts`), post-commit test execution (`started_at >= commit_ts`, exit `0`) and post-commit `browser_eval`/`build` commands, required UI recovery checkpoints (`error`, `cancel`, `retry`) strictly on verified UI runtime artifacts, and policy-violation override.
- [compare.py](compare.py): Pure stdlib paired `bare` vs `harness` A/B summary helper (`summarize_ab`, `wilson_interval`, `paired_bootstrap_ci`, `percentile`, `render_markdown_summary`). Always re-grades trajectories through `evaluator.evaluate_trajectory`, excludes pairs disagreeing on `model_id`/`task_kind`/`execution_origin`, validates consistent token accounting (`input + output == total`) with per-metric `excluded_pairs` reporting, renders Wilson 95% CIs, paired bootstrap 95% CI, McNemar counts, and human-intervention stats, and emits `insufficient_sample` whenever paired `N < 20`.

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
