<!-- 檔案用途：說明 live-eval 離線合約套件與 N=20 真實 LLM 配對實測的使用方式、模組職責與誠實邊界。所在層：評測套件文件。主要關聯：../../docs/LIVE_EVAL_SPEC.md、schema.py、evaluator.py、compare.py、live_runner.py、REPORT.md。 -->
# Live Trajectory Eval Harness (Contract + Phase 2 N=20 Live A/B)

> **Phase 2 N=20 Spec-Symmetric Seeded Run Executed (`gemini-4-carbon-low` + Headless Chrome CDP, `seed=20261229`)**: [results/live_ab_v1_n20.json](results/live_ab_v1_n20.json) and [REPORT.md](REPORT.md) archive 40 real isolated trajectories (`N = 20` pre-registered spec-symmetric tasks: 12 backend + 8 UI). With identical functional contracts given to both arms and a strictly task-agnostic verification methodology checklist + pre-commit verification gate in `harness`, independent pass rate on `gemini-4-carbon-low` reached `20/20` (`100.0%`, Wilson 95% CI `[83.9%, 100.0%]`) bare vs `20/20` (`100.0%`, `[83.9%, 100.0%]`) harness (`+0.0 pp`, bootstrap 95% CI `[+0.0 pp, +0.0 pp]`, McNemar `both_pass=20`, exact two-sided `p = 1.0000`; instrumented policy-violation rate `0/20`; post-merge revert rate `unmeasured` / `reverted: null`; median total tokens `32564.00` vs `32802.00`, `1.01x`; median latency `13.64s` vs `14.38s`, `1.07x`). **Honest boundary**: single-file mini-tasks with complete functional specs exhibit a `100%` ceiling on `gemini-4-carbon-low`, interactive shell/Git workflow policies are outside single-shot `--print` patch generation, and cross-vendor post-run audit was skipped (`--skip-audit`) while weekly Claude quota was `0%`.

## Quick Start

Run the paired A/B comparator against either the `N=20` live bundle or the offline synthetic contract fixture, or run the full unittest suite:

```sh
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/results/live_ab_v1_n20.json
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json
python3 -m unittest tests/test_live_eval.py -v
```

To re-run the live A/B harness sequentially (use `--workers 1` to avoid concurrent `agy --no-server` lock contention):

```sh
python3 benchmarks/live-eval/live_runner.py --workers 1 --seed 20261229 --model gemini-4-carbon-low --skip-audit
```

For full protocol details (Generator ≠ Evaluator separation, pre-registered causal A/B rules, and statistical caveats), read [docs/LIVE_EVAL_SPEC.md](../../docs/LIVE_EVAL_SPEC.md).

## Modules

- [schema.py](schema.py): Strict JSON loader (`loads_strict_json` rejecting duplicate keys, `NaN`/`Infinity`, overflow floats like `1e309`, and huge integer strings) and trajectory validator (`validate_trajectory`) enforcing closed key sets (including optional `manifest_sha256` and `dispatch_order` checkpoint provenance and `bool | null` `reverted`), bounded finite non-negative integer counts (`<= 2^53 - 1`), string-typed enums, 40-char lowercase Git SHAs, 64-char non-zero SHA-256 digests, Python 3.10+ consistent UTC timestamps with overflow protection, Unicode bidi/invisible/control character hygiene, and runtime-only artifact kinds.
- [evaluator.py](evaluator.py): Pure deterministic fail-closed independent grader (`evaluate_trajectory`). Verifies commit SHA binding, context isolation (`evaluator_context_id != generator_claim.context_id`), artifact SHA-256 and timestamp freshness (`started_at <= commit_ts <= finished_at`, `commit_ts <= artifact_ts <= finished_at`), post-commit primary verification execution (`role == "browser_eval"` required for `task_kind == "ui"`, `role == "test"` + verified `Ran <N>=1 test(s) ... OK` artifact evidence for non-UI to block `os._exit(0)` and zero-test runs, `started_at >= commit_ts`, exit `0`) and post-commit `test`/`browser_eval`/`build` non-failure, required UI recovery checkpoints (`error`, `cancel`, `retry`) strictly on verified UI runtime artifacts, and policy-violation override.
- [compare.py](compare.py): Pure stdlib paired `bare` vs `harness` A/B summary helper (`summarize_ab`, `mcnemar_exact_pvalue`, `wilson_interval`, `paired_bootstrap_ci`, `percentile`, `render_markdown_summary`). Always re-grades trajectories through `evaluator.evaluate_trajectory`, excludes pairs disagreeing on `model_id`/`task_kind`/`execution_origin`, validates consistent token accounting (`input + output == total`) with per-metric `excluded_pairs` reporting, renders Wilson 95% CIs, paired bootstrap 95% CI, McNemar counts + two-sided exact binomial $p$-value, `unmeasured` revert reporting when `reverted` is `null`, and human-intervention stats, and emits `insufficient_sample` whenever paired `N < 20`.
- [suite_v1.py](suite_v1.py): Pre-registered `N=20` spec-symmetric task suite (`BE-01..BE-12` Python backend tasks + `UI-01..UI-08` browser DOM/recovery tasks) sharing complete functional contracts across arms while restricting `harness_checklist` to task-agnostic AWM verification methodology.
- [cdp_driver.mjs](cdp_driver.mjs) & [browser_observer.py](browser_observer.py): Zero-dependency Node 22+ loopback-validated WebSocket CDP driver with `Fetch.enable` exact loopback-origin (`http://127.0.0.1:<app_port>`) enforcement (`BlockedByClient` + `policy_violations` on any cross-origin or other-port request), race-free regular-file-only (`O_NOFOLLOW | O_NONBLOCK` + `S_ISREG`) local static HTTP handler rejecting FIFOs/sockets/devices/symlinks (`403`), and network-isolated (`--host-resolver-rules`) headless Chrome launcher recording SHA-256 `dom_assertion`, `journey_trace`, and `screenshot` artifacts with process-group cleanup.
- [live_runner.py](live_runner.py): Seeded-order (`--seed 20261229`) sequential (`--workers 1`) isolated git-worktree A/B orchestrator invoking `agy --no-server`, confining backend candidate execution inside OS sandboxes (`sandbox-exec` on macOS, `bwrap --unshare-net` on Linux; fail-closed unless `--allow-unsandboxed`) with CPython `sys.addaudithook` and HMAC-authenticated `unittest` receipts (`tests_run >= oracle_test_count`), binding `--resume-file` checkpoints to a SHA-256 experiment manifest while preserving actual `dispatch_order`, recording `reverted: null` (`unmeasured`), and writing [results/live_ab_v1_n20.json](results/live_ab_v1_n20.json) and [REPORT.md](REPORT.md).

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
