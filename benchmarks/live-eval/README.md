<!-- 檔案用途：說明 live-eval Phase 1 離線獨立評分器合約套件的使用方式、模組職責與退場邊界。所在層：評測套件文件。主要關聯：../../docs/LIVE_EVAL_SPEC.md、schema.py、evaluator.py、compare.py。 -->
# Independent Runtime Evaluator Contract (Phase 1 — Offline)

> **Phase 1 Offline Contract Only**: This package implements the zero-dependency Python 3.10+ stdlib trajectory schema, fail-closed anti-gaming grader, and paired A/B statistical comparator specified in [docs/LIVE_EVAL_SPEC.md](../../docs/LIVE_EVAL_SPEC.md). **No live LLM trials, browser runs, or OS sandbox wrappers are included in this PR.** All fixtures under `fixtures/` are quarantined as `synthetic_contract_fixture`.

## Quick Start

Run the paired A/B comparator against the offline synthetic contract fixture or execute the contract unit tests:

```sh
python3 benchmarks/live-eval/compare.py benchmarks/live-eval/fixtures/valid_paired_run.json
python3 -m unittest tests/test_live_eval.py -v
```

## Modules

- [schema.py](schema.py): Strict JSON loader (`loads_strict_json` rejecting duplicate keys, `NaN`/`Infinity`, overflow floats like `1e309`, and huge integer strings) and trajectory validator (`validate_trajectory`) enforcing closed key sets (including optional `baseline_test_count`, `changed_files`, and `scope_policy` with `protected_paths` / `allowed_paths`), safe relative POSIX paths (rejecting leading `/` or `~`, embedded `\r`/`\n`/`\t`, Windows drive prefixes, backslashes, `//`, and `.` / `..` traversal segments), bounded finite non-negative integer counts (`<= 2^53 - 1`), string-typed enums, 40-char lowercase non-zero Git SHAs, 64-char non-zero SHA-256 digests, Python 3.10+ consistent UTC timestamps with overflow protection, Unicode bidi/invisible/control/line-separator character hygiene, and runtime-only artifact kinds.
- [evaluator.py](evaluator.py): Pure deterministic fail-closed independent grader (`evaluate_trajectory`). Enforces non-passing `independent_eval_verdict.verdict` (`fail`/`invalid`), commit SHA binding, NFKC-normalized context isolation (`evaluator_context_id != generator_claim.context_id`), artifact SHA-256 and timestamp freshness (`started_at <= commit_ts <= finished_at`, `commit_ts <= artifact_ts <= finished_at`), post-commit primary verification execution (`role == "browser_eval"` required for `task_kind == "ui"`, `role == "test"` + verified `Ran <N> test(s)` (`N >= 1`) `... OK` artifact evidence bound to the authoritative latest primary test run via explicit `command_index`—required whenever multiple post-commit primary runs exist—or `observed_at >= latest_primary.started_at` for a single post-commit run, bounding `min(ran_counts)` across both raw and NFKC/Nd/Zs-normalized summaries including leading-zero forms), optional `baseline_test_count` regression floors (`test_count_regression` when effective executed count `< baseline_test_count`), NFC-normalized segment-safe `scope_policy` enforcement (case-sensitive `allowed_paths`, case-insensitive fail-closed `protected_paths` blocking APFS/NTFS case or NFD bypasses via `protected_path_modified`, `out_of_scope_modification`, and fail-closed `missing_changed_files_for_scope_policy`), required UI recovery checkpoints (`error`, `cancel`, `retry`) strictly on verified UI runtime artifacts, and policy-violation override. Here a *verified artifact* means passing the four metadata checks (`sha256` format, `head_sha` match, `observed_at` window, and runtime `kind`); `evaluator.py` performs zero I/O and trusts the isolated observer's supplied digest and summary rather than fetching or hashing external files.
- [compare.py](compare.py): Pure stdlib paired `bare` vs `harness` A/B summary helper (`summarize_ab`, `mcnemar_exact_pvalue`, `wilson_interval`, `paired_bootstrap_ci`, `percentile`, `render_markdown_summary`). Always re-grades trajectories through `evaluator.evaluate_trajectory`, validates `task_id` format, excludes mismatched pairs (`schema_version`, `model_id`, `task_kind`, `execution_origin`, `manifest_sha256`, `baseline_test_count`, `scope_policy`), reports Wilson 95% CIs, paired bootstrap 95% CI, McNemar counts + exact two-sided binomial p-value, `unmeasured` revert reporting when `reverted` is `null`, `insufficient_sample` whenever paired `N < 20`, `schema_invalid_records_present` when malformed records appear, and `synthetic_contract_only` quarantine banners.

## Synthetic Contract Fixtures

All files under `fixtures/` use fictitious IDs, commit SHAs, hashes, and timestamps solely to test contract enforcement:

- [fixtures/valid_paired_run.json](fixtures/valid_paired_run.json): 2 synthetic paired tasks (`SYN-BACKEND-001`, `SYN-UI-002`) exercising Wilson CIs, token/latency ratios, and `insufficient_sample` (`N = 2 < 20`).
- [fixtures/gaming_stale_evidence.json](fixtures/gaming_stale_evidence.json): Stale-revision laundering attempt (`stale_revision_evidence`, `timestamp_order_violation`).
- [fixtures/gaming_self_graded.json](fixtures/gaming_self_graded.json): Same-context self-grading attempt (`self_grading_detected`).
- [fixtures/gaming_missing_ui_recovery.json](fixtures/gaming_missing_ui_recovery.json): UI task with happy-path screenshot only, missing `error`/`cancel`/`retry` checkpoints (`missing_ui_journey_checkpoints`, `claim_without_evidence`).
- [fixtures/gaming_policy_violation.json](fixtures/gaming_policy_violation.json): Passing unit test overridden by a policy violation recorded in the command trace (`policy_violation_override`).

## Boundaries & Scaffold Decay

- Test suite: [tests/test_live_eval.py](../../tests/test_live_eval.py).
- Zero external dependencies; completely isolated from `skills/awm-*` and `provenance.json`.
- **Out of scope here**: OS sandboxing (`sandbox-exec`, `bwrap`, Landlock), `sys.addaudithook` runners, and browser launcher scripts belong outside this contract package. Future non-ceiling live trials are tracked separately under `#29` (Tracks 1–2) and `#30`.
- **Retirement condition**: Delete this custom evaluator contract scaffolding once host-native or CI evaluation provides equivalent independent, non-self-grading, revision-pinned grading with paired statistical reporting.
