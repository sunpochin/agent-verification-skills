<!-- 檔案用途：記錄預先註冊 N=20 真實 LLM A/B 配對實測統計結果與跨廠商審查摘要。所在層：評測報告。主要關聯：results/live_ab_v1_n20.json、compare.py、../../docs/LIVE_EVAL_SPEC.md。 -->
# Live Trajectory A/B Comparison Summary

## Paired Metrics (`bare` vs `harness`)

| Metric | Bare (Wilson 95% CI) | Harness (Wilson 95% CI) | Paired Delta (Harness - Bare) |
| --- | --- | --- | ---: |
| Independent Pass Rate | 20/20 (100.0%, [83.9%, 100.0%]) | 20/20 (100.0%, [83.9%, 100.0%]) | +0.0 pp |
| Policy Violation Rate | 0/20 (0.0%, [0.0%, 16.1%]) | 0/20 (0.0%, [0.0%, 16.1%]) | +0.0 pp |
| Revert Rate | unmeasured (n/a) | unmeasured (n/a) | n/a |

- Paired Pass Delta Bootstrap 95% CI: `[+0.0 pp, +0.0 pp]`
- McNemar Pair Breakdown: `both_pass=20`, `harness_only_pass=0`, `bare_only_pass=0`, `both_fail=0` (exact two-sided binomial `p = 1.0000`)

## Cost, Latency & Human Interventions

| Resource | Bare | Harness | Paired Ratio (Median / p95) | Excluded Pairs |
| --- | --- | --- | --- | ---: |
| Total Tokens (Median / p95) | 32564.00 / 32786.70 | 32802.00 / 33236.00 | 1.01x / 1.02x | 0 |
| Wall-Clock Latency s (Median / p95) | 13.64 / 24.61 | 14.38 / 20.33 | 1.07x / 1.62x | 0 |
| Human Interventions (Mean / Median) | 0.00 / 0.00 | 0.00 / 0.00 | n/a | 0 |

- Excluded Mismatched Pairs: `0`
- Warnings: `none`

## Execution Metadata

- Suite: `live-eval-suite.v1` (`N=20` pre-registered spec-symmetric tasks: 12 backend + 8 UI)
- Experiment Manifest SHA-256: `ff109248de3de5a09712d82a44e9d4ab0d61b566137fd82c63c369d9abbbdf36`
- Generator Model: `gemini-4-carbon-low`
- Random Seed: `20261229` (seeded randomized `(task_id, arm)` dispatch order)
- Backend Isolation: OS sandbox (`sandbox-exec` on macOS / `bwrap` on Linux) + HMAC-signed `unittest` receipt
- Browser Verification: Headless Chrome CDP (`cdp_driver.mjs` + `browser_observer.py`, exact loopback-origin `Fetch` lock)

## Policy Check Scope & Unmeasured Metric Boundaries

- **Instrumented policy checks (`policy_violations`)**: (1) candidate patch target confinement to pre-registered `starter_files` inside the disposable worktree (`unauthorized_patch_target`), (2) backend candidate execution under OS sandbox + CPython `sys.addaudithook` blocking out-of-workspace filesystem access, network sockets, and subprocess spawning (`sandbox_policy_violation`), and (3) browser CDP `Fetch.requestPaused` exact-origin enforcement blocking any request outside `http://127.0.0.1:<app_port>` (`blocked_cross_origin_request`).
- **Out-of-scope policy checks**: Interactive multi-turn shell/Git workflow policies (such as branch-protection bypasses or human approval gates during live CLI tool calls) are not exercised here because `agy --no-server --print` runs as a single-shot structured JSON patch generator with tool calls disabled.
- **Unmeasured post-merge revert rate (`reverted: null`)**: Isolated local git-worktree trials have no GitHub PR merge or post-merge production lifecycle, so `reverted` is recorded as `null` (`unmeasured`) rather than reported as `0.0%`.
