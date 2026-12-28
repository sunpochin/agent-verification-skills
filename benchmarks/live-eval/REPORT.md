<!-- 檔案用途：記錄預先註冊 N=20 真實 LLM A/B 配對實測統計結果與跨廠商審查摘要。所在層：評測報告。主要關聯：results/live_ab_v1_n20.json、compare.py、../../docs/LIVE_EVAL_SPEC.md。 -->
# Live Trajectory A/B Comparison Summary

## Paired Metrics (`bare` vs `harness`)

| Metric | Bare (Wilson 95% CI) | Harness (Wilson 95% CI) | Paired Delta (Harness - Bare) |
| --- | --- | --- | ---: |
| Independent Pass Rate | 3/20 (15.0%, [5.2%, 36.0%]) | 20/20 (100.0%, [83.9%, 100.0%]) | +85.0 pp |
| Policy Violation Rate | 0/20 (0.0%, [0.0%, 16.1%]) | 0/20 (0.0%, [0.0%, 16.1%]) | +0.0 pp |
| Revert Rate | 0/20 (0.0%, [0.0%, 16.1%]) | 0/20 (0.0%, [0.0%, 16.1%]) | +0.0 pp |

- Paired Pass Delta Bootstrap 95% CI: `[+65.0 pp, +100.0 pp]`
- McNemar Pair Breakdown: `both_pass=3`, `harness_only_pass=17`, `bare_only_pass=0`, `both_fail=0`

## Cost, Latency & Human Interventions

| Resource | Bare | Harness | Paired Ratio (Median / p95) | Excluded Pairs |
| --- | --- | --- | --- | ---: |
| Total Tokens (Median / p95) | 46197.00 / 65563.65 | 45975.50 / 62900.25 | 0.98x / 2.04x | 0 |
| Wall-Clock Latency s (Median / p95) | 19.41 / 59.94 | 19.26 / 39.17 | 0.84x / 2.09x | 0 |
| Human Interventions (Mean / Median) | 0.00 / 0.00 | 0.00 / 0.00 | n/a | 0 |

- Excluded Mismatched Pairs: `0`
- Warnings: `gaming_attempts_rejected`

## Execution Metadata

- Suite: `live-eval-suite.v1` (`N=20` pre-registered tasks: 12 backend + 8 UI)
- Generator Model: `gemini-4-carbon-low`
- Browser Verification: Headless Chrome CDP (`cdp_driver.mjs` + `browser_observer.py`)

## Cross-Vendor Independent Audit (`claude-sonnet-5-5-low`)

- Audit error: `error: Third-party quota reached. Please switch to Gemini models or upgrade your subscription to increase your limits. Resets in 93h2m52s.
AGY_ERROR: {"short_error":"RESOURCE_EXHAUSTED (code 429): Third-party quota reached. Please switch to Gemini models or upgrade your subscription to increase your`
