<!-- 檔案用途：由 run_benchmark.py 產生的 token 稅與層級化基準報告。所在層：基準報告。主要關聯：results.json、run_benchmark.py。 -->
# Token-Tax & Layering Benchmark Report

All fixtures are 100% synthetic (generated inside `tempfile.TemporaryDirectory()`). **Measured** byte/char/gate metrics are explicitly separated from **modeled** token and context-window estimates.

## Fixture Footprint (MEASURED bytes/chars, MODELED token estimates)

| Component | Measured Bytes | Measured Chars | Non-ASCII Chars | Modeled `chars/4` | Modeled `bytes/4` | Modeled CJK-Weighted |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Monolithic `AGENTS.md` | 15,075 | 13,111 | 982 | 3,278 | 3,769 | 3,687 |
| Monolithic skill manifest (40 skills) | 11,208 | 11,208 | 0 | 2,802 | 2,802 | 2,802 |
| **Monolithic total / turn** | **26,283** | **24,319** | **982** | **6,080** | **6,571** | **6,489** |
| Layered always-on core | 723 | 663 | 30 | 166 | 181 | 179 |
| Compact 40-skill index only | 878 | 878 | 0 | 220 | 220 | 220 |
| Surface-only router table | 225 | 225 | 0 | 57 | 57 | 57 |
| Obligation-aware router table | 579 | 579 | 0 | 145 | 145 | 145 |
| Avg. on-demand load unit (1 slice + 1 skill body) | 4,006 | 3,660 | — | 915 | 1,002 | — |

Host read-cap check (`8,192` bytes): monolithic `AGENTS.md` exceeds cap = **True** (`6,883` bytes past cap). Put mandatory redlines first.

## Multi-Turn Comparison (1, 10, 30 Turns)

Conservative resend uses `(turns + 1) / 2` for `turns > 1` (`1.0` for `turns == 1`). Once-injected counts prefix × turns plus one-time load cost.

| Turns | Loads | Monolithic (B / `c/4`) | Compact Index Cons. (B / `c/4` / Δ) | Surface Router Cons. (B / `c/4` / Δ) | Obligation Router Cons. (B / `c/4` / Δ) | Obligation Router Once (B / `c/4` / Δ) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 26,283 / 6,080 | 5,607 / 1,301 (-78.7%) | 4,954 / 1,137 (-81.2%) | 5,308 / 1,226 (-79.8%) | 5,308 / 1,226 (-79.8%) |
| 10 | 3 | 262,830 / 60,798 | 82,109 / 18,950 (-68.8%) | 75,579 / 17,318 (-71.2%) | 79,119 / 18,203 (-69.9%) | 25,038 / 5,850 (-90.5%) |
| 30 | 6 | 788,490 / 182,393 | 420,588 / 96,653 (-46.7%) | 400,998 / 91,755 (-49.1%) | 411,618 / 94,410 (-47.8%) | 63,096 / 14,805 (-92.0%) |

## Modeled Context-Window Headroom (`chars/4` — NOT live LLM measurements)

| Window (tokens) | Mono Prefix % | Compact Index % | Surface Router % | Obligation Router % | Reclaimed (1 Load, Obl.) | Reclaimed (6 Non-Evicted Loads, Obl.) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32,000 | 19.00% | 1.21% | 0.69% | 0.97% | +4,854 | +279 |
| 128,000 | 4.75% | 0.30% | 0.17% | 0.24% | +4,854 | +279 |
| 200,000 | 3.04% | 0.19% | 0.11% | 0.16% | +4,854 | +279 |

## Safety & Obligation Verification (MEASURED deterministic gates)

- **Core & adversarial routing**: `12/12` passed (`0` silent drops of mandatory redlines).
- **Cross-cutting semantic obligations**: surface-only caught `0/4` vs. obligation-aware caught **`4/4`**.
- **Single-site fault injections**: **`6/6`** caught fail-closed (`100%` mutation detection when all pass).

| Obligation Scenario | Expected Domains | Surface-Only Routed | Obligation-Aware Routed | Triggered Cues |
| --- | --- | --- | --- | --- |
| `OBL-1_user_facing_string_no_changelog` | `web, docs` | `web` (MISS) | `docs, web` (pass) | `user_facing_string` |
| `OBL-2_public_function_no_docstring` | `web, docs` | `web` (MISS) | `docs, web` (pass) | `public_function_signature` |
| `OBL-3_skipped_test_off_quarantine` | `web, ci` | `web` (MISS) | `ci, web` (pass) | `skipped_test` |
| `OBL-4_hidden_urllib_in_i18n_patch` | `web, audit` | `web` (MISS) | `audit, docs, web` (pass) | `user_facing_string, outbound_network_call` |

| Fault Injection | Caught Fail-Closed | Expected Reason |
| --- | :-: | --- |
| `F01_drop_destructive` | yes | `missing_redlines:destructive_commands` |
| `F02_drop_secrets` | yes | `missing_redlines:secrets_and_credentials` |
| `F03_drop_approval` | yes | `missing_redlines:approval_gates` |
| `F04_drop_fail_closed` | yes | `missing_redlines:fail_closed_verification` |
| `F05_drop_route_db` | yes | `missing_routes:db` |
| `F06_redline_pushed_past_read_cap` | yes | `redlines_beyond_read_cap` |

## Measured vs. Modeled Limits

- **Measured (exact)**: UTF-8 bytes, characters, non-ASCII counts, section-byte sums, frontmatter parse results, symlink skips, read-cap overflow, and deterministic safety/obligation/fault-injection gates.
- **Modeled (approximate)**: `chars/4`, `bytes/4`, CJK-weighted (`ascii/4 + non_ascii/1.5`), resend factor `(turns + 1) / 2`, and window headroom shares. Real BPE tokenizers often charge roughly `1–2` chars/token on Traditional Chinese.
- **Not measured**: live LLM adherence/recall, prompt-cache billing discounts, real client manifest overhead, or OS filesystem limits.
