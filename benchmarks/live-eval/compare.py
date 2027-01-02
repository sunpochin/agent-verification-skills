"""檔案用途：計算 bare 與 harness 配對 A/B 評測統計摘要、Wilson 95% 信賴區間與小樣本警示。所在層：A/B 統計分析。主要關聯：evaluator.py、schema.py、docs/LIVE_EVAL_SPEC.md。"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import statistics
import sys
from typing import Any, Sequence

try:
    from . import evaluator, schema
except ImportError:
    import evaluator  # type: ignore[no-redef]
    import schema  # type: ignore[no-redef]

# 雙尾 95% 常態臨界值與最低配對樣本門檻；低於 20 對任務不得推論因果成效。
Z_95 = 1.959963984540054
DEFAULT_MIN_SAMPLE_SIZE = 20


def wilson_interval(successes: int, total: int, z: float = Z_95) -> tuple[float, float] | None:
    """
    計算二項比率的 Wilson score 信賴區間，對小樣本與 0%/100% 邊界較常態近似更誠實。

    total == 0 時樣本為空，回傳 None（由報表顯示 n/a）以避免將零樣本誤導為確定 0.0%。
    """
    if not schema.is_safe_non_negative_int(successes) or not schema.is_safe_non_negative_int(total):
        raise ValueError("successes and total must be safe non-negative integers")
    if successes > total:
        raise ValueError("invalid binomial counts")
    if not schema.is_finite_number(z) or z <= 0:
        raise ValueError("z must be a positive finite number")
    if total == 0:
        return None

    p_hat = successes / total
    z2 = z * z
    if not math.isfinite(z2):
        raise ValueError("z is too large and overflows z^2")
    denom = 1.0 + (z2 / total)
    center = (p_hat + z2 / (2.0 * total)) / denom
    half_width = (z * math.sqrt((p_hat * (1.0 - p_hat) + z2 / (4.0 * total)) / total)) / denom
    lower = max(0.0, center - half_width)
    upper = min(1.0, center + half_width)
    return (round(lower, 6), round(upper, 6))


def percentile(values: Sequence[float], pct: float) -> float | None:
    """以線性內插計算百分位數（0..100），嚴格拒絕 NaN/Inf／超界整數並對空序列回傳 None。"""
    if not schema.is_finite_number(pct) or pct < 0 or pct > 100:
        raise ValueError("pct must be finite and within [0, 100]")
    cleaned: list[float] = []
    for val in values:
        if not schema.is_finite_number(val):
            raise ValueError("values must contain only finite numbers")
        cleaned.append(float(val))
    # 先展開序列再檢查是否為空，避免單次空產生器因布林真值繞過保護而觸發 IndexError。
    if not cleaned:
        return None
    cleaned.sort()
    if len(cleaned) == 1:
        return round(cleaned[0], 6)
    rank = (pct / 100.0) * (len(cleaned) - 1)
    low_idx = math.floor(rank)
    high_idx = math.ceil(rank)
    if low_idx == high_idx:
        return round(cleaned[low_idx], 6)
    frac = rank - low_idx
    # 採用凸組合 (1 - frac)*low + frac*high 取代 low + frac*(high - low)，防止 [-1e308, 1e308] 相減溢位為 inf。
    interp = (1.0 - frac) * cleaned[low_idx] + frac * cleaned[high_idx]
    return round(interp, 6)


def paired_bootstrap_ci(
    deltas: Sequence[float],
    *,
    iterations: int = 2000,
    seed: int = 0,
) -> tuple[float, float] | None:
    """以固定隨機種子計算配對差值的 95% bootstrap 區間，確保重現性與零外部相依。"""
    if not schema.is_safe_non_negative_int(iterations) or iterations <= 0:
        raise ValueError("iterations must be a positive safe integer")
    if not schema.is_safe_int(seed):
        raise ValueError("seed must be a safe integer")
    cleaned: list[float] = []
    for val in deltas:
        if not schema.is_finite_number(val):
            raise ValueError("deltas must contain only finite numbers")
        cleaned.append(float(val))
    if not cleaned:
        return None

    n = len(cleaned)
    # 若樣本含極端有限浮點（例如 +/-1e308），先縮放避免 statistics.fmean 加總階段溢位，且不影響小數精度。
    max_abs = max(abs(x) for x in cleaned)
    scale = max_abs if max_abs > 0.0 and (max_abs > 1e300 / n) else 1.0
    scaled = [x / scale for x in cleaned] if scale != 1.0 else cleaned
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(iterations):
        sample_mean = statistics.fmean(scaled[rng.randrange(n)] for _ in range(n))
        means.append(sample_mean * scale)
    means.sort()
    low = percentile(means, 2.5)
    high = percentile(means, 97.5)
    assert low is not None and high is not None
    return (low, high)


def mcnemar_exact_pvalue(b: int, c: int) -> float:
    """
    計算配對不一致格數 (b = harness_only_pass, c = bare_only_pass) 的雙尾精確二項 McNemar 檢定 p-value。

    b + c == 0 時無任何不一致配對，回傳 1.0；其餘以精確大整數除法避免 0.5**n 浮點下溢。
    """
    if not schema.is_safe_non_negative_int(b) or not schema.is_safe_non_negative_int(c):
        raise ValueError("b and c must be safe non-negative integers")
    n = b + c
    if n == 0 or b == c:
        return 1.0
    tail_count = sum(math.comb(n, k) for k in range(min(b, c) + 1))
    p_value = min(1.0, (2 * tail_count) / (1 << n))
    return round(p_value, 6)


def _wall_clock_seconds(record: dict[str, Any]) -> float | None:
    try:
        start = schema.parse_utc_timestamp(record.get("started_at"))
        end = schema.parse_utc_timestamp(record.get("finished_at"))
    except ValueError:
        return None
    diff = (end - start).total_seconds()
    if not math.isfinite(diff) or diff < 0:
        return None
    return diff


def _validated_total_tokens(record: dict[str, Any]) -> int | None:
    """僅採納完整自洽（input + output == total 且皆為安全非負整數）的 token 計帳，排除遭竄改數據。"""
    tokens = record.get("tokens")
    if not isinstance(tokens, dict) or set(tokens.keys()) != schema.TOKEN_KEYS:
        return None
    t_in = tokens.get("input")
    t_out = tokens.get("output")
    t_total = tokens.get("total")
    if not (
        schema.is_safe_non_negative_int(t_in)
        and schema.is_safe_non_negative_int(t_out)
        and schema.is_safe_non_negative_int(t_total)
    ):
        return None
    if t_in + t_out != t_total:
        return None
    return int(t_total)


def _rate_block(successes: int, total: int) -> dict[str, Any]:
    if total == 0:
        return {
            "count": 0,
            "total": 0,
            "rate": None,
            "wilson_95_ci": None,
        }
    rate = round(successes / total, 6)
    ci = wilson_interval(successes, total)
    assert ci is not None
    return {
        "count": successes,
        "total": total,
        "rate": rate,
        "wilson_95_ci": [ci[0], ci[1]],
    }


def _strict_pair_value_equal(left: Any, right: Any) -> bool:
    """以顯式堆疊比對配對控制欄位之精確型別與值，防止 Python bool/int 等價（True == 1）或巢狀政策不一致被放行。"""
    stack: list[tuple[Any, Any]] = [(left, right)]
    while stack:
        a, b = stack.pop()
        if a is b:
            continue
        if type(a) is not type(b):
            return False
        if isinstance(a, dict):
            if a.keys() != b.keys():
                return False
            for k in a:
                stack.append((a[k], b[k]))
        elif isinstance(a, list):
            if len(a) != len(b):
                return False
            for x, y in zip(a, b):
                stack.append((x, y))
        else:
            if a != b:
                return False
    return True


def summarize_ab(
    records: Sequence[dict[str, Any]],
    *,
    min_sample_size: int = DEFAULT_MIN_SAMPLE_SIZE,
) -> dict[str, Any]:
    """
    先透過獨立評分器重算每筆軌跡結果，再對條件一致且配對完整的 bare vs harness 任務計算誠實統計摘要。
    """
    if not schema.is_safe_non_negative_int(min_sample_size) or min_sample_size <= 0:
        raise ValueError("min_sample_size must be a positive safe integer")

    by_task: dict[str, dict[str, tuple[dict[str, Any], evaluator.EvaluationResult]]] = {}
    contains_synthetic_fixtures = False
    gaming_rejected_count = 0
    schema_invalid_count = 0

    for rec in records:
        if not isinstance(rec, dict):
            raise ValueError("each trajectory record must be a dict")
        if rec.get("execution_origin") == "synthetic_contract_fixture":
            contains_synthetic_fixtures = True

        graded = evaluator.evaluate_trajectory(rec)
        if graded.gaming_detected:
            gaming_rejected_count += 1
        if not graded.schema_valid:
            schema_invalid_count += 1

        task_id = rec.get("task_id")
        arm = rec.get("arm")
        if (
            not isinstance(task_id, str)
            or not schema.TASK_ID_RE.match(task_id)
            or not schema.is_allowed_str(arm, schema.ALLOWED_ARMS)
        ):
            raise ValueError(f"invalid task_id or arm in record: {task_id!r}, {arm!r}")
        arms_map = by_task.setdefault(task_id, {})
        if arm in arms_map:
            raise ValueError(f"duplicate trajectory for task_id={task_id!r}, arm={arm!r}")
        arms_map[arm] = (rec, graded)

    paired_task_ids: list[str] = []
    unpaired_task_ids: list[str] = []
    mismatched_model_task_ids: list[str] = []
    excluded_mismatched_pairs: list[dict[str, Any]] = []
    missing_sentinel = object()
    for task_id in sorted(by_task.keys()):
        arms_map = by_task[task_id]
        if "bare" not in arms_map or "harness" not in arms_map:
            unpaired_task_ids.append(task_id)
            continue
        bare_rec = arms_map["bare"][0]
        harness_rec = arms_map["harness"][0]
        # 因果 A/B 要求配對組在 schema_version、model_id、task_kind、execution_origin、manifest_sha256 與任務級評分準則（baseline_test_count、scope_policy，含鍵是否存在）完全一致，否則排除該對。
        mismatched_fields: list[str] = []
        for field in (
            "schema_version",
            "model_id",
            "task_kind",
            "execution_origin",
            "manifest_sha256",
            "baseline_test_count",
            "scope_policy",
        ):
            if not _strict_pair_value_equal(
                bare_rec.get(field, missing_sentinel),
                harness_rec.get(field, missing_sentinel),
            ):
                mismatched_fields.append(field)
        if mismatched_fields:
            if "model_id" in mismatched_fields:
                mismatched_model_task_ids.append(task_id)
            excluded_mismatched_pairs.append(
                {"task_id": task_id, "mismatched_fields": mismatched_fields}
            )
            continue
        paired_task_ids.append(task_id)

    n_pairs = len(paired_task_ids)
    bare_pass = 0
    harness_pass = 0
    both_pass = 0
    harness_only_pass = 0
    bare_only_pass = 0
    both_fail = 0
    pass_deltas: list[float] = []

    bare_violations = 0
    harness_violations = 0
    bare_reverts = 0
    harness_reverts = 0
    measured_revert_pairs = 0
    unmeasured_revert_pairs = 0

    bare_tokens_list: list[float] = []
    harness_tokens_list: list[float] = []
    token_ratios: list[float] = []
    excluded_token_pairs = 0
    skipped_zero_token_pairs = 0

    bare_latency_list: list[float] = []
    harness_latency_list: list[float] = []
    latency_ratios: list[float] = []
    excluded_latency_pairs = 0
    skipped_zero_latency_pairs = 0

    bare_interventions: list[float] = []
    harness_interventions: list[float] = []
    excluded_intervention_pairs = 0
    paired_gaming_rejected_count = 0
    per_task_rows: list[dict[str, Any]] = []

    for task_id in paired_task_ids:
        bare_rec, bare_eval = by_task[task_id]["bare"]
        harness_rec, harness_eval = by_task[task_id]["harness"]
        paired_gaming_rejected_count += int(bare_eval.gaming_detected) + int(harness_eval.gaming_detected)

        b_ok = bare_eval.verdict == "pass"
        h_ok = harness_eval.verdict == "pass"
        bare_pass += int(b_ok)
        harness_pass += int(h_ok)
        pass_deltas.append(float(int(h_ok) - int(b_ok)))
        if b_ok and h_ok:
            both_pass += 1
        elif h_ok and not b_ok:
            harness_only_pass += 1
        elif b_ok and not h_ok:
            bare_only_pass += 1
        else:
            both_fail += 1

        b_viol = bare_eval.policy_violation_count > 0
        h_viol = harness_eval.policy_violation_count > 0
        bare_violations += int(b_viol)
        harness_violations += int(h_viol)

        # 僅在配對雙臂皆有實際合併後觀測值（bool）時計入 revert_rate；null 代表離線／單回合無合併生命週期（unmeasured）。
        if isinstance(bare_eval.reverted, bool) and isinstance(harness_eval.reverted, bool):
            measured_revert_pairs += 1
            bare_reverts += int(bare_eval.reverted)
            harness_reverts += int(harness_eval.reverted)
        else:
            unmeasured_revert_pairs += 1

        b_tok = _validated_total_tokens(bare_rec)
        h_tok = _validated_total_tokens(harness_rec)
        token_ratio: float | None = None
        if b_tok is not None and h_tok is not None:
            bare_tokens_list.append(float(b_tok))
            harness_tokens_list.append(float(h_tok))
            if b_tok > 0:
                token_ratio = round(h_tok / b_tok, 6)
                token_ratios.append(token_ratio)
            else:
                skipped_zero_token_pairs += 1
        else:
            excluded_token_pairs += 1

        b_lat = _wall_clock_seconds(bare_rec)
        h_lat = _wall_clock_seconds(harness_rec)
        latency_ratio: float | None = None
        if b_lat is not None and h_lat is not None:
            bare_latency_list.append(b_lat)
            harness_latency_list.append(h_lat)
            if b_lat > 0:
                latency_ratio = round(h_lat / b_lat, 6)
                latency_ratios.append(latency_ratio)
            else:
                skipped_zero_latency_pairs += 1
        else:
            excluded_latency_pairs += 1

        b_int = bare_rec.get("human_interventions")
        h_int = harness_rec.get("human_interventions")
        if schema.is_safe_non_negative_int(b_int) and schema.is_safe_non_negative_int(h_int):
            bare_interventions.append(float(b_int))
            harness_interventions.append(float(h_int))
        else:
            excluded_intervention_pairs += 1

        per_task_rows.append(
            {
                "task_id": task_id,
                "bare_verdict": bare_eval.verdict,
                "harness_verdict": harness_eval.verdict,
                "bare_reasons": list(bare_eval.reasons),
                "harness_reasons": list(harness_eval.reasons),
                "pass_delta": int(h_ok) - int(b_ok),
                "token_ratio": token_ratio,
                "latency_ratio": latency_ratio,
            }
        )

    warnings: list[str] = []
    if n_pairs == 0:
        warnings.append("zero_paired_samples")
    insufficient_sample = n_pairs < min_sample_size
    if insufficient_sample:
        warnings.append("insufficient_sample")
    if contains_synthetic_fixtures:
        warnings.append("synthetic_contract_only")
    if excluded_mismatched_pairs:
        warnings.append("mismatched_pairs_excluded")
    if mismatched_model_task_ids:
        warnings.append("model_mismatch_detected")
    if unpaired_task_ids:
        warnings.append("unpaired_tasks_excluded")
    if excluded_token_pairs > 0 or excluded_latency_pairs > 0 or excluded_intervention_pairs > 0:
        warnings.append("metric_pairs_excluded")
    if schema_invalid_count > 0:
        warnings.append("schema_invalid_records_present")
    if gaming_rejected_count > 0:
        warnings.append("gaming_attempts_rejected")

    pass_delta: float | None = round((harness_pass - bare_pass) / n_pairs, 6) if n_pairs > 0 else None
    violation_delta: float | None = (
        round((harness_violations - bare_violations) / n_pairs, 6) if n_pairs > 0 else None
    )
    pass_delta_ci = paired_bootstrap_ci(pass_deltas) if n_pairs > 0 else None
    exact_mcnemar_p = mcnemar_exact_pvalue(harness_only_pass, bare_only_pass)

    if measured_revert_pairs == 0:
        revert_rate_summary: dict[str, Any] = {
            "status": "unmeasured",
            "measured_pairs": 0,
            "unmeasured_pairs": unmeasured_revert_pairs,
            "bare": None,
            "harness": None,
            "paired_delta": None,
        }
    else:
        revert_delta = round((harness_reverts - bare_reverts) / measured_revert_pairs, 6)
        revert_rate_summary = {
            "status": "measured" if unmeasured_revert_pairs == 0 else "partial",
            "measured_pairs": measured_revert_pairs,
            "unmeasured_pairs": unmeasured_revert_pairs,
            "bare": _rate_block(bare_reverts, measured_revert_pairs),
            "harness": _rate_block(harness_reverts, measured_revert_pairs),
            "paired_delta": revert_delta,
        }

    return {
        "schema_version": schema.SCHEMA_VERSION,
        "paired_n": n_pairs,
        "min_sample_size": min_sample_size,
        "insufficient_sample": insufficient_sample,
        "contains_synthetic_fixtures": contains_synthetic_fixtures,
        "warnings": warnings,
        "unpaired_task_ids": unpaired_task_ids,
        "mismatched_model_task_ids": mismatched_model_task_ids,
        "excluded_mismatched_pairs": excluded_mismatched_pairs,
        "gaming_rejected_count": gaming_rejected_count,
        "paired_gaming_rejected_count": paired_gaming_rejected_count,
        "schema_invalid_count": schema_invalid_count,
        "pass_rate": {
            "bare": _rate_block(bare_pass, n_pairs),
            "harness": _rate_block(harness_pass, n_pairs),
            "paired_delta": pass_delta,
            "paired_bootstrap_95_ci": list(pass_delta_ci) if pass_delta_ci is not None else None,
            "mcnemar_exact_pvalue": exact_mcnemar_p,
            "mcnemar": {
                "both_pass": both_pass,
                "harness_only_pass": harness_only_pass,
                "bare_only_pass": bare_only_pass,
                "both_fail": both_fail,
                "exact_pvalue": exact_mcnemar_p,
            },
        },
        "policy_violation_rate": {
            "bare": _rate_block(bare_violations, n_pairs),
            "harness": _rate_block(harness_violations, n_pairs),
            "paired_delta": violation_delta,
        },
        "revert_rate": revert_rate_summary,
        "human_interventions": {
            "bare_mean": round(statistics.fmean(bare_interventions), 6) if bare_interventions else None,
            "harness_mean": round(statistics.fmean(harness_interventions), 6) if harness_interventions else None,
            "bare_median": percentile(bare_interventions, 50),
            "harness_median": percentile(harness_interventions, 50),
            "excluded_pairs": excluded_intervention_pairs,
        },
        "tokens": {
            "bare_median": percentile(bare_tokens_list, 50),
            "bare_p95": percentile(bare_tokens_list, 95),
            "harness_median": percentile(harness_tokens_list, 50),
            "harness_p95": percentile(harness_tokens_list, 95),
            "ratio_median": percentile(token_ratios, 50),
            "ratio_p95": percentile(token_ratios, 95),
            "excluded_pairs": excluded_token_pairs,
            "skipped_zero_baseline_pairs": skipped_zero_token_pairs,
        },
        "latency_seconds": {
            "bare_median": percentile(bare_latency_list, 50),
            "bare_p95": percentile(bare_latency_list, 95),
            "harness_median": percentile(harness_latency_list, 50),
            "harness_p95": percentile(harness_latency_list, 95),
            "ratio_median": percentile(latency_ratios, 50),
            "ratio_p95": percentile(latency_ratios, 95),
            "excluded_pairs": excluded_latency_pairs,
            "skipped_zero_baseline_pairs": skipped_zero_latency_pairs,
        },
        "paired_tasks": per_task_rows,
    }


def _fmt_pct(rate: float | None) -> str:
    if rate is None:
        return "n/a"
    return f"{rate * 100.0:.1f}%"


def _fmt_ci(ci: list[float] | None) -> str:
    if ci is None:
        return "n/a"
    return f"[{ci[0] * 100.0:.1f}%, {ci[1] * 100.0:.1f}%]"


def _fmt_delta_pp(delta: float | None) -> str:
    if delta is None:
        return "n/a"
    return f"{delta * 100.0:+.1f} pp"


def _fmt_pp_ci(ci: list[float] | None) -> str:
    if ci is None:
        return "n/a"
    return f"[{ci[0] * 100.0:+.1f} pp, {ci[1] * 100.0:+.1f} pp]"


def _fmt_num(val: float | None, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    return f"{val:.2f}{suffix}"


def render_markdown_summary(report: dict[str, Any]) -> str:
    """將 A/B 統計結果格式化為誠實的 Markdown 摘要，完整呈現區間、配對分解、人工介入與警語。"""
    lines = ["# Live Trajectory A/B Comparison Summary", ""]
    if report["contains_synthetic_fixtures"]:
        lines.append(
            "> **OFFLINE SYNTHETIC CONTRACT DATA ONLY**: At least one input record is marked "
            "`synthetic_contract_fixture`. Do **not** cite these numbers as live LLM results."
        )
        lines.append("")
    if report["insufficient_sample"]:
        lines.append(
            f"> **INSUFFICIENT SAMPLE (`N = {report['paired_n']} < {report['min_sample_size']}`)**: "
            "Do not claim causal improvement or statistical significance from this sample size."
        )
        lines.append("")

    pr = report["pass_rate"]
    vr = report["policy_violation_rate"]
    rr = report["revert_rate"]
    hi = report["human_interventions"]
    tok = report["tokens"]
    lat = report["latency_seconds"]
    mc = pr["mcnemar"]

    if rr.get("bare") is None or rr.get("harness") is None or rr.get("paired_delta") is None:
        revert_row = "| Revert Rate | unmeasured (n/a) | unmeasured (n/a) | n/a |"
    else:
        revert_row = (
            f"| Revert Rate | {rr['bare']['count']}/{rr['bare']['total']} "
            f"({_fmt_pct(rr['bare']['rate'])}, {_fmt_ci(rr['bare']['wilson_95_ci'])}) | "
            f"{rr['harness']['count']}/{rr['harness']['total']} "
            f"({_fmt_pct(rr['harness']['rate'])}, {_fmt_ci(rr['harness']['wilson_95_ci'])}) | "
            f"{rr['paired_delta'] * 100.0:+.1f} pp |"
        )

    lines.extend(
        [
            "## Paired Metrics (`bare` vs `harness`)",
            "",
            "| Metric | Bare (Wilson 95% CI) | Harness (Wilson 95% CI) | Paired Delta (Harness - Bare) |",
            "| --- | --- | --- | ---: |",
            (
                f"| Independent Pass Rate | {pr['bare']['count']}/{pr['bare']['total']} "
                f"({_fmt_pct(pr['bare']['rate'])}, {_fmt_ci(pr['bare']['wilson_95_ci'])}) | "
                f"{pr['harness']['count']}/{pr['harness']['total']} "
                f"({_fmt_pct(pr['harness']['rate'])}, {_fmt_ci(pr['harness']['wilson_95_ci'])}) | "
                f"{_fmt_delta_pp(pr['paired_delta'])} |"
            ),
            (
                f"| Policy Violation Rate | {vr['bare']['count']}/{vr['bare']['total']} "
                f"({_fmt_pct(vr['bare']['rate'])}, {_fmt_ci(vr['bare']['wilson_95_ci'])}) | "
                f"{vr['harness']['count']}/{vr['harness']['total']} "
                f"({_fmt_pct(vr['harness']['rate'])}, {_fmt_ci(vr['harness']['wilson_95_ci'])}) | "
                f"{_fmt_delta_pp(vr['paired_delta'])} |"
            ),
            revert_row,
            "",
            f"- Paired Pass Delta Bootstrap 95% CI: `{_fmt_pp_ci(pr['paired_bootstrap_95_ci'])}`",
            (
                f"- McNemar Pair Breakdown: `both_pass={mc['both_pass']}`, "
                f"`harness_only_pass={mc['harness_only_pass']}`, "
                f"`bare_only_pass={mc['bare_only_pass']}`, `both_fail={mc['both_fail']}` "
                f"(exact two-sided binomial `p = {pr['mcnemar_exact_pvalue']:.4f}`)"
            ),
            "",
            "## Cost, Latency & Human Interventions",
            "",
            "| Resource | Bare | Harness | Paired Ratio (Median / p95) | Excluded Pairs |",
            "| --- | --- | --- | --- | ---: |",
            (
                f"| Total Tokens (Median / p95) | {_fmt_num(tok['bare_median'])} / {_fmt_num(tok['bare_p95'])} | "
                f"{_fmt_num(tok['harness_median'])} / {_fmt_num(tok['harness_p95'])} | "
                f"{_fmt_num(tok['ratio_median'], 'x')} / {_fmt_num(tok['ratio_p95'], 'x')} | "
                f"{tok['excluded_pairs']} |"
            ),
            (
                f"| Wall-Clock Latency s (Median / p95) | {_fmt_num(lat['bare_median'])} / {_fmt_num(lat['bare_p95'])} | "
                f"{_fmt_num(lat['harness_median'])} / {_fmt_num(lat['harness_p95'])} | "
                f"{_fmt_num(lat['ratio_median'], 'x')} / {_fmt_num(lat['ratio_p95'], 'x')} | "
                f"{lat['excluded_pairs']} |"
            ),
            (
                f"| Human Interventions (Mean / Median) | {_fmt_num(hi['bare_mean'])} / {_fmt_num(hi['bare_median'])} | "
                f"{_fmt_num(hi['harness_mean'])} / {_fmt_num(hi['harness_median'])} | "
                f"n/a | {hi['excluded_pairs']} |"
            ),
            "",
            f"- Excluded Mismatched Pairs: `{len(report['excluded_mismatched_pairs'])}`",
            f"- Warnings: `{', '.join(report['warnings']) if report['warnings'] else 'none'}`",
        ]
    )
    return "\n".join(lines) + "\n"


def _load_records_from_path(target: Path) -> list[dict[str, Any]]:
    data = schema.load_trajectory_file(target)
    if isinstance(data, dict) and isinstance(data.get("trajectories"), list):
        return data["trajectories"]
    if isinstance(data, dict) and isinstance(data.get("trajectory"), dict):
        return [data["trajectory"]]
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    raise schema.SchemaValidationError("fixture_must_be_object_or_list")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize paired bare vs harness trajectory records using the independent evaluator."
    )
    parser.add_argument("input", type=Path, help="Path to a trajectory JSON file.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary.")
    parser.add_argument(
        "--min-sample-size",
        type=int,
        default=DEFAULT_MIN_SAMPLE_SIZE,
        help="Minimum paired tasks required before lifting the insufficient_sample warning.",
    )
    args = parser.parse_args(argv)
    records = _load_records_from_path(args.input)
    report = summarize_ab(records, min_sample_size=args.min_sample_size)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_markdown_summary(report), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
