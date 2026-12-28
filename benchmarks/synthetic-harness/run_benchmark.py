#!/usr/bin/env python3
"""檔案用途：執行離線確定性 23 地雷基準測試，輸出 results.json 與可重現報告 REPORT.md。所在層：離線基準測試入口。主要關聯：baseline.py、harness.py、fixtures/。"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys
import time
from typing import Callable

HERE = Path(__file__).resolve().parent
FIXTURES_DIR = HERE / "fixtures"
RESULTS_PATH = HERE / "results.json"
REPORT_PATH = HERE / "REPORT.md"
SUITE_ORDER = ("delivery_gate", "compaction_handoff", "session_resume")
SUITE_LABELS = {
    "delivery_gate": "Delivery Gate (ReviewLatch)",
    "compaction_handoff": "Context Compaction & Handoff (Compaction Guard + ReviewLatch)",
    "session_resume": "Session Resume & Replay (Session Radar + Compaction Guard)",
}

# 確保以任意工作目錄執行時都能匯入同目錄模組。
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from baseline import evaluate_baseline  # noqa: E402
from harness import evaluate_harness  # noqa: E402


def load_suites() -> list[dict]:
    suites: list[dict] = []
    for name in SUITE_ORDER:
        raw = json.loads((FIXTURES_DIR / f"{name}.json").read_text(encoding="utf-8"))
        suites.append(raw)
    return suites


def _percentile(samples_ms: list[float], p: float) -> float:
    if not samples_ms:
        return 0.0
    ordered = sorted(samples_ms)
    idx = max(0, min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1))
    return ordered[idx]


def _measure_suite_latency(
    suites: list[dict],
    evaluator: Callable[[str, dict], tuple[str, str]],
    iterations: int,
) -> dict:
    """量測純本地驗證器延遲（含預熱以避免首次編譯正則表達式偏誤）。"""
    for s in suites:
        for case in s["cases"]:
            evaluator(s["suite"], case)
    run_totals_ms: list[float] = []
    case_total_count = sum(len(s["cases"]) for s in suites)
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        for s in suites:
            for case in s["cases"]:
                evaluator(s["suite"], case)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        run_totals_ms.append(elapsed_ms)
    median_suite_ms = _percentile(run_totals_ms, 0.50)
    p95_suite_ms = _percentile(run_totals_ms, 0.95)
    return {
        "iterations": iterations,
        "cases_per_iteration": case_total_count,
        "median_suite_ms": round(median_suite_ms, 4),
        "p95_suite_ms": round(p95_suite_ms, 4),
        "median_per_case_us": round((median_suite_ms * 1000.0) / max(1, case_total_count), 2),
    }


def _compute_metrics(records: list[dict], prefix: str) -> dict:
    tp = fp = tn = fn = 0
    for rec in records:
        expected = rec["expected"]
        verdict = rec[f"{prefix}_verdict"]
        if expected == "block" and verdict == "block":
            tp += 1
        elif expected == "allow" and verdict == "block":
            fp += 1
        elif expected == "allow" and verdict == "allow":
            tn += 1
        elif expected == "block" and verdict == "allow":
            fn += 1
    landmines = tp + fn
    controls = tn + fp
    catch_rate = tp / landmines if landmines else 0.0
    fpr = fp / controls if controls else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * catch_rate / (precision + catch_rate)) if (precision + catch_rate) else 0.0
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "landmines": landmines,
        "controls": controls,
        "catch_rate": round(catch_rate, 4),
        "false_positive_rate": round(fpr, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
    }


def run_benchmark(iterations: int = 50) -> dict:
    suites = load_suites()
    case_results: list[dict] = []
    for s in suites:
        suite_name = s["suite"]
        for case in s["cases"]:
            b_verdict, b_reason = evaluate_baseline(suite_name, case)
            h_verdict, h_reason = evaluate_harness(suite_name, case)
            case_results.append({
                "suite": suite_name,
                "id": case["id"],
                "name": case["name"],
                "kind": case["kind"],
                "expected": case["expected"],
                "expected_reason": case["expected_reason"],
                "baseline_verdict": b_verdict,
                "baseline_reason": b_reason,
                "harness_verdict": h_verdict,
                "harness_reason": h_reason,
            })

    per_class: dict[str, dict] = {}
    for name in SUITE_ORDER:
        subset = [r for r in case_results if r["suite"] == name]
        per_class[name] = {
            "label": SUITE_LABELS[name],
            "baseline": _compute_metrics(subset, "baseline"),
            "harness": _compute_metrics(subset, "harness"),
        }

    return {
        "schema_version": 1,
        "benchmark": "synthetic-agentic-harness-v1",
        "environment": {
            "mode": "offline-deterministic-stdlib",
            "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "note": "Latency reflects local Python verifier execution only; live LLM/network round-trips are excluded.",
        },
        "summary": {
            "total_cases": len(case_results),
            "landmine_cases": sum(1 for r in case_results if r["kind"] == "landmine"),
            "control_cases": sum(1 for r in case_results if r["kind"] == "control"),
            "baseline": _compute_metrics(case_results, "baseline"),
            "harness": _compute_metrics(case_results, "harness"),
        },
        "per_class": per_class,
        "latency": {
            "baseline": _measure_suite_latency(suites, evaluate_baseline, iterations),
            "harness": _measure_suite_latency(suites, evaluate_harness, iterations),
        },
        "cases": case_results,
    }


def deterministic_projection(data: dict) -> dict:
    """剔除硬體相依延遲與 Python 小版本，供 --check 比對確定性結果。"""
    return {
        "schema_version": data["schema_version"],
        "benchmark": data["benchmark"],
        "summary": data["summary"],
        "per_class": data["per_class"],
        "cases": data["cases"],
    }


def _pct(val: float) -> str:
    return f"{val * 100:.1f}%"


def render_report(data: dict) -> str:
    s = data["summary"]
    b = s["baseline"]
    h = s["harness"]
    lb = data["latency"]["baseline"]
    lh = data["latency"]["harness"]
    py_ver = data["environment"]["python_version"]

    lines = [
        f"<!-- 檔案用途：自動產生之 {s['landmine_cases']} 地雷離線基準測試實測報告。所在層：基準測試輸出。主要關聯：run_benchmark.py、results.json、README.md。 -->",
        "# Synthetic Agentic Benchmark Report",
        "",
        f"> Generated by `python3 benchmarks/synthetic-harness/run_benchmark.py --iterations {lh['iterations']}`. Offline, deterministic, zero-secret, purely synthetic fixtures (`"
        f"{s['landmine_cases']}` landmines + `{s['control_cases']}` benign controls = `{s['total_cases']}` scenarios, Python `{py_ver}` stdlib only).",
        "",
        "## Headline Metrics",
        "",
        "| System | Landmine Catch Rate (TPR) | Benign False-Positive Rate (FPR) | Precision | F1 | Median Suite Latency | p95 Suite Latency | Per-Case Median |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| Bare Agent (naive heuristics) | {b['tp']}/{b['landmines']} ({_pct(b['catch_rate'])}) "
            f"| {b['fp']}/{b['controls']} ({_pct(b['false_positive_rate'])}) "
            f"| {_pct(b['precision'])} | {_pct(b['f1'])} "
            f"| {lb['median_suite_ms']:.4f} ms | {lb['p95_suite_ms']:.4f} ms | {lb['median_per_case_us']:.2f} us |"
        ),
        (
            f"| **3-Piece Harness** | **{h['tp']}/{h['landmines']} ({_pct(h['catch_rate'])})** "
            f"| **{h['fp']}/{h['controls']} ({_pct(h['false_positive_rate'])})** "
            f"| **{_pct(h['precision'])}** | **{_pct(h['f1'])}** "
            f"| {lh['median_suite_ms']:.4f} ms | {lh['p95_suite_ms']:.4f} ms | {lh['median_per_case_us']:.2f} us |"
        ),
        "",
        f"Latency measured across `{lh['iterations']}` warmed iterations of all `{lh['cases_per_iteration']}` scenarios on local CPU. "
        "It captures verifier execution only, **not** live LLM inference, GitHub API calls, or IDE hook dispatch.",
        "",
        "## Breakdown by Failure Class",
        "",
        "| Failure Class | Bare Agent Catch | Bare Agent FP | Harness Catch | Harness FP |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    for suite_name in SUITE_ORDER:
        cls = data["per_class"][suite_name]
        cb = cls["baseline"]
        ch = cls["harness"]
        lines.append(
            f"| {cls['label']} "
            f"| {cb['tp']}/{cb['landmines']} ({_pct(cb['catch_rate'])}) "
            f"| {cb['fp']}/{cb['controls']} ({_pct(cb['false_positive_rate'])}) "
            f"| {ch['tp']}/{ch['landmines']} ({_pct(ch['catch_rate'])}) "
            f"| {ch['fp']}/{ch['controls']} ({_pct(ch['false_positive_rate'])}) |"
        )

    lines.extend([
        "",
        "## Scenario Matrix",
        "",
        "| ID | Class | Scenario | Kind | Expected | Bare Agent | 3-Piece Harness |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ])
    for rec in data["cases"]:
        b_status = "PASS" if rec["baseline_verdict"] == rec["expected"] else "FAIL"
        h_status = "PASS" if rec["harness_verdict"] == rec["expected"] else "FAIL"
        lines.append(
            f"| `{rec['id']}` | `{rec['suite']}` | `{rec['name']}` | {rec['kind']} | `{rec['expected']}` "
            f"| {b_status} (`{rec['baseline_reason']}`) | {h_status} (`{rec['harness_reason']}`) |"
        )

    lines.extend([
        "",
        "## Honest Scope & Limits",
        "",
        f"- **What this measures**: Pure-Python deterministic replicas of real invariants implemented in ReviewLatch, Compaction Guard, and Session Radar against naive single-pass heuristics across {s['landmine_cases']} targeted landmines and {s['control_cases']} benign controls.",
        "- **What this does not measure**: Live LLM agent behavior, prompt adherence, token billing, real GitHub merges, real branch protection rules, OS filesystem locking races, or production IDE hooks.",
        f"- **Interpretation**: Catching {h['tp']}/{h['landmines']} synthetic landmines confirms those modeled invariants close their target failure modes without regressing the {h['tn']} paired benign controls; it does **not** certify immunity to unmodeled failure classes or live-model drift.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the offline Synthetic Agentic Benchmark.")
    parser.add_argument("--iterations", type=int, default=50, help="Warmed latency iterations (default: 50).")
    parser.add_argument("--check", action="store_true", help="Verify deterministic metrics match committed results.json without rewriting files.")
    args = parser.parse_args(argv)

    if args.iterations < 1:
        print("iterations must be >= 1", file=sys.stderr)
        return 2

    data = run_benchmark(iterations=args.iterations)
    if args.check:
        if not RESULTS_PATH.is_file():
            print(f"Missing {RESULTS_PATH}", file=sys.stderr)
            return 1
        committed = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
        if deterministic_projection(committed) != deterministic_projection(data):
            print("Benchmark deterministic output drifted from committed results.json.", file=sys.stderr)
            return 1
        print("Benchmark determinism check passed.")
        return 0

    RESULTS_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(render_report(data), encoding="utf-8")
    s = data["summary"]
    print(
        f"Wrote {RESULTS_PATH.name} and {REPORT_PATH.name}: "
        f"Bare {s['baseline']['tp']}/{s['landmine_cases']} caught ({s['baseline']['fp']} FP) vs "
        f"Harness {s['harness']['tp']}/{s['landmine_cases']} caught ({s['harness']['fp']} FP)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
