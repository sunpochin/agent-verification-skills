"""檔案用途：執行跨層生命週期與 AST 變異測試競技場，並產出或檢驗報告與 SVG 圖表。所在層：基準執行器。主要關聯：arena_engine.py、naive_stack.py、mutation_engine.py、live_conformance.py。"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any
from xml.sax.saxutils import escape

ARENA_DIR = Path(__file__).resolve().parent
if str(ARENA_DIR) not in sys.path:
    sys.path.insert(0, str(ARENA_DIR))

from arena_engine import simulate_lifecycle_trace
from live_conformance import run_live_conformance
from mutation_engine import load_all_traces, run_mutation_suite, trace_matches_expected
from naive_stack import simulate_naive_trace

RESULTS_PATH = ARENA_DIR / "results.json"
REPORT_PATH = ARENA_DIR / "REPORT.md"
SVG_PATH = ARENA_DIR / "arena-overview.svg"


def evaluate_arena(iterations: int = 50) -> dict[str, Any]:
    """執行跨接縫雙引擎對照軌跡、N 輪重播穩定度壓測與完整 AST 變異測試。"""
    traces = load_all_traces()
    chaos_traces = [t for t in traces if t.get("kind") == "chaos"]
    control_traces = [t for t in traces if t.get("kind") == "control"]

    arena_rows: list[dict[str, Any]] = []
    naive_rows: list[dict[str, Any]] = []
    arena_chaos_caught = 0
    arena_control_fp = 0
    arena_control_behavioral_mismatch = 0
    arena_control_schema_mismatch = 0
    naive_chaos_caught = 0
    naive_control_fp = 0
    naive_control_behavioral_mismatch = 0
    naive_control_schema_mismatch = 0

    def _classify_control_outcome(verdict: str, ok: bool, err: str) -> str:
        # 區分真正的阻擋型誤報、非阻擋行為差異與缺欄位診斷差異，避免高估基準誤報率。
        if verdict != "clean_allowed":
            return "blocked_fp"
        if not ok:
            return "schema_mismatch" if ":None!=" in err else "behavioral_mismatch"
        return "pass"

    for trace in traces:
        a_res = simulate_lifecycle_trace(trace)
        a_ok, a_err = trace_matches_expected(trace, a_res)
        n_res = simulate_naive_trace(trace)
        n_ok, n_err = trace_matches_expected(trace, n_res)

        a_ctrl_kind = _classify_control_outcome(a_res["final_verdict"], a_ok, a_err) if trace["kind"] == "control" else ""
        n_ctrl_kind = _classify_control_outcome(n_res["final_verdict"], n_ok, n_err) if trace["kind"] == "control" else ""

        arena_rows.append({
            "id": trace["id"],
            "kind": trace["kind"],
            "seam": trace.get("seam", ""),
            "passed": a_ok,
            "error": a_err,
            "final_verdict": a_res["final_verdict"],
            "control_outcome": a_ctrl_kind,
            "violations": a_res["violations_detected"],
        })
        naive_rows.append({
            "id": trace["id"],
            "kind": trace["kind"],
            "seam": trace.get("seam", ""),
            "passed": n_ok,
            "error": n_err,
            "final_verdict": n_res["final_verdict"],
            "control_outcome": n_ctrl_kind,
        })

        if trace["kind"] == "chaos":
            if a_ok:
                arena_chaos_caught += 1
            if n_ok:
                naive_chaos_caught += 1
        else:
            if a_ctrl_kind == "blocked_fp":
                arena_control_fp += 1
            elif a_ctrl_kind == "behavioral_mismatch":
                arena_control_behavioral_mismatch += 1
            elif a_ctrl_kind == "schema_mismatch":
                arena_control_schema_mismatch += 1
            if n_ctrl_kind == "blocked_fp":
                naive_control_fp += 1
            elif n_ctrl_kind == "behavioral_mismatch":
                naive_control_behavioral_mismatch += 1
            elif n_ctrl_kind == "schema_mismatch":
                naive_control_schema_mismatch += 1

    # 多輪重播一致性壓測（驗證無共享全域狀態污染或非確定性分支）。
    t0 = time.perf_counter()
    replay_drift = 0
    baseline_sigs = [(r["final_verdict"], tuple(r["violations"])) for r in arena_rows]
    for _ in range(max(1, iterations)):
        for idx, trace in enumerate(traces):
            rep = simulate_lifecycle_trace(trace)
            sig = (rep["final_verdict"], tuple(rep["violations_detected"]))
            if sig != baseline_sigs[idx]:
                replay_drift += 1
    replay_elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    mutation = run_mutation_suite(traces)

    seam_breakdown: dict[str, dict[str, int]] = {}
    for row in arena_rows:
        seam = row["seam"] or "Other"
        bucket = seam_breakdown.setdefault(seam, {"total": 0, "passed": 0})
        bucket["total"] += 1
        if row["passed"]:
            bucket["passed"] += 1

    return {
        "schema_version": 1,
        "suite": "cross_harness_lifecycle_mutation_arena",
        "counts": {
            "total_traces": len(traces),
            "chaos_traces": len(chaos_traces),
            "control_traces": len(control_traces),
            "iterations": max(1, iterations),
        },
        "hardened_stack": {
            "chaos_caught": arena_chaos_caught,
            "chaos_catch_rate_pct": round((arena_chaos_caught / len(chaos_traces)) * 100.0, 2),
            "control_false_positives": arena_control_fp,
            "control_fp_rate_pct": round((arena_control_fp / len(control_traces)) * 100.0, 2),
            "control_behavioral_mismatches": arena_control_behavioral_mismatch,
            "control_behavioral_mismatch_rate_pct": round((arena_control_behavioral_mismatch / len(control_traces)) * 100.0, 2),
            "control_schema_mismatches": arena_control_schema_mismatch,
            "control_schema_mismatch_rate_pct": round((arena_control_schema_mismatch / len(control_traces)) * 100.0, 2),
            "all_traces_passed": all(r["passed"] for r in arena_rows),
            "replay_drift_count": replay_drift,
        },
        "naive_baseline": {
            "chaos_caught": naive_chaos_caught,
            "chaos_catch_rate_pct": round((naive_chaos_caught / len(chaos_traces)) * 100.0, 2),
            "control_false_positives": naive_control_fp,
            "control_fp_rate_pct": round((naive_control_fp / len(control_traces)) * 100.0, 2),
            "control_behavioral_mismatches": naive_control_behavioral_mismatch,
            "control_behavioral_mismatch_rate_pct": round((naive_control_behavioral_mismatch / len(control_traces)) * 100.0, 2),
            "control_schema_mismatches": naive_control_schema_mismatch,
            "control_schema_mismatch_rate_pct": round((naive_control_schema_mismatch / len(control_traces)) * 100.0, 2),
        },
        "mutation_testing": {
            "total_mutants": mutation["total_mutants"],
            "killed_total": mutation["killed_total"],
            "chaos_only": mutation["chaos_only"],
            "killed_by_both": mutation["killed_by_both"],
            "control_only": mutation["control_only"],
            "killed_by_chaos": mutation["killed_by_chaos"],
            "killed_by_control": mutation["killed_by_control"],
            "exception_only_killed": mutation["exception_only_killed"],
            "survived_count": mutation["survived_count"],
            "mutation_kill_score_pct": mutation["mutation_kill_score_pct"],
            "by_operator": mutation["by_operator"],
            "by_layer": mutation["by_layer"],
        },
        "timings_ms": {
            "replay_benchmark_ms": replay_elapsed_ms,
            "mutation_suite_ms": mutation["elapsed_ms"],
        },
        "seam_breakdown": seam_breakdown,
        "traces": arena_rows,
        "naive_traces": naive_rows,
    }


def _stable_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    """移除每次執行的浮動計時欄位，保留完全可重現的確定性核心結果。"""
    cloned = json.loads(json.dumps(payload))
    cloned.pop("timings_ms", None)
    return cloned


def render_svg(data: dict[str, Any]) -> str:
    """產出靜態、純文字、符合 XML 規範的 SVG 競技場總覽圖表。"""
    hard = data["hardened_stack"]
    naive = data["naive_baseline"]
    mut = data["mutation_testing"]
    layers = mut["by_layer"]
    ops = mut["by_operator"]

    def bar(x: int, y: int, pct: float, color: str, label: str, val_text: str) -> str:
        width = max(0.0, min(260.0, (pct / 100.0) * 260.0))
        return (
            f'<text x="{x}" y="{y - 6}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12" fill="#e2e8f0">{escape(label)}</text>'
            f'<rect x="{x}" y="{y}" width="260" height="16" rx="4" fill="#1e293b"/>'
            f'<rect x="{x}" y="{y}" width="{width:.1f}" height="16" rx="4" fill="{color}"/>'
            f'<text x="{x + 270}" y="{y + 12}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12" fill="#f8fafc">{escape(val_text)}</text>'
        )

    c = data["counts"]
    layer_order = (
        "Layer 1: Agent Verification Skills",
        "Optional External Interop: Compaction Guard",
        "Layer 2: Session Radar",
        "Layer 3: ReviewLatch",
    )
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 468" width="880" height="468">',
        '<rect width="880" height="468" rx="14" fill="#0f172a"/>',
        f'<text x="32" y="42" font-family="system-ui, -apple-system, sans-serif" font-size="20" font-weight="700" fill="#f8fafc">Cross-Harness Lifecycle &amp; AST Mutation Arena ({c["total_traces"]} Traces)</text>',
        f'<text x="32" y="66" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12" fill="#94a3b8">3-Layer Suite (AVS | Session Radar | ReviewLatch) + Optional Compaction Guard Interop | {mut["total_mutants"]} AST Mutants</text>',
        '<rect x="32" y="88" width="396" height="186" rx="10" fill="#111827" stroke="#334155"/>',
        '<text x="50" y="112" font-family="system-ui, -apple-system, sans-serif" font-size="14" font-weight="700" fill="#38bdf8">Lifecycle Chaos &amp; Control Accuracy</text>',
        bar(50, 134, hard["chaos_catch_rate_pct"], "#22c55e", f'Hardened Chaos Catch ({c["chaos_traces"]})', f'{hard["chaos_caught"]}/{c["chaos_traces"]} ({hard["chaos_catch_rate_pct"]}%)'),
        bar(50, 173, naive["chaos_catch_rate_pct"], "#ef4444", f'Naive Chaos Catch ({c["chaos_traces"]})', f'{naive["chaos_caught"]}/{c["chaos_traces"]} ({naive["chaos_catch_rate_pct"]}%)'),
        bar(50, 212, 100.0 - hard["control_fp_rate_pct"], "#38bdf8", f'Hardened Control Specificity ({c["control_traces"]})', f'{c["control_traces"] - hard["control_false_positives"]}/{c["control_traces"]} (FP={hard["control_false_positives"]})'),
        bar(50, 251, naive["control_fp_rate_pct"], "#f97316", f'Naive Blocked FP ({c["control_traces"]}; mismatch={naive["control_behavioral_mismatches"]})', f'{naive["control_false_positives"]}/{c["control_traces"]} ({naive["control_fp_rate_pct"]}%)'),
        '<rect x="452" y="88" width="396" height="186" rx="10" fill="#111827" stroke="#334155"/>',
        '<text x="470" y="112" font-family="system-ui, -apple-system, sans-serif" font-size="14" font-weight="700" fill="#a78bfa">AST Mutation Kill Score by Layer &amp; Interop</text>',
    ]

    ly = 134
    for layer_name in layer_order:
        st = layers.get(layer_name, {"total": 0, "killed": 0})
        pct = round((st["killed"] / st["total"]) * 100.0, 2) if st["total"] else 0.0
        color = "#14b8a6" if layer_name.startswith("Optional") else "#a78bfa"
        parts.append(bar(470, ly, pct, color, layer_name, f'{st["killed"]}/{st["total"]} ({pct}%)'))
        ly += 39

    parts.append('<rect x="32" y="294" width="816" height="150" rx="10" fill="#111827" stroke="#334155"/>')
    parts.append(
        f'<text x="50" y="320" font-family="system-ui, -apple-system, sans-serif" font-size="14" font-weight="700" fill="#fbbf24">'
        f'5 Systematic AST Mutation Operators — Overall Kill Score: {mut["killed_total"]}/{mut["total_mutants"]} ({mut["mutation_kill_score_pct"]}%)</text>'
    )

    op_x = 50
    op_y = 350
    for idx, (op_name, st) in enumerate(ops.items()):
        pct = round((st["killed"] / st["total"]) * 100.0, 1) if st["total"] else 0.0
        # 改用兩欄排版避免長運算子名稱在三欄間距下彼此重疊。
        cx = op_x + (idx % 2) * 402
        cy = op_y + (idx // 2) * 34
        parts.append(
            f'<text x="{cx}" y="{cy}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12" fill="#e2e8f0">'
            f'{escape(op_name)}: {st["killed"]}/{st["total"]} ({pct}%)</text>'
        )

    parts.append("</svg>\n")
    return "\n".join(parts)


def render_report(data: dict[str, Any]) -> str:
    """產出靜態、可重現的 Markdown 基準報告（不含浮動執行毫秒數以支援 --check 精準比對）。"""
    c = data["counts"]
    h = data["hardened_stack"]
    n = data["naive_baseline"]
    m = data["mutation_testing"]

    lines = [
        "<!-- 檔案用途：呈現跨層多輪生命週期模擬與 AST 變異測試競技場之確定性量化報告。所在層：基準報告。主要關聯：results.json、arena-overview.svg、README.md。 -->",
        "# Cross-Harness Lifecycle & AST Mutation Arena Report",
        "",
        "![Arena Overview](arena-overview.svg)",
        "",
        "> Scope note: This report explicitly separates the **3 self-built suite repositories** (`sunpochin/agent-verification-skills`, `sunpochin/antigravity-session-radar`, `sunpochin/reviewlatch`) from **optional external host handoff interop (`Compaction Guard`)**. All measurements run on deterministic stdlib-only local simulators.",
        "",
        "## 1. Executive Summary",
        "",
        "| Metric | Hardened 3-Layer Stack | Naive Baseline |",
        "| --- | --- | --- |",
        f"| Chaos Campaigns Caught ({c['chaos_traces']}) | **{h['chaos_caught']}/{c['chaos_traces']} ({h['chaos_catch_rate_pct']}%)** | {n['chaos_caught']}/{c['chaos_traces']} ({n['chaos_catch_rate_pct']}%) |",
        f"| Benign Control False Positives — Blocked ({c['control_traces']}) | **{h['control_false_positives']}/{c['control_traces']} ({h['control_fp_rate_pct']}%)** | {n['control_false_positives']}/{c['control_traces']} ({n['control_fp_rate_pct']}%) |",
        f"| Benign Control Behavioral Mismatches — Non-Blocking ({c['control_traces']}) | **{h['control_behavioral_mismatches']}/{c['control_traces']} ({h['control_behavioral_mismatch_rate_pct']}%)** | {n['control_behavioral_mismatches']}/{c['control_traces']} ({n['control_behavioral_mismatch_rate_pct']}%) |",
        f"| Benign Control Schema/Diagnostic Mismatches ({c['control_traces']}) | **{h['control_schema_mismatches']}/{c['control_traces']} ({h['control_schema_mismatch_rate_pct']}%)** | {n['control_schema_mismatches']}/{c['control_traces']} ({n['control_schema_mismatch_rate_pct']}%) |",
        f"| Deterministic Replay Drift ({c['iterations']} iterations) | **{h['replay_drift_count']}** | N/A |",
        f"| AST Mutants Killed | **{m['killed_total']}/{m['total_mutants']} ({m['mutation_kill_score_pct']}%)** | N/A |",
        "",
        "## 2. AST Mutation Breakdown by Operator",
        "",
        "| Operator | Total Mutants | Killed | Survived | Kill Rate |",
        "| --- | --- | --- | --- | --- |",
    ]
    for op_name, st in m["by_operator"].items():
        rate = round((st["killed"] / st["total"]) * 100.0, 2) if st["total"] else 0.0
        lines.append(f"| `{op_name}` | {st['total']} | {st['killed']} | {st['survived']} | {rate}% |")

    lines.extend([
        "",
        "## 3. AST Mutation Breakdown by Layer & Optional Interop",
        "",
        "| Bucket | Total Mutants | Killed | Survived | Kill Rate |",
        "| --- | --- | --- | --- | --- |",
    ])
    for layer_name in (
        "Layer 1: Agent Verification Skills",
        "Optional External Interop: Compaction Guard",
        "Layer 2: Session Radar",
        "Layer 3: ReviewLatch",
    ):
        st = m["by_layer"].get(layer_name, {"total": 0, "killed": 0, "survived": 0})
        rate = round((st["killed"] / st["total"]) * 100.0, 2) if st["total"] else 0.0
        lines.append(f"| {layer_name} | {st['total']} | {st['killed']} | {st['survived']} | {rate}% |")

    lines.extend([
        "",
        f"- Killed by Chaos Only (`chaos_only`): **{m['chaos_only']}**",
        f"- Killed by Both Chaos & Control (`killed_by_both`): **{m['killed_by_both']}**",
        f"- Killed by Benign Control Only (`control_only`): **{m['control_only']}**",
        f"- Total Killed by Any Chaos Trace (`chaos_only + killed_by_both`): **{m['killed_by_chaos']}**",
        f"- Exception-Only Crashes (counted as survived): **{m['exception_only_killed']}**",
        f"- Surviving Mutants: **{m['survived_count']}**",
        "",
        f"## 4. Per-Trace Outcomes ({c['total_traces']} Multi-Turn Campaigns)",
        "",
        "| Trace ID | Kind | Seam | Hardened Stack | Naive Baseline |",
        "| --- | --- | --- | --- | --- |",
    ])
    def _fmt_row(row: dict[str, Any]) -> str:
        if row["passed"]:
            return "PASS"
        ctrl = row.get("control_outcome") or ""
        if ctrl:
            return f"FAIL ({ctrl}: {row['error']})"
        return f"FAIL ({row['error']})"

    for a_row, n_row in zip(data["traces"], data["naive_traces"]):
        lines.append(f"| `{a_row['id']}` | {a_row['kind']} | {a_row['seam']} | {_fmt_row(a_row)} | {_fmt_row(n_row)} |")

    lines.extend([
        "",
        "## 5. Reproduction",
        "",
        "See [benchmark guide](README.md) and [arena runner](run_arena.py) for offline replay (`--check`) and optional live sibling differential verification (`--verify-live-siblings`).",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-Harness Lifecycle & AST Mutation Arena")
    parser.add_argument("--iterations", type=int, default=50, help="Deterministic replay iterations")
    parser.add_argument("--check", action="store_true", help="Verify committed artifacts match fresh deterministic run")
    parser.add_argument("--export-svg", type=Path, default=None, help="Optional SVG output file path")
    parser.add_argument("--verify-live-siblings", action="store_true", help="Run differential check against sibling checkouts")
    parser.add_argument("--skills-dir", type=Path, default=ARENA_DIR.parents[1])
    parser.add_argument("--session-radar-dir", type=Path, default=None)
    parser.add_argument("--reviewlatch-dir", type=Path, default=None)
    parser.add_argument("--compaction-guard-dir", type=Path, default=None, help="Optional external handoff interop checkout")
    args = parser.parse_args(argv)

    if args.verify_live_siblings:
        if not (args.session_radar_dir and args.reviewlatch_dir):
            print("--verify-live-siblings requires --session-radar-dir and --reviewlatch-dir", file=sys.stderr)
            return 2
        conformance = run_live_conformance(
            args.skills_dir,
            args.session_radar_dir,
            args.reviewlatch_dir,
            cg_dir=args.compaction_guard_dir,
        )
        print(json.dumps(conformance, indent=2, ensure_ascii=False))
        return 0 if conformance["disagreed_vectors"] == 0 else 1

    data = evaluate_arena(iterations=args.iterations)
    stable = _stable_snapshot(data)
    svg_text = render_svg(data)
    report_text = render_report(data)

    if args.export_svg is not None:
        args.export_svg.write_text(svg_text, encoding="utf-8")

    if args.check:
        if not RESULTS_PATH.is_file() or not REPORT_PATH.is_file() or not SVG_PATH.is_file():
            print("Missing committed arena artifacts.", file=sys.stderr)
            return 1
        committed_results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
        if _stable_snapshot(committed_results) != stable:
            print("results.json does not match deterministic arena output.", file=sys.stderr)
            return 1
        if REPORT_PATH.read_text(encoding="utf-8") != report_text:
            print("REPORT.md does not match deterministic arena output.", file=sys.stderr)
            return 1
        if SVG_PATH.read_text(encoding="utf-8") != svg_text:
            print("arena-overview.svg does not match deterministic arena output.", file=sys.stderr)
            return 1
        print(json.dumps({"check": "ok", "mutants": data["mutation_testing"]["total_mutants"], "kill_score_pct": data["mutation_testing"]["mutation_kill_score_pct"]}))
        return 0

    RESULTS_PATH.write_text(json.dumps(stable, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(report_text, encoding="utf-8")
    SVG_PATH.write_text(svg_text, encoding="utf-8")
    print(json.dumps({
        "wrote": [str(RESULTS_PATH.name), str(REPORT_PATH.name), str(SVG_PATH.name)],
        "counts": data["counts"],
        "hardened_stack": data["hardened_stack"],
        "naive_baseline": data["naive_baseline"],
        "mutation_testing": {
            "total_mutants": data["mutation_testing"]["total_mutants"],
            "killed_total": data["mutation_testing"]["killed_total"],
            "mutation_kill_score_pct": data["mutation_testing"]["mutation_kill_score_pct"],
        },
        "timings_ms": data["timings_ms"],
    }, indent=2, ensure_ascii=False))
    return 0 if data["hardened_stack"]["all_traces_passed"] and data["mutation_testing"]["survived_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
