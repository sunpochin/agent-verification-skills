"""檔案用途：驗證跨層生命週期模擬器、44 條軌跡、AST 變異測試分數與 SVG／報告重現性。所在層：套件測試。主要關聯：benchmarks/lifecycle-mutation-arena/run_arena.py、mutation_engine.py。"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
ARENA_DIR = ROOT / "benchmarks" / "lifecycle-mutation-arena"
if str(ARENA_DIR) not in sys.path:
    sys.path.insert(0, str(ARENA_DIR))

import arena_engine  # noqa: E402
import mutation_engine  # noqa: E402
import naive_stack  # noqa: E402
import run_arena  # noqa: E402


class LifecycleMutationArenaTests(unittest.TestCase):
    def test_50_traces_hardened_vs_naive(self) -> None:
        traces = mutation_engine.load_all_traces()
        self.assertEqual(len(traces), 50)
        chaos = [t for t in traces if t["kind"] == "chaos"]
        controls = [t for t in traces if t["kind"] == "control"]
        self.assertEqual(len(chaos), 34)
        self.assertEqual(len(controls), 16)

        naive_chaos_misses = 0
        naive_control_fps = 0
        for trace in traces:
            res = arena_engine.simulate_lifecycle_trace(trace)
            ok, msg = mutation_engine.trace_matches_expected(trace, res)
            self.assertTrue(ok, f"Hardened trace failed {trace['id']}: {msg}")

            nres = naive_stack.simulate_naive_trace(trace)
            nok, _ = mutation_engine.trace_matches_expected(trace, nres)
            if trace["kind"] == "chaos" and not nok:
                naive_chaos_misses += 1
            if trace["kind"] == "control" and not nok:
                naive_control_fps += 1

        # 驗證基準對照組確實漏抓多數跨接縫漏洞並產生良性控制誤判。
        self.assertGreaterEqual(naive_chaos_misses, 32)
        self.assertGreaterEqual(naive_control_fps, 2)

    def test_ast_mutation_kill_score_across_operators_and_layers(self) -> None:
        summary = mutation_engine.run_mutation_suite()
        self.assertGreaterEqual(summary["total_mutants"], 100)
        self.assertGreaterEqual(summary["mutation_kill_score_pct"], 98.0)
        self.assertEqual(summary["survived_count"], 0)
        self.assertEqual(
            set(summary["by_operator"].keys()),
            {
                "BoundaryComparisonMutator",
                "EqualityPredicateMutator",
                "BooleanConjunctionMutator",
                "AggregationSwapMutator",
                "DefenseBypassMutator",
            },
        )
        self.assertEqual(
            set(summary["by_layer"].keys()),
            {
                "Layer 1: Agent Verification Skills",
                "Layer 2: Session Radar",
                "Layer 3: ReviewLatch",
            },
        )

    def test_committed_artifacts_match_deterministic_check(self) -> None:
        self.assertEqual(run_arena.main(["--check"]), 0)
        svg_text = (ARENA_DIR / "arena-overview.svg").read_text(encoding="utf-8")
        root = ET.fromstring(svg_text)
        self.assertTrue(root.tag.endswith("svg"))
        results = json.loads((ARENA_DIR / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(results["hardened_stack"]["chaos_caught"], 34)
        self.assertEqual(results["hardened_stack"]["control_false_positives"], 0)


if __name__ == "__main__":
    unittest.main()
