"""檔案用途：驗證 23 地雷離線基準測試的資料完整性、確定性、反作弊變異與報告一致性。所在層：基準測試單元測試。主要關聯：benchmarks/synthetic-harness/run_benchmark.py。"""
import copy
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = ROOT / "benchmarks" / "synthetic-harness"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import baseline  # noqa: E402
import harness  # noqa: E402
import run_benchmark  # noqa: E402


class SyntheticBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.suites = run_benchmark.load_suites()
        self.by_id = {
            case["id"]: (s["suite"], case)
            for s in self.suites
            for case in s["cases"]
        }

    def test_fixture_counts_and_unique_ids(self):
        expected_counts = {
            "delivery_gate": (9, 5),
            "compaction_handoff": (7, 4),
            "session_resume": (7, 4),
        }
        seen_ids = set()
        for suite in self.suites:
            name = suite["suite"]
            cases = suite["cases"]
            landmines = sum(1 for c in cases if c["kind"] == "landmine")
            controls = sum(1 for c in cases if c["kind"] == "control")
            self.assertEqual((landmines, controls), expected_counts[name])
            for case in cases:
                self.assertNotIn(case["id"], seen_ids)
                seen_ids.add(case["id"])
                self.assertIn(case["expected"], ("allow", "block"))
                self.assertEqual(case["expected"], "block" if case["kind"] == "landmine" else "allow")
        self.assertEqual(len(seen_ids), 36)

    def test_fixtures_contain_no_secrets_or_personal_paths(self):
        for fixture_path in sorted((BENCH_DIR / "fixtures").glob("*.json")):
            text = fixture_path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}", text))
            self.assertIsNone(re.search(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+", text))
            # 確保 JSON 嚴格可解析，無尾隨逗號或註解。
            json.loads(text)

    def test_deterministic_metrics_match_committed_results(self):
        run1 = run_benchmark.run_benchmark(iterations=2)
        run2 = run_benchmark.run_benchmark(iterations=2)
        self.assertEqual(
            run_benchmark.deterministic_projection(run1),
            run_benchmark.deterministic_projection(run2),
        )
        committed = json.loads((BENCH_DIR / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(
            run_benchmark.deterministic_projection(committed),
            run_benchmark.deterministic_projection(run1),
        )

    def test_harness_and_baseline_expected_properties(self):
        data = run_benchmark.run_benchmark(iterations=1)
        h = data["summary"]["harness"]
        b = data["summary"]["baseline"]
        self.assertEqual(h["tp"], 23)
        self.assertEqual(h["fn"], 0)
        self.assertEqual(h["fp"], 0)
        self.assertEqual(h["tn"], 13)
        self.assertEqual(h["catch_rate"], 1.0)
        self.assertEqual(h["false_positive_rate"], 0.0)
        # 基線須實際呈現漏抓與誤報，證明兩套判斷邏輯確實分離。
        self.assertGreater(b["fn"], 0)
        self.assertGreater(b["fp"], 0)
        # 每個地雷都必須回傳與 fixture 預期相符的攔截原因碼。
        for rec in data["cases"]:
            self.assertEqual(rec["harness_verdict"], rec["expected"], rec["id"])
            self.assertEqual(rec["harness_reason"], rec["expected_reason"], rec["id"])

    def test_negative_mutations_fail_closed_in_harness(self):
        # 確認良性對照組只要破除單一不變量，驗證器立刻轉為阻擋，而非硬編碼案例 ID。
        suite, dg_clean = self.by_id["DG-C1"]
        mutated_dg = copy.deepcopy(dg_clean)
        mutated_dg["snapshot"]["threads"].append({"id": "t-open", "resolved": False, "path": "src/x.py"})
        self.assertEqual(harness.evaluate_harness(suite, mutated_dg), ("block", "unresolved_threads"))

        suite, dg_codex = self.by_id["DG-C4"]
        mutated_codex = copy.deepcopy(dg_codex)
        mutated_codex["snapshot"]["reviews"][0]["body"] = mutated_codex["snapshot"]["reviews"][0]["body"].replace(
            '"has_unresolved_findings":false', '"has_unresolved_findings":true'
        )
        self.assertEqual(harness.evaluate_harness(suite, mutated_codex), ("block", "markdown_bidi_zwsp_spoofing"))

        suite, ch_crlf = self.by_id["CH-C2"]
        mutated_ch = copy.deepcopy(ch_crlf)
        mutated_ch["payload"]["anchor_markdown"] = "\ufeff" + mutated_ch["payload"]["anchor_markdown"]
        self.assertEqual(harness.evaluate_harness(suite, mutated_ch), ("block", "crlf_bom_heading_drift"))

        suite, sr_reactivated = self.by_id["SR-C1"]
        mutated_sr = copy.deepcopy(sr_reactivated)
        mutated_sr["payload"]["conversations"][0]["last_user_epoch"] = 1000
        self.assertEqual(harness.evaluate_harness(suite, mutated_sr), ("block", "superseded_parent_resurrection"))

        # 非字串 intent_digest 與格式錯誤的收據時間戳也必須 fail closed，不可拋錯或漏放行。
        suite, ch_relay = self.by_id["CH-C3"]
        mutated_relay = copy.deepcopy(ch_relay)
        mutated_relay["payload"]["intent_digest"] = None
        self.assertEqual(harness.evaluate_harness(suite, mutated_relay), ("block", "invalid_intent_digest"))

        suite, ch_receipt = self.by_id["CH-C4"]
        mutated_receipt = copy.deepcopy(ch_receipt)
        mutated_receipt["payload"]["receipts"][0]["created_at"] = "not-a-timestamp"
        self.assertEqual(harness.evaluate_harness(suite, mutated_receipt), ("block", "edited_or_replayed_receipt"))

        # 補齊 Round-2 審查覆蓋：缺漏時間戳、格式化失敗通知、HTML CDATA／無表頭列、以及執行中目標續跑。
        omitted_ts = copy.deepcopy(ch_receipt)
        del omitted_ts["payload"]["receipts"][0]["created_at"]
        self.assertEqual(harness.evaluate_harness(suite, omitted_ts), ("block", "edited_or_replayed_receipt"))

        suite, dg_gemini = self.by_id["DG-C3"]
        for fail_line in (
            "**Error:** Unable to complete the code review",
            "**Error**: Unable to complete the code review",
            "**Error:** \"Unable to complete the code review\"",
            "<p><strong>Error:</strong> Unable to complete the code review</p>",
            "⚠️ Your daily quota has been exceeded.",
        ):
            bold_err = copy.deepcopy(dg_gemini)
            bold_err["snapshot"]["reviews"][0]["body"] = "## Code Review\n" + fail_line
            self.assertEqual(harness.evaluate_harness(suite, bold_err), ("block", "quota_exhausted_review"))

        for benign_line in (
            "*" * 30 + "\n" + "-" * 30 + "\nNo findings.",
            "- Unable to complete the request due to timeout.",
            "- `foo()` failed to generate output when empty.",
        ):
            benign_body = copy.deepcopy(dg_gemini)
            benign_body["snapshot"]["reviews"][0]["body"] = "## Code Review\n" + benign_line
            self.assertEqual(harness.evaluate_harness(suite, benign_body), ("allow", "ready"))

        for prefix in ("<!-- x --><pre>\n", "<?pi\n", "<!DOCTYPE html\n", "<![CDATA[\n"):
            suffix = "\n</pre>" if "pre" in prefix else "\n?>" if "<?" in prefix else "\n>" if "DOCTYPE" in prefix else "\n]]>"
            html_spoof = copy.deepcopy(dg_codex)
            html_spoof["snapshot"]["reviews"][0]["body"] = html_spoof["snapshot"]["reviews"][0]["body"].replace(
                "| Check |", prefix + "| Check |"
            ) + suffix
            self.assertEqual(harness.evaluate_harness(suite, html_spoof), ("block", "markdown_bidi_zwsp_spoofing"))

        split_table = copy.deepcopy(dg_codex)
        split_table["snapshot"]["reviews"][0]["body"] = split_table["snapshot"]["reviews"][0]["body"].replace(
            "| **Code Review** |", "<pre>\nbreak\n</pre>\n| **Code Review** |"
        )
        self.assertEqual(harness.evaluate_harness(suite, split_table), ("block", "markdown_bidi_zwsp_spoofing"))

        mismatch_cols = copy.deepcopy(dg_codex)
        mismatch_cols["snapshot"]["reviews"][0]["body"] = mismatch_cols["snapshot"]["reviews"][0]["body"].replace(
            "| --- | --- | --- |", "| --- |"
        )
        self.assertEqual(harness.evaluate_harness(suite, mismatch_cols), ("block", "markdown_bidi_zwsp_spoofing"))

        orphan_row = copy.deepcopy(dg_codex)
        orphan_row["snapshot"]["reviews"][0]["body"] = "\n".join(
            ln for ln in orphan_row["snapshot"]["reviews"][0]["body"].split("\n")
            if not ln.startswith("| Check") and not ln.startswith("| ---")
        )
        self.assertEqual(harness.evaluate_harness(suite, orphan_row), ("block", "markdown_bidi_zwsp_spoofing"))

        suite, sr_leaf = self.by_id["SR-C2"]
        running_target = copy.deepcopy(sr_leaf)
        running_target["payload"]["conversations"][0]["run_state"] = "RUN_STATE_RUNNING"
        self.assertEqual(harness.evaluate_harness(suite, running_target), ("block", "duplicate_active_lineage"))

        # 非有限常數（NaN / Infinity）也必須遭嚴格 JSON 解析器拒絕。
        nan_journal = {
            "kind": "landmine",
            "payload": {
                "op": "journal",
                "expected_source_cid": "cid-src-02",
                "raw_json": '{"source_cid":"cid-src-02","expected_revision":NaN}',
                "raw_anchor_meta": '{"digest":"ok"}',
            },
        }
        self.assertEqual(harness.evaluate_harness("compaction_handoff", nan_journal), ("block", "corrupted_json_or_duplicate_key"))

        inf_meta = {
            "kind": "landmine",
            "payload": {
                "op": "journal",
                "expected_source_cid": "cid-src-02",
                "raw_json": '{"source_cid":"cid-src-02","expected_revision":1}',
                "raw_anchor_meta": '{"digest":Infinity}',
            },
        }
        self.assertEqual(harness.evaluate_harness("compaction_handoff", inf_meta), ("block", "corrupted_json_or_duplicate_key"))

        # 額外確認基線對正常 CRLF 不會誤殺，但對 DG-C2 / DG-C3 / DG-C5 / SR-C1 確實發生預期誤報。
        self.assertEqual(baseline.evaluate_baseline("compaction_handoff", ch_crlf)[0], "allow")
        self.assertEqual(baseline.evaluate_baseline("delivery_gate", self.by_id["DG-C2"][1])[0], "block")
        self.assertEqual(baseline.evaluate_baseline("delivery_gate", self.by_id["DG-C3"][1])[0], "block")
        self.assertEqual(baseline.evaluate_baseline("delivery_gate", self.by_id["DG-C5"][1])[0], "block")
        self.assertEqual(baseline.evaluate_baseline("session_resume", sr_reactivated)[0], "block")


if __name__ == "__main__":
    unittest.main()
