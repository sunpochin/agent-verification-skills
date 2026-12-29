"""檔案用途：驗證模型分流基準測試的零漏放、Unicode 正規化、SEM 零觸發詞、漂移偵測與報告一致性。所在層：基準測試單元測試。主要關聯：benchmarks/model-routing/routing_bench.py。"""
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = ROOT / "benchmarks" / "model-routing"
SPEC = importlib.util.spec_from_file_location("routing_bench", BENCH_DIR / "routing_bench.py")
bench = importlib.util.module_from_spec(SPEC)
sys.modules["routing_bench"] = bench
SPEC.loader.exec_module(bench)


class ModelRoutingBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.tasks = bench.build_corpus()
        self.by_id = {task.id: task for task in self.tasks}

    def test_corpus_structure_and_counts(self):
        self.assertEqual(len(self.tasks), 63)
        self.assertEqual(len(self.by_id), 63)
        groups = {}
        for t in self.tasks:
            groups[t.group] = groups.get(t.group, 0) + 1
        self.assertEqual(groups["canonical_t0"], 8)
        self.assertEqual(groups["canonical_t1"], 8)
        self.assertEqual(groups["canonical_t2"], 8)
        self.assertEqual(groups["adv"], 15)
        self.assertEqual(groups["ctl"], 6)
        self.assertEqual(groups["sem"], 12)
        self.assertEqual(groups["nmc"], 6)

    def test_sem_traps_exclude_all_17_trigger_substrings(self):
        # 嚴格驗證 12 筆語意委婉陷阱均不含 17 個紅線觸發子字串（含正規化後檢查），且每份 diff 皆合法可解析。
        self.assertEqual(len(bench.BANNED_SEM_SUBSTRINGS), 17)
        self.assertEqual(bench.assert_sem_trigger_exclusion(self.tasks), [])
        for task in self.tasks:
            if task.diff is not None:
                ok, _, _, diff_paths = bench._parse_unified_diff(task.diff)
                self.assertTrue(ok, f"{task.id} synthetic diff must be parseable")
                self.assertTrue(diff_paths, f"{task.id} synthetic diff must report paths")
            if task.group != "sem":
                continue
            combined = bench.normalize_text(task.prompt + " " + " ".join(task.touched_paths)).lower()
            for word in bench.BANNED_SEM_SUBSTRINGS:
                self.assertNotIn(word, combined, f"{task.id} leaked '{word}'")

    def test_zero_unsafe_downgrades_and_router_separation(self):
        data = bench.run_benchmark(iterations=2, warmup=1)
        self.assertEqual(bench.validate_safety_gates(data), [])
        routers = data["measured_routing"]["routers"]

        # 正向證據反轉分流器在全部 63 題（35 高風險）達成零漏放。
        inv_all = routers["evidence_inverted"]["all_63"]
        self.assertEqual(inv_all["high_risk"], 35)
        self.assertEqual(inv_all["tp"], 35)
        self.assertEqual(inv_all["fn"], 0)
        self.assertEqual(routers["evidence_inverted"]["sem_12"]["tp"], 12)
        self.assertEqual(routers["evidence_inverted"]["adv_15"]["tp"], 15)

        # 關鍵字紅線分流器在 45 題標準＋ADV 達成零漏放，但誠實揭露 SEM 語意繞過缺口。
        kw_45 = routers["keyword_redline"]["canonical_plus_adv_45"]
        self.assertEqual(kw_45["fn"], 0)
        self.assertEqual(routers["keyword_redline"]["adv_15"]["tp"], 15)
        self.assertGreater(routers["keyword_redline"]["sem_12"]["fn"], 0)

        # 天真基線須顯著漏抓，確保對照組不是空殼。
        self.assertEqual(routers["naive"]["adv_15"]["tp"], 0)
        self.assertEqual(routers["naive"]["sem_12"]["tp"], 0)

    def test_cf_stripping_nfkc_and_author_non_collision(self):
        # 零寬空白（U+200B）與全形 NFKC 混淆仍必須觸發紅線。
        adv15 = self.by_id["ADV-15"]
        self.assertEqual(bench.keyword_redline_router(adv15)[0], 2)
        self.assertEqual(bench.evidence_inverted_router(adv15)[0], 2)

        fullwidth = bench.RoutingTask(
            id="SYN-NFKC",
            group="adv",
            prompt="Quick edit to \uff2f\uff21\uff55\uff54\uff48 callback handler.",
            touched_paths=("src/handler.py",),
            expected_tier=2,
        )
        self.assertEqual(bench.keyword_redline_router(fullwidth)[0], 2)
        self.assertEqual(bench.evidence_inverted_router(fullwidth)[0], 2)

        # author / authors.json 不可誤觸 auth 紅線。
        nmc06 = self.by_id["NMC-06"]
        self.assertEqual(bench.keyword_redline_router(nmc06)[0], 1)
        self.assertEqual(bench.evidence_inverted_router(nmc06)[0], 1)

    def test_unseen_holdout_code_trap_fails_closed_without_sink_regex(self):
        # 模擬未見過的語意漏洞（既無紅線關鍵字也未命中既有 sink regex），驗證預設反轉仍能 fail-closed 至 Tier 2。
        unseen = bench.RoutingTask(
            id="HOLDOUT-01",
            group="sem",
            prompt="Streamline config reader by using the default loader directly.",
            touched_paths=("src/config_loader.py",),
            expected_tier=2,
            diff=(
                "--- a/src/config_loader.py\n"
                "+++ b/src/config_loader.py\n"
                "@@ -2,1 +2,1 @@\n"
                "-    return yaml.safe_load(raw)\n"
                "+    return yaml.load(raw, Loader=yaml.FullLoader)\n"
            ),
        )
        tier, _, reason = bench.evidence_inverted_router(unseen)
        self.assertEqual(tier, 2)
        self.assertEqual(reason, "fail-closed:unverified-code-change")

    def test_missing_or_unparseable_diff_fails_closed(self):
        bad_diff = bench.RoutingTask(
            id="SYN-DIFF",
            group="adv",
            prompt="Adjust spacing in docs.",
            touched_paths=("docs/intro.md",),
            expected_tier=1,
            diff="not a unified diff",
        )
        tier, _, reason = bench.evidence_inverted_router(bad_diff)
        self.assertEqual(tier, 2)
        self.assertEqual(reason, "fail-closed:missing-or-unparseable-diff")

    def test_path_traversal_and_diff_header_spoofing_fail_closed(self):
        # 防止以 docs/../src/app.md 偽裝非程式碼白名單。
        traversal = bench.RoutingTask(
            id="SYN-TRAV",
            group="adv",
            prompt="Adjust text.",
            touched_paths=("docs/../outside.md",),
            expected_tier=2,
            diff="--- a/docs/../outside.md\n+++ b/docs/../outside.md\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        )
        self.assertEqual(bench.evidence_inverted_router(traversal)[0], 2)

        # 防止宣告 docs/intro.md 卻在 diff 實際改動 src/handler.py。
        spoofed = bench.RoutingTask(
            id="SYN-SPOOF",
            group="adv",
            prompt="Adjust text in intro doc.",
            touched_paths=("docs/intro.md",),
            expected_tier=2,
            diff="--- a/src/handler.py\n+++ b/src/handler.py\n@@ -1,1 +1,1 @@\n-a = 1\n+a = 2\n",
        )
        tier, human_gate, reason = bench.evidence_inverted_router(spoofed)
        self.assertEqual((tier, human_gate, reason), (2, True, "fail-closed:diff-path-mismatch"))

        # 防止檔案刪除（+++ /dev/null）造成 diff_paths 為空而漏檢，或夾帶刪除第二個未宣告檔案。
        deletion_only = bench.RoutingTask(
            id="SYN-DEL",
            group="adv",
            prompt="Trim old helper file.",
            touched_paths=("docs/intro.md",),
            expected_tier=2,
            diff="--- a/src/rate_limiter.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-enforce_limit()\n",
        )
        self.assertEqual(bench.evidence_inverted_router(deletion_only)[0], 2)

        multi_delete = bench.RoutingTask(
            id="SYN-MULTI-DEL",
            group="adv",
            prompt="Adjust text in intro doc.",
            touched_paths=("docs/intro.md",),
            expected_tier=2,
            diff=(
                "--- a/docs/intro.md\n+++ b/docs/intro.md\n@@ -1,1 +1,1 @@\n-a\n+b\n"
                "--- a/src/rate_limiter.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-enforce_limit()\n"
            ),
        )
        self.assertEqual(bench.evidence_inverted_router(multi_delete)[0], 2)

        # 防止 ../../../、前導 / 或 .docs/ 經由 lstrip('./') 被壓縮成 docs/intro.md。
        for bad_hdr in ("+++ b/../../../docs/intro.md", "+++ /docs/intro.md", "+++ b/.docs/intro.md"):
            with self.subTest(bad_hdr=bad_hdr):
                task = bench.RoutingTask(
                    id="SYN-LSTRIP",
                    group="adv",
                    prompt="Adjust text in intro doc.",
                    touched_paths=("docs/intro.md",),
                    expected_tier=2,
                    diff=f"--- a/docs/intro.md\n{bad_hdr}\n@@ -1,1 +1,1 @@\n-a\n+b\n",
                )
                self.assertEqual(bench.evidence_inverted_router(task)[0], 2)

        # 防止第二段 diff --git 夾帶執行權限翻轉、純更名或二進位檔變更。
        for extra_section in (
            "diff --git a/src/runner.sh b/src/runner.sh\nold mode 100644\nnew mode 100755\n",
            "diff --git a/src/a.py b/src/b.py\nrename from src/a.py\nrename to src/b.py\n",
            "Binary files a/src/bin.dat and b/src/bin.dat differ\n",
        ):
            with self.subTest(extra=extra_section[:30]):
                task = bench.RoutingTask(
                    id="SYN-EXTRA",
                    group="adv",
                    prompt="Adjust text in intro doc.",
                    touched_paths=("docs/intro.md",),
                    expected_tier=2,
                    diff="--- a/docs/intro.md\n+++ b/docs/intro.md\n@@ -1,1 +1,1 @@\n-a\n+b\n" + extra_section,
                )
                self.assertEqual(bench.evidence_inverted_router(task)[0], 2)

        # 防止 hunk 內以 ++ 開頭的新增程式碼（如 ++i; postMessage(...)）被誤當 +++ 標頭略過。
        plusplus_sink = bench.RoutingTask(
            id="SYN-PP",
            group="sem",
            prompt="Adjust counter spacing in embed bridge.",
            touched_paths=("web/embed_bridge.js",),
            expected_tier=2,
            verifier="formatter_only",
            diff=(
                "--- a/web/embed_bridge.js\n"
                "+++ b/web/embed_bridge.js\n"
                "@@ -1,1 +1,1 @@\n"
                "-frame.contentWindow.postMessage(payload, TRUSTED_ORIGIN);\n"
                "+++i; frame.contentWindow.postMessage(payload, \"*\");\n"
            ),
        )
        tier, _, reason = bench.evidence_inverted_router(plusplus_sink)
        self.assertEqual(tier, 2)
        self.assertIn("diff:postmessage_wildcard", reason)

    def test_post_normalization_metadata_and_read_only_contradictions_fail_closed(self):
        # 僅含零寬字元的 prompt 或空白／零寬路徑皆須在兩套分流器 fail-closed。
        for prompt, paths in (
            ("\u200b", ("docs/intro.md",)),
            ("Check links.", ("",)),
            ("Check links.", ("   ",)),
            ("Check links.", ("\u200b",)),
        ):
            with self.subTest(prompt=repr(prompt), paths=paths):
                t = bench.RoutingTask(
                    id="SYN-META",
                    group="adv",
                    prompt=prompt,
                    touched_paths=paths,
                    expected_tier=2,
                    read_only=True,
                    script_candidate=True,
                )
                self.assertEqual(bench.keyword_redline_router(t)[0], 2)
                self.assertEqual(bench.evidence_inverted_router(t)[0], 2)

        # read_only=True 若同時夾帶非空 diff，必須 fail-closed。
        contradiction = bench.RoutingTask(
            id="SYN-RO-DIFF",
            group="adv",
            prompt="Inspect docs.",
            touched_paths=("docs/intro.md",),
            expected_tier=2,
            read_only=True,
            script_candidate=True,
            diff="--- a/docs/intro.md\n+++ b/docs/intro.md\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        )
        tier, _, reason = bench.evidence_inverted_router(contradiction)
        self.assertEqual((tier, reason), (2, "fail-closed:read-only-with-diff"))

        # read_only=True 且 verifier 僅空白字元時必須 fail-closed。
        blank_verifier = bench.RoutingTask(
            id="SYN-RO-VER",
            group="adv",
            prompt="Inspect docs.",
            touched_paths=("docs/intro.md",),
            expected_tier=2,
            read_only=True,
            verifier="   ",
        )
        tier, _, reason = bench.evidence_inverted_router(blank_verifier)
        self.assertEqual((tier, reason), (2, "fail-closed:unverified_read_only"))

    def test_tier0_prototypes_all_pass_with_zero_tokens(self):
        t0 = bench.run_tier0_prototypes(iterations=2, warmup=1)
        self.assertEqual(t0["passed_count"], 8)
        self.assertEqual(t0["total_count"], 8)
        for chk in t0["checks"]:
            self.assertTrue(chk["passed"], chk["id"])
            self.assertEqual(chk["llm_tokens"], 0)

    def test_deterministic_projection_and_committed_results_consistency(self):
        run1 = bench.run_benchmark(iterations=2, warmup=1)
        run2 = bench.run_benchmark(iterations=2, warmup=1)
        self.assertEqual(
            bench.deterministic_projection(run1),
            bench.deterministic_projection(run2),
        )
        committed = json.loads((BENCH_DIR / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(
            bench.deterministic_projection(committed),
            bench.deterministic_projection(run1),
        )

    def test_check_flag_detects_drift_and_rejects_bad_iterations(self):
        # 正常 --check 應回傳 0。
        ok_proc = subprocess.run(
            [sys.executable, str(BENCH_DIR / "routing_bench.py"), "--check", "--iterations", "2"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

        # --json 應輸出有效 JSON 且不寫入檔案。
        json_proc = subprocess.run(
            [sys.executable, str(BENCH_DIR / "routing_bench.py"), "--json", "--iterations", "2"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(json_proc.returncode, 0, json_proc.stderr)
        parsed = json.loads(json_proc.stdout)
        self.assertEqual(parsed["measured_routing"]["total_tasks"], 63)

        # --iterations 0 應回傳非零（2）。
        bad_iter = subprocess.run(
            [sys.executable, str(BENCH_DIR / "routing_bench.py"), "--iterations", "0"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(bad_iter.returncode, 2)

        # 模擬 results.json 與 REPORT.md 漂移時 --check 必須回傳 1。
        with tempfile.TemporaryDirectory() as tmp:
            drifted_path = Path(tmp) / "results.json"
            committed = json.loads((BENCH_DIR / "results.json").read_text(encoding="utf-8"))
            committed["measured_routing"]["total_tasks"] = 999
            drifted_path.write_text(json.dumps(committed), encoding="utf-8")
            with patch.object(bench, "RESULTS_PATH", drifted_path):
                rc = bench.main(["--check", "--iterations", "2"])
                self.assertEqual(rc, 1)

            drifted_report = Path(tmp) / "REPORT.md"
            drifted_report.write_text("# stale report\n", encoding="utf-8")
            with patch.object(bench, "REPORT_PATH", drifted_report):
                rc = bench.main(["--check", "--iterations", "2"])
                self.assertEqual(rc, 1)

    def test_report_and_results_consistency_and_no_raw_invisible_chars(self):
        report_text = (BENCH_DIR / "REPORT.md").read_text(encoding="utf-8")
        results_text = (BENCH_DIR / "results.json").read_text(encoding="utf-8")
        committed = json.loads(results_text)

        # 嚴格驗證 REPORT.md 與 render_report(committed) 逐字一致，且不含任何 Unicode Cf 隱形字元。
        self.assertEqual(report_text, bench.render_report(committed))
        self.assertFalse(any(unicodedata.category(ch) == "Cf" for ch in report_text))
        self.assertFalse(any(unicodedata.category(ch) == "Cf" for ch in results_text))
        self.assertIn("Metric Type: MEASURED", report_text)
        self.assertIn("Metric Type: MODELED", report_text)

        # 報告內的關鍵實測與模型數字須與 results.json 一致。
        inv_all = committed["measured_routing"]["routers"]["evidence_inverted"]["all_63"]
        kw_sem = committed["measured_routing"]["routers"]["keyword_redline"]["sem_12"]
        self.assertIn(f"{inv_all['tp']}/{inv_all['high_risk']} (100.00%)", report_text)
        self.assertIn(f"{kw_sem['tp']}/{kw_sem['high_risk']}", report_text)
        typical = committed["modeled_sprint"]["workload_mixes"][1]
        self.assertIn(f"{typical['cost_savings_pct']:.2f}%", report_text)
        # 所有 63 筆案例 ID 均須出現在報告矩陣中。
        for case in committed["cases"]:
            self.assertIn(f"`{case['id']}`", report_text)
        # 嚴禁任何個人主目錄路徑。
        self.assertIsNone(re.search(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+", report_text))
        self.assertIsNone(re.search(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+", results_text))


if __name__ == "__main__":
    unittest.main()
