"""檔案用途：驗證跨層生命週期模擬器、50 條軌跡、AST 變異測試分數與 SVG／報告重現性。所在層：套件測試。主要關聯：benchmarks/lifecycle-mutation-arena/run_arena.py、mutation_engine.py。"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time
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
        naive_behavioral_mismatches = 0
        for trace in traces:
            res = arena_engine.simulate_lifecycle_trace(trace)
            ok, msg = mutation_engine.trace_matches_expected(trace, res)
            self.assertTrue(ok, f"Hardened trace failed {trace['id']}: {msg}")

            nres = naive_stack.simulate_naive_trace(trace)
            nok, _ = mutation_engine.trace_matches_expected(trace, nres)
            if trace["kind"] == "chaos" and not nok:
                naive_chaos_misses += 1
            if trace["kind"] == "control":
                if nres["final_verdict"] != "clean_allowed":
                    naive_control_fps += 1
                elif not nok:
                    naive_behavioral_mismatches += 1

        # 驗證基準對照組確實漏抓多數跨接縫漏洞，且將阻擋型誤報與非阻擋行為差異分開核對。
        self.assertGreaterEqual(naive_chaos_misses, 32)
        self.assertEqual(naive_control_fps, 3)
        self.assertGreaterEqual(naive_behavioral_mismatches, 1)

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
                "Optional External Interop: Compaction Guard",
                "Layer 2: Session Radar",
                "Layer 3: ReviewLatch",
            },
        )
        # 驗證互斥歸因總和等於 killed_total，避免重複計算 killed_by_both。
        self.assertEqual(
            summary["chaos_only"] + summary["killed_by_both"] + summary["control_only"],
            summary["killed_total"],
        )

    def test_committed_artifacts_match_deterministic_check(self) -> None:
        self.assertEqual(run_arena.main(["--check"]), 0)
        svg_text = (ARENA_DIR / "arena-overview.svg").read_text(encoding="utf-8")
        root = ET.fromstring(svg_text)
        self.assertTrue(root.tag.endswith("svg"))
        results = json.loads((ARENA_DIR / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(results["hardened_stack"]["chaos_caught"], 34)
        self.assertEqual(results["hardened_stack"]["control_false_positives"], 0)
        self.assertEqual(results["naive_baseline"]["control_false_positives"], 3)
        self.assertEqual(results["naive_baseline"]["control_schema_mismatches"], 0)

    def test_consecutive_resume_persists_cooldown_lock(self) -> None:
        traces = {t["id"]: t for t in mutation_engine.load_all_traces()}
        base = json.loads(json.dumps(traces["S2-B03-below-context-cliff-259999-and-zero-cooldown"]))
        base["initial_state"]["lock_state"]["dispatched_sources"] = {}
        base["initial_state"]["lock_state"]["dispatched_worktrees"] = {}
        original_lock_state = json.loads(json.dumps(base["initial_state"]["lock_state"]))
        scan_turn = dict(base["turns"][0])
        base["turns"] = [
            {**scan_turn, "now_epoch": 1000.0},
            {**scan_turn, "now_epoch": 1005.0},
            {**scan_turn, "now_epoch": 1030.0},
        ]
        res = arena_engine.simulate_lifecycle_trace(base)
        scan_results = [tr for tr in res["turn_results"] if tr["type"] == "radar_scan_and_resume"]
        self.assertEqual(scan_results[0]["resumable_cids"], ["cid-ok-ctx"])
        self.assertEqual(scan_results[1]["resumable_cids"], [])
        self.assertIn("recently_dispatched", res["violations_detected"])
        self.assertEqual(scan_results[2]["resumable_cids"], ["cid-ok-ctx"])
        # 驗證深拷貝隔離：模擬期間回寫的冷卻時間不得回污染呼叫端輸入。
        self.assertEqual(base["initial_state"]["lock_state"], original_lock_state)

    def test_commonmark_closing_fence_rejects_trailing_info_string(self) -> None:
        prompt = "```python\nexample\n```not-a-closing-fence\nDONE\nContinue fixing\n```"
        stripped = arena_engine.strip_markdown_fences_and_code(prompt)
        self.assertEqual(stripped, "")
        self.assertFalse(arena_engine.has_positive_continue_fix_intent(prompt))
        node = {
            "cid": "cid-fence",
            "run_state": "RUN_STATE_IDLE",
            "planner_count": 2,
            "transcript_events": [{"role": "assistant", "text": prompt}],
        }
        self.assertEqual(arena_engine.classify_leaf_node(node)["category"], "PAUSED_INTERRUPTED")
        # 驗證 Codex 審查行解析器也會拒絕不同字元或附帶 info string 的偽閉合圍欄。
        spoofed = "```md\n~~~not-close\n| **Code Review** | ✅ **Completed** | `1234567` |\n```"
        self.assertEqual(arena_engine._active_markdown_lines(spoofed), [])

    def test_multiline_pem_and_pgp_redaction_leaves_no_residue(self) -> None:
        # 動態組裝合成 PEM 標頭，避免觸發 scripts/check.py 的靜態憑證字面量掃描。
        pem_rsa_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        pem_rsa_ftr = "-----END RSA " + "PRIVATE KEY-----"
        pem_ec_hdr = "-----BEGIN EC " + "PRIVATE KEY-----"
        pem_ec_ftr = "-----END EC " + "PRIVATE KEY-----"
        pem_pgp_hdr = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"
        pem_pgp_ftr = "-----END PGP " + "PRIVATE KEY BLOCK-----"
        line = "A" * 64
        rsa_key = "\n".join([
            pem_rsa_hdr,
            line,
            "B" * 64,
            "C" * 64,
            pem_rsa_ftr,
        ])
        out_rsa, cnt_rsa = arena_engine.redact_secrets(f"before\n{rsa_key}\nafter")
        self.assertEqual(cnt_rsa, 1)
        self.assertEqual(out_rsa, "before\n[REDACTED_PRIVATE_KEY]\nafter")

        ec_key = "\n".join([pem_ec_hdr, "D" * 64, "E" * 64, pem_ec_ftr])
        out_ec, cnt_ec = arena_engine.redact_secrets(f"before\n{ec_key}\nafter")
        self.assertEqual(cnt_ec, 1)
        self.assertEqual(out_ec, "before\n[REDACTED_PRIVATE_KEY]\nafter")

        synth_out, synth_cnt = arena_engine.redact_secrets(arena_engine._materialize_dynamic_text("__SYNTH_PEM__"))
        self.assertEqual(synth_cnt, 1)
        self.assertEqual(synth_out, "[REDACTED_PRIVATE_KEY]")

        pgp_key = f"{pem_pgp_hdr}\nVersion: GnuPG v2\n\nlQOYBGtestpayload\n{pem_pgp_ftr}"
        out_pgp, cnt_pgp = arena_engine.redact_secrets(pgp_key)
        self.assertEqual(cnt_pgp, 1)
        self.assertEqual(out_pgp, "[REDACTED_PRIVATE_KEY]")

        unterm_pgp = f"{pem_pgp_hdr}\nVersion: GnuPG v2\n\nPAYLOAD1\nPAYLOAD2\n"
        out_unterm_pgp, cnt_unterm_pgp = arena_engine.redact_secrets(unterm_pgp)
        self.assertEqual(cnt_unterm_pgp, 1)
        self.assertEqual(out_unterm_pgp, "[REDACTED_PRIVATE_KEY]\n")
        self.assertNotIn("PAYLOAD1", out_unterm_pgp)
        self.assertNotIn("PAYLOAD2", out_unterm_pgp)
        self.assertNotIn("Version: GnuPG v2", out_unterm_pgp)

        unterm_pgp_section = f"{pem_pgp_hdr}\nVersion: GnuPG v2\n\nPAYLOAD1\nPAYLOAD2\n\n## 5. Next\nSafe"
        out_unterm_pgp_sec, cnt_unterm_pgp_sec = arena_engine.redact_secrets(unterm_pgp_section)
        self.assertEqual(cnt_unterm_pgp_sec, 1)
        self.assertEqual(out_unterm_pgp_sec, "[REDACTED_PRIVATE_KEY]\n\n## 5. Next\nSafe")

        unterminated = f"{pem_ec_hdr}\nline1payload\nline2payload\n\n## 5. Next\nSafe"
        out_unterm, cnt_unterm = arena_engine.redact_secrets(unterminated)
        self.assertEqual(cnt_unterm, 1)
        self.assertEqual(out_unterm, "[REDACTED_PRIVATE_KEY]\n\n## 5. Next\nSafe")

        unterminated_rsa = f"{pem_rsa_hdr}\nrsa1payload\nrsa2payload\n\n## 6. Tail\nSafe"
        out_unterm_rsa, cnt_unterm_rsa = arena_engine.redact_secrets(unterminated_rsa)
        self.assertEqual(cnt_unterm_rsa, 1)
        self.assertEqual(out_unterm_rsa, "[REDACTED_PRIVATE_KEY]\n\n## 6. Tail\nSafe")

    def test_private_key_redaction_is_linear_on_adversarial_begins(self) -> None:
        # 動態組裝合成標頭，驗證大量未閉合與同行 BEGIN 不會引發 O(n^2) ReDoS。
        pem_rsa_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        pem_ec_hdr = "-----BEGIN EC " + "PRIVATE KEY-----"

        unclosed_blocks = "".join(f"{pem_rsa_hdr}\n{'A' * 64}\n\n" for _ in range(1600))
        self.assertGreaterEqual(len(unclosed_blocks), 155_000)
        t0 = time.perf_counter()
        out_blocks, cnt_blocks = arena_engine.redact_secrets(unclosed_blocks)
        elapsed_blocks_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(cnt_blocks, 1600)
        self.assertNotIn("A" * 64, out_blocks)
        self.assertLess(elapsed_blocks_ms, 30.0, f"1,600 unclosed BEGINs took {elapsed_blocks_ms:.2f} ms")

        same_line_begins = pem_ec_hdr * 2000
        self.assertGreaterEqual(len(same_line_begins), 58_000)
        t1 = time.perf_counter()
        out_same_line, cnt_same_line = arena_engine.redact_secrets(same_line_begins)
        elapsed_same_line_ms = (time.perf_counter() - t1) * 1000.0
        self.assertEqual(cnt_same_line, 1)
        self.assertEqual(out_same_line, "[REDACTED_PRIVATE_KEY]")
        self.assertLess(elapsed_same_line_ms, 30.0, f"2,000 same-line BEGINs took {elapsed_same_line_ms:.2f} ms")

    def test_unterminated_outer_begin_never_smuggles_inner_key(self) -> None:
        # 動態組裝合成標頭，驗證未閉合外層遇到同行或帶前綴的內層金鑰時不會漏遮內層 payload 與 END。
        pem_rsa_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        pem_ec_hdr = "-----BEGIN EC " + "PRIVATE KEY-----"
        pem_ec_ftr = "-----END EC " + "PRIVATE KEY-----"
        pem_pgp_hdr = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"
        pem_pgp_ftr = "-----END PGP " + "PRIVATE KEY BLOCK-----"

        cases = [
            (
                "same_line_unterm_rsa_then_complete_pgp",
                f"{pem_rsa_hdr} {pem_pgp_hdr}\nVersion: GnuPG v2\n\nSECRET_PGP_BODY\n{pem_pgp_ftr}\n\n## 5. Next\nSafe",
                "[REDACTED_PRIVATE_KEY]\n\n## 5. Next\nSafe",
                2,
                ("SECRET_PGP_BODY", "Version: GnuPG v2", pem_pgp_ftr, pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "same_line_unterm_rsa_then_complete_ec_blank",
                f"{pem_rsa_hdr} {pem_ec_hdr}\nEC_PART_1\n\nSECRET_EC_PART_2\n{pem_ec_ftr}\n\n## 5. Next\nSafe",
                "[REDACTED_PRIVATE_KEY]\n\n## 5. Next\nSafe",
                2,
                ("EC_PART_1", "SECRET_EC_PART_2", pem_ec_ftr, pem_rsa_hdr, pem_ec_hdr),
            ),
            (
                "log_prefix_unterm_rsa_then_complete_pgp",
                f"{pem_rsa_hdr}\nlog1: RSA_BODY\nlog2: {pem_pgp_hdr}\nVersion: GnuPG v2\n\nSECRET_LOG_PGP\n{pem_pgp_ftr}\n\n## 5. Next\nSafe",
                "[REDACTED_PRIVATE_KEY]\n\n## 5. Next\nSafe",
                2,
                ("RSA_BODY", "SECRET_LOG_PGP", "Version: GnuPG v2", pem_pgp_ftr, pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "blockquote_unterm_rsa_then_pgp",
                f"{pem_rsa_hdr}\n> {pem_pgp_hdr}\n> Version: GnuPG v2\n\n> SECRET_QUOTE_PGP\n> {pem_pgp_ftr}\n\nSafe",
                "[REDACTED_PRIVATE_KEY]\n\nSafe",
                2,
                ("SECRET_QUOTE_PGP", "Version: GnuPG v2", pem_pgp_ftr, pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "bullet_unterm_rsa_then_pgp",
                f"{pem_rsa_hdr}\n- {pem_pgp_hdr}\n- Version: GnuPG v2\n\n- SECRET_BULLET_PGP\n- {pem_pgp_ftr}\n\nSafe",
                "[REDACTED_PRIVATE_KEY]\n\nSafe",
                2,
                ("SECRET_BULLET_PGP", "Version: GnuPG v2", pem_pgp_ftr, pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "same_line_unterm_rsa_then_unterm_pgp",
                f"{pem_rsa_hdr} {pem_pgp_hdr}\nVersion: GnuPG v2\n\nSECRET_UNTERM_PGP\n\n## 5. Next\nSafe",
                "[REDACTED_PRIVATE_KEY]\n\n## 5. Next\nSafe",
                1,
                ("SECRET_UNTERM_PGP", "Version: GnuPG v2", pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "log_prefix_unterm_rsa_then_unterm_pgp",
                f"{pem_rsa_hdr}\nlog1: RSA_BODY\nlog2: {pem_pgp_hdr}\nlog2: Version: GnuPG v2\n\nlog2: SECRET_UNTERM_LOG\n\nSafe",
                "[REDACTED_PRIVATE_KEY]\nlog2: [REDACTED_PRIVATE_KEY]\n\nSafe",
                2,
                ("RSA_BODY", "SECRET_UNTERM_LOG", "Version: GnuPG v2", pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "blockquote_unterm_rsa_then_unterm_pgp",
                f"{pem_rsa_hdr}\n> {pem_pgp_hdr}\n> Version: GnuPG v2\n\n> SECRET_UNTERM_QUOTE\n\nSafe",
                "[REDACTED_PRIVATE_KEY]\n> [REDACTED_PRIVATE_KEY]\n\nSafe",
                2,
                ("SECRET_UNTERM_QUOTE", "Version: GnuPG v2", pem_rsa_hdr, pem_pgp_hdr),
            ),
            (
                "bullet_unterm_rsa_then_unterm_pgp",
                f"{pem_rsa_hdr}\n- {pem_pgp_hdr}\n- Version: GnuPG v2\n\n- SECRET_UNTERM_BULLET\n\nSafe",
                "[REDACTED_PRIVATE_KEY]\n- [REDACTED_PRIVATE_KEY]\n\nSafe",
                2,
                ("SECRET_UNTERM_BULLET", "Version: GnuPG v2", pem_rsa_hdr, pem_pgp_hdr),
            ),
        ]

        for name, sample, expected_out, expected_cnt, forbidden in cases:
            with self.subTest(case=name):
                out, cnt = arena_engine.redact_secrets(sample)
                self.assertEqual(cnt, expected_cnt)
                self.assertEqual(out, expected_out)
                for secret_part in forbidden:
                    self.assertNotIn(secret_part, out)

    def test_midline_non_private_begin_does_not_abort_redaction(self) -> None:
        # 驗證行中出現非私鑰 BEGIN 標記時不會提早中斷 Pass 2 遮罩，但行首標記仍維持停止邊界。
        pem_rsa_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        pub_hdr = "-----BEGIN " + "PUBLIC KEY-----"
        cert_hdr = "-----BEGIN " + "CERTIFICATE-----"
        note_hdr = "-----BEGIN " + "NOTE-----"

        cases = [
            ("space_public_key", f"LINE2_SECRET {pub_hdr}"),
            ("adjacent_certificate", f"LINE2_SECRET{cert_hdr}"),
            ("space_note", f"LINE2_SECRET {note_hdr}"),
        ]

        for name, line2 in cases:
            with self.subTest(case=name):
                sample = f"{pem_rsa_hdr}\n{line2}\nLINE3_SECRET\nLINE4_SECRET\n\nSafe"
                out, cnt = arena_engine.redact_secrets(sample)
                leaked = [tok for tok in ("LINE2_SECRET", "LINE3_SECRET", "LINE4_SECRET") if tok in out]
                self.assertEqual(leaked, [])
                self.assertEqual(cnt, 1)
                self.assertEqual(out, "[REDACTED_PRIVATE_KEY]\n\nSafe")

        line_start_sample = f"{pem_rsa_hdr}\nLINE2_SECRET\n{pub_hdr}\nPUBLIC_BODY"
        out_anchored, cnt_anchored = arena_engine.redact_secrets(line_start_sample)
        self.assertEqual(cnt_anchored, 1)
        self.assertNotIn("LINE2_SECRET", out_anchored)
        self.assertEqual(out_anchored, f"[REDACTED_PRIVATE_KEY]\n{pub_hdr}\nPUBLIC_BODY")

    def test_inclusive_kill_totals_match_disjoint_buckets(self) -> None:
        # 驗證變異測試的聯集總擊殺數（含混沌與對照共同擊殺）與互斥分桶總和一致，避免指標誤等於 single-only。
        results_path = ARENA_DIR / "results.json"
        data = json.loads(results_path.read_text(encoding="utf-8"))
        m = data["mutation_testing"]
        self.assertEqual(m["killed_by_chaos"], m["chaos_only"] + m["killed_by_both"])
        self.assertEqual(m["killed_by_control"], m["control_only"] + m["killed_by_both"])
        self.assertEqual(m["killed_total"], m["chaos_only"] + m["control_only"] + m["killed_by_both"])
        self.assertEqual(m["killed_by_control"], 105)


if __name__ == "__main__":
    unittest.main()
