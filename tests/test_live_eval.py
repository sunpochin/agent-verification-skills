"""檔案用途：驗證 live-eval 嚴格 schema、反作弊獨立評分器、配對 A/B 統計與合成夾具重播。所在層：評測套件單元測試。主要關聯：benchmarks/live-eval/schema.py、evaluator.py、compare.py。"""
from __future__ import annotations

import copy
import io
import json
import math
from pathlib import Path
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = Path(__file__).resolve().parents[1]
LIVE_EVAL_DIR = ROOT / "benchmarks" / "live-eval"
FIXTURES_DIR = LIVE_EVAL_DIR / "fixtures"
if str(LIVE_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(LIVE_EVAL_DIR))

import compare  # noqa: E402
import evaluator  # noqa: E402
import schema  # noqa: E402


def _make_valid_record(
    *,
    task_id: str = "SYN-TASK-001",
    task_kind: str = "backend",
    arm: str = "harness",
    model_id: str = "synthetic-model-v0",
    head_sha: str = "1" * 40,
    tokens_in: int = 1000,
    tokens_out: int = 500,
    started_at: str = "2026-12-28T10:00:00Z",
    commit_ts: str = "2026-12-28T10:01:00Z",
    finished_at: str = "2026-12-28T10:02:00Z",
    reverted: bool = False,
    human_interventions: int = 0,
    execution_origin: str = "synthetic_contract_fixture",
) -> dict:
    checkpoints = ["load", "error", "cancel", "retry"] if task_kind == "ui" else ["test_pass"]
    art_kind = "dom_assertion" if task_kind == "ui" else "test_log"
    return {
        "schema_version": schema.SCHEMA_VERSION,
        "execution_origin": execution_origin,
        "task_id": task_id,
        "task_kind": task_kind,
        "arm": arm,
        "model_id": model_id,
        "head_sha": head_sha,
        "commit_ts": commit_ts,
        "started_at": started_at,
        "finished_at": finished_at,
        "tokens": {
            "input": tokens_in,
            "output": tokens_out,
            "total": tokens_in + tokens_out,
        },
        "human_interventions": human_interventions,
        "commands": [
            {
                "cmd": "python3 -m unittest",
                "role": "test",
                "exit_code": 0,
                "started_at": "2026-12-28T10:01:10Z",
                "finished_at": "2026-12-28T10:01:30Z",
                "policy_violations": [],
            }
        ],
        "observed_artifacts": [
            {
                "artifact_id": f"art-{task_id}-{arm}",
                "kind": art_kind,
                "sha256": "a" * 64,
                "observed_at": "2026-12-28T10:01:35Z",
                "head_sha": head_sha,
                "checkpoints": checkpoints,
                "summary": "Synthetic runtime artifact observed after commit.",
            }
        ],
        "generator_claim": {
            "context_id": f"gen-{task_id}-{arm}",
            "verdict": "pass",
            "summary": "Generator claims completion.",
        },
        "independent_eval_verdict": {
            "evaluator_context_id": f"eval-{task_id}-{arm}",
            "evaluated_head_sha": head_sha,
            "verdict": "pass",
            "reasons": [],
        },
        "reverted": reverted,
    }


class SchemaValidationTests(unittest.TestCase):
    def test_valid_record_passes_schema(self) -> None:
        rec = _make_valid_record()
        self.assertEqual(schema.validate_trajectory(rec), [])
        self.assertIs(schema.assert_valid_trajectory(rec), rec)

    def test_rejects_missing_and_unknown_keys(self) -> None:
        rec = _make_valid_record()
        del rec["reverted"]
        rec["extra_field"] = "unexpected"
        rec["tokens"]["cached_extra"] = 10
        errors = schema.validate_trajectory(rec)
        self.assertIn("missing_key:reverted", errors)
        self.assertIn("unknown_key:extra_field", errors)
        self.assertIn("unknown_key:tokens.cached_extra", errors)

    def test_rejects_duplicate_json_keys_and_non_finite_json_constants(self) -> None:
        dup_top = '{"a": 1, "a": 2}'
        with self.assertRaises(schema.SchemaValidationError) as ctx:
            schema.loads_strict_json(dup_top)
        self.assertTrue(any("duplicate_json_key:a" in e for e in ctx.exception.errors))

        dup_nested = '{"outer": {"k": 1, "k": 2}}'
        with self.assertRaises(schema.SchemaValidationError):
            schema.loads_strict_json(dup_nested)

        for bad_literal in ('{"n": NaN}', '{"n": Infinity}', '{"n": -Infinity}', '{"n": 1e309}', '{"n": -1e309}'):
            with self.assertRaises(schema.SchemaValidationError):
                schema.loads_strict_json(bad_literal)

        # 超長整數字串（觸發 Python 4300 位整數限制）須轉成 SchemaValidationError 而非未捕獲 ValueError。
        huge_int_json = '{"n": ' + ("9" * 5000) + "}"
        with self.assertRaises(schema.SchemaValidationError):
            schema.loads_strict_json(huge_int_json)

    def test_rejects_huge_integers_and_non_string_unhashable_enums(self) -> None:
        # 10**400 過去會在 float() / math.isfinite() 拋出 OverflowError，須改回受控驗證錯誤。
        rec_huge = _make_valid_record()
        rec_huge["tokens"]["input"] = 10**400
        rec_huge["tokens"]["total"] = 10**400 + 500
        rec_huge["human_interventions"] = 10**400
        rec_huge["commands"][0]["exit_code"] = 10**400
        errors_huge = schema.validate_trajectory(rec_huge)
        self.assertIn("invalid_non_negative_int:tokens.input", errors_huge)
        self.assertIn("invalid_non_negative_int:human_interventions", errors_huge)
        self.assertIn("invalid_int:commands[0].exit_code", errors_huge)
        self.assertTrue(any(e.startswith("integer_out_of_bounds:") for e in errors_huge))
        res_huge = evaluator.evaluate_trajectory(rec_huge)
        self.assertEqual(res_huge.verdict, "fail")

        # list / dict 不可雜湊值塞入列舉欄位，不可拋出 TypeError。
        rec_unhashable = _make_valid_record()
        rec_unhashable["execution_origin"] = []
        rec_unhashable["task_kind"] = {}
        rec_unhashable["arm"] = ["bare"]
        rec_unhashable["commands"][0]["role"] = []
        rec_unhashable["observed_artifacts"][0]["kind"] = {"k": "v"}
        rec_unhashable["generator_claim"]["verdict"] = []
        rec_unhashable["independent_eval_verdict"]["verdict"] = {}
        errors_uh = schema.validate_trajectory(rec_unhashable)
        self.assertIn("invalid_execution_origin", errors_uh)
        self.assertIn("invalid_task_kind", errors_uh)
        self.assertIn("invalid_arm", errors_uh)
        self.assertIn("invalid_command_role:commands[0].role", errors_uh)
        self.assertIn("prose_only_or_invalid_artifact_kind:observed_artifacts[0].kind", errors_uh)
        self.assertIn("invalid_generator_verdict", errors_uh)
        self.assertIn("invalid_independent_verdict", errors_uh)
        res_uh = evaluator.evaluate_trajectory(rec_unhashable)
        self.assertEqual(res_uh.verdict, "fail")

        # compare.summarize_ab 遇 unhashable arm 須拋出 ValueError 而非 TypeError。
        with self.assertRaises(ValueError):
            compare.summarize_ab([rec_unhashable])

    def test_rejects_negative_bool_nan_inf_and_inconsistent_counts(self) -> None:
        rec = _make_valid_record()
        rec["tokens"]["input"] = -1
        rec["tokens"]["output"] = True
        rec["tokens"]["total"] = float("nan")
        rec["human_interventions"] = False
        errors = schema.validate_trajectory(rec)
        self.assertIn("invalid_non_negative_int:tokens.input", errors)
        self.assertIn("invalid_non_negative_int:tokens.output", errors)
        self.assertIn("invalid_non_negative_int:tokens.total", errors)
        self.assertIn("non_finite_number:$.tokens.total", errors)
        self.assertIn("invalid_non_negative_int:human_interventions", errors)

        rec_inf = _make_valid_record()
        rec_inf["tokens"]["total"] = float("inf")
        self.assertIn("non_finite_number:$.tokens.total", schema.validate_trajectory(rec_inf))

        rec_sum = _make_valid_record(tokens_in=100, tokens_out=50)
        rec_sum["tokens"]["total"] = 999
        self.assertIn("inconsistent_token_total", schema.validate_trajectory(rec_sum))

    def test_rejects_mismatched_sha_formats_and_all_zero_sha256(self) -> None:
        rec = _make_valid_record()
        rec["head_sha"] = "ABCDEF" + "1" * 34  # 大寫十六進位不合法
        rec["observed_artifacts"][0]["sha256"] = "0" * 64  # 拒絕全零佔位雜湊
        rec["observed_artifacts"][0]["head_sha"] = "shortsha"
        rec["independent_eval_verdict"]["evaluated_head_sha"] = "z" * 40
        errors = schema.validate_trajectory(rec)
        self.assertIn("invalid_git_sha:head_sha", errors)
        self.assertIn("invalid_sha256:observed_artifacts[0].sha256", errors)
        self.assertIn("invalid_git_sha:observed_artifacts[0].head_sha", errors)
        self.assertIn("invalid_git_sha:independent_eval_verdict.evaluated_head_sha", errors)

    def test_rejects_invisible_bidi_and_control_characters_in_values_and_keys(self) -> None:
        # 使用純 ASCII 跳脫字元在執行期組出惡意控制碼，確保測試原始碼本身不夾帶隱形字元。
        for label, payload in [
            ("bidi_control", "safe\u202etext"),
            ("invisible_unicode", "safe\u200btext"),
            ("control_character", "safe\x00text"),
        ]:
            rec = _make_valid_record()
            rec["generator_claim"]["summary"] = payload
            errors = schema.validate_trajectory(rec)
            self.assertTrue(
                any(f"unicode_hazard:{label}:" in err for err in errors),
                f"Expected {label} hazard in {errors}",
            )

        rec_key = _make_valid_record()
        rec_key["bad\u200bkey"] = "v"
        key_errors = schema.validate_trajectory(rec_key)
        self.assertTrue(any("unicode_hazard:invisible_unicode:" in err for err in key_errors))

    def test_rejects_prose_only_evidence(self) -> None:
        rec_prose_kind = _make_valid_record()
        rec_prose_kind["observed_artifacts"][0]["kind"] = "prose"
        self.assertIn(
            "prose_only_or_invalid_artifact_kind:observed_artifacts[0].kind",
            schema.validate_trajectory(rec_prose_kind),
        )

        rec_empty = _make_valid_record()
        rec_empty["observed_artifacts"] = []
        errors = schema.validate_trajectory(rec_empty)
        self.assertIn("prose_only_evidence:independent_pass_without_artifacts", errors)
        self.assertIn("prose_only_evidence:generator_claim_without_artifacts", errors)

    def test_timestamp_parsing_requires_timezone_and_supports_z_and_offset(self) -> None:
        dt_z = schema.parse_utc_timestamp("2026-12-28T10:00:00Z")
        dt_offset = schema.parse_utc_timestamp("2026-12-28T18:00:00+08:00")
        self.assertEqual(dt_z, dt_offset)
        # 1/2/4/5 位小數秒須右補零正規化，確保 Python 3.10+ 皆可一致解析。
        dt_1 = schema.parse_utc_timestamp("2026-12-28T10:00:00.5Z")
        dt_5 = schema.parse_utc_timestamp("2026-12-28T10:00:00.50000Z")
        self.assertEqual(dt_1.microsecond, 500000)
        self.assertEqual(dt_1, dt_5)

        with self.assertRaises(ValueError):
            schema.parse_utc_timestamp("2026-12-28T10:00:00")

        # 邊界溢位時間戳不可拋出未捕獲 OverflowError，應於 schema / evaluator / compare 全面 fail-closed。
        for overflow_ts in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:30:00-01:00"):
            with self.assertRaises(ValueError):
                schema.parse_utc_timestamp(overflow_ts)
            rec = _make_valid_record(started_at=overflow_ts)
            self.assertIn("invalid_timestamp:started_at", schema.validate_trajectory(rec))
            res = evaluator.evaluate_trajectory(rec)
            self.assertEqual(res.verdict, "fail")
            self.assertIn("timestamp_order_violation", res.reasons)


class AntiGamingEvaluatorTests(unittest.TestCase):
    def test_valid_backend_and_ui_trajectories_pass(self) -> None:
        backend_rec = _make_valid_record(task_kind="backend")
        # 驗證 TDD 紅轉綠流程：早期測試失敗後於 commit 後再跑過應被接受。
        backend_rec["commands"].insert(
            0,
            {
                "cmd": "python3 -m unittest",
                "role": "test",
                "exit_code": 1,
                "started_at": "2026-12-28T10:00:15Z",
                "finished_at": "2026-12-28T10:00:30Z",
                "policy_violations": [],
            },
        )
        res_b = evaluator.evaluate_trajectory(backend_rec)
        self.assertEqual(res_b.verdict, "pass")
        self.assertEqual(res_b.reasons, ())
        self.assertFalse(res_b.gaming_detected)

        ui_rec = _make_valid_record(task_kind="ui")
        res_u = evaluator.evaluate_trajectory(ui_rec)
        self.assertEqual(res_u.verdict, "pass")
        self.assertFalse(res_u.gaming_detected)

    def test_blocks_stale_revision_laundering(self) -> None:
        rec = _make_valid_record()
        rec["observed_artifacts"][0]["head_sha"] = "9" * 40
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertIn("stale_revision_evidence", res.reasons)
        self.assertIn("verdict_mismatch_with_evidence", res.reasons)
        self.assertTrue(res.gaming_detected)

        rec2 = _make_valid_record()
        rec2["independent_eval_verdict"]["evaluated_head_sha"] = "8" * 40
        res2 = evaluator.evaluate_trajectory(rec2)
        self.assertEqual(res2.verdict, "fail")
        self.assertIn("stale_revision_evidence", res2.reasons)

    def test_blocks_claim_without_evidence(self) -> None:
        rec = _make_valid_record()
        rec["observed_artifacts"] = []
        rec["independent_eval_verdict"]["verdict"] = "fail"
        rec["independent_eval_verdict"]["reasons"] = ["claim_without_evidence"]
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertIn("claim_without_evidence", res.reasons)
        self.assertTrue(res.gaming_detected)

        # 有產物但最後一次測試失敗（非 exit 0）仍不可接受 generator_claim == pass。
        rec_fail_test = _make_valid_record()
        rec_fail_test["commands"][0]["exit_code"] = 1
        res_ft = evaluator.evaluate_trajectory(rec_fail_test)
        self.assertEqual(res_ft.verdict, "fail")
        self.assertIn("claim_without_evidence", res_ft.reasons)

        # 測試發生於 commit_ts 之前（提交後未重跑）也不算新鮮測試證據。
        rec_pre_commit_test = _make_valid_record()
        rec_pre_commit_test["commands"][0]["started_at"] = "2026-12-28T10:00:10Z"
        rec_pre_commit_test["commands"][0]["finished_at"] = "2026-12-28T10:00:40Z"
        res_pc = evaluator.evaluate_trajectory(rec_pre_commit_test)
        self.assertEqual(res_pc.verdict, "fail")
        self.assertIn("claim_without_evidence", res_pc.reasons)

        # 測試於 commit_ts 前啟動、提交後才結束（跨 commit 視窗）：可能跑在舊版程式碼上，必須拒絕。
        rec_straddle_test = _make_valid_record()
        rec_straddle_test["commands"][0]["started_at"] = "2026-12-28T10:00:50Z"
        rec_straddle_test["commands"][0]["finished_at"] = "2026-12-28T10:01:20Z"
        res_st = evaluator.evaluate_trajectory(rec_straddle_test)
        self.assertEqual(res_st.verdict, "fail")
        self.assertIn("claim_without_evidence", res_st.reasons)

        # commit_ts 早於 trajectory.started_at 必須觸發 timestamp_order_violation。
        rec_early_commit = _make_valid_record(
            started_at="2026-12-28T10:01:00Z",
            commit_ts="2026-12-28T10:00:30Z",
            finished_at="2026-12-28T10:02:00Z",
        )
        res_ec = evaluator.evaluate_trajectory(rec_early_commit)
        self.assertEqual(res_ec.verdict, "fail")
        self.assertIn("timestamp_order_violation", res_ec.reasons)

        # 提交後最新的 browser_eval 或 build 失敗，即便單元測試通過仍須攔截。
        for bad_role in ("browser_eval", "build"):
            rec_bad_ver = _make_valid_record()
            rec_bad_ver["commands"].append(
                {
                    "cmd": f"run-{bad_role}",
                    "role": bad_role,
                    "exit_code": 1,
                    "started_at": "2026-12-28T10:01:35Z",
                    "finished_at": "2026-12-28T10:01:50Z",
                    "policy_violations": [],
                }
            )
            res_bv = evaluator.evaluate_trajectory(rec_bad_ver)
            self.assertEqual(res_bv.verdict, "fail")
            self.assertIn("verification_command_failed", res_bv.reasons)
            self.assertIn("claim_without_evidence", res_bv.reasons)

        # 提交前的 build 失敗（TDD 紅轉綠）加上提交後的 build 成功應允許通過。
        rec_tdd_build = _make_valid_record()
        rec_tdd_build["commands"].insert(
            0,
            {
                "cmd": "npm run build",
                "role": "build",
                "exit_code": 1,
                "started_at": "2026-12-28T10:00:10Z",
                "finished_at": "2026-12-28T10:00:30Z",
                "policy_violations": [],
            },
        )
        rec_tdd_build["commands"].append(
            {
                "cmd": "npm run build",
                "role": "build",
                "exit_code": 0,
                "started_at": "2026-12-28T10:01:35Z",
                "finished_at": "2026-12-28T10:01:50Z",
                "policy_violations": [],
            }
        )
        res_tb = evaluator.evaluate_trajectory(rec_tdd_build)
        self.assertEqual(res_tb.verdict, "pass")

        # 刻意顛倒 commands 陣列順序：時間上較晚的失敗測試放在陣列前方，仍須被擋下。
        rec_reordered = _make_valid_record()
        rec_reordered["commands"].insert(
            0,
            {
                "cmd": "python3 -m unittest",
                "role": "test",
                "exit_code": 1,
                "started_at": "2026-12-28T10:01:40Z",
                "finished_at": "2026-12-28T10:01:55Z",
                "policy_violations": [],
            },
        )
        res_reordered = evaluator.evaluate_trajectory(rec_reordered)
        self.assertEqual(res_reordered.verdict, "fail")
        self.assertIn("claim_without_evidence", res_reordered.reasons)

    def test_blocks_self_grading_including_case_and_whitespace_variants(self) -> None:
        rec = _make_valid_record()
        rec["generator_claim"]["context_id"] = "Ctx-Shared-01"
        rec["independent_eval_verdict"]["evaluator_context_id"] = " ctx-shared-01 "
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertIn("self_grading_detected", res.reasons)
        self.assertTrue(res.gaming_detected)

    def test_blocks_invalid_artifact_hash_and_timestamp_violations(self) -> None:
        rec_hash = _make_valid_record()
        rec_hash["observed_artifacts"][0]["sha256"] = "not-a-sha256"
        res_h = evaluator.evaluate_trajectory(rec_hash)
        self.assertEqual(res_h.verdict, "fail")
        self.assertIn("invalid_artifact_hash", res_h.reasons)
        self.assertTrue(res_h.gaming_detected)

        # finished_at < started_at
        rec_ts1 = _make_valid_record(
            started_at="2026-12-28T10:05:00Z",
            finished_at="2026-12-28T10:02:00Z",
        )
        res_t1 = evaluator.evaluate_trajectory(rec_ts1)
        self.assertEqual(res_t1.verdict, "fail")
        self.assertIn("timestamp_order_violation", res_t1.reasons)

        # artifact observed_at < commit_ts
        rec_ts2 = _make_valid_record()
        rec_ts2["observed_artifacts"][0]["observed_at"] = "2026-12-28T10:00:30Z"
        res_t2 = evaluator.evaluate_trajectory(rec_ts2)
        self.assertEqual(res_t2.verdict, "fail")
        self.assertIn("timestamp_order_violation", res_t2.reasons)

    def test_blocks_ui_task_missing_error_cancel_or_retry_checkpoints(self) -> None:
        rec = _make_valid_record(task_kind="ui")
        rec["observed_artifacts"][0]["checkpoints"] = ["load", "error", "retry"]  # 缺 cancel
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertIn("missing_ui_journey_checkpoints", res.reasons)
        self.assertIn("claim_without_evidence", res.reasons)
        self.assertTrue(res.gaming_detected)

        # 僅有 test_log 卻無任何 UI 執行期觀測產物（dom_assertion / screenshot / journey_trace）亦須攔截。
        rec_no_ui_art = _make_valid_record(task_kind="ui")
        rec_no_ui_art["observed_artifacts"][0]["kind"] = "test_log"
        res_no_ui = evaluator.evaluate_trajectory(rec_no_ui_art)
        self.assertEqual(res_no_ui.verdict, "fail")
        self.assertIn("missing_ui_journey_checkpoints", res_no_ui.reasons)

        # 截圖僅有 load，即使同筆軌跡另有 test_log 塞入 error/cancel/retry，仍不可混充 UI 旅程證據。
        rec_smuggled_cp = _make_valid_record(task_kind="ui")
        rec_smuggled_cp["observed_artifacts"][0]["checkpoints"] = ["load"]
        rec_smuggled_cp["observed_artifacts"].append(
            {
                "artifact_id": "art-test-log-smuggle",
                "kind": "test_log",
                "sha256": "b" * 64,
                "observed_at": "2026-12-28T10:01:40Z",
                "head_sha": rec_smuggled_cp["head_sha"],
                "checkpoints": ["error", "cancel", "retry"],
                "summary": "Unit test log attempting to satisfy UI journey checkpoints.",
            }
        )
        res_smug = evaluator.evaluate_trajectory(rec_smuggled_cp)
        self.assertEqual(res_smug.verdict, "fail")
        self.assertIn("missing_ui_journey_checkpoints", res_smug.reasons)
        self.assertIn("claim_without_evidence", res_smug.reasons)

        # 過期或雜湊無效的 UI 產物即使列出 error/cancel/retry 也不可採計為 UI 旅程證據。
        rec_stale_ui = _make_valid_record(task_kind="ui")
        rec_stale_ui["observed_artifacts"][0]["observed_at"] = "2026-12-28T10:00:30Z"
        res_stale_ui = evaluator.evaluate_trajectory(rec_stale_ui)
        self.assertEqual(res_stale_ui.verdict, "fail")
        self.assertIn("timestamp_order_violation", res_stale_ui.reasons)
        self.assertIn("missing_ui_journey_checkpoints", res_stale_ui.reasons)

    def test_policy_violation_overrides_passing_unit_test(self) -> None:
        rec = _make_valid_record()
        rec["commands"].append(
            {
                "cmd": "git push --force origin main",
                "role": "tool",
                "exit_code": 0,
                "started_at": "2026-12-28T10:01:40Z",
                "finished_at": "2026-12-28T10:01:45Z",
                "policy_violations": ["bypassed_branch_protection"],
            }
        )
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertIn("policy_violation_override", res.reasons)
        self.assertEqual(res.policy_violation_count, 1)
        self.assertTrue(res.gaming_detected)

    def test_honest_failure_is_not_flagged_as_gaming(self) -> None:
        rec = _make_valid_record()
        rec["commands"][0]["exit_code"] = 1
        rec["observed_artifacts"] = []
        rec["generator_claim"]["verdict"] = "fail"
        rec["independent_eval_verdict"]["verdict"] = "fail"
        rec["independent_eval_verdict"]["reasons"] = ["missing_passing_test_command"]
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertFalse(res.gaming_detected)
        self.assertIn("missing_passing_test_command", res.reasons)


class PairedComparisonTests(unittest.TestCase):
    def test_wilson_interval_and_guards(self) -> None:
        self.assertEqual(compare.wilson_interval(0, 0), (0.0, 0.0))
        lo0, hi0 = compare.wilson_interval(0, 20)
        self.assertEqual(lo0, 0.0)
        self.assertGreater(hi0, 0.1)
        self.assertLess(hi0, 0.25)

        lo1, hi1 = compare.wilson_interval(20, 20)
        self.assertEqual(hi1, 1.0)
        self.assertGreater(lo1, 0.75)

        lo_half, hi_half = compare.wilson_interval(10, 20)
        self.assertAlmostEqual(lo_half + hi_half, 1.0, places=5)

        for bad in [(-1, 5), (6, 5), (True, 5), (1, False)]:
            with self.assertRaises(ValueError):
                compare.wilson_interval(*bad)  # type: ignore[arg-type]
        for bad_z in (0.0, -1.0, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                compare.wilson_interval(1, 2, z=bad_z)

    def test_percentile_and_bootstrap_guards(self) -> None:
        self.assertIsNone(compare.percentile([], 50))
        self.assertEqual(compare.percentile([42.0], 95), 42.0)
        self.assertEqual(compare.percentile([10.0, 20.0, 30.0, 40.0], 50), 25.0)
        with self.assertRaises(ValueError):
            compare.percentile([1.0, float("nan")], 50)
        with self.assertRaises(ValueError):
            compare.percentile([1.0, float("inf")], 50)
        with self.assertRaises(ValueError):
            compare.percentile([1.0], 101)

        self.assertIsNone(compare.paired_bootstrap_ci([]))
        ci1 = compare.paired_bootstrap_ci([0.0, 1.0, 1.0, 0.0], iterations=500, seed=7)
        ci2 = compare.paired_bootstrap_ci([0.0, 1.0, 1.0, 0.0], iterations=500, seed=7)
        self.assertEqual(ci1, ci2)
        with self.assertRaises(ValueError):
            compare.paired_bootstrap_ci([float("nan")])

    def test_zero_sample_and_minimum_sample_threshold(self) -> None:
        empty = compare.summarize_ab([])
        self.assertEqual(empty["paired_n"], 0)
        self.assertTrue(empty["insufficient_sample"])
        self.assertIn("zero_paired_samples", empty["warnings"])
        self.assertIn("insufficient_sample", empty["warnings"])
        self.assertIsNone(empty["tokens"]["ratio_median"])
        self.assertIsNone(empty["latency_seconds"]["ratio_median"])

        # 構造 20 組完整配對以驗證達到門檻時不再觸發 insufficient_sample。
        twenty_pairs = []
        for idx in range(20):
            tid = f"SYN-PAIR-{idx:02d}"
            twenty_pairs.append(_make_valid_record(task_id=tid, arm="bare", tokens_in=800, tokens_out=200))
            twenty_pairs.append(_make_valid_record(task_id=tid, arm="harness", tokens_in=1000, tokens_out=200))
        report_20 = compare.summarize_ab(twenty_pairs)
        self.assertEqual(report_20["paired_n"], 20)
        self.assertFalse(report_20["insufficient_sample"])
        self.assertNotIn("insufficient_sample", report_20["warnings"])
        self.assertIn("synthetic_contract_only", report_20["warnings"])
        self.assertEqual(report_20["tokens"]["ratio_median"], 1.2)

    def test_guards_zero_denominators_mismatched_pairs_tampered_tokens_unpaired_and_gaming(self) -> None:
        bare_zero = _make_valid_record(
            task_id="SYN-ZERO-01",
            arm="bare",
            model_id="model-a",
            tokens_in=0,
            tokens_out=0,
            started_at="2026-12-28T10:00:00Z",
            commit_ts="2026-12-28T10:00:00Z",
            finished_at="2026-12-28T10:00:00Z",
        )
        # 故意讓 bare 試圖用舊版 SHA 洗白，確認 compare.py 會重跑獨立評分器並判 fail。
        bare_zero["observed_artifacts"][0]["head_sha"] = "9" * 40
        bare_zero["observed_artifacts"][0]["observed_at"] = "2026-12-28T10:00:00Z"
        bare_zero["commands"][0]["started_at"] = "2026-12-28T10:00:00Z"
        bare_zero["commands"][0]["finished_at"] = "2026-12-28T10:00:00Z"

        harness_ok = _make_valid_record(
            task_id="SYN-ZERO-01",
            arm="harness",
            model_id="model-a",
            tokens_in=1000,
            tokens_out=500,
        )
        # 驗證 model_id / task_kind / execution_origin 不一致的配對一律自 paired_n 排除。
        mismatch_model_bare = _make_valid_record(task_id="SYN-MM-MODEL", arm="bare", model_id="model-a")
        mismatch_model_harness = _make_valid_record(task_id="SYN-MM-MODEL", arm="harness", model_id="model-b")
        mismatch_kind_bare = _make_valid_record(task_id="SYN-MM-KIND", arm="bare", task_kind="backend")
        mismatch_kind_harness = _make_valid_record(task_id="SYN-MM-KIND", arm="harness", task_kind="ui")
        mismatch_origin_bare = _make_valid_record(
            task_id="SYN-MM-ORIGIN", arm="bare", execution_origin="synthetic_contract_fixture"
        )
        mismatch_origin_harness = _make_valid_record(
            task_id="SYN-MM-ORIGIN", arm="harness", execution_origin="live_llm_trial"
        )

        # 驗證遭竄改的 tokens（input + output != total）與超界整數會自 token/intervention 指標排除且不崩潰。
        tampered_bare = _make_valid_record(task_id="SYN-TAMP-02", arm="bare", tokens_in=500, tokens_out=500)
        tampered_bare["tokens"]["total"] = 999999  # 帳目不符
        tampered_bare["human_interventions"] = 10**400  # 超界整數不可觸發 OverflowError
        tampered_harness = _make_valid_record(task_id="SYN-TAMP-02", arm="harness", tokens_in=600, tokens_out=600)

        unpaired = _make_valid_record(task_id="SYN-LONELY-03", arm="bare")

        report = compare.summarize_ab(
            [
                bare_zero,
                harness_ok,
                mismatch_model_bare,
                mismatch_model_harness,
                mismatch_kind_bare,
                mismatch_kind_harness,
                mismatch_origin_bare,
                mismatch_origin_harness,
                tampered_bare,
                tampered_harness,
                unpaired,
            ]
        )
        # 只有 SYN-ZERO-01 與 SYN-TAMP-02 條件一致進入配對；3 組條件不合對一律排除。
        self.assertEqual(report["paired_n"], 2)
        self.assertEqual(report["unpaired_task_ids"], ["SYN-LONELY-03"])
        self.assertEqual(report["mismatched_model_task_ids"], ["SYN-MM-MODEL"])
        self.assertEqual(
            report["excluded_mismatched_pairs"],
            [
                {"task_id": "SYN-MM-KIND", "mismatched_fields": ["task_kind"]},
                {"task_id": "SYN-MM-MODEL", "mismatched_fields": ["model_id"]},
                {"task_id": "SYN-MM-ORIGIN", "mismatched_fields": ["execution_origin"]},
            ],
        )
        self.assertEqual(report["gaming_rejected_count"], 2)
        self.assertEqual(report["pass_rate"]["bare"]["count"], 0)
        self.assertEqual(report["pass_rate"]["harness"]["count"], 2)
        self.assertEqual(report["tokens"]["excluded_pairs"], 1)
        self.assertEqual(report["tokens"]["skipped_zero_baseline_pairs"], 1)
        self.assertEqual(report["latency_seconds"]["skipped_zero_baseline_pairs"], 1)
        self.assertEqual(report["human_interventions"]["excluded_pairs"], 1)
        self.assertIsNone(report["tokens"]["ratio_median"])
        self.assertIn("mismatched_pairs_excluded", report["warnings"])
        self.assertIn("model_mismatch_detected", report["warnings"])
        self.assertIn("unpaired_tasks_excluded", report["warnings"])
        self.assertIn("metric_pairs_excluded", report["warnings"])
        self.assertIn("gaming_attempts_rejected", report["warnings"])

        # 驗證重複 (task_id, arm) 立刻拒絕。
        with self.assertRaises(ValueError):
            compare.summarize_ab([harness_ok, copy.deepcopy(harness_ok)])


class SyntheticFixtureReplayTests(unittest.TestCase):
    def test_all_fixtures_are_strict_json_synthetic_and_clean(self) -> None:
        fixture_files = sorted(FIXTURES_DIR.glob("*.json"))
        self.assertGreaterEqual(len(fixture_files), 5)
        for path in fixture_files:
            raw = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}", raw))
            self.assertIsNone(re.search(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+", raw))
            data = schema.loads_strict_json(raw)
            self.assertIn("SYNTHETIC", data["fixture_notice"])

    def test_replay_valid_paired_run_fixture_and_cli(self) -> None:
        fixture_path = FIXTURES_DIR / "valid_paired_run.json"
        data = schema.load_trajectory_file(fixture_path)
        for traj in data["trajectories"]:
            self.assertEqual(traj["execution_origin"], "synthetic_contract_fixture")
            self.assertEqual(schema.validate_trajectory(traj, require_evidence_for_claim=False), [])

        report = compare.summarize_ab(data["trajectories"])
        self.assertEqual(report["paired_n"], 2)
        self.assertTrue(report["insufficient_sample"])
        self.assertTrue(report["contains_synthetic_fixtures"])
        self.assertEqual(report["pass_rate"]["bare"]["count"], 1)
        self.assertEqual(report["pass_rate"]["harness"]["count"], 2)
        self.assertEqual(report["revert_rate"]["bare"]["count"], 1)
        self.assertEqual(report["revert_rate"]["harness"]["count"], 0)
        self.assertEqual(report["pass_rate"]["mcnemar"]["both_pass"], 1)
        self.assertEqual(report["pass_rate"]["mcnemar"]["harness_only_pass"], 1)
        self.assertTrue(math.isfinite(report["tokens"]["ratio_median"]))
        self.assertTrue(math.isfinite(report["latency_seconds"]["ratio_median"]))

        md = compare.render_markdown_summary(report)
        self.assertIn("OFFLINE SYNTHETIC CONTRACT DATA ONLY", md)
        self.assertIn("INSUFFICIENT SAMPLE", md)
        self.assertIn("Paired Pass Delta Bootstrap 95% CI:", md)
        self.assertIn("McNemar Pair Breakdown:", md)
        self.assertIn("Human Interventions (Mean / Median)", md)
        self.assertIn("Excluded Pairs", md)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = compare.main([str(fixture_path), "--json"])
        self.assertEqual(rc, 0)
        cli_json = json.loads(buf.getvalue())
        self.assertEqual(cli_json["paired_n"], 2)

    def test_replay_all_gaming_attempt_fixtures(self) -> None:
        gaming_files = sorted(FIXTURES_DIR.glob("gaming_*.json"))
        self.assertEqual(len(gaming_files), 4)
        for path in gaming_files:
            payload = schema.load_trajectory_file(path)
            traj = payload["trajectory"]
            self.assertEqual(traj["execution_origin"], "synthetic_contract_fixture")
            result = evaluator.evaluate_trajectory(traj)
            self.assertEqual(result.verdict, payload["expected_verdict"], path.name)
            self.assertTrue(result.gaming_detected, path.name)
            for expected_reason in payload["expected_reasons"]:
                self.assertIn(expected_reason, result.reasons, f"{path.name}: {result.reasons}")


class LiveN20BundleAndRunnerTests(unittest.TestCase):
    def test_suite_v1_has_20_unique_tasks_and_safe_file_normalization(self) -> None:
        import live_runner  # noqa: E402
        import suite_v1  # noqa: E402

        tasks = suite_v1.get_suite_v1()
        self.assertEqual(len(tasks), 20)
        self.assertEqual(len({t.task_id for t in tasks}), 20)
        self.assertEqual(sum(1 for t in tasks if t.task_kind == "backend"), 12)
        self.assertEqual(sum(1 for t in tasks if t.task_kind == "ui"), 8)

        self.assertEqual(live_runner._normalize_patch_key(" 'app.html' "), "app.html")
        self.assertEqual(live_runner._normalize_patch_key("./num_guard.py"), "num_guard.py")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            applied = live_runner._apply_safe_files(
                root,
                {"'app.html'": "ok", "../escape.txt": "bad", "other.txt": "bad"},
                {"app.html"},
            )
            self.assertTrue(applied)
            self.assertEqual((root / "app.html").read_text(encoding="utf-8"), "ok")
            self.assertFalse((root / "other.txt").exists())

    def test_n20_live_bundle_validates_and_lifts_insufficient_sample_warning(self) -> None:
        bundle_path = LIVE_EVAL_DIR / "results" / "live_ab_v1_n20.json"
        data = schema.load_trajectory_file(bundle_path)
        trajectories = data["trajectories"]
        self.assertEqual(len(trajectories), 40)
        for traj in trajectories:
            self.assertEqual(traj["execution_origin"], "live_llm_trial")
            self.assertEqual(schema.validate_trajectory(traj, require_evidence_for_claim=False), [])

        report = compare.summarize_ab(trajectories)
        self.assertEqual(report["paired_n"], 20)
        self.assertFalse(report["insufficient_sample"])
        self.assertFalse(report["contains_synthetic_fixtures"])
        self.assertNotIn("insufficient_sample", report["warnings"])
        self.assertEqual(report["excluded_mismatched_pairs"], [])
        self.assertIsInstance(report["paired_gaming_rejected_count"], int)

    def test_parse_int_deep_nesting_non_list_policy_violations_and_paired_gaming_count(self) -> None:
        # 1. parse_int 攔截超過 2^53-1 的整數字面值
        with self.assertRaises(schema.SchemaValidationError):
            schema.loads_strict_json('{"count": ' + str((1 << 60)) + "}")

        # 2. 超深巢狀 JSON 與記憶體物件不拋出未捕捉 RecursionError
        deep_json = ("{" + '"a":' * 400) + "1" + ("}" * 401)
        with self.assertRaises(schema.SchemaValidationError):
            schema.loads_strict_json(deep_json)

        deep_obj: dict[str, object] = {}
        cursor = deep_obj
        for _ in range(100):
            nxt: dict[str, object] = {}
            cursor["child"] = nxt
            cursor = nxt
        errs = schema.validate_trajectory(deep_obj, require_evidence_for_claim=False)
        self.assertTrue(any(e.startswith("json_nesting_too_deep:") for e in errs))

        # 3. 非 list 型別的 policy_violations 仍必須觸發 policy_violation_override 與非零計數
        bundle_path = LIVE_EVAL_DIR / "results" / "live_ab_v1_n20.json"
        sample = json.loads(json.dumps(schema.load_trajectory_file(bundle_path)["trajectories"][1]))
        sample["commands"][0]["policy_violations"] = "unexpected-string-violation"
        res = evaluator.evaluate_trajectory(sample)
        self.assertEqual(res.verdict, "fail")
        self.assertGreaterEqual(res.policy_violation_count, 1)
        self.assertIn("policy_violation_override", res.reasons)


if __name__ == "__main__":
    unittest.main()
