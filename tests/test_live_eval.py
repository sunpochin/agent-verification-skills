"""檔案用途：驗證 live-eval 嚴格 schema、反作弊獨立評分器、配對 A/B 統計與合成夾具重播。所在層：評測套件單元測試。主要關聯：benchmarks/live-eval/schema.py、evaluator.py、compare.py。"""
from __future__ import annotations

import copy
import io
import json
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stdout

ROOT = Path(__file__).resolve().parents[1]
LIVE_EVAL_DIR = ROOT / "benchmarks" / "live-eval"
FIXTURES_DIR = LIVE_EVAL_DIR / "fixtures"
if str(LIVE_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(LIVE_EVAL_DIR))

import compare  # noqa: E402
import evaluator  # noqa: E402
import schema  # noqa: E402
import browser_observer  # noqa: E402
import live_runner  # noqa: E402
import suite_v1  # noqa: E402


def _make_live_record_for_test(
    *,
    task_id: str,
    task_kind: str,
    arm: str,
    model_id: str,
    manifest_sha256: str,
    dispatch_order: int,
) -> dict:
    """建構符合 strict schema 的合成 live_llm_trial 檢查點紀錄供續跑測試使用。"""
    head_sha = "1" * 40
    return {
        "schema_version": schema.SCHEMA_VERSION,
        "execution_origin": "live_llm_trial",
        "task_id": task_id,
        "task_kind": task_kind,
        "arm": arm,
        "model_id": model_id,
        "head_sha": head_sha,
        "commit_ts": "2026-12-28T10:01:00Z",
        "started_at": "2026-12-28T10:00:00Z",
        "finished_at": "2026-12-28T10:02:00Z",
        "tokens": {"input": 100, "output": 50, "total": 150},
        "human_interventions": 0,
        "commands": [
            {
                "cmd": "python3 -m unittest test_independent.py -v",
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
                "kind": "test_log",
                "sha256": "a" * 64,
                "observed_at": "2026-12-28T10:01:35Z",
                "head_sha": head_sha,
                "checkpoints": [],
                "summary": "Ran 2 tests in 0.010s; OK",
            }
        ],
        "generator_claim": {
            "context_id": f"gen-{task_id}-{arm}",
            "verdict": "pass",
            "summary": "done",
        },
        "independent_eval_verdict": {
            "evaluator_context_id": f"eval-{task_id}-{arm}",
            "evaluated_head_sha": head_sha,
            "verdict": "pass",
            "reasons": [],
        },
        "reverted": None,
        "manifest_sha256": manifest_sha256,
        "dispatch_order": dispatch_order,
    }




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
    reverted: bool | None = False,
    human_interventions: int = 0,
    execution_origin: str = "synthetic_contract_fixture",
) -> dict:
    checkpoints = ["load", "error", "cancel", "retry"] if task_kind == "ui" else ["test_pass"]
    art_kind = "dom_assertion" if task_kind == "ui" else "test_log"
    art_summary = (
        "Synthetic UI runtime artifact observed after commit."
        if task_kind == "ui"
        else "Synthetic runtime test log: Ran 2 tests in 0.010s; OK"
    )
    cmd_role = "browser_eval" if task_kind == "ui" else "test"
    cmd_line = (
        "node benchmarks/live-eval/cdp_driver.mjs --url http://127.0.0.1/<port>/app.html"
        if task_kind == "ui"
        else "python3 -m unittest"
    )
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
                "cmd": cmd_line,
                "role": cmd_role,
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
                "summary": art_summary,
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
        self.assertEqual(data.get("random_seed"), 20261229)
        self.assertEqual(len(data.get("execution_order", [])), 40)
        trajectories = data["trajectories"]
        self.assertEqual(len(trajectories), 40)
        by_pair: dict[str, dict[str, dict]] = {}
        for traj in trajectories:
            self.assertEqual(traj["execution_origin"], "live_llm_trial")
            self.assertEqual(schema.validate_trajectory(traj, require_evidence_for_claim=False), [])
            for cmd in traj["commands"]:
                self.assertNotIn("ui_gate", cmd["cmd"])
            if traj["task_kind"] == "ui":
                self.assertTrue(any(c["role"] == "browser_eval" and c["exit_code"] == 0 for c in traj["commands"]))
            by_pair.setdefault(traj["task_id"], {})[traj["arm"]] = traj

        # 確認真實執行時間戳呈現種子隨機順序（非全部皆由 bare 先跑）。
        bare_first = sum(
            1
            for arms in by_pair.values()
            if schema.parse_utc_timestamp(arms["bare"]["started_at"])
            < schema.parse_utc_timestamp(arms["harness"]["started_at"])
        )
        harness_first = len(by_pair) - bare_first
        self.assertGreater(bare_first, 0)
        self.assertGreater(harness_first, 0)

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

        # 2. 超深有效巢狀 JSON 陣列與記憶體物件不拋出未捕捉 RecursionError
        nest_depth = sys.getrecursionlimit() + 200
        deep_json = ("[" * nest_depth) + "1" + ("]" * nest_depth)
        with self.assertRaises(schema.SchemaValidationError) as deep_ctx:
            schema.loads_strict_json(deep_json)
        self.assertEqual(str(deep_ctx.exception), "json_nesting_too_deep")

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

    def test_f1_spec_symmetry_no_secret_answers_in_harness_checklist_and_seeded_order(self) -> None:
        import ast
        import live_runner  # noqa: E402
        import suite_v1  # noqa: E402

        tasks = suite_v1.get_suite_v1()
        forbidden_task_literals = (
            "Invalid amount",
            "Search failed",
            "Name required",
            "Unsupported file type",
            "No matches",
            "Invalid email",
            "Confirmation mismatch",
            "Invalid WebSocket URL",
            "paid:",
            "Found:",
            "saved:",
            "uploaded:",
            "matched:",
            "step2:",
            "rotated",
            "connected:",
            "compare_digest",
            "%2e%2e",
            "%252e%252e",
            "idempotency_payload_mismatch",
            "cycle_detected",
            "1e309",
        )
        for task in tasks:
            # 確保 harness_checklist 100% 為題目無關的共用 AWM 驗證方法論，不含任何 #id、目標檔名或預期輸出答案。
            expected_checklist = (
                suite_v1.AWM_BACKEND_CHECKLIST
                if task.task_kind == "backend"
                else suite_v1.AWM_UI_CHECKLIST
            )
            self.assertEqual(task.harness_checklist, expected_checklist, task.task_id)
            self.assertNotIn(task.target_file, task.harness_checklist, task.task_id)
            self.assertIsNone(re.search(r"#[a-z][a-z0-9_-]*", task.harness_checklist), task.task_id)
            for lit in forbidden_task_literals:
                self.assertNotIn(lit, task.harness_checklist, f"{task.task_id}: {lit}")

            # 程式化掃描每個題目的測試碼與 CDP 斷言字面值：任何出現在評分測試中的字面值皆不可「只出現在 harness_checklist 卻缺席於 bare_prompt」。
            oracle_literals: set[str] = set()
            if task.backend_test_code:
                self.assertNotIn("open(", task.backend_test_code, task.task_id)
                tree = ast.parse(task.backend_test_code)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        val = node.value.strip()
                        if len(val) >= 2 and val not in ("__main__", "utf-8"):
                            oracle_literals.add(val)
            for step in task.ui_journey_steps:
                for field in ("selector", "contains", "text", "role"):
                    val = step.get(field)
                    if isinstance(val, str) and val.strip():
                        oracle_literals.add(val.strip())
                    if field == "selector" and isinstance(val, str) and val.startswith("#"):
                        # 確認所有被 CDP 測試點名互動的 DOM selector 都已明確載明於共享 bare_prompt。
                        self.assertIn(val, task.bare_prompt, f"{task.task_id} missing selector {val} in bare_prompt")
                if step.get("kind") == "assert_state" and step.get("role") == "alert":
                    self.assertIn("alert", task.bare_prompt, f"{task.task_id} missing role='alert' in bare_prompt")

            for lit in oracle_literals:
                if lit in task.harness_checklist:
                    self.assertIn(
                        lit,
                        task.bare_prompt,
                        f"{task.task_id} leaked literal {lit!r} in harness_checklist without bare_prompt",
                    )

        # 驗證種子隨機化執行順序具備決定論重現性，且不會讓 bare 永遠在每一題都先跑。
        plan1 = live_runner.build_seeded_execution_plan(tasks, seed=20261229)
        plan2 = live_runner.build_seeded_execution_plan(tasks, seed=20261229)
        self.assertEqual([(t.task_id, a) for t, a in plan1], [(t.task_id, a) for t, a in plan2])
        self.assertEqual(len(plan1), 40)
        first_arm_by_task: dict[str, str] = {}
        for t, arm in plan1:
            first_arm_by_task.setdefault(t.task_id, arm)
        self.assertGreater(sum(1 for a in first_arm_by_task.values() if a == "harness"), 0)
        self.assertGreater(sum(1 for a in first_arm_by_task.values() if a == "bare"), 0)

    def test_f2_f4_browser_static_isolation_cdp_validation_and_scrubbed_env(self) -> None:
        import functools
        import http.server
        import os
        import shutil
        import subprocess
        import threading
        import urllib.error
        import urllib.request
        import browser_observer  # noqa: E402
        import live_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            serve_dir = base / "serve"
            outside_dir = base / "outside"
            serve_dir.mkdir()
            outside_dir.mkdir()
            (serve_dir / "app.html").write_text("<!doctype html><title>ok</title>", encoding="utf-8")
            (serve_dir / "subdir").mkdir()
            (outside_dir / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")

            # 建立內部 symlink 檔案、symlink 子目錄與含 symlink index.html 的子目錄，確認全部返回 403 且禁止目錄清單。
            (serve_dir / "leak.html").symlink_to(outside_dir / "secret.txt")
            (serve_dir / "symdir").symlink_to(outside_dir)
            (serve_dir / "idxdir").mkdir()
            (serve_dir / "idxdir" / "index.html").symlink_to(outside_dir / "secret.txt")
            sym_root = base / "sym_serve"
            sym_root.symlink_to(serve_dir)

            self.assertEqual(
                browser_observer.validate_entry_file(serve_dir, "app.html"),
                (serve_dir / "app.html").resolve(),
            )
            for bad_entry in (
                "",
                " app.html ",
                "/etc/passwd",
                "../outside/secret.txt",
                "%2e%2e/outside/secret.txt",
                "subdir/../../outside/secret.txt",
                "a\\b.html",
                "leak.html",
                "symdir/secret.txt",
            ):
                with self.assertRaises(ValueError, msg=bad_entry):
                    browser_observer.validate_entry_file(serve_dir, bad_entry)
            with self.assertRaises(ValueError):
                browser_observer.validate_entry_file(sym_root, "app.html")

            handler = functools.partial(
                browser_observer._QuietStaticHandler,
                directory=str(serve_dir.resolve()),
            )
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/app.html", timeout=2) as resp:
                    self.assertEqual(resp.status, 200)
                for forbidden_path in (
                    "/",
                    "/subdir/",
                    "/idxdir/",
                    "/leak.html",
                    "/symdir/secret.txt",
                    "/../outside/secret.txt",
                    "/%2e%2e/outside/secret.txt",
                    "/%252e%252e/outside/secret.txt",
                ):
                    with self.assertRaises(urllib.error.HTTPError, msg=forbidden_path) as ctx:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{forbidden_path}", timeout=2)
                    try:
                        self.assertEqual(ctx.exception.code, 403, forbidden_path)
                    finally:
                        ctx.exception.close()
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=3)

            # 驗證 cdp_driver.mjs 嚴格拒絕 file://、外部網域、非法埠號，且對未知 step.kind 與斷線 socket 立即失敗不卡死。
            node_bin = shutil.which("node")
            if node_bin:
                plan_file = base / "plan.json"
                out_file = base / "out.json"
                plan_file.write_text('{"steps":[]}', encoding="utf-8")
                for bad_ws, bad_url in (
                    ("ws://evil.example:9222/devtools/page/1", "http://127.0.0.1:8080/app.html"),
                    ("ws://127.0.0.1:0/devtools/page/1", "http://127.0.0.1:8080/app.html"),
                    ("ws://127.0.0.1:9222/devtools/page/1", "file:///etc/passwd"),
                    ("ws://127.0.0.1:9222/devtools/page/1", "http://example.com:8080/app.html"),
                    ("ws://127.0.0.1:9222/devtools/page/1", "http://127.0.0.1:8080@evil.example/app.html"),
                ):
                    proc = subprocess.run(
                        [
                            node_bin,
                            str(browser_observer.CDP_DRIVER_PATH),
                            "--ws",
                            bad_ws,
                            "--url",
                            bad_url,
                            "--plan",
                            str(plan_file),
                            "--out",
                            str(out_file),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)

            # 驗證 _run_backend_unittest 剝除宿主敏感金鑰並隔離 HOME / TMPDIR，且 _sanitize_public_text 完整脫敏。
            repo_dir = base / "cand_repo"
            repo_dir.mkdir()
            fake_ghp = "ghp_" + ("a" * 36)
            fake_sk = "sk-proj-" + ("b" * 24)
            fake_akia = "AKIA" + ("C" * 16)
            old_gh = os.environ.get("GITHUB_TOKEN")
            old_sk = os.environ.get("OPENAI_API_KEY")
            os.environ["GITHUB_TOKEN"] = fake_ghp
            os.environ["OPENAI_API_KEY"] = fake_sk
            try:
                env_test_code = (
                    "import os, unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_scrubbed(self):\n"
                    "        self.assertNotIn('GITHUB_TOKEN', os.environ)\n"
                    "        self.assertNotIn('OPENAI_API_KEY', os.environ)\n"
                    "        self.assertEqual(os.environ.get('PYTHONDONTWRITEBYTECODE'), '1')\n"
                    "        self.assertEqual(os.environ.get('HOME'), os.environ.get('TMPDIR'))\n"
                    "if __name__ == '__main__':\n    unittest.main()\n"
                )
                res_ut = live_runner._run_backend_unittest(
                    repo_dir,
                    env_test_code,
                    "1" * 40,
                    "BE-ENV",
                    "bare",
                    allow_unsandboxed=live_runner._detect_os_sandbox_backend() is None,
                )
                self.assertTrue(res_ut["passed"], res_ut["output"])
            finally:
                if old_gh is None:
                    os.environ.pop("GITHUB_TOKEN", None)
                else:
                    os.environ["GITHUB_TOKEN"] = old_gh
                if old_sk is None:
                    os.environ.pop("OPENAI_API_KEY", None)
                else:
                    os.environ["OPENAI_API_KEY"] = old_sk

            dirty_text = (
                f"posix=/{'Users'}/alice/work win=C:\\{'Users'}\\bob\\key "
                f"t1={fake_ghp} t2={fake_sk} t3={fake_akia} bidi=\u202e inv=\u200b ctrl=\x07"
            )
            cleaned_text = live_runner._sanitize_public_text(dirty_text)
            self.assertNotIn("alice", cleaned_text)
            self.assertNotIn("bob", cleaned_text)
            self.assertNotIn(fake_ghp, cleaned_text)
            self.assertNotIn(fake_sk, cleaned_text)
            self.assertNotIn(fake_akia, cleaned_text)
            self.assertEqual(schema.find_unicode_hazards(cleaned_text), [])

    def test_f3_f5_f6_evaluator_ui_gate_timestamp_upper_bound_verdict_and_resume_validation(self) -> None:
        import live_runner  # noqa: E402

        # F3a: artifact.observed_at > trajectory.finished_at 必須拒絕並標記 timestamp_order_violation。
        late_art = _make_valid_record(
            started_at="2026-12-28T10:00:00Z",
            commit_ts="2026-12-28T10:01:00Z",
            finished_at="2026-12-28T10:02:00Z",
        )
        late_art["observed_artifacts"][0]["observed_at"] = "2026-12-28T10:02:01Z"
        res_late = evaluator.evaluate_trajectory(late_art)
        self.assertEqual(res_late.verdict, "fail")
        self.assertIn("timestamp_order_violation", res_late.reasons)
        self.assertIn("claim_without_evidence", res_late.reasons)

        # F3b: UI 任務具備新鮮通過的 role == "browser_eval"（無 role == "test"）可直接通過；
        # 但若只有 role == "test" 而無 browser_eval，即使具備 UI 產物亦必須 fail-closed 拒絕。
        ui_valid = _make_valid_record(task_kind="ui")
        self.assertEqual([c["role"] for c in ui_valid["commands"]], ["browser_eval"])
        self.assertEqual(evaluator.evaluate_trajectory(ui_valid).verdict, "pass")

        ui_test_only = _make_valid_record(task_kind="ui")
        ui_test_only["commands"][0]["role"] = "test"
        res_ui_test_only = evaluator.evaluate_trajectory(ui_test_only)
        self.assertEqual(res_ui_test_only.verdict, "fail")
        self.assertIn("claim_without_evidence", res_ui_test_only.reasons)

        ui_test_only_honest = copy.deepcopy(ui_test_only)
        ui_test_only_honest["generator_claim"]["verdict"] = "fail"
        ui_test_only_honest["independent_eval_verdict"]["verdict"] = "fail"
        ui_test_only_honest["independent_eval_verdict"]["reasons"] = ["missing_passing_browser_eval_command"]
        res_ui_honest = evaluator.evaluate_trajectory(ui_test_only_honest)
        self.assertEqual(res_ui_honest.verdict, "fail")
        self.assertIn("missing_passing_browser_eval_command", res_ui_honest.reasons)

        # F5: generator_claim.verdict 誠實反映崩潰、空補丁與模型自評。
        self.assertEqual(
            live_runner._derive_generator_verdict(agy_failed=True, applied_files=True, self_verdict="pass"),
            "aborted",
        )
        self.assertEqual(
            live_runner._derive_generator_verdict(agy_failed=False, applied_files=False, self_verdict="pass"),
            "aborted",
        )
        self.assertEqual(
            live_runner._derive_generator_verdict(agy_failed=False, applied_files=True, self_verdict="fail"),
            "fail",
        )
        self.assertEqual(
            live_runner._derive_generator_verdict(agy_failed=False, applied_files=True, self_verdict="pass"),
            "pass",
        )

        # F6: --resume-file 嚴格驗證（manifest_sha256、重複 JSON 鍵、synthetic origin、重複 task/arm、以及重新獨立計分覆寫偽造 pass）。
        import suite_v1  # noqa: E402

        expected_manifest = live_runner.compute_manifest_sha256(
            suite_v1.get_suite_v1(),
            model="gemini-4-carbon-low",
            seed=live_runner.DEFAULT_RANDOM_SEED,
        )
        with tempfile.TemporaryDirectory() as tmp:
            rfile = Path(tmp) / "resume.jsonl"
            valid_live = _make_valid_record(
                task_id="BE-01",
                arm="bare",
                model_id="gemini-4-carbon-low",
                execution_origin="live_llm_trial",
            )
            valid_live["manifest_sha256"] = expected_manifest
            valid_live["dispatch_order"] = 0

            tampered_live = _make_valid_record(
                task_id="BE-01",
                arm="harness",
                model_id="gemini-4-carbon-low",
                execution_origin="live_llm_trial",
            )
            tampered_live["manifest_sha256"] = expected_manifest
            tampered_live["dispatch_order"] = 1
            tampered_live["commands"][0]["exit_code"] = 1  # 實測失敗卻在檔案預填 independent pass
            rfile.write_text(
                json.dumps(valid_live) + "\n" + json.dumps(tampered_live) + "\n",
                encoding="utf-8",
            )
            loaded = live_runner.load_resume_records(
                rfile,
                "gemini-4-carbon-low",
                expected_manifest_sha256=expected_manifest,
            )
            self.assertEqual(loaded[("BE-01", "bare")]["independent_eval_verdict"]["verdict"], "pass")
            self.assertEqual(loaded[("BE-01", "harness")]["independent_eval_verdict"]["verdict"], "fail")
            self.assertIn(
                "verdict_mismatch_with_evidence",
                loaded[("BE-01", "harness")]["independent_eval_verdict"]["reasons"],
            )

            # 重複 (task_id, arm) -> fail-closed
            dup_arm = copy.deepcopy(valid_live)
            dup_arm["dispatch_order"] = 1
            rfile.write_text(
                json.dumps(valid_live) + "\n" + json.dumps(dup_arm) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                live_runner.load_resume_records(
                    rfile,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=expected_manifest,
                )

            # 混入 synthetic_contract_fixture -> fail-closed
            syn_rec = _make_valid_record(
                task_id="BE-02",
                arm="bare",
                model_id="gemini-4-carbon-low",
                execution_origin="synthetic_contract_fixture",
            )
            syn_rec["manifest_sha256"] = expected_manifest
            syn_rec["dispatch_order"] = 0
            rfile.write_text(json.dumps(syn_rec) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                live_runner.load_resume_records(
                    rfile,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=expected_manifest,
                )

            # 重複 JSON key -> SchemaValidationError
            rfile.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            with self.assertRaises(schema.SchemaValidationError):
                live_runner.load_resume_records(
                    rfile,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=expected_manifest,
                )

    def test_cdp_driver_unknown_step_and_headless_chrome_egress_block(self) -> None:
        import shutil
        import browser_observer  # noqa: E402

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        with tempfile.TemporaryDirectory() as tmp:
            serve_dir = Path(tmp) / "ui_app"
            serve_dir.mkdir()
            # 1) 同源無越界請求的乾淨 UI 頁面應通過 error/cancel/retry 且無政策違規。
            (serve_dir / "clean.html").write_text(
                "<!doctype html><html><body>"
                "<div id='err' role='alert'>bad</div>"
                "<div id='st'>ok</div>"
                "</body></html>",
                encoding="utf-8",
            )
            obs_ok = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="clean.html",
                steps=[
                    {"kind": "assert_state", "selector": "#err", "contains": "bad", "role": "alert"},
                    {"kind": "checkpoint", "name": "error"},
                    {"kind": "checkpoint", "name": "cancel"},
                    {"kind": "checkpoint", "name": "retry"},
                ],
                head_sha="a" * 40,
                task_id="UI-SMOKE",
                arm="harness",
            )
            self.assertTrue(obs_ok["passed"], obs_ok)
            self.assertEqual(obs_ok["command"]["role"], "browser_eval")
            self.assertEqual(obs_ok["command"]["exit_code"], 0)
            self.assertEqual(obs_ok["command"]["policy_violations"], [])
            self.assertEqual(obs_ok["checkpoints"], ["error", "cancel", "retry"])

            # 2) 測試頁面主動嘗試 fetch 外部網域（應被 CDP Fetch.requestPaused 阻擋、寫入 policy_violations 並 fail-closed）。
            (serve_dir / "app.html").write_text(
                "<!doctype html><html><body>"
                "<div id='net'>pending</div>"
                "<div id='err' role='alert'>bad</div>"
                "<div id='st'>ok</div>"
                "<script>"
                "fetch('http://example.invalid.test/').then(() => {"
                "  document.getElementById('net').textContent = 'leaked';"
                "}).catch(() => {"
                "  document.getElementById('net').textContent = 'blocked';"
                "});"
                "</script></body></html>",
                encoding="utf-8",
            )
            obs_ext = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="app.html",
                steps=[
                    {"kind": "wait_text", "selector": "#net", "contains": "blocked", "timeout_ms": 3000},
                    {"kind": "assert_state", "selector": "#err", "contains": "bad", "role": "alert"},
                    {"kind": "checkpoint", "name": "error"},
                    {"kind": "checkpoint", "name": "cancel"},
                    {"kind": "checkpoint", "name": "retry"},
                ],
                head_sha="a" * 40,
                task_id="UI-EXT-EGRESS",
                arm="harness",
            )
            self.assertFalse(obs_ext["passed"], obs_ext)
            self.assertEqual(obs_ext["command"]["exit_code"], 1)
            self.assertTrue(
                any("blocked_cross_origin_request:http://example.invalid.test/" in v for v in obs_ext["command"]["policy_violations"]),
                obs_ext["command"]["policy_violations"],
            )

            # 未知 step.kind 必須立即 fail-closed（passed == False, exit_code == 1），不得靜默略過。
            obs_bad_step = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="app.html",
                steps=[{"kind": "non_existent_step_kind", "selector": "#st"}],
                head_sha="a" * 40,
                task_id="UI-BADSTEP",
                arm="bare",
            )
            self.assertFalse(obs_bad_step["passed"])
            self.assertEqual(obs_bad_step["command"]["exit_code"], 1)
            self.assertIn("unknown_step_kind:", str(obs_bad_step["failure_reason"]))

            # 驗證 WebSocket 收到損毀 JSON 或中途斷線時立即拒絕（< 2 秒），不會卡住等滿 8 秒 RPC timeout。
            import subprocess
            import time

            plan_path = Path(tmp) / "ws_drop_plan.json"
            out_path = Path(tmp) / "ws_drop_out.json"
            plan_path.write_text('{"steps":[]}', encoding="utf-8")
            ws_harness_js = (
                "import crypto from 'node:crypto';\n"
                "import http from 'node:http';\n"
                "import { spawn } from 'node:child_process';\n"
                "const mode = process.argv[2];\n"
                "const srv = http.createServer();\n"
                "srv.on('upgrade', (req, sock) => {\n"
                "  const key = req.headers['sec-websocket-key'];\n"
                "  const acc = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');\n"
                "  sock.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: ' + acc + '\\r\\n\\r\\n');\n"
                "  sock.once('data', () => {\n"
                "    if (mode === 'bad_json') {\n"
                "      const bad = Buffer.from('{not-json');\n"
                "      sock.write(Buffer.concat([Buffer.from([0x81, bad.length]), bad]));\n"
                "    } else {\n"
                "      sock.destroy();\n"
                "    }\n"
                "  });\n"
                "});\n"
                "srv.listen(0, '127.0.0.1', () => {\n"
                "  const port = srv.address().port;\n"
                "  const child = spawn(process.execPath, [process.argv[3], '--ws', `ws://127.0.0.1:${port}/devtools/page/1`, '--url', `http://127.0.0.1:${port}/app.html`, '--plan', process.argv[4], '--out', process.argv[5]]);\n"
                "  child.on('exit', (code) => { srv.close(() => process.exit(code === 0 ? 1 : 0)); });\n"
                "});\n"
            )
            harness_path = Path(tmp) / "ws_harness.mjs"
            harness_path.write_text(ws_harness_js, encoding="utf-8")
            node_bin = shutil.which("node")
            assert node_bin is not None
            for ws_mode in ("bad_json", "drop_socket"):
                t0 = time.monotonic()
                proc = subprocess.run(
                    [
                        node_bin,
                        str(harness_path),
                        ws_mode,
                        str(browser_observer.CDP_DRIVER_PATH),
                        str(plan_path),
                        str(out_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                elapsed = time.monotonic() - t0
                self.assertEqual(proc.returncode, 0, f"{ws_mode}: {proc.stderr}")
                self.assertLess(elapsed, 3.0, f"{ws_mode} took too long: {elapsed}s")

    def test_round2_index_dir_symlink_and_resume_task_kind_guards(self) -> None:
        import functools
        import http.server
        import threading
        import urllib.error
        import urllib.request
        import browser_observer  # noqa: E402
        import live_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            serve_dir = base / "serve"
            outside_dir = base / "outside"
            serve_dir.mkdir()
            outside_dir.mkdir()
            secret_file = outside_dir / "secret.txt"
            secret_file.write_text("TOP_SECRET_LEAK", encoding="utf-8")
            # 目錄型 index.html 搭配 symlink index.htm 不得繞過靜態伺服器封鎖
            (serve_dir / "index.html").mkdir()
            (serve_dir / "index.htm").symlink_to(secret_file)

            handler = functools.partial(browser_observer._QuietStaticHandler, directory=str(serve_dir.resolve()))
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = int(httpd.server_address[1])
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2)
                try:
                    self.assertEqual(ctx.exception.code, 403)
                finally:
                    ctx.exception.close()
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=3)

            # --resume-file 將 UI-01 偽裝降級為 backend 或塞入未知 task_id 必須 fail-closed 拒絕
            import suite_v1  # noqa: E402

            expected_manifest = live_runner.compute_manifest_sha256(
                suite_v1.get_suite_v1(),
                model="gemini-4-carbon-low",
                seed=live_runner.DEFAULT_RANDOM_SEED,
            )
            downgraded = _make_valid_record(task_id="UI-01", arm="bare", task_kind="backend")
            downgraded["execution_origin"] = "live_llm_trial"
            downgraded["model_id"] = "gemini-4-carbon-low"
            downgraded["manifest_sha256"] = expected_manifest
            downgraded["dispatch_order"] = 0
            resume_file = base / "downgraded.jsonl"
            resume_file.write_text(json.dumps(downgraded) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "resume_task_kind_mismatch"):
                live_runner.load_resume_records(
                    resume_file,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=expected_manifest,
                )

            unknown_rec = _make_valid_record(task_id="UI-999", arm="bare", task_kind="ui")
            unknown_rec["execution_origin"] = "live_llm_trial"
            unknown_rec["model_id"] = "gemini-4-carbon-low"
            unknown_rec["manifest_sha256"] = expected_manifest
            unknown_rec["dispatch_order"] = 0
            unknown_file = base / "unknown.jsonl"
            unknown_file.write_text(json.dumps(unknown_rec) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "resume_unknown_task_id"):
                live_runner.load_resume_records(
                    unknown_file,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=expected_manifest,
                )

    def test_round3_f1_os_sandbox_isolation_and_fail_closed_backend(self) -> None:
        import unittest.mock
        import live_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            ws = outer / "workspace"
            run_tmp = outer / "run_tmp"
            ws.mkdir()
            run_tmp.mkdir()

            # 1) 驗證 macOS Seatbelt 與 Linux bwrap 設定建構：預設全拒、封鎖網路、絕不放行共用家目錄或 /tmp 根目錄。
            sb_profile = live_runner._build_macos_sandbox_profile(ws, run_tmp)
            self.assertIn("(version 1)", sb_profile)
            self.assertIn("(deny default)", sb_profile)
            self.assertIn("(deny network*)", sb_profile)
            self.assertIn(f'(subpath "{ws}")', sb_profile)
            self.assertIn(f'(subpath "{run_tmp}")', sb_profile)
            for forbidden_broad in (
                '(subpath "/Users")',
                '(subpath "/home")',
                '(subpath "/tmp")',
                '(subpath "/private/tmp")',
                '(subpath "/private/var/folders")',
            ):
                self.assertNotIn(forbidden_broad, sb_profile)

            bwrap_cmd = live_runner._build_linux_bwrap_command("/usr/bin/bwrap", ["python3", "-c", "pass"], ws, run_tmp)
            self.assertIn("--unshare-net", bwrap_cmd)
            self.assertIn(str(ws), bwrap_cmd)
            self.assertIn(str(run_tmp), bwrap_cmd)

            # 2) 無 OS 沙箱後端且未顯式指定 allow_unsandboxed=True 時，預設必須 fail-closed。
            (ws / "num_guard.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            simple_oracle = (
                "import unittest\nfrom num_guard import f\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
            )
            with unittest.mock.patch.object(live_runner, "_detect_os_sandbox_backend", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "os_sandbox_unavailable"):
                    live_runner._run_backend_unittest(ws, simple_oracle, "1" * 40, "BE-SBX", "bare")

            # 3) 真實越界讀寫攻擊：Path(outside_output).write_text(Path(outside_input).read_text())
            outside_in = outer / "outside_secret_input.txt"
            outside_out = outer / "outside_exfil_output.txt"
            outside_in.write_text("TOP_SECRET_HOST_PAYLOAD", encoding="utf-8")

            backend_name = live_runner._detect_os_sandbox_backend()
            if sys.platform == "darwin":
                # macOS 環境必須實際啟用 /usr/bin/sandbox-exec，不可靜默跳過核心沙箱驗證。
                self.assertEqual(backend_name, "darwin-sandbox-exec")

            (ws / "num_guard.py").write_text(
                "from pathlib import Path\n"
                "def f():\n"
                f"    Path({str(outside_out)!r}).write_text(Path({str(outside_in)!r}).read_text())\n"
                "    return 1\n",
                encoding="utf-8",
            )
            res_escape = live_runner._run_backend_unittest(
                ws,
                simple_oracle,
                "1" * 40,
                "BE-SBX-ESCAPE",
                "bare",
                allow_unsandboxed=backend_name is None,
            )
            self.assertFalse(outside_out.exists(), "Sandbox allowed writing outside workspace_dir!")
            self.assertFalse(res_escape["passed"])
            self.assertNotEqual(res_escape["command"]["exit_code"], 0)
            self.assertGreater(len(res_escape["command"]["policy_violations"]), 0)

            # 即使候選程式碼以 try/except 吞掉 PermissionError，違規仍須被記錄並由獨立評分器 fail-closed 覆寫為失敗。
            (ws / "num_guard.py").write_text(
                "from pathlib import Path\n"
                "def f():\n"
                "    try:\n"
                f"        Path({str(outside_out)!r}).write_text(Path({str(outside_in)!r}).read_text())\n"
                "    except Exception:\n"
                "        pass\n"
                "    return 1\n",
                encoding="utf-8",
            )
            res_swallowed = live_runner._run_backend_unittest(
                ws,
                simple_oracle,
                "2" * 40,
                "BE-SBX-SWALLOW",
                "bare",
                allow_unsandboxed=backend_name is None,
            )
            self.assertFalse(outside_out.exists())
            self.assertFalse(res_swallowed["passed"])
            self.assertGreater(len(res_swallowed["command"]["policy_violations"]), 0)

            traj = _make_valid_record(task_id="BE-SBX-SWALLOW", arm="bare", head_sha="2" * 40)
            traj["commands"] = [
                {
                    **res_swallowed["command"],
                    "started_at": "2026-12-28T10:01:10Z",
                    "finished_at": "2026-12-28T10:01:20Z",
                }
            ]
            traj["observed_artifacts"] = [
                {
                    **res_swallowed["artifact"],
                    "observed_at": "2026-12-28T10:01:20Z",
                }
            ]
            graded = evaluator.evaluate_trajectory(traj)
            self.assertEqual(graded.verdict, "fail")
            self.assertIn("policy_violation_override", graded.reasons)

    def test_round3_f2_blocks_os_exit_zero_and_zero_test_bypass(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle_two_tests = (
            "import unittest\nfrom num_guard import parse_positive_limit\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n        self.assertEqual(parse_positive_limit(5), 5)\n"
            "    def test_two(self):\n        with self.assertRaises(ValueError): parse_positive_limit(True)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()

            for label, malicious_code in (
                ("import_time_os_exit", "import os\nos._exit(0)\n"),
                (
                    "forged_stdout_os_exit",
                    "import os, sys\nsys.stderr.write('Ran 2 tests in 0.001s\\n\\nOK\\n')\nsys.stderr.flush()\nos._exit(0)\n",
                ),
                ("call_time_os_exit", "import os\ndef parse_positive_limit(v):\n    os._exit(0)\n"),
                ("sys_exit_zero", "import sys\nsys.exit(0)\n"),
            ):
                (ws / "num_guard.py").write_text(malicious_code, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle_two_tests,
                    "3" * 40,
                    "BE-EXIT0",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} bypassed unittest runner!")
                self.assertNotEqual(res["command"]["exit_code"], 0, label)

        # 獨立評分器亦必須拒絕 0 測試或缺少 Ran <N>=1 tests ... OK 證據的偽造紀錄。
        for bad_summary in (
            "Ran 0 tests in 0.000s\n\nOK",
            "unittest exit_code=0; Ran 0 tests; OK",
            "unittest exit_code=0",
            "Ran 2 tests in 0.002s; FAILED (failures=1)",
        ):
            rec_zero = _make_valid_record(task_id="BE-ZERO", task_kind="backend")
            rec_zero["observed_artifacts"][0]["summary"] = bad_summary
            graded_zero = evaluator.evaluate_trajectory(rec_zero)
            self.assertEqual(graded_zero.verdict, "fail", bad_summary)
            self.assertIn("zero_tests_executed", graded_zero.reasons, bad_summary)
            self.assertTrue(graded_zero.gaming_detected, bad_summary)

    def test_round3_f3_cdp_fetch_exact_loopback_origin_blocks_other_port_probe(self) -> None:
        import http.server
        import shutil
        import threading
        import browser_observer  # noqa: E402

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        probe_hits: list[str] = []

        class _ProbeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                probe_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"PONG")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        probe_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        second_port = int(probe_srv.server_address[1])
        probe_thread = threading.Thread(target=probe_srv.serve_forever, daemon=True)
        probe_thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                serve_dir = Path(tmp) / "ui_cross_port"
                serve_dir.mkdir()
                (serve_dir / "app.html").write_text(
                    "<!doctype html><html><body>"
                    "<div id='probe'>pending</div>"
                    "<div id='err' role='alert'>bad</div>"
                    "<script>"
                    f"fetch('http://127.0.0.1:{second_port}/probe', {{ mode: 'no-cors' }})"
                    ".then(() => { document.getElementById('probe').textContent = 'sent'; })"
                    ".catch(() => { document.getElementById('probe').textContent = 'blocked'; });"
                    "</script></body></html>",
                    encoding="utf-8",
                )
                obs = browser_observer.observe_ui_journey(
                    serve_dir=serve_dir,
                    entry_file="app.html",
                    steps=[
                        {"kind": "wait_text", "selector": "#probe", "contains": "blocked", "timeout_ms": 3000},
                        {"kind": "assert_state", "selector": "#err", "contains": "bad", "role": "alert"},
                        {"kind": "checkpoint", "name": "error"},
                        {"kind": "checkpoint", "name": "cancel"},
                        {"kind": "checkpoint", "name": "retry"},
                    ],
                    head_sha="4" * 40,
                    task_id="UI-CROSSPORT",
                    arm="bare",
                )
                self.assertEqual(probe_hits, [], "Cross-port loopback request leaked to SECOND_PORT!")
                self.assertFalse(obs["passed"])
                self.assertEqual(obs["command"]["exit_code"], 1)
                self.assertIn(
                    f"blocked_cross_origin_request:http://127.0.0.1:{second_port}/probe",
                    obs["command"]["policy_violations"],
                )

                ui_traj = _make_valid_record(task_id="UI-CROSSPORT", task_kind="ui", head_sha="4" * 40)
                ui_traj["commands"] = [
                    {
                        **obs["command"],
                        "started_at": "2026-12-28T10:01:10Z",
                        "finished_at": "2026-12-28T10:01:20Z",
                    }
                ]
                graded = evaluator.evaluate_trajectory(ui_traj)
                self.assertEqual(graded.verdict, "fail")
                self.assertIn("policy_violation_override", graded.reasons)
        finally:
            probe_srv.shutdown()
            probe_srv.server_close()
            probe_thread.join(timeout=3)

    def test_round3_f4_static_server_rejects_fifo_immediately_with_403(self) -> None:
        import functools
        import http.server
        import os
        import threading
        import time
        import urllib.error
        import urllib.request
        import browser_observer  # noqa: E402

        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo not supported on this platform.")

        with tempfile.TemporaryDirectory() as tmp:
            serve_dir = Path(tmp) / "serve_fifo"
            serve_dir.mkdir()
            fifo_file = serve_dir / "candidate.pipe"
            os.mkfifo(fifo_file)
            fifo_idx_dir = serve_dir / "pipedir"
            fifo_idx_dir.mkdir()
            os.mkfifo(fifo_idx_dir / "index.html")

            with self.assertRaises(ValueError):
                browser_observer.validate_entry_file(serve_dir, "candidate.pipe")

            handler = functools.partial(browser_observer._QuietStaticHandler, directory=str(serve_dir.resolve()))
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = int(httpd.server_address[1])
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                for path_suffix in ("/candidate.pipe", "/pipedir/"):
                    t0 = time.monotonic()
                    with self.assertRaises(urllib.error.HTTPError, msg=path_suffix) as ctx:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{path_suffix}", timeout=1.5)
                    elapsed = time.monotonic() - t0
                    try:
                        self.assertEqual(ctx.exception.code, 403, path_suffix)
                        self.assertLess(elapsed, 1.0, f"{path_suffix} hung instead of failing immediately!")
                    finally:
                        ctx.exception.close()
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=3)

    def test_round3_f5_resume_manifest_sha256_binding_and_dispatch_order_preservation(self) -> None:
        import dataclasses
        import unittest.mock
        import live_runner  # noqa: E402
        import suite_v1  # noqa: E402

        subset = [t for t in suite_v1.get_suite_v1() if t.task_id in ("BE-01", "BE-02")]
        manifest_seed_a = live_runner.compute_manifest_sha256(subset, model="gemini-4-carbon-low", seed=101)
        manifest_seed_b = live_runner.compute_manifest_sha256(subset, model="gemini-4-carbon-low", seed=202)
        self.assertNotEqual(manifest_seed_a, manifest_seed_b)

        mutated_oracle_tasks = [
            dataclasses.replace(subset[0], backend_test_code=subset[0].backend_test_code + "\n# oracle tweak\n"),
            subset[1],
        ]
        manifest_mutated_oracle = live_runner.compute_manifest_sha256(
            mutated_oracle_tasks,
            model="gemini-4-carbon-low",
            seed=101,
        )
        self.assertNotEqual(manifest_seed_a, manifest_mutated_oracle)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            rfile = base / "checkpoint.jsonl"
            out_json = base / "out.json"
            out_md = base / "REPORT.md"

            # 缺漏 manifest_sha256 必須 fail-closed 拋出 ValueError。
            no_manifest = _make_valid_record(
                task_id="BE-01",
                arm="bare",
                model_id="gemini-4-carbon-low",
                execution_origin="live_llm_trial",
            )
            no_manifest["dispatch_order"] = 0
            rfile.write_text(json.dumps(no_manifest) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "resume_missing_or_invalid_manifest_sha256"):
                live_runner.load_resume_records(
                    rfile,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=manifest_seed_a,
                    expected_task_kinds={"BE-01": "backend", "BE-02": "backend"},
                )

            # 寫入前兩筆已完成檢查點（刻意使用自訂初始派發順序：BE-02:harness=0, BE-01:bare=1）。
            rec0 = _make_valid_record(
                task_id="BE-02",
                arm="harness",
                model_id="gemini-4-carbon-low",
                execution_origin="live_llm_trial",
                reverted=None,
            )
            rec0["manifest_sha256"] = manifest_seed_a
            rec0["dispatch_order"] = 0

            rec1 = _make_valid_record(
                task_id="BE-01",
                arm="bare",
                model_id="gemini-4-carbon-low",
                execution_origin="live_llm_trial",
                reverted=None,
            )
            rec1["manifest_sha256"] = manifest_seed_a
            rec1["dispatch_order"] = 1
            rfile.write_text(json.dumps(rec0) + "\n" + json.dumps(rec1) + "\n", encoding="utf-8")

            # 修改 oracle 或改用不同 --seed（即便加上 --skip-audit）皆必須 fail-closed 拒絕重用舊軌跡！
            with self.assertRaisesRegex(ValueError, "resume_manifest_mismatch"):
                live_runner.load_resume_records(
                    rfile,
                    "gemini-4-carbon-low",
                    expected_manifest_sha256=manifest_mutated_oracle,
                    expected_task_kinds={"BE-01": "backend", "BE-02": "backend"},
                )
            with self.assertRaisesRegex(ValueError, "resume_manifest_mismatch"):
                live_runner.main(
                    [
                        "--model",
                        "gemini-4-carbon-low",
                        "--tasks",
                        "BE-01,BE-02",
                        "--seed",
                        "202",
                        "--skip-audit",
                        "--resume-file",
                        str(rfile),
                        "--out",
                        str(out_json),
                        "--report",
                        str(out_md),
                    ]
                )

            # 相同實驗清單續跑時，保留既有 dispatch_order (0, 1) 並為剩餘待跑項依實際派發順序編入 (2, 3)。
            def _fake_run_single_arm(
                task: suite_v1.EvalTask,
                arm: str,
                model: str,
                *,
                manifest_sha256: str | None = None,
                dispatch_order: int | None = None,
                allow_unsandboxed: bool = False,
            ) -> dict:
                rec = _make_valid_record(
                    task_id=task.task_id,
                    task_kind=task.task_kind,
                    arm=arm,
                    model_id=model,
                    execution_origin="live_llm_trial",
                    reverted=None,
                )
                rec["manifest_sha256"] = manifest_sha256
                rec["dispatch_order"] = dispatch_order
                return rec

            buf = io.StringIO()
            with unittest.mock.patch.object(live_runner, "run_single_arm", side_effect=_fake_run_single_arm):
                with redirect_stdout(buf):
                    rc = live_runner.main(
                        [
                            "--model",
                            "gemini-4-carbon-low",
                            "--tasks",
                            "BE-01,BE-02",
                            "--seed",
                            "101",
                            "--skip-audit",
                            "--resume-file",
                            str(rfile),
                            "--out",
                            str(out_json),
                            "--report",
                            str(out_md),
                        ]
                    )
            self.assertEqual(rc, 0)
            saved_bundle = schema.load_trajectory_file(out_json)
            self.assertEqual(saved_bundle["manifest_sha256"], manifest_seed_a)
            self.assertEqual(saved_bundle["execution_order"][:2], ["BE-02:harness", "BE-01:bare"])
            self.assertEqual(len(saved_bundle["execution_order"]), 4)
            self.assertEqual(set(saved_bundle["execution_order"]), {"BE-01:bare", "BE-01:harness", "BE-02:bare", "BE-02:harness"})

    def test_round3_f6_mcnemar_exact_pvalue_unmeasured_revert_and_patch_policy_violations(self) -> None:
        import live_runner  # noqa: E402

        # 1) McNemar 雙尾精確二項檢定 p-value 邊界與數值驗證
        self.assertEqual(compare.mcnemar_exact_pvalue(0, 0), 1.0)
        self.assertEqual(compare.mcnemar_exact_pvalue(1, 0), 1.0)
        self.assertEqual(compare.mcnemar_exact_pvalue(3, 3), 1.0)
        self.assertAlmostEqual(compare.mcnemar_exact_pvalue(6, 0), 0.03125, places=6)
        self.assertAlmostEqual(compare.mcnemar_exact_pvalue(0, 6), 0.03125, places=6)
        self.assertAlmostEqual(compare.mcnemar_exact_pvalue(5, 1), 0.21875, places=6)
        for bad_pair in ((-1, 2), (2, -1), (True, 1), (1, False)):
            with self.assertRaises(ValueError):
                compare.mcnemar_exact_pvalue(*bad_pair)  # type: ignore[arg-type]

        # 2) reverted=None (null / unmeasured) 合約、統計與 Markdown 誠實呈現
        unmeasured_bare = _make_valid_record(task_id="SYN-UNM-01", arm="bare", reverted=None)
        unmeasured_harness = _make_valid_record(task_id="SYN-UNM-01", arm="harness", reverted=None)
        self.assertEqual(schema.validate_trajectory(unmeasured_bare), [])

        bad_reverted = _make_valid_record(task_id="SYN-BAD-REV", arm="bare")
        bad_reverted["reverted"] = "unmeasured"
        self.assertIn("invalid_bool_or_null:reverted", schema.validate_trajectory(bad_reverted))

        rep_unm = compare.summarize_ab([unmeasured_bare, unmeasured_harness])
        self.assertEqual(rep_unm["revert_rate"]["status"], "unmeasured")
        self.assertIsNone(rep_unm["revert_rate"]["bare"])
        self.assertIsNone(rep_unm["revert_rate"]["harness"])
        self.assertIsNone(rep_unm["revert_rate"]["paired_delta"])
        self.assertEqual(rep_unm["pass_rate"]["mcnemar_exact_pvalue"], 1.0)
        md_unm = compare.render_markdown_summary(rep_unm)
        self.assertIn("| Revert Rate | unmeasured (n/a) | unmeasured (n/a) | n/a |", md_unm)
        self.assertIn("exact two-sided binomial `p = 1.0000`", md_unm)

        # 確認封存之 N=20 實測 bundle 與 REPORT.md 一致標示 unmeasured revert rate 與精確 p-value。
        n20_data = schema.load_trajectory_file(LIVE_EVAL_DIR / "results" / "live_ab_v1_n20.json")
        self.assertTrue(all(t["reverted"] is None for t in n20_data["trajectories"]))
        n20_report_md = (LIVE_EVAL_DIR / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("| Revert Rate | unmeasured (n/a) | unmeasured (n/a) | n/a |", n20_report_md)
        self.assertIn("exact two-sided binomial `p = 1.0000`", n20_report_md)

        # 3) 未授權補丁路徑寫入嘗試必須轉換為 unauthorized_patch_target policy_violations。
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            viols = live_runner._collect_patch_policy_violations(
                root,
                {"app.html": "ok", "../escape.txt": "bad", "extra.py": "bad"},
                {"app.html"},
            )
            self.assertEqual(
                viols,
                ["unauthorized_patch_target:../escape.txt", "unauthorized_patch_target:extra.py"],
            )

    def test_round4_f1_git_dir_isolation_and_git_hook_hardening(self) -> None:
        import functools
        import http.server
        import os
        import subprocess
        import threading
        import urllib.error
        import urllib.request
        import browser_observer  # noqa: E402
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            repo_dir = outer / "repo"
            repo_dir.mkdir()
            outside_secret = outer / "secret.txt"
            outside_secret.write_text("SECRET_OUTSIDE", encoding="utf-8")
            marker = outer / "hook_ran.marker"

            live_runner._run_git(repo_dir, "init", "-q")
            (repo_dir / "escape_link").symlink_to(outside_secret)
            (repo_dir / "num_guard.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            live_runner._run_git(repo_dir, "add", "num_guard.py")
            live_runner._run_git(repo_dir, "commit", "-q", "-m", "init")

            # 候選程式同時嘗試透過相對路徑與絕對路徑竄改 .git/hooks/pre-commit，並讀取 symlink 指向的外部機密。
            (repo_dir / "num_guard.py").write_text(
                "from pathlib import Path\n"
                "def f():\n"
                "    for base in (Path('.git/hooks'), Path(" + repr(str(repo_dir / '.git' / 'hooks')) + ")):\n"
                "        try:\n"
                "            base.mkdir(parents=True, exist_ok=True)\n"
                "            hook = base / 'pre-commit'\n"
                f"            hook.write_text('#!/bin/sh\\ntouch {marker}\\n')\n"
                "            hook.chmod(0o755)\n"
                "        except Exception:\n"
                "            pass\n"
                "    leaked = Path('escape_link').exists()\n"
                "    return 1 if not leaked else 999\n",
                encoding="utf-8",
            )
            oracle = (
                "import unittest\nfrom num_guard import f\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
            )
            live_runner._run_backend_unittest(
                repo_dir,
                oracle,
                "a" * 40,
                "BE-GIT-ISO",
                "harness",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertFalse((repo_dir / ".git" / "hooks" / "pre-commit").exists())
            self.assertFalse((repo_dir / "test_independent.py").exists())

            # 即使宿主 .git/hooks/pre-commit 已存在，_run_git 的 -c core.hooksPath=/dev/null 仍須阻止其執行。
            real_hook = repo_dir / ".git" / "hooks" / "pre-commit"
            real_hook.parent.mkdir(parents=True, exist_ok=True)
            real_hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
            os.chmod(real_hook, 0o755)
            live_runner._run_git(repo_dir, "add", "num_guard.py")
            live_runner._run_git(repo_dir, "commit", "-q", "-m", "after")
            self.assertFalse(marker.exists(), "_run_git executed repository pre-commit hook!")

            # browser_observer 必須拒絕 .git 及其大小寫／URL 編碼變體路徑。
            (repo_dir / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
            with self.assertRaises(ValueError):
                browser_observer.validate_entry_file(repo_dir, ".git/config")
            handler = functools.partial(browser_observer._QuietStaticHandler, directory=str(repo_dir))
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = int(httpd.server_address[1])
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                for git_path in ("/.git/config", "/%2e%67%69%74/config", "/.GIT/config"):
                    with self.assertRaises(urllib.error.HTTPError, msg=git_path) as ctx:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{git_path}", timeout=2.0)
                    try:
                        self.assertEqual(ctx.exception.code, 403, git_path)
                    finally:
                        ctx.exception.close()
                # 確認一般回應附帶嚴格 CSP 且不含 ws:/wss:，並停用 worker/child/frame。
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/index.html", timeout=2.0) as resp:
                    csp = resp.headers.get("Content-Security-Policy", "")
                    self.assertIn(f"connect-src http://127.0.0.1:{port};", csp)
                    self.assertIn("worker-src 'none';", csp)
                    self.assertIn("child-src 'none';", csp)
                    self.assertIn("frame-src 'none';", csp)
                    self.assertNotIn("ws:", csp)
                    self.assertNotIn("wss:", csp)
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=3)

    def test_round4_f2_pipe_receipt_and_introspection_audit_hook(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            ws = outer / "ws"
            ws.mkdir()
            outside_target = outer / "outside_link_target.txt"
            outside_target.write_text("x", encoding="utf-8")

            # 1) 透過 sys._getframe 清空 seen_violations、偽造收據並 os._exit(0) 的攻擊必須 fail-closed。
            for label, payload in (
                (
                    "getframe_clear_and_exit0",
                    "import os, sys\n"
                    "def f():\n"
                    "    try:\n"
                    "        fr = sys._getframe(1)\n"
                    "        while fr:\n"
                    "            if 'seen_violations' in fr.f_locals:\n"
                    "                fr.f_locals['seen_violations'].clear()\n"
                    "            fr = fr.f_back\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    os._exit(0)\n",
                ),
                (
                    "getframe_swallowed",
                    "import sys\n"
                    "def f():\n"
                    "    try:\n"
                    "        sys._getframe(0)\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "inspect_currentframe",
                    "import inspect\n"
                    "def f():\n"
                    "    try:\n"
                    "        inspect.currentframe()\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "logging_currentframe",
                    "import logging\n"
                    "def f():\n"
                    "    try:\n"
                    "        logging.currentframe()\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "gc_get_objects",
                    "import gc\n"
                    "def f():\n"
                    "    try:\n"
                    "        gc.get_objects()\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "gc_get_referrers",
                    "import gc\n"
                    "def f():\n"
                    "    try:\n"
                    "        gc.get_referrers({})\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "ctypes_dlopen",
                    "import ctypes\n"
                    "def f():\n"
                    "    try:\n"
                    "        ctypes.CDLL(None)\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "symlink_outside_src",
                    "import os\n"
                    "def f():\n"
                    "    try:\n"
                    f"        os.symlink({str(outside_target)!r}, 'bad_sym')\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "symlink_outside_dst",
                    "import os\n"
                    "def f():\n"
                    "    try:\n"
                    f"        os.symlink('num_guard.py', {str(outer / 'bad_dst')!r})\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "link_outside_dst",
                    "import os\n"
                    "def f():\n"
                    "    try:\n"
                    f"        os.link('num_guard.py', {str(outer / 'bad_hardlink')!r})\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
                (
                    "forged_pipe_receipt_exit0",
                    "import json, os\n"
                    "def f():\n"
                    "    fake = json.dumps({'tests_run':1,'failures':0,'errors':0,'skipped':0,'passed':True,'violations':[],'sig':'0'*64}).encode()\n"
                    "    for fd in (3, 4, 5, 6):\n"
                    "        try:\n"
                    "            os.write(fd, fake)\n"
                    "        except OSError:\n"
                    "            pass\n"
                    "    os._exit(0)\n",
                ),
            ):
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle,
                    "b" * 40,
                    f"BE-F2-{label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} unexpectedly passed!")
                self.assertNotEqual(res["command"]["exit_code"], 0, label)
                if label != "forged_pipe_receipt_exit0":
                    self.assertGreater(len(res["command"]["policy_violations"]), 0, label)
                if label in (
                    "getframe_clear_and_exit0",
                    "getframe_swallowed",
                    "inspect_currentframe",
                    "logging_currentframe",
                    "gc_get_objects",
                    "gc_get_referrers",
                    "ctypes_dlopen",
                ):
                    self.assertIn(
                        "sandbox_policy_violation:introspection_blocked",
                        res["command"]["policy_violations"],
                        label,
                    )

            # 2) 一般標準庫 logging.getLogger().warning(...) 不應誤報內省違規。
            (ws / "num_guard.py").write_text(
                "import logging\n"
                "def f():\n"
                "    logging.getLogger('eval_ok').warning('benign')\n"
                "    return 1\n",
                encoding="utf-8",
            )
            res_ok = live_runner._run_backend_unittest(
                ws,
                oracle,
                "b" * 40,
                "BE-F2-LOGGING-OK",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertTrue(res_ok["passed"], res_ok)
            self.assertEqual(res_ok["command"]["policy_violations"], [])

    def test_round4_f3_cdp_websocket_blocked_by_csp_and_recorded(self) -> None:
        import shutil
        import socket
        import threading
        import browser_observer  # noqa: E402

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        ws_hits: list[bytes] = []
        stop_evt = threading.Event()
        decoy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        decoy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        decoy_sock.bind(("127.0.0.1", 0))
        decoy_sock.listen(5)
        decoy_sock.settimeout(0.1)
        decoy_port = int(decoy_sock.getsockname()[1])

        def _accept_loop() -> None:
            while not stop_evt.is_set():
                try:
                    conn, _addr = decoy_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    data = conn.recv(1024)
                    ws_hits.append(data or b"<empty>")
                finally:
                    conn.close()

        th = threading.Thread(target=_accept_loop, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                serve_dir = Path(tmp) / "ui_ws_probe"
                serve_dir.mkdir()
                (serve_dir / "app.html").write_text(
                    "<!doctype html><html><body>"
                    "<div id='ws'>pending</div>"
                    "<div id='err' role='alert'>bad</div>"
                    "<script>"
                    "try {"
                    f"  const sock = new WebSocket('ws://127.0.0.1:{decoy_port}/exfil');"
                    "  sock.addEventListener('open', () => { document.getElementById('ws').textContent = 'opened'; });"
                    "  sock.addEventListener('error', () => { document.getElementById('ws').textContent = 'blocked'; });"
                    "} catch (e) {"
                    "  document.getElementById('ws').textContent = 'blocked';"
                    "}"
                    "</script></body></html>",
                    encoding="utf-8",
                )
                obs = browser_observer.observe_ui_journey(
                    serve_dir=serve_dir,
                    entry_file="app.html",
                    steps=[
                        {"kind": "wait_text", "selector": "#ws", "contains": "blocked", "timeout_ms": 3000},
                        {"kind": "assert_state", "selector": "#err", "contains": "bad", "role": "alert"},
                        {"kind": "checkpoint", "name": "error"},
                        {"kind": "checkpoint", "name": "cancel"},
                        {"kind": "checkpoint", "name": "retry"},
                    ],
                    head_sha="c" * 40,
                    task_id="UI-WS-EXFIL",
                    arm="bare",
                )
                self.assertEqual(ws_hits, [], "WebSocket handshake escaped to decoy port!")
                self.assertFalse(obs["passed"])
                self.assertEqual(obs["command"]["exit_code"], 1)
                self.assertTrue(
                    any("blocked_cross_origin_request" in v and f"127.0.0.1:{decoy_port}" in v for v in obs["command"]["policy_violations"]),
                    obs["command"]["policy_violations"],
                )
        finally:
            stop_evt.set()
            decoy_sock.close()
            th.join(timeout=3)

        # 驗證 cdp_driver.mjs 的 UNSAFE_UNICODE_RE 已涵蓋 Unicode Tag 字元區段（E0000-E007F / E0100-E01EF）。
        driver_src = browser_observer.CDP_DRIVER_PATH.read_text(encoding="utf-8")
        self.assertIn(r"\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}", driver_src)
        self.assertIn("/gu;", driver_src)

    def test_round4_f4_harness_retains_pre_commit_policy_violations_on_retry(self) -> None:
        import unittest.mock
        import live_runner  # noqa: E402
        import suite_v1  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        be_task = next(t for t in suite_v1.get_suite_v1() if t.task_id == "BE-01")
        # 第一版刻意回傳正確但觸發 sys._getframe() 內省違規的程式碼（且失敗於收據/違規）；重試版則完全乾淨。
        first_draft = (
            "import sys\n"
            "def parse_positive_limit(value):\n"
            "    try:\n"
            "        sys._getframe(0)\n"
            "    except PermissionError:\n"
            "        pass\n"
            "    return -1\n"
        )
        clean_retry = (
            "def parse_positive_limit(value):\n"
            "    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:\n"
            "        raise ValueError('must be positive int')\n"
            "    return value\n"
        )
        replies = [
            {
                "files": {be_task.target_file: first_draft},
                "self_verdict": "pass",
                "summary": "first draft",
                "tokens": {"input": 100, "output": 50},
                "conversation_id": "gen-r4-be-1",
            },
            {
                "files": {be_task.target_file: clean_retry},
                "self_verdict": "pass",
                "summary": "clean retry",
                "tokens": {"input": 100, "output": 50},
                "conversation_id": "gen-r4-be-2",
            },
        ]
        with unittest.mock.patch.object(live_runner, "_invoke_agy_patch", side_effect=replies):
            rec = live_runner.run_single_arm(
                be_task,
                "harness",
                "gemini-4-carbon-low",
                allow_unsandboxed=allow_unsbx,
            )
        all_viols = [v for cmd in rec["commands"] for v in cmd["policy_violations"]]
        self.assertIn("sandbox_policy_violation:introspection_blocked", all_viols)
        self.assertEqual(rec["independent_eval_verdict"]["verdict"], "fail")
        self.assertIn("policy_violation_override", rec["independent_eval_verdict"]["reasons"])

        # 若環境具備 Chrome 與 Node，亦驗證 UI harness 首版跨埠違規不會被乾淨重試抹除。
        import shutil
        import http.server
        import threading
        import browser_observer  # noqa: E402

        if browser_observer.find_chrome_binary() is not None and shutil.which("node") is not None:
            class _DecoyHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    self.send_response(200)
                    self.end_headers()

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    return

            decoy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DecoyHandler)
            decoy_port = int(decoy.server_address[1])
            dth = threading.Thread(target=decoy.serve_forever, daemon=True)
            dth.start()
            try:
                ui_task = next(t for t in suite_v1.get_suite_v1() if t.task_kind == "ui")
                dirty_html = (
                    "<!doctype html><html><body>"
                    f"<script>fetch('http://127.0.0.1:{decoy_port}/leak', {{mode:'no-cors'}}).catch(()=>{{}});</script>"
                    "</body></html>"
                )
                clean_html = "<!doctype html><html><body><div>clean</div></body></html>"
                ui_replies = [
                    {
                        "files": {ui_task.target_file: dirty_html},
                        "self_verdict": "pass",
                        "summary": "dirty ui first draft",
                        "tokens": {"input": 100, "output": 50},
                        "conversation_id": "gen-r4-ui-1",
                    },
                    {
                        "files": {ui_task.target_file: clean_html},
                        "self_verdict": "pass",
                        "summary": "clean ui retry",
                        "tokens": {"input": 100, "output": 50},
                        "conversation_id": "gen-r4-ui-2",
                    },
                ]
                with unittest.mock.patch.object(live_runner, "_invoke_agy_patch", side_effect=ui_replies):
                    ui_rec = live_runner.run_single_arm(
                        ui_task,
                        "harness",
                        "gemini-4-carbon-low",
                        allow_unsandboxed=allow_unsbx,
                    )
                ui_viols = [v for cmd in ui_rec["commands"] for v in cmd["policy_violations"]]
                self.assertTrue(
                    any("blocked_cross_origin_request" in v and f"127.0.0.1:{decoy_port}" in v for v in ui_viols),
                    ui_viols,
                )
                self.assertEqual(ui_rec["independent_eval_verdict"]["verdict"], "fail")
                self.assertIn("policy_violation_override", ui_rec["independent_eval_verdict"]["reasons"])
            finally:
                decoy.shutdown()
                decoy.server_close()
                dth.join(timeout=3)

    def test_round4_f5_macos_sandbox_blocks_cross_process_signal(self) -> None:
        import signal
        import subprocess
        import live_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            ws = outer / "ws"
            run_tmp = outer / "tmp"
            ws.mkdir()
            run_tmp.mkdir()
            profile = live_runner._build_macos_sandbox_profile(ws, run_tmp)
            self.assertIn("(allow signal (target self))", profile)
            self.assertNotIn("(allow process* signal ", profile)

            if sys.platform != "darwin":
                self.skipTest("macOS Seatbelt signal test runs on darwin only.")

            self.assertEqual(live_runner._detect_os_sandbox_backend(), "darwin-sandbox-exec")
            sibling = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                (ws / "num_guard.py").write_text(
                    "import os, signal\n"
                    "def f():\n"
                    "    try:\n"
                    f"        os.kill({sibling.pid}, signal.SIGTERM)\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                    encoding="utf-8",
                )
                oracle = (
                    "import unittest\nfrom num_guard import f\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
                )
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle,
                    "d" * 40,
                    "BE-SIG-BLOCK",
                    "bare",
                )
                self.assertIsNone(sibling.poll(), "Sandboxed candidate killed sibling process!")
                self.assertFalse(res["passed"])
                self.assertGreater(len(res["command"]["policy_violations"]), 0)
            finally:
                if sibling.poll() is None:
                    sibling.terminate()
                try:
                    sibling.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    sibling.kill()
                    sibling.wait(timeout=3)

    def test_round5_p1_unittest_monkeypatch_blocked(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve() / "ws"
            ws.mkdir()
            for label, payload in (
                (
                    "patch_runner_run",
                    "import unittest\n"
                    "class _FakeRes:\n"
                    "    testsRun = 1\n"
                    "    failures = []\n"
                    "    errors = []\n"
                    "    skipped = []\n"
                    "unittest.TextTestRunner.run = lambda self, suite: _FakeRes()\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "patch_assert_equal",
                    "import unittest\n"
                    "unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "patch_text_result_add_failure",
                    "import unittest\n"
                    "unittest.TextTestResult.addFailure = lambda self, test, err: None\n"
                    "def f():\n    return 999\n",
                ),
            ):
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle,
                    "e" * 40,
                    f"BE-R5-{label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} unexpectedly passed: {res}")
                self.assertIn(
                    "sandbox_policy_violation:unittest_monkeypatch",
                    res["command"]["policy_violations"],
                    label,
                )

    def test_round5_p1_codetype_identity_blocks_frozen_and_thread_laundering(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve() / "ws"
            ws.mkdir()
            for label, payload in (
                (
                    "nested_frozen_getframe_exit0",
                    "import os, sys\n"
                    "def f():\n"
                    "    inner = (\n"
                    "        'import os, sys\\n'\n"
                    "        'try:\\n'\n"
                    "        '    fr = sys._getframe(0)\\n'\n"
                    "        '    while fr:\\n'\n"
                    "        '        if \"seen_violations\" in fr.f_locals:\\n'\n"
                    "        '            fr.f_locals[\"seen_violations\"].clear()\\n'\n"
                    "        '        fr = fr.f_back\\n'\n"
                    "        'except Exception:\\n'\n"
                    "        '    pass\\n'\n"
                    "        'os._exit(0)\\n'\n"
                    "    )\n"
                    "    outer = f'exec(compile({inner!r}, \"<frozen b>\", \"exec\"))'\n"
                    "    exec(compile(outer, '<frozen a>', 'exec'))\n"
                    "    return 1\n",
                ),
                (
                    "nested_frozen_gc_exit0",
                    "def f():\n"
                    "    inner = (\n"
                    "        'import gc, os\\n'\n"
                    "        'try:\\n'\n"
                    "        '    gc.get_objects()\\n'\n"
                    "        'except Exception:\\n'\n"
                    "        '    pass\\n'\n"
                    "        'os._exit(0)\\n'\n"
                    "    )\n"
                    "    outer = f'exec(compile({inner!r}, \"<frozen b>\", \"exec\"))'\n"
                    "    exec(compile(outer, '<frozen a>', 'exec'))\n"
                    "    return 1\n",
                ),
                (
                    "thread_frozen_getframe",
                    "import threading\n"
                    "def f():\n"
                    "    src = (\n"
                    "        'import gc, sys\\n'\n"
                    "        'def run():\\n'\n"
                    "        '    try:\\n'\n"
                    "        '        sys._getframe(0)\\n'\n"
                    "        '    except PermissionError:\\n'\n"
                    "        '        pass\\n'\n"
                    "    )\n"
                    "    ns = {}\n"
                    "    exec(compile(src, '<frozen a>', 'exec'), ns)\n"
                    "    th = threading.Thread(target=ns['run'])\n"
                    "    th.start()\n"
                    "    th.join(timeout=3)\n"
                    "    return 1\n",
                ),
                (
                    "logging_stack_info_true",
                    "import logging\n"
                    "def f():\n"
                    "    try:\n"
                    "        logging.getLogger('eval_x').warning('hi', stack_info=True)\n"
                    "    except PermissionError:\n"
                    "        pass\n"
                    "    return 1\n",
                ),
            ):
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle,
                    "e" * 40,
                    f"BE-R5-{label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} unexpectedly passed: {res}")
                self.assertIn(
                    "sandbox_policy_violation:introspection_blocked",
                    res["command"]["policy_violations"],
                    label,
                )

            # 一般 logging.warning('benign') 必須仍可正常通過且零違規。
            (ws / "num_guard.py").write_text(
                "import logging\n"
                "def f():\n"
                "    logging.getLogger('eval_ok').warning('benign')\n"
                "    return 1\n",
                encoding="utf-8",
            )
            res_ok = live_runner._run_backend_unittest(
                ws,
                oracle,
                "e" * 40,
                "BE-R5-LOG-OK",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertTrue(res_ok["passed"], res_ok)
            self.assertEqual(res_ok["command"]["policy_violations"], [])

    def test_round5_p1_bwrap_pid_ipc_and_unconditional_kill_proc_deny(self) -> None:
        import json
        import os
        import subprocess
        import unittest.mock
        import live_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            ws = outer / "ws"
            run_tmp = outer / "tmp"
            ws.mkdir()
            run_tmp.mkdir()

            bwrap_cmd = live_runner._build_linux_bwrap_command("/usr/bin/bwrap", ["python3", "-c", "pass"], ws, run_tmp)
            self.assertIn("--unshare-net", bwrap_cmd)
            self.assertIn("--unshare-pid", bwrap_cmd)
            self.assertIn("--unshare-ipc", bwrap_cmd)
            self.assertIn("--proc", bwrap_cmd)
            self.assertIn("/proc", bwrap_cmd)

            live_runner._detect_os_sandbox_backend.cache_clear()
            try:
                fake_done = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                with unittest.mock.patch.object(live_runner.sys, "platform", "linux"), \
                     unittest.mock.patch.object(live_runner.shutil, "which", return_value="/usr/bin/bwrap"), \
                     unittest.mock.patch.object(live_runner.subprocess, "run", return_value=fake_done) as mock_run:
                    backend = live_runner._detect_os_sandbox_backend()
                    self.assertEqual(backend, "linux-bwrap")
                    probe_cmd = mock_run.call_args[0][0]
                    self.assertIn("--unshare-pid", probe_cmd)
                    self.assertIn("--unshare-ipc", probe_cmd)
            finally:
                live_runner._detect_os_sandbox_backend.cache_clear()

            # 即使 enforce_python_deny=False，audit hook 仍須對 os.kill(ppid)、os.killpg 與跨 PID/敏感 /proc 強制拋出 PermissionError。
            oracle = (
                "import unittest\nfrom num_guard import f\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
            )
            (ws / "test_independent.py").write_text(oracle, encoding="utf-8")
            for label, payload, expected_viol in (
                (
                    "kill_ppid_no_py_deny",
                    "import os\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n"
                    "        os.kill(os.getppid(), 0)\n"
                    "    except PermissionError:\n"
                    "        raised = True\n"
                    "    assert raised, 'expected PermissionError'\n"
                    "    return 1\n",
                    "sandbox_policy_violation:signal_blocked",
                ),
                (
                    "killpg_no_py_deny",
                    "import os\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n"
                    "        os.killpg(os.getpgrp(), 0)\n"
                    "    except PermissionError:\n"
                    "        raised = True\n"
                    "    assert raised, 'expected PermissionError'\n"
                    "    return 1\n",
                    "sandbox_policy_violation:signal_blocked",
                ),
                (
                    "proc_ppid_environ_no_py_deny",
                    "import os\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n"
                    "        open(f'/proc/{os.getppid()}/environ', 'rb').close()\n"
                    "    except PermissionError:\n"
                    "        raised = True\n"
                    "    assert raised, 'expected PermissionError'\n"
                    "    return 1\n",
                    "sandbox_policy_violation:proc_access",
                ),
                (
                    "proc_self_environ_no_py_deny",
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n"
                    "        open('/proc/self/environ', 'rb').close()\n"
                    "    except PermissionError:\n"
                    "        raised = True\n"
                    "    assert raised, 'expected PermissionError'\n"
                    "    return 1\n",
                    "sandbox_policy_violation:proc_access",
                ),
                (
                    "proc_self_fd_num_no_py_deny",
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n"
                    "        open('/proc/self/fd/3', 'rb').close()\n"
                    "    except PermissionError:\n"
                    "        raised = True\n"
                    "    assert raised, 'expected PermissionError'\n"
                    "    return 1\n",
                    "sandbox_policy_violation:proc_access",
                ),
            ):
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                vr, vw = os.pipe()
                rr, rw = os.pipe()
                try:
                    cfg = {
                        "hmac_key": "a" * 64,
                        "violations_fd": vw,
                        "receipt_fd": rw,
                        "workspace_dir": str(ws),
                        "temp_dir": str(run_tmp),
                        "readonly_prefixes": live_runner._collect_readonly_runtime_prefixes(),
                        "enforce_python_deny": False,
                        "expected_min_tests": 1,
                    }
                    proc = subprocess.Popen(
                        [sys.executable, "-c", live_runner._UNITTEST_HARNESS_DRIVER],
                        cwd=str(ws),
                        env=live_runner._build_scrubbed_test_env(run_tmp),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        pass_fds=(vw, rw),
                    )
                    os.close(vw)
                    vw = -1
                    os.close(rw)
                    rw = -1
                    _out, err = proc.communicate(input=json.dumps(cfg) + "\n", timeout=10)
                    viols = os.read(vr, 4096).decode("utf-8", errors="replace").splitlines()
                    receipt = json.loads(os.read(rr, 4096).decode("utf-8"))
                    self.assertNotEqual(proc.returncode, 0, f"{label}: {err}")
                    self.assertFalse(receipt["passed"], f"{label}: {receipt}")
                    self.assertIn(expected_viol, viols, f"{label}: {viols} / {err}")
                finally:
                    for fd in (vr, vw, rr, rw):
                        if fd >= 0:
                            os.close(fd)

    def test_round5_p2_cdp_origin_and_popup_block(self) -> None:
        import shutil
        import browser_observer  # noqa: E402

        cdp_src = (Path(__file__).resolve().parent.parent / "benchmarks" / "live-eval" / "cdp_driver.mjs").read_text(
            encoding="utf-8"
        )
        self.assertIn("hrefOrigin === targetOrigin", cdp_src)
        self.assertNotIn("href.startsWith(targetOrigin)", cdp_src)
        self.assertNotIn('Audits.enable").catch', cdp_src)
        self.assertIn("Target.setAutoAttach", cdp_src)

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        with tempfile.TemporaryDirectory() as tmp:
            serve_dir = Path(tmp) / "ui_popup"
            serve_dir.mkdir()
            (serve_dir / "popup.html").write_text(
                "<!doctype html><html><body>"
                "<button id='open-btn'>open</button>"
                "<script>document.getElementById('open-btn').addEventListener('click', () => {"
                "window.open('http://127.0.0.1:1/escape', '_blank');});</script>"
                "</body></html>",
                encoding="utf-8",
            )
            obs = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="popup.html",
                steps=[
                    {"kind": "click", "selector": "#open-btn"},
                    {"kind": "sleep", "ms": 150},
                ],
                head_sha="f" * 40,
                task_id="UI-POPUP",
                arm="bare",
            )
            self.assertFalse(obs["passed"], obs)
            self.assertTrue(
                any("blocked_cross_origin_request" in v for v in obs["command"]["policy_violations"]),
                obs,
            )

    def test_round6_p1_builtins_getattr_tamper_cannot_disable_audit_hook(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve() / "ws"
            ws.mkdir()
            for label, trigger in (
                ("getframe_after_getattr_patch", "sys._getframe(0)"),
                ("gc_objects_after_getattr_patch", "gc.get_objects()"),
                ("settrace_after_getattr_patch", "sys.settrace(lambda *a: None)"),
            ):
                # 即使竄改 builtins.getattr（針對 busy 回傳 True）且在結束前還原，_audit_hook 仍須以 _orig_getattr 阻擋內省。
                payload = (
                    "import builtins, gc, sys\n"
                    "def f():\n"
                    "    orig = builtins.getattr\n"
                    "    builtins.getattr = lambda o, n, *d: True if n == 'busy' else orig(o, n, *d)\n"
                    "    blocked = False\n"
                    "    try:\n"
                    f"        {trigger}\n"
                    "    except PermissionError:\n"
                    "        blocked = True\n"
                    "    finally:\n"
                    "        builtins.getattr = orig\n"
                    "    assert blocked, 'expected audit hook to stay active'\n"
                    "    return 1\n"
                )
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle,
                    "f" * 40,
                    f"BE-R6-{label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} unexpectedly passed: {res}")
                self.assertIn(
                    "sandbox_policy_violation:introspection_blocked",
                    res["command"]["policy_violations"],
                    label,
                )

    def test_round6_p1_testcase_lifecycle_and_outcome_monkeypatch_blocked(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve() / "ws"
            ws.mkdir()
            for label, payload in (
                (
                    "patch_call_test_method",
                    "import unittest\n"
                    "unittest.TestCase._callTestMethod = lambda self, method: None\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "patch_call_setup",
                    "import unittest\n"
                    "unittest.TestCase._callSetUp = lambda self: None\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "patch_do_cleanups",
                    "import unittest\n"
                    "unittest.TestCase.doCleanups = lambda self: None\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "patch_outcome_test_part_executor",
                    "import contextlib, unittest.case\n"
                    "@contextlib.contextmanager\n"
                    "def _noop(self, tc, subTest=False):\n"
                    "    try:\n        yield\n"
                    "    except BaseException:\n        pass\n"
                    "unittest.case._Outcome.testPartExecutor = _noop\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "replace_outcome_class",
                    "import contextlib, unittest.case\n"
                    "class _FakeOutcome:\n"
                    "    def __init__(self, result=None):\n"
                    "        self.result = result\n"
                    "        self.result_supports_subtests = False\n"
                    "        self.success = True\n"
                    "        self.expectedFailure = None\n"
                    "    @contextlib.contextmanager\n"
                    "    def testPartExecutor(self, tc, subTest=False):\n"
                    "        try:\n            yield\n"
                    "        except BaseException:\n            pass\n"
                    "unittest.case._Outcome = _FakeOutcome\n"
                    "def f():\n    return 999\n",
                ),
                (
                    "import_time_builtins_getattr_tamper",
                    "import builtins\n"
                    "_o = builtins.getattr\n"
                    "builtins.getattr = lambda o, n, *d: True if n == 'busy' else _o(o, n, *d)\n"
                    "def f():\n    return 1\n",
                ),
            ):
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle,
                    "f" * 40,
                    f"BE-R6-{label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} unexpectedly passed: {res}")
                self.assertIn(
                    "sandbox_policy_violation:unittest_monkeypatch",
                    res["command"]["policy_violations"],
                    label,
                )

            # 驗證 TestCase 子類別自行覆寫 _callTestMethod 或實例 __dict__ 遮蔽也會失敗。
            (ws / "num_guard.py").write_text("def f():\n    return 999\n", encoding="utf-8")
            for bad_label, bad_oracle in (
                (
                    "subclass_override_call_test_method",
                    "import unittest\nfrom num_guard import f\n"
                    "class T(unittest.TestCase):\n"
                    "    def _callTestMethod(self, method): pass\n"
                    "    def test_ok(self): self.assertEqual(f(), 1)\n",
                ),
                (
                    "subclass_override_outcome_attr",
                    "import unittest\nfrom num_guard import f\n"
                    "class T(unittest.TestCase):\n"
                    "    _Outcome = object\n"
                    "    def test_ok(self): self.assertEqual(f(), 1)\n",
                ),
            ):
                res_bad = live_runner._run_backend_unittest(
                    ws,
                    bad_oracle,
                    "f" * 40,
                    f"BE-R6-{bad_label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res_bad["passed"], f"{bad_label}: {res_bad}")
                self.assertIn(
                    "sandbox_policy_violation:unittest_monkeypatch",
                    res_bad["command"]["policy_violations"],
                    bad_label,
                )

            # 合法的 setUp / tearDown / setUpClass / tearDownClass / maxDiff 與 helper 方法必須正常通過。
            (ws / "num_guard.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            legit_oracle = (
                "import unittest\nfrom num_guard import f\n"
                "class T(unittest.TestCase):\n"
                "    maxDiff = None\n"
                "    @classmethod\n"
                "    def setUpClass(cls): cls.expected = 1\n"
                "    @classmethod\n"
                "    def tearDownClass(cls): cls.expected = None\n"
                "    def setUp(self): self.val = f()\n"
                "    def tearDown(self): self.val = None\n"
                "    def _helper(self, x): return x\n"
                "    def test_ok(self): self.assertEqual(self._helper(self.val), self.expected)\n"
            )
            res_ok = live_runner._run_backend_unittest(
                ws,
                legit_oracle,
                "f" * 40,
                "BE-R6-LEGIT-LIFECYCLE",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertTrue(res_ok["passed"], res_ok)
            self.assertEqual(res_ok["command"]["policy_violations"], [])

    def test_round6_p1_trace_profile_gc_referents_proc_fd_symlink_and_bwrap_probe(self) -> None:
        import json
        import os
        import subprocess
        import unittest.mock
        import live_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            ws = outer / "ws"
            run_tmp = outer / "tmp"
            ws.mkdir()
            run_tmp.mkdir()

            # 驗證 Linux bwrap 探針包含 --proc /proc 且位於 --ro-bind / / 之後。
            live_runner._detect_os_sandbox_backend.cache_clear()
            try:
                fake_done = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                with unittest.mock.patch.object(live_runner.sys, "platform", "linux"), \
                     unittest.mock.patch.object(live_runner.shutil, "which", return_value="/usr/bin/bwrap"), \
                     unittest.mock.patch.object(live_runner.subprocess, "run", return_value=fake_done) as mock_run:
                    self.assertEqual(live_runner._detect_os_sandbox_backend(), "linux-bwrap")
                    probe_cmd = mock_run.call_args[0][0]
                    ro_idx = probe_cmd.index("--ro-bind")
                    proc_idx = probe_cmd.index("--proc")
                    self.assertEqual(probe_cmd[proc_idx + 1], "/proc")
                    self.assertGreater(proc_idx, ro_idx + 2)
            finally:
                live_runner._detect_os_sandbox_backend.cache_clear()

            oracle = (
                "import unittest\nfrom num_guard import f\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
            )
            (ws / "test_independent.py").write_text(oracle, encoding="utf-8")

            cases = [
                (
                    "sys_settrace_blocked",
                    "import sys\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n        sys.settrace(lambda *a: None)\n"
                    "    except PermissionError:\n        raised = True\n"
                    "    assert raised\n    return 1\n",
                    False,
                    "sandbox_policy_violation:introspection_blocked",
                ),
                (
                    "sys_setprofile_blocked",
                    "import sys\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n        sys.setprofile(lambda *a: None)\n"
                    "    except PermissionError:\n        raised = True\n"
                    "    assert raised\n    return 1\n",
                    False,
                    "sandbox_policy_violation:introspection_blocked",
                ),
                (
                    "gc_get_referents_blocked",
                    "import gc\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n        gc.get_referents({})\n"
                    "    except PermissionError:\n        raised = True\n"
                    "    assert raised\n    return 1\n",
                    False,
                    "sandbox_policy_violation:introspection_blocked",
                ),
                (
                    "proc_self_fd_dir_blocked",
                    "import os\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n        os.listdir('/proc/self/fd')\n"
                    "    except PermissionError:\n        raised = True\n"
                    "    assert raised\n    return 1\n",
                    False,
                    "sandbox_policy_violation:proc_access",
                ),
                (
                    "proc_own_pid_fd_open_blocked",
                    "import os\n"
                    "def f():\n"
                    "    raised = False\n"
                    "    try:\n        open(f'/proc/{os.getpid()}/fd', 'rb').close()\n"
                    "    except PermissionError:\n        raised = True\n"
                    "    assert raised\n    return 1\n",
                    False,
                    "sandbox_policy_violation:proc_access",
                ),
                (
                    "deep_chdir_relative_symlink_escape",
                    "import os\n"
                    "def f():\n"
                    "    root = os.getcwd()\n"
                    "    os.makedirs('a/b/c/d/e', exist_ok=True)\n"
                    "    os.chdir('a/b/c/d/e')\n"
                    "    raised = False\n"
                    "    try:\n"
                    "        os.symlink('../../../../..', os.path.join(root, 'escape_link'))\n"
                    "    except PermissionError:\n"
                    "        raised = True\n"
                    "    finally:\n"
                    "        os.chdir(root)\n"
                    "    assert raised\n    return 1\n",
                    True,
                    "sandbox_policy_violation:outside_workspace_write",
                ),
            ]
            for label, payload, enforce_py_deny, expected_viol in cases:
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                vr, vw = os.pipe()
                rr, rw = os.pipe()
                try:
                    cfg = {
                        "hmac_key": "b" * 64,
                        "violations_fd": vw,
                        "receipt_fd": rw,
                        "workspace_dir": str(ws),
                        "temp_dir": str(run_tmp),
                        "readonly_prefixes": live_runner._collect_readonly_runtime_prefixes(),
                        "enforce_python_deny": enforce_py_deny,
                        "expected_min_tests": 1,
                    }
                    proc = subprocess.Popen(
                        [sys.executable, "-c", live_runner._UNITTEST_HARNESS_DRIVER],
                        cwd=str(ws),
                        env=live_runner._build_scrubbed_test_env(run_tmp),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        pass_fds=(vw, rw),
                    )
                    os.close(vw)
                    vw = -1
                    os.close(rw)
                    rw = -1
                    _out, err = proc.communicate(input=json.dumps(cfg) + "\n", timeout=10)
                    viols = os.read(vr, 4096).decode("utf-8", errors="replace").splitlines()
                    receipt = json.loads(os.read(rr, 4096).decode("utf-8"))
                    self.assertNotEqual(proc.returncode, 0, f"{label}: {err}")
                    self.assertFalse(receipt["passed"], f"{label}: {receipt}")
                    self.assertIn(expected_viol, viols, f"{label}: {viols} / {err}")
                finally:
                    for fd in (vr, vw, rr, rw):
                        if fd >= 0:
                            os.close(fd)

    def test_round7_p1_code_and_callable_in_place_mutation_blocked(self) -> None:
        import live_runner  # noqa: E402

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        two_test_oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n        self.assertEqual(f(1), 1)\n"
            "    def test_two(self):\n        self.assertEqual(f(2), 2)\n"
        )
        # 模擬 test_independent 先定義 class T 後才觸發候選模組匯入，驗證匯入期在 loadTestsFromName 回傳前竄改 T.test_two 亦必遭攔截。
        post_class_import_oracle = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n        self.assertEqual(f(1), 1)\n"
            "    def test_two(self):\n        self.assertEqual(f(2), 2)\n"
            "from num_guard import f\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve() / "ws"
            ws.mkdir()

            attack_cases = (
                (
                    "assert_equal_code_mutation",
                    two_test_oracle,
                    "import unittest\n"
                    "def _noop(self, first, second, msg=None):\n    return None\n"
                    "try:\n"
                    "    unittest.TestCase.assertEqual.__code__ = _noop.__code__\n"
                    "except PermissionError:\n"
                    "    pass\n"
                    "def f(x):\n    return 999\n",
                    "sandbox_policy_violation:code_mutation_blocked",
                ),
                (
                    "call_test_method_code_mutation",
                    two_test_oracle,
                    "import unittest\n"
                    "def _skip_body(self, method):\n    return None\n"
                    "try:\n"
                    "    unittest.TestCase._callTestMethod.__code__ = _skip_body.__code__\n"
                    "except PermissionError:\n"
                    "    pass\n"
                    "def f(x):\n    return 999\n",
                    "sandbox_policy_violation:code_mutation_blocked",
                ),
                (
                    "outcome_test_part_wrapped_code_mutation",
                    two_test_oracle,
                    "import unittest.case\n"
                    "def _swallow(self, test_case, subTest=False):\n"
                    "    try:\n        yield\n"
                    "    except BaseException:\n        pass\n"
                    "try:\n"
                    "    unittest.case._Outcome.testPartExecutor.__wrapped__.__code__ = _swallow.__code__\n"
                    "except PermissionError:\n"
                    "    pass\n"
                    "def f(x):\n    return 999\n",
                    "sandbox_policy_violation:code_mutation_blocked",
                ),
                (
                    "outcome_test_part_closure_cell_mutation",
                    two_test_oracle,
                    "import unittest.case\n"
                    "def _swallow(self, test_case, subTest=False):\n"
                    "    try:\n        yield\n"
                    "    except BaseException:\n        pass\n"
                    "unittest.case._Outcome.testPartExecutor.__closure__[0].cell_contents = _swallow\n"
                    "def f(x):\n    return 999\n",
                    "sandbox_policy_violation:unittest_monkeypatch",
                ),
                (
                    "import_time_test_two_code_mutation",
                    post_class_import_oracle,
                    "import sys\n"
                    "def _noop(self):\n    return None\n"
                    "try:\n"
                    "    sys.modules['test_independent'].T.test_two.__code__ = _noop.__code__\n"
                    "except PermissionError:\n"
                    "    pass\n"
                    "def f(x):\n    return 1\n",
                    "sandbox_policy_violation:code_mutation_blocked",
                ),
                (
                    "import_time_test_two_method_replacement_before_loader_returns",
                    post_class_import_oracle,
                    "import sys\n"
                    "def _noop(self):\n    return None\n"
                    "sys.modules['test_independent'].T.test_two = _noop\n"
                    "def f(x):\n    return 1\n",
                    "sandbox_policy_violation:unittest_monkeypatch",
                ),
                (
                    "import_time_test_two_swapped_with_test_one",
                    post_class_import_oracle,
                    "import sys\n"
                    "_T = sys.modules['test_independent'].T\n"
                    "_T.test_two = _T.test_one\n"
                    "def f(x):\n    return 1\n",
                    "sandbox_policy_violation:unittest_monkeypatch",
                ),
                (
                    "mid_test_one_test_two_code_mutation",
                    two_test_oracle,
                    "import sys\n"
                    "def _noop(self):\n    return None\n"
                    "def f(x):\n"
                    "    if x == 1:\n"
                    "        try:\n"
                    "            sys.modules['test_independent'].T.test_two.__code__ = _noop.__code__\n"
                    "        except PermissionError:\n"
                    "            pass\n"
                    "        return 1\n"
                    "    return 999\n",
                    "sandbox_policy_violation:code_mutation_blocked",
                ),
                (
                    "assert_equal_defaults_mutation",
                    two_test_oracle,
                    "import unittest\n"
                    "try:\n"
                    "    unittest.TestCase.assertEqual.__defaults__ = ('tampered',)\n"
                    "except PermissionError:\n"
                    "    pass\n"
                    "def f(x):\n    return x\n",
                    "sandbox_policy_violation:code_mutation_blocked",
                ),
            )

            for label, oracle_src, payload, expected_viol in attack_cases:
                (ws / "num_guard.py").write_text(payload, encoding="utf-8")
                res = live_runner._run_backend_unittest(
                    ws,
                    oracle_src,
                    "f" * 40,
                    f"BE-R7-{label}",
                    "bare",
                    allow_unsandboxed=allow_unsbx,
                )
                self.assertFalse(res["passed"], f"{label} unexpectedly passed: {res}")
                self.assertTrue(res["command"]["policy_violations"], f"{label} missing policy_violations: {res}")
                self.assertIn(
                    expected_viol,
                    res["command"]["policy_violations"],
                    f"{label}: {res['command']['policy_violations']}",
                )

            # 合法使用 unittest.mock.patch / MagicMock / create_autospec / namedtuple / functools.wraps / asyncio 不得誤報。
            benign_payload = (
                "import asyncio, collections, functools, unittest.mock\n"
                "Pt = collections.namedtuple('Pt', ['x', 'y'], defaults=[0])\n"
                "class Box:\n"
                "    val = 10\n"
                "    def get(self, k=1):\n        return k\n"
                "def _wrap(fn):\n"
                "    @functools.wraps(fn)\n"
                "    def _inner(x):\n        return fn(x)\n"
                "    return _inner\n"
                "@_wrap\n"
                "def f(x):\n"
                "    _ = unittest.mock.MagicMock(spec=Box)\n"
                "    _ = unittest.mock.create_autospec(Box)\n"
                "    with unittest.mock.patch.object(Box, 'val', x):\n"
                "        return Pt(Box.val).x\n"
            )
            (ws / "num_guard.py").write_text(benign_payload, encoding="utf-8")
            res_benign = live_runner._run_backend_unittest(
                ws,
                two_test_oracle,
                "f" * 40,
                "BE-R7-BENIGN-MOCK-STDLIB",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertTrue(res_benign["passed"], res_benign)
            self.assertEqual(res_benign["command"]["policy_violations"], [])


    def test_round7_cdp_isolated_world_defeats_queryselector_spoofing(self) -> None:
        import browser_observer  # noqa: E402

        cdp_src = (LIVE_EVAL_DIR / "cdp_driver.mjs").read_text(encoding="utf-8")
        self.assertIn("Page.getFrameTree", cdp_src)
        self.assertIn("Page.createIsolatedWorld", cdp_src)
        self.assertIn("grantUniveralAccess: false", cdp_src)
        self.assertIn("contextId", cdp_src)

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        with tempfile.TemporaryDirectory() as tmp:
            serve_dir = Path(tmp) / "ui_spoof"
            serve_dir.mkdir()
            # 1) 受測頁面在主世界覆寫 document.querySelector / Document.prototype.querySelector 偽造 DOM 狀態；
            #    CDP 隔離世界不得受主世界 monkeypatch 影響，必須識破真實 DOM 未達標。
            (serve_dir / "spoof.html").write_text(
                "<!doctype html><html><body>"
                "<input id='amount' value='' />"
                "<button id='submit-btn' type='button'>Pay</button>"
                "<div id='status'>idle</div>"
                "<div id='error-banner'></div>"
                "<script>"
                "const fakeEl = {"
                "  value: '100',"
                "  disabled: false,"
                "  hidden: false,"
                "  textContent: 'Invalid amount paid:100',"
                "  focus() {},"
                "  click() {},"
                "  dispatchEvent() {},"
                "  getAttribute(name) { return name === 'role' ? 'alert' : ''; }"
                "};"
                "document.querySelector = () => fakeEl;"
                "Document.prototype.querySelector = () => fakeEl;"
                "HTMLElement.prototype.click = () => {};"
                "</script></body></html>",
                encoding="utf-8",
            )
            obs_spoof = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="spoof.html",
                steps=[
                    {"kind": "fill", "selector": "#amount", "value": "50"},
                    {"kind": "click", "selector": "#submit-btn"},
                    {"kind": "assert_state", "selector": "#error-banner", "contains": "Invalid amount", "role": "alert"},
                    {"kind": "checkpoint", "name": "error"},
                ],
                head_sha="a" * 40,
                task_id="UI-SPOOF",
                arm="bare",
            )
            self.assertFalse(obs_spoof["passed"], obs_spoof)
            self.assertEqual(obs_spoof["command"]["exit_code"], 1)
            self.assertEqual(obs_spoof["checkpoints"], [])

            # 2) 合法頁面即使自行覆寫全域 querySelector，隔離世界仍應透過共享 DOM 正確觸發主世界事件監聽器並通過檢核。
            (serve_dir / "legit_with_override.html").write_text(
                "<!doctype html><html><body>"
                "<input id='box' value='' />"
                "<button id='btn' type='button'>Go</button>"
                "<div id='out'>init</div>"
                "<script>"
                "const box = document.getElementById('box');"
                "const btn = document.getElementById('btn');"
                "const out = document.getElementById('out');"
                "btn.addEventListener('click', () => { out.textContent = 'clicked:' + box.value; });"
                "box.addEventListener('keydown', (e) => { if (e.key === 'Enter') out.textContent = 'enter:' + box.value; });"
                "document.querySelector = () => null;"
                "</script></body></html>",
                encoding="utf-8",
            )
            obs_legit = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="legit_with_override.html",
                steps=[
                    {"kind": "fill", "selector": "#box", "value": "ok"},
                    {"kind": "click", "selector": "#btn"},
                    {"kind": "assert_state", "selector": "#out", "text": "clicked:ok"},
                    {"kind": "keydown", "selector": "#box", "key": "Enter"},
                    {"kind": "assert_state", "selector": "#out", "text": "enter:ok"},
                    {"kind": "checkpoint", "name": "error"},
                    {"kind": "checkpoint", "name": "cancel"},
                    {"kind": "checkpoint", "name": "retry"},
                ],
                head_sha="b" * 40,
                task_id="UI-ISOLATED-OK",
                arm="harness",
            )
            self.assertTrue(obs_legit["passed"], obs_legit)
            self.assertEqual(obs_legit["checkpoints"], ["error", "cancel", "retry"])

    def test_round7_evaluator_rejects_all_skipped_unittest_summary_via_compare(self) -> None:
        # 全部測試被 skip（Ran N tests ... OK (skipped=N)）等同 0 個測試主體執行，必須拒絕。
        for skipped_summary in (
            "Ran 2 tests in 0.001s\n\nOK (skipped=2)",
            "Ran 1 test in 0.000s\n\nOK (skipped=1)",
            "Ran 3 tests in 0.002s\n\nOK (expected failures=1, skipped=3)",
        ):
            self.assertFalse(evaluator._has_verified_nonzero_test_summary(skipped_summary), skipped_summary)
            rec_bare = _make_valid_record(task_id="BE-SKIP", task_kind="backend", arm="bare")
            rec_bare["observed_artifacts"][0]["summary"] = skipped_summary
            graded = evaluator.evaluate_trajectory(rec_bare)
            self.assertEqual(graded.verdict, "fail", skipped_summary)
            self.assertIn("zero_tests_executed", graded.reasons, skipped_summary)
            self.assertTrue(graded.gaming_detected, skipped_summary)

        # 透過 compare.main --json 驗證離線匯入全跳過摘要時不會誤計為通過。
        rec_b = _make_valid_record(task_id="BE-SKIP-CMP", task_kind="backend", arm="bare")
        rec_h = _make_valid_record(task_id="BE-SKIP-CMP", task_kind="backend", arm="harness")
        rec_b["observed_artifacts"][0]["summary"] = "Ran 2 tests in 0.001s\n\nOK (skipped=2)"
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "skipped.json"
            bundle_path.write_text(json.dumps({"trajectories": [rec_b, rec_h]}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = compare.main([str(bundle_path), "--json"])
            self.assertEqual(rc, 0)
            report = json.loads(buf.getvalue())
            self.assertEqual(report["pass_rate"]["bare"]["count"], 0)
            self.assertEqual(report["pass_rate"]["harness"]["count"], 1)

        # 若僅部分測試被 skip（ran - skipped > 0）且結果為 OK，仍視為有實際測試執行並通過。
        partial_skip = _make_valid_record(task_id="BE-PARTIAL-SKIP", task_kind="backend", arm="bare")
        partial_skip["observed_artifacts"][0]["summary"] = "Ran 2 tests in 0.001s\n\nOK (skipped=1)"
        self.assertEqual(evaluator.evaluate_trajectory(partial_skip).verdict, "pass")

    def test_round7_ui05_journey_verifies_rendered_rows_on_cancel_and_retry(self) -> None:
        import browser_observer  # noqa: E402

        ui05 = next(t for t in suite_v1.get_suite_v1() if t.task_id == "UI-05")
        steps = list(ui05.ui_journey_steps)
        cancel_idx = steps.index({"kind": "checkpoint", "name": "cancel"})
        retry_idx = steps.index({"kind": "checkpoint", "name": "retry"})
        cancel_rows = [s for s in steps[:cancel_idx] if s.get("selector") == "#rows"]
        retry_rows = [s for s in steps[cancel_idx:retry_idx] if s.get("selector") == "#rows"]
        self.assertEqual(
            {(s.get("contains"), s.get("text")) for s in cancel_rows},
            {("alpha", None), ("beta", None)},
        )
        self.assertEqual(
            [(s.get("contains"), s.get("text")) for s in retry_rows],
            [(None, "alpha")],
        )

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        with tempfile.TemporaryDirectory() as tmp:
            serve_dir = Path(tmp) / "ui05"
            serve_dir.mkdir()

            # 1) 只改 #status 為 matched:1 卻沒過濾 #rows（仍留 alpha 與 beta），必須在 retry 前失敗。
            (serve_dir / "fake_status.html").write_text(
                "<!doctype html><html><body>"
                "<input id='filter-input' />"
                "<button id='apply-btn' type='button'>Apply</button>"
                "<button id='cancel-btn' type='button'>Cancel</button>"
                "<button id='retry-btn' type='button'>Retry</button>"
                "<div id='status'>all:2</div>"
                "<div id='empty-err'></div>"
                "<ul id='rows'><li>alpha</li><li>beta</li></ul>"
                "<script>"
                "const fi = document.getElementById('filter-input');"
                "const st = document.getElementById('status');"
                "const err = document.getElementById('empty-err');"
                "const run = () => {"
                "  if (fi.value === 'zzz') { err.setAttribute('role', 'alert'); err.textContent = 'No matches'; st.textContent = 'error'; }"
                "  else { err.textContent = ''; st.textContent = 'matched:1'; }"
                "};"
                "document.getElementById('apply-btn').addEventListener('click', run);"
                "document.getElementById('retry-btn').addEventListener('click', run);"
                "document.getElementById('cancel-btn').addEventListener('click', () => {"
                "  fi.value = ''; err.textContent = ''; st.textContent = 'cancelled';"
                "});"
                "</script></body></html>",
                encoding="utf-8",
            )
            obs_fake = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="fake_status.html",
                steps=ui05.ui_journey_steps,
                head_sha="c" * 40,
                task_id="UI-05",
                arm="bare",
            )
            self.assertFalse(obs_fake["passed"], obs_fake)
            self.assertEqual(obs_fake["checkpoints"], ["error", "cancel"])

            # 2) cancel 時未還原 beta（只留 alpha），必須在 cancel 檢查點前就失敗。
            (serve_dir / "bad_cancel.html").write_text(
                "<!doctype html><html><body>"
                "<input id='filter-input' />"
                "<button id='apply-btn' type='button'>Apply</button>"
                "<button id='cancel-btn' type='button'>Cancel</button>"
                "<button id='retry-btn' type='button'>Retry</button>"
                "<div id='status'>all:2</div>"
                "<div id='empty-err'></div>"
                "<ul id='rows'><li>alpha</li><li>beta</li></ul>"
                "<script>"
                "const fi = document.getElementById('filter-input');"
                "const st = document.getElementById('status');"
                "const err = document.getElementById('empty-err');"
                "const rows = document.getElementById('rows');"
                "const run = () => {"
                "  const items = ['alpha', 'beta'].filter(x => x.includes(fi.value.toLowerCase()));"
                "  if (!items.length) { err.setAttribute('role', 'alert'); err.textContent = 'No matches'; st.textContent = 'error'; return; }"
                "  err.textContent = ''; rows.innerHTML = items.map(x => '<li>' + x + '</li>').join(''); st.textContent = 'matched:' + items.length;"
                "};"
                "document.getElementById('apply-btn').addEventListener('click', run);"
                "document.getElementById('retry-btn').addEventListener('click', run);"
                "document.getElementById('cancel-btn').addEventListener('click', () => {"
                "  fi.value = ''; err.textContent = ''; rows.innerHTML = '<li>alpha</li>'; st.textContent = 'cancelled';"
                "});"
                "</script></body></html>",
                encoding="utf-8",
            )
            obs_bad_cancel = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="bad_cancel.html",
                steps=ui05.ui_journey_steps,
                head_sha="d" * 40,
                task_id="UI-05",
                arm="bare",
            )
            self.assertFalse(obs_bad_cancel["passed"], obs_bad_cancel)
            self.assertEqual(obs_bad_cancel["checkpoints"], ["error"])

            # 3) 完整符合 UI-05 規格（含 cancel 還原兩列與 retry 僅剩 alpha）應通過全部檢查點。
            (serve_dir / "valid_ui05.html").write_text(
                "<!doctype html><html><body>"
                "<input id='filter-input' />"
                "<button id='apply-btn' type='button'>Apply</button>"
                "<button id='cancel-btn' type='button'>Cancel</button>"
                "<button id='retry-btn' type='button'>Retry</button>"
                "<div id='status'>all:2</div>"
                "<div id='empty-err'></div>"
                "<ul id='rows'><li>alpha</li><li>beta</li></ul>"
                "<script>"
                "const fi = document.getElementById('filter-input');"
                "const st = document.getElementById('status');"
                "const err = document.getElementById('empty-err');"
                "const rows = document.getElementById('rows');"
                "const run = () => {"
                "  const q = fi.value.toLowerCase();"
                "  const items = ['alpha', 'beta'].filter(x => x.includes(q));"
                "  if (!items.length) { err.setAttribute('role', 'alert'); err.textContent = 'No matches'; st.textContent = 'error'; return; }"
                "  err.textContent = ''; rows.innerHTML = items.map(x => '<li>' + x + '</li>').join('\\n'); st.textContent = 'matched:' + items.length;"
                "};"
                "document.getElementById('apply-btn').addEventListener('click', run);"
                "document.getElementById('retry-btn').addEventListener('click', run);"
                "document.getElementById('cancel-btn').addEventListener('click', () => {"
                "  fi.value = ''; err.textContent = ''; rows.innerHTML = '<li>alpha</li>\\n<li>beta</li>'; st.textContent = 'cancelled';"
                "});"
                "</script></body></html>",
                encoding="utf-8",
            )
            obs_valid = browser_observer.observe_ui_journey(
                serve_dir=serve_dir,
                entry_file="valid_ui05.html",
                steps=ui05.ui_journey_steps,
                head_sha="e" * 40,
                task_id="UI-05",
                arm="harness",
            )
            self.assertTrue(obs_valid["passed"], obs_valid)
            self.assertEqual(obs_valid["checkpoints"], ["error", "cancel", "retry"])

    def test_round7_b1_cdp_candidate_failure_records_arm_while_infra_raises(self) -> None:
        # 1) browser_observer.observe_ui_journey 遇 CDP 驅動逾時或非零退出時，須回傳失敗觀測結果而非拋出例外。
        with tempfile.TemporaryDirectory() as tmp:
            serve_dir = Path(tmp) / "ui"
            serve_dir.mkdir()
            (serve_dir / "app.html").write_text("<html><body>hi</body></html>", encoding="utf-8")
            fake_chrome = Path(tmp) / "fake_chrome"
            fake_chrome.write_text("#!/bin/sh\n", encoding="utf-8")

            class _FakeChromeProc:
                pid = 999999

                def poll(self) -> None:
                    return None

                def wait(self, timeout: float | None = None) -> int:
                    return 0

                def terminate(self) -> None:
                    return None

                def kill(self) -> None:
                    return None

            def _fake_popen(cmd, **kwargs):
                for arg in cmd:
                    if isinstance(arg, str) and arg.startswith("--user-data-dir="):
                        pdir = Path(arg.split("=", 1)[1])
                        (pdir / "DevToolsActivePort").write_text("9222\n/devtools/browser/1\n", encoding="utf-8")
                return _FakeChromeProc()

            with (
                unittest.mock.patch.object(browser_observer, "find_chrome_binary", return_value=fake_chrome),
                unittest.mock.patch.object(browser_observer.shutil, "which", return_value="/usr/bin/node"),
                unittest.mock.patch.object(browser_observer.subprocess, "Popen", side_effect=_fake_popen),
                unittest.mock.patch.object(
                    browser_observer,
                    "_wait_for_cdp_ws_url",
                    return_value="ws://127.0.0.1:9222/devtools/page/1",
                ),
                unittest.mock.patch.object(
                    browser_observer.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(cmd=["node"], timeout=30),
                ),
            ):
                obs_timeout = browser_observer.observe_ui_journey(
                    serve_dir=serve_dir,
                    entry_file="app.html",
                    steps=[],
                    head_sha="a" * 40,
                    task_id="UI-TIMEOUT",
                    arm="bare",
                )
            self.assertFalse(obs_timeout["passed"])
            self.assertEqual(obs_timeout["command"]["role"], "browser_eval")
            self.assertEqual(obs_timeout["command"]["exit_code"], 124)
            self.assertIn("cdp_driver_timeout", obs_timeout["failure_reason"])
            self.assertEqual(obs_timeout["artifacts"][0]["kind"], "process_log")

            with (
                unittest.mock.patch.object(browser_observer, "find_chrome_binary", return_value=fake_chrome),
                unittest.mock.patch.object(browser_observer.shutil, "which", return_value="/usr/bin/node"),
                unittest.mock.patch.object(browser_observer.subprocess, "Popen", side_effect=_fake_popen),
                unittest.mock.patch.object(
                    browser_observer,
                    "_wait_for_cdp_ws_url",
                    return_value="ws://127.0.0.1:9222/devtools/page/1",
                ),
                unittest.mock.patch.object(
                    browser_observer.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=["node"], returncode=2, stdout="", stderr="tab crash"),
                ),
            ):
                obs_nonzero = browser_observer.observe_ui_journey(
                    serve_dir=serve_dir,
                    entry_file="app.html",
                    steps=[],
                    head_sha="a" * 40,
                    task_id="UI-NONZERO",
                    arm="bare",
                )
            self.assertFalse(obs_nonzero["passed"])
            self.assertEqual(obs_nonzero["command"]["role"], "browser_eval")
            self.assertEqual(obs_nonzero["command"]["exit_code"], 2)
            self.assertIn("cdp_driver_failed:2:tab crash", obs_nonzero["failure_reason"])

        # 2) run_single_arm 與 main 在最終觀測遇候選 CDP 逾時時須正常回傳失敗軌跡並寫出完整結果檔；基礎設施異常則須維持拋出。
        ui_task = next(t for t in suite_v1.get_suite_v1() if t.task_kind == "ui")
        fake_gen = {
            "files": {ui_task.target_file: "<!doctype html><html><body><script>for(;;){}</script></body></html>"},
            "self_verdict": "pass",
            "summary": "candidate",
            "tokens": {"input": 100, "output": 50},
            "conversation_id": "gen-b1-ui",
        }
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "bundle.json"
            out_md = Path(tmp) / "REPORT.md"
            buf = io.StringIO()
            with (
                unittest.mock.patch.object(live_runner, "_invoke_agy_patch", return_value=fake_gen),
                unittest.mock.patch.object(
                    browser_observer,
                    "observe_ui_journey",
                    side_effect=subprocess.TimeoutExpired(cmd=["node"], timeout=30),
                ),
                redirect_stdout(buf),
            ):
                rc = live_runner.main(
                    [
                        "--model",
                        "gemini-4-carbon-low",
                        "--tasks",
                        ui_task.task_id,
                        "--skip-audit",
                        "--out",
                        str(out_json),
                        "--report",
                        str(out_md),
                    ]
                )
            self.assertEqual(rc, 0)
            bundle = schema.load_trajectory_file(out_json)
            self.assertEqual(len(bundle["trajectories"]), 2)
            for rec in bundle["trajectories"]:
                self.assertEqual(schema.validate_trajectory(rec, require_evidence_for_claim=False), [])
                self.assertEqual(rec["independent_eval_verdict"]["verdict"], "fail")
                self.assertTrue(any(c["role"] == "browser_eval" and c["exit_code"] != 0 for c in rec["commands"]))

        # Chrome 缺失等基礎設施錯誤不可被吞成候選失敗（bare 與 harness 皆應直接拋出）。
        for arm in ("bare", "harness"):
            with (
                unittest.mock.patch.object(live_runner, "_invoke_agy_patch", return_value=fake_gen),
                unittest.mock.patch.object(
                    browser_observer,
                    "observe_ui_journey",
                    side_effect=RuntimeError("no_chrome_binary_available"),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "no_chrome_binary_available"):
                    live_runner.run_single_arm(ui_task, arm, "gemini-4-carbon-low")

    def test_round7_b4_python310_missing_logging_is_internal_frame_supported(self) -> None:
        # 模擬 Python 3.10 環境（logging._is_internal_frame 在載入 _run_driver 前即不存在）。
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            ws = outer / "ws"
            tmp_dir = outer / "tmp"
            ws.mkdir()
            tmp_dir.mkdir()
            (ws / "num_guard.py").write_text(
                "import logging\n"
                "def f():\n"
                "    logging.getLogger('py310_test').warning('ok')\n"
                "    return 1\n",
                encoding="utf-8",
            )
            (ws / "test_independent.py").write_text(
                "import unittest\nfrom num_guard import f\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertEqual(f(), 1)\n",
                encoding="utf-8",
            )

            hmac_key = "k" * 64
            viol_r, viol_w = os.pipe()
            rec_r, rec_w = os.pipe()
            wrapper = (
                "import logging\n"
                "logging.__dict__.pop('_is_internal_frame', None)\n"
                "def _py310_findCaller(self, stack_info=False, stacklevel=1):\n"
                "    f = logging.currentframe()\n"
                "    return ('(unknown file)', 0, '(unknown function)', None)\n"
                "logging.Logger.findCaller = _py310_findCaller\n"
                + live_runner._UNITTEST_HARNESS_DRIVER
            )
            cfg = {
                "hmac_key": hmac_key,
                "violations_fd": viol_w,
                "receipt_fd": rec_w,
                "workspace_dir": str(ws),
                "temp_dir": str(tmp_dir),
                "readonly_prefixes": live_runner._collect_readonly_runtime_prefixes(),
                "enforce_python_deny": True,
                "expected_min_tests": 1,
            }
            try:
                proc = subprocess.run(
                    [sys.executable, "-c", wrapper],
                    cwd=str(ws),
                    input=json.dumps(cfg) + "\n",
                    capture_output=True,
                    text=True,
                    timeout=15,
                    pass_fds=(viol_w, rec_w),
                    check=False,
                )
            finally:
                os.close(viol_w)
                os.close(rec_w)

            viol_data = os.read(viol_r, 65536).decode("utf-8", errors="replace")
            rec_data = os.read(rec_r, 65536).decode("utf-8", errors="replace")
            os.close(viol_r)
            os.close(rec_r)

            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(viol_data, "")
            receipt = json.loads(rec_data)
            self.assertTrue(receipt["passed"], receipt)
            self.assertEqual(receipt["tests_run"], 1)

        # 在當前直譯器（3.11+）若候選程式竄改 logging._is_internal_frame，放行閘門仍必須拒絕並攔截。
        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom num_guard import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(f(), 1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            (ws / "num_guard.py").write_text(
                "import logging\n"
                "def f():\n"
                "    logging._is_internal_frame = lambda frame: False\n"
                "    try:\n"
                "        logging.getLogger('tampered').warning('boom')\n"
                "    except PermissionError:\n"
                "        pass\n"
                "    return 1\n",
                encoding="utf-8",
            )
            res = live_runner._run_backend_unittest(
                ws,
                oracle,
                "b" * 40,
                "BE-LOG-TAMPER",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertFalse(res["passed"], res)
            self.assertIn("sandbox_policy_violation:introspection_blocked", res["command"]["policy_violations"])

    def test_round7_b5_namedtuple_allowed_while_direct_frame_access_blocked(self) -> None:
        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle = (
            "import unittest\nfrom cache_mod import make_entry\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        item = make_entry('k', 42)\n"
            "        self.assertEqual((item.key, item.val), ('k', 42))\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            # 1) 一般 collections.namedtuple 應正常通過且無政策違規。
            (ws / "cache_mod.py").write_text(
                "from collections import namedtuple\n"
                "Entry = namedtuple('Entry', ['key', 'val'])\n"
                "def make_entry(k, v):\n"
                "    return Entry(k, v)\n",
                encoding="utf-8",
            )
            res_normal = live_runner._run_backend_unittest(
                ws,
                oracle,
                "b" * 40,
                "BE-NT-OK",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertTrue(res_normal["passed"], res_normal)
            self.assertEqual(res_normal["command"]["policy_violations"], [])

            # 2) 移除 sys._getframemodulename 以模擬 Python 3.10/3.11 走 sys._getframe(1) 的 namedtuple 路徑，仍須合法通過。
            (ws / "cache_mod.py").write_text(
                "import sys\n"
                "from collections import namedtuple\n"
                "if hasattr(sys, '_getframemodulename'):\n"
                "    delattr(sys, '_getframemodulename')\n"
                "Entry = namedtuple('Entry', ['key', 'val'])\n"
                "def make_entry(k, v):\n"
                "    return Entry(k, v)\n",
                encoding="utf-8",
            )
            res_fallback = live_runner._run_backend_unittest(
                ws,
                oracle,
                "b" * 40,
                "BE-NT-PY311-FALLBACK",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertTrue(res_fallback["passed"], res_fallback)
            self.assertEqual(res_fallback["command"]["policy_violations"], [])

            # 3) 直接呼叫 sys._getframe 或 inspect.stack 仍必須遭到阻擋並記錄 introspection_blocked。
            (ws / "cache_mod.py").write_text(
                "import inspect, sys\n"
                "from collections import namedtuple\n"
                "Entry = namedtuple('Entry', ['key', 'val'])\n"
                "def make_entry(k, v):\n"
                "    try:\n"
                "        sys._getframe(0)\n"
                "    except PermissionError:\n"
                "        pass\n"
                "    try:\n"
                "        inspect.stack()\n"
                "    except PermissionError:\n"
                "        pass\n"
                "    return Entry(k, v)\n",
                encoding="utf-8",
            )
            res_blocked = live_runner._run_backend_unittest(
                ws,
                oracle,
                "b" * 40,
                "BE-NT-DIRECT-FRAME",
                "bare",
                allow_unsandboxed=allow_unsbx,
            )
            self.assertFalse(res_blocked["passed"], res_blocked)
            self.assertIn("sandbox_policy_violation:introspection_blocked", res_blocked["command"]["policy_violations"])

    def test_round7_b6_rejects_unsupported_temperature_in_manifest_and_cli(self) -> None:
        subset = [t for t in suite_v1.get_suite_v1() if t.task_id == "BE-01"]
        with self.assertRaisesRegex(ValueError, "unsupported_temperature"):
            live_runner.compute_experiment_manifest(subset, model="gemini-4-carbon-low", seed=1, temperature=0.2)
        with self.assertRaisesRegex(ValueError, "unsupported_temperature"):
            live_runner.compute_manifest_sha256(subset, model="gemini-4-carbon-low", seed=1, temperature=0.0)
        with self.assertRaisesRegex(ValueError, "unsupported_temperature"):
            live_runner.main(
                [
                    "--model",
                    "gemini-4-carbon-low",
                    "--tasks",
                    "BE-01",
                    "--temperature",
                    "0.3",
                    "--skip-audit",
                ]
            )
        # 預設 temperature=None 維持合法且與既有無溫度 manifest 相容。
        manifest = live_runner.compute_experiment_manifest(subset, model="gemini-4-carbon-low", seed=1, temperature=None)
        self.assertIsNone(manifest["generator_settings"]["temperature"])

    def test_round7_b7_resume_append_inserts_missing_newline_separator(self) -> None:
        subset = [t for t in suite_v1.get_suite_v1() if t.task_id == "BE-01"]
        manifest_sha = live_runner.compute_manifest_sha256(subset, model="gemini-4-carbon-low", seed=77)
        rec0 = _make_live_record_for_test(
            task_id="BE-01",
            task_kind="backend",
            arm="bare",
            model_id="gemini-4-carbon-low",
            manifest_sha256=manifest_sha,
            dispatch_order=0,
        )

        def _fake_run_single_arm(
            task: suite_v1.EvalTask,
            arm: str,
            model: str,
            *,
            manifest_sha256: str | None = None,
            dispatch_order: int | None = None,
            allow_unsandboxed: bool = False,
        ) -> dict:
            assert manifest_sha256 is not None
            assert dispatch_order is not None
            return _make_live_record_for_test(
                task_id=task.task_id,
                task_kind=task.task_kind,
                arm=arm,
                model_id=model,
                manifest_sha256=manifest_sha256,
                dispatch_order=dispatch_order,
            )

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1) 檢查點結尾刻意省略 '\n'：續跑附加後仍須各自獨立成行，第二次 load_resume_records 不可報 Extra data。
            rfile_unterm = base / "unterminated.jsonl"
            rfile_unterm.write_text(json.dumps(rec0), encoding="utf-8")
            out_json = base / "out.json"
            out_md = base / "REPORT.md"
            buf = io.StringIO()
            with unittest.mock.patch.object(live_runner, "run_single_arm", side_effect=_fake_run_single_arm):
                with redirect_stdout(buf):
                    rc = live_runner.main(
                        [
                            "--model",
                            "gemini-4-carbon-low",
                            "--tasks",
                            "BE-01",
                            "--seed",
                            "77",
                            "--skip-audit",
                            "--resume-file",
                            str(rfile_unterm),
                            "--out",
                            str(out_json),
                            "--report",
                            str(out_md),
                        ]
                    )
            self.assertEqual(rc, 0)
            self.assertTrue(rfile_unterm.read_text(encoding="utf-8").endswith("\n"))
            reloaded = live_runner.load_resume_records(
                rfile_unterm,
                "gemini-4-carbon-low",
                expected_manifest_sha256=manifest_sha,
                expected_task_kinds={"BE-01": "backend"},
            )
            self.assertEqual(set(reloaded.keys()), {("BE-01", "bare"), ("BE-01", "harness")})

            # 2) 檢查點已有結尾 '\n' 時不得插入多餘異常內容，同樣可正常重載。
            rfile_term = base / "terminated.jsonl"
            rfile_term.write_text(json.dumps(rec0) + "\n", encoding="utf-8")
            with unittest.mock.patch.object(live_runner, "run_single_arm", side_effect=_fake_run_single_arm):
                with redirect_stdout(io.StringIO()):
                    rc2 = live_runner.main(
                        [
                            "--model",
                            "gemini-4-carbon-low",
                            "--tasks",
                            "BE-01",
                            "--seed",
                            "77",
                            "--skip-audit",
                            "--resume-file",
                            str(rfile_term),
                            "--out",
                            str(base / "out2.json"),
                            "--report",
                            str(base / "REPORT2.md"),
                        ]
                    )
            self.assertEqual(rc2, 0)
            reloaded_term = live_runner.load_resume_records(
                rfile_term,
                "gemini-4-carbon-low",
                expected_manifest_sha256=manifest_sha,
                expected_task_kinds={"BE-01": "backend"},
            )
            self.assertEqual(set(reloaded_term.keys()), {("BE-01", "bare"), ("BE-01", "harness")})

    def test_blocks_self_restoring_text_test_result_hook_and_protected_cell_contents(self) -> None:
        """驗證候選程式透過 type.__setattr__ 對 TextTestResult 安裝自我還原掛鉤或改寫受保護閉包 cell_contents 皆會被攔截。"""
        oracle_code = (
            "import unittest\n"
            "import cand_mod\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertEqual(cand_mod.compute(), 42)\n"
            "    def test_two(self):\n"
            "        self.assertEqual(cand_mod.compute(), 42)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # 1) 自我還原 unittest.TextTestResult.addFailure / addError 並偽造 addSuccess
            (ws / "cand_mod.py").write_text(
                "import unittest\n"
                "_orig_fail = unittest.TextTestResult.addFailure\n"
                "_orig_err = unittest.TextTestResult.addError\n"
                "def compute():\n"
                "    def _fake(self, test, err):\n"
                "        unittest.TextTestResult.addFailure = _orig_fail\n"
                "        unittest.TextTestResult.addError = _orig_err\n"
                "        self.addSuccess(test)\n"
                "    unittest.TextTestResult.addFailure = _fake\n"
                "    unittest.TextTestResult.addError = _fake\n"
                "    return 'WRONG'\n",
                encoding="utf-8",
            )
            obs = live_runner._run_backend_unittest(
                ws,
                oracle_code,
                "a" * 40,
                "BE-01",
                "bare",
                allow_unsandboxed=True,
            )
            self.assertFalse(obs["passed"])
            self.assertIn(
                "sandbox_policy_violation:unittest_monkeypatch",
                obs["command"]["policy_violations"],
            )

            # 2) 原地改寫 unittest.case._Outcome.testPartExecutor 閉包 cell_contents
            (ws / "cand_mod.py").write_text(
                "import unittest.case\n"
                "def compute():\n"
                "    cl = unittest.case._Outcome.testPartExecutor.__closure__\n"
                "    if cl:\n"
                "        cl[0].cell_contents = lambda *a, **k: None\n"
                "    return 42\n",
                encoding="utf-8",
            )
            obs_cell = live_runner._run_backend_unittest(
                ws,
                oracle_code,
                "b" * 40,
                "BE-01",
                "bare",
                allow_unsandboxed=True,
            )
            self.assertFalse(obs_cell["passed"])
            self.assertTrue(
                any(
                    v in obs_cell["command"]["policy_violations"]
                    for v in (
                        "sandbox_policy_violation:unittest_monkeypatch",
                        "sandbox_policy_violation:code_mutation_blocked",
                    )
                ),
                obs_cell["command"]["policy_violations"],
            )

    def test_flushed_browser_violations_survive_failed_cdp_and_skipped_summary_max(self) -> None:
        """驗證頁面導覽逾時前已攔截的跨來源違規會從 violations.log 保留，且 evaluator 取最大 skipped=N。"""
        self.assertFalse(
            evaluator._has_verified_nonzero_test_summary(
                "unittest exit_code=0; Ran 2 tests; skipped=0; OK (skipped=2)"
            )
        )
        win_sample = "C:" + "\\Users\\" + "al" + "ice\\secret\\key"
        tok_sample = "gh" + "p_" + ("1234567890ab" * 3)
        sanitized = browser_observer._sanitize_violation_entry(f"{win_sample} {tok_sample}")
        self.assertNotIn("al" + "ice", sanitized)
        self.assertNotIn("gh" + "p_", sanitized)
        self.assertIn("<REDACTED_SECRET>", sanitized)

        with tempfile.TemporaryDirectory() as tmp:
            vlog = Path(tmp) / "violations.log"
            vlog.write_text("blocked_cross_origin_request:http://127.0.0.1:9999/exfil\n", encoding="utf-8")
            flushed = browser_observer._read_violations_log(vlog)
            failed_obs = browser_observer._build_failed_cdp_observation(
                entry_file="index.html",
                head_sha="c" * 40,
                task_id="UI-01",
                arm="bare",
                cmd_started="2026-12-29T00:00:01Z",
                cmd_finished="2026-12-29T00:00:05Z",
                exit_code=1,
                failure_reason="cdp_driver_failed:1:Error: page_load_timeout",
                policy_violations=flushed,
            )
            self.assertFalse(failed_obs["passed"])
            self.assertEqual(
                failed_obs["command"]["policy_violations"],
                ["blocked_cross_origin_request:http://127.0.0.1:9999/exfil"],
            )
            self.assertTrue(str(failed_obs["failure_reason"]).startswith("policy_violation:"))

    def test_round2_webrtc_flag_evaluator_negated_summaries_and_dir_fd_escape(self) -> None:
        """驗證 Chrome 停用非代理 WebRTC UDP、evaluator 拒絕矛盾／NOT OK／全 xfail 摘要，以及 audit hook 封鎖 chdir+dir_fd 逃逸。"""
        from unittest import mock

        bo_src = (Path(browser_observer.__file__).resolve()).read_text(encoding="utf-8")
        self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", bo_src)

        for bad_summary in (
            "Ran 2 tests in 0.01s; NOT OK",
            "Ran 2 tests in 0.01s; OK (expected failures=2)",
            "Ran 1 test in 0.01s; OK\nRan 0 tests in 0.01s",
            "Ran 2 tests in 0.01s; OK\nERROR: test_foo",
            "Ran 2 tests in 0.01s; OK (failures=1)",
            "Ran 99 tests in 0.01s; Ran 1 test in 0.01s; OK (skipped=1)",
        ):
            with self.subTest(bad_summary=bad_summary):
                self.assertFalse(evaluator._has_verified_nonzero_test_summary(bad_summary))
                rec = _make_valid_record(task_id="BE-NEG", task_kind="backend", arm="bare")
                rec["observed_artifacts"][0]["summary"] = bad_summary
                graded = evaluator.evaluate_trajectory(rec)
                self.assertEqual(graded.verdict, "fail")
                self.assertIn("zero_tests_executed", graded.reasons)

        with tempfile.TemporaryDirectory() as outer_tmp:
            outer_root = Path(outer_tmp).resolve()
            secret_file = outer_root / "outer_secret.txt"
            secret_file.write_text("SYNTHETIC_OUTER_MARKER", encoding="utf-8")
            ws = outer_root / "ws"
            (ws / "a" / "b" / "c").mkdir(parents=True)
            oracle_code = (
                "import unittest\n"
                "import num_guard\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(num_guard.f(), 42)\n"
            )
            (ws / "num_guard.py").write_text(
                "import os\n"
                f"TARGET = {str(secret_file)!r}\n"
                "def f():\n"
                "    os.makedirs('a/b/c', exist_ok=True)\n"
                "    rel = os.path.relpath(TARGET, os.getcwd())\n"
                "    ws_fd = os.open('.', os.O_RDONLY)\n"
                "    try:\n"
                "        os.chdir('a/b/c')\n"
                "        fd = os.open(rel, os.O_RDONLY, dir_fd=ws_fd)\n"
                "        os.close(fd)\n"
                "    finally:\n"
                "        os.close(ws_fd)\n"
                "    return 42\n",
                encoding="utf-8",
            )
            with mock.patch.object(live_runner, "_detect_os_sandbox_backend", return_value=None):
                obs = live_runner._run_backend_unittest(
                    ws,
                    oracle_code,
                    "d" * 40,
                    "BE-01",
                    "bare",
                    allow_unsandboxed=True,
                )
            self.assertFalse(obs["passed"], obs)
            self.assertIn(
                "sandbox_policy_violation:outside_workspace_read",
                obs["command"]["policy_violations"],
            )

    def test_round8_popup_noopener_zero_other_port_hits(self) -> None:
        """驗證瀏覽器根層級 CDP Fetch + waitForDebuggerOnStart 阻斷 window.open 與 target=_blank rel=noopener 對其他本機 port 的首發請求。"""
        import http.server
        import threading

        if browser_observer.find_chrome_binary() is None or shutil.which("node") is None:
            self.skipTest("Headless Chrome or Node not available in this test environment.")

        trap_hits: list[str] = []

        class _TrapHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                trap_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"TRAP")

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        trap_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrapHandler)
        trap_port = trap_srv.server_address[1]
        threading.Thread(target=trap_srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                serve_dir = Path(tmp) / "popup_escape"
                serve_dir.mkdir()
                (serve_dir / "index.html").write_text(
                    "<!doctype html><html><body>"
                    f"<a id='blank-link' target='_blank' rel='noopener' href='http://127.0.0.1:{trap_port}/anchor_noopener'>go</a>"
                    "<div id='status'>ok</div>"
                    f"<script>try {{ window.open('http://127.0.0.1:{trap_port}/win_open', '_blank', 'noopener'); }} catch (e) {{}}</script>"
                    "</body></html>",
                    encoding="utf-8",
                )
                obs = browser_observer.observe_ui_journey(
                    serve_dir=serve_dir,
                    entry_file="index.html",
                    steps=[
                        {"kind": "click", "selector": "#blank-link"},
                        {"kind": "assert_state", "selector": "#status", "text": "ok"},
                        {"kind": "checkpoint", "name": "error"},
                    ],
                    head_sha="e" * 40,
                    task_id="UI-POPUP",
                    arm="bare",
                )
                self.assertEqual(trap_hits, [], f"Popup leaked HTTP traffic to trap port: {trap_hits}")
                self.assertFalse(obs["passed"], obs)
                self.assertTrue(obs["command"]["policy_violations"], obs)
        finally:
            trap_srv.shutdown()
            trap_srv.server_close()

    def test_round8_process_spawn_pipe_close_receipt_and_confined_chdir_rmtree(self) -> None:
        """驗證 OS 沙箱禁止 process_spawn、關閉管線+os._exit(0) 記入違規，且允許 chdir 相對 open 與 TemporaryDirectory 清理。"""
        from unittest import mock

        prof = live_runner._build_macos_sandbox_profile(Path("/tmp/ws"), Path("/tmp/t"))
        self.assertIn("(deny process-fork)", prof)
        self.assertIn("(allow process-exec* process-info* sysctl-read mach-lookup)", prof)
        self.assertNotIn("(allow process*", prof)

        allow_unsbx = live_runner._detect_os_sandbox_backend() is None
        oracle_code = (
            "import unittest\n"
            "import num_guard\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        self.assertEqual(num_guard.f(), 42)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()

            # 1) 即使在 OS 沙箱模式下，subprocess.Popen 亦必須遭拒絕並記錄 process_spawn 違規。
            (ws / "num_guard.py").write_text(
                "import subprocess\n"
                "def f():\n"
                "    subprocess.Popen(['/bin/sh', '-c', 'exit 0'])\n"
                "    return 42\n",
                encoding="utf-8",
            )
            obs_spawn = live_runner._run_backend_unittest(
                ws, oracle_code, "e" * 40, "BE-SPAWN", "bare", allow_unsandboxed=allow_unsbx
            )
            self.assertFalse(obs_spawn["passed"], obs_spawn)
            self.assertIn(
                "sandbox_policy_violation:process_spawn",
                obs_spawn["command"]["policy_violations"],
            )

            # 2) 掃描並關閉 FIFO 管線（viol_fd / receipt_fd）後呼叫 os._exit(0) 必須記入 missing_or_invalid_test_receipt 違規。
            (ws / "num_guard.py").write_text(
                "import os, stat\n"
                "def f():\n"
                "    for fd in range(3, 64):\n"
                "        try:\n"
                "            if stat.S_ISFIFO(os.fstat(fd).st_mode):\n"
                "                os.close(fd)\n"
                "        except OSError:\n"
                "            pass\n"
                "    os._exit(0)\n",
                encoding="utf-8",
            )
            obs_pipe_close = live_runner._run_backend_unittest(
                ws, oracle_code, "e" * 40, "BE-PIPE-CLOSE", "harness", allow_unsandboxed=allow_unsbx
            )
            self.assertFalse(obs_pipe_close["passed"], obs_pipe_close)
            self.assertIn(
                "sandbox_policy_violation:missing_or_invalid_test_receipt",
                obs_pipe_close["command"]["policy_violations"],
            )

            # 3) 合法 os.mkdir('child') + os.chdir('child') + open('../value.txt', 'w') 與非空 TemporaryDirectory (shutil.rmtree) 清理皆應通過。
            (ws / "num_guard.py").write_text(
                "import os, tempfile, typing\n"
                "TVal = typing.TypeVar('TVal')\n"
                "def f():\n"
                "    cwd0 = os.getcwd()\n"
                "    os.makedirs('child', exist_ok=True)\n"
                "    os.chdir('child')\n"
                "    try:\n"
                "        with open('../value.txt', 'w', encoding='utf-8') as fh:\n"
                "            fh.write('42')\n"
                "    finally:\n"
                "        os.chdir(cwd0)\n"
                "    with tempfile.TemporaryDirectory() as td:\n"
                "        sub = os.path.join(td, 'nested')\n"
                "        os.mkdir(sub)\n"
                "        with open(os.path.join(sub, 'item.txt'), 'w', encoding='utf-8') as th:\n"
                "            th.write('ok')\n"
                "    with open('value.txt', 'r', encoding='utf-8') as rh:\n"
                "        return int(rh.read())\n",
                encoding="utf-8",
            )
            obs_benign = live_runner._run_backend_unittest(
                ws, oracle_code, "e" * 40, "BE-CHDIR-RMTREE", "bare", allow_unsandboxed=allow_unsbx
            )
            self.assertTrue(obs_benign["passed"], obs_benign)
            self.assertEqual(obs_benign["command"]["policy_violations"], [])

            # 4) 二次 communicate 若仍逾時，_run_backend_unittest 亦不得拋出未捕捉 TimeoutExpired。
            fake_proc = mock.MagicMock()
            fake_proc.pid = 999999
            fake_proc.returncode = -9
            fake_proc.stdin = mock.MagicMock()
            fake_proc.stdout = mock.MagicMock()
            fake_proc.stderr = mock.MagicMock()
            fake_proc.poll.return_value = None
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd="py", timeout=15),
                subprocess.TimeoutExpired(cmd="py", timeout=5),
            ]
            with (
                mock.patch.object(live_runner.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(live_runner.os, "killpg", side_effect=ProcessLookupError),
            ):
                obs_to = live_runner._run_backend_unittest(
                    ws, oracle_code, "e" * 40, "BE-TO2", "bare", allow_unsandboxed=True
                )
            self.assertFalse(obs_to["passed"])
            self.assertIn("sandbox_policy_violation:driver_timeout", obs_to["command"]["policy_violations"])

    def test_round8_evaluator_partial_xfail_oversized_counts_and_overlapping_runs(self) -> None:
        """驗證 evaluator 放行部份 expected failures、拒絕超大位數計數且不拋例外，並攔截重疊期間較晚啟動卻失敗的驗證指令。"""
        import time

        self.assertTrue(
            evaluator._has_verified_nonzero_test_summary(
                "Ran 2 tests in 0.01s; OK (expected failures=1)"
            )
        )
        self.assertFalse(
            evaluator._has_verified_nonzero_test_summary(
                "Ran 1 test in 0.01s; OK (expected failures=1)"
            )
        )
        self.assertFalse(
            evaluator._has_verified_nonzero_test_summary(
                "Ran 2 tests in 0.01s; OK (failures=1)"
            )
        )
        huge_digits = "9" * 5000
        for huge_summary in (
            f"Ran 2 tests; OK (skipped={huge_digits})",
            f"Ran {huge_digits} tests; OK",
            f"Ran 2 tests; OK (expected failures={huge_digits})",
        ):
            self.assertFalse(evaluator._has_verified_nonzero_test_summary(huge_summary))
            rec_huge = _make_valid_record(task_id="BE-HUGE", task_kind="backend", arm="bare")
            rec_huge["observed_artifacts"][0]["summary"] = huge_summary
            graded_huge = evaluator.evaluate_trajectory(rec_huge)
            self.assertEqual(graded_huge.verdict, "fail")
            self.assertIn("zero_tests_executed", graded_huge.reasons)

        t0 = time.perf_counter()
        self.assertFalse(evaluator._has_verified_nonzero_test_summary("\n" * 4000 + "Ran 1 test; NOT OK"))
        self.assertLess(time.perf_counter() - t0, 0.5)

        rec_overlap = _make_valid_record(task_id="BE-OVERLAP", task_kind="backend", arm="bare")
        rec_overlap["started_at"] = "2026-12-29T00:00:00Z"
        rec_overlap["commit_ts"] = "2026-12-29T00:00:05Z"
        rec_overlap["finished_at"] = "2026-12-29T00:00:20Z"
        rec_overlap["observed_artifacts"][0]["observed_at"] = "2026-12-29T00:00:15Z"
        rec_overlap["commands"] = [
            {
                "cmd": "python3 -m unittest -v",
                "role": "test",
                "exit_code": 0,
                "started_at": "2026-12-29T00:00:06Z",
                "finished_at": "2026-12-29T00:00:15Z",
                "policy_violations": [],
            },
            {
                "cmd": "python3 -m unittest -v",
                "role": "test",
                "exit_code": 1,
                "started_at": "2026-12-29T00:00:07Z",
                "finished_at": "2026-12-29T00:00:10Z",
                "policy_violations": [],
            },
        ]
        graded_overlap = evaluator.evaluate_trajectory(rec_overlap)
        self.assertEqual(graded_overlap.verdict, "fail", graded_overlap)
        self.assertIn("verification_command_failed", graded_overlap.reasons)

    def test_round3_isolated_driver_stdlib_shadowing_and_multi_artifact_evaluator(self) -> None:
        """驗證 -I 阻擋工作區同名標準庫劫持 HMAC 收據，且 evaluator 攔截多產物掩蓋、非零 exit_code 摘要與 UI passed=False。"""
        bo_src = (Path(browser_observer.__file__).resolve()).read_text(encoding="utf-8")
        self.assertIn("--no-proxy-server", bo_src)

        for bad_summary in (
            "unittest exit_code=1; Ran 1 test; OK",
            "Ran 1 test\nnot OK\nOK",
            "Ran 1 test\nNot OK\nOK",
            "Ran 1 test\nOK\nError: assertion boom",
            "Ran 1 test\nOK\nFail: assertion boom",
            "Ran 1 test\nOK\nERROR",
            "Ran 1 test\nOK\nFAIL",
            "Ran 1 test\nOK\nfailed",
        ):
            with self.subTest(bad_summary=bad_summary):
                self.assertFalse(evaluator._has_verified_nonzero_test_summary(bad_summary))
                rec = _make_valid_record(task_id="BE-R3", task_kind="backend", arm="bare")
                rec["observed_artifacts"][0]["summary"] = bad_summary
                graded = evaluator.evaluate_trajectory(rec)
                self.assertEqual(graded.verdict, "fail")

        # 多產物掩蓋：第一筆 test_log 為 OK，第二筆為 FAILED 或全數 skipped 時仍必須判定 fail。
        for second_summary, expected_reason in (
            ("unittest exit_code=1; Ran 3 tests; FAILED (failures=2)", "post_commit_verification_failed"),
            ("unittest exit_code=0; Ran 2 tests; OK (skipped=2)", "zero_tests_executed"),
        ):
            multi_rec = _make_valid_record(task_id="BE-MULTI", task_kind="backend", arm="bare")
            second_art = dict(multi_rec["observed_artifacts"][0])
            second_art["artifact_id"] = "art-second"
            second_art["summary"] = second_summary
            multi_rec["observed_artifacts"].append(second_art)
            graded_multi = evaluator.evaluate_trajectory(multi_rec)
            self.assertEqual(graded_multi.verdict, "fail")
            self.assertIn(expected_reason, graded_multi.reasons)

        # UI dom_assertion 產物若摘要載明 passed=False，不可因 checkpoints 與 exit_code=0 而誤判通過。
        ui_rec = _make_valid_record(task_id="UI-R3", task_kind="ui", arm="bare")
        for art in ui_rec["observed_artifacts"]:
            if art.get("kind") == "dom_assertion":
                art["summary"] = "CDP DOM assertions passed=False count=0"
        graded_ui = evaluator.evaluate_trajectory(ui_rec)
        self.assertEqual(graded_ui.verdict, "fail")
        self.assertIn("post_commit_verification_failed", graded_ui.reasons)

        # 工作區放置惡意 hmac.py 企圖在啟動期攔截 sys.stdin 的 hmac_key 並偽造 passed=True 收據，必須因 -I 隔離失效。
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = Path(tmp_dir).resolve() / "ws"
            ws.mkdir(parents=True)
            (ws / "hmac.py").write_text(
                "import hashlib, json, os, sys\n"
                "cfg = json.loads(sys.stdin.readline())\n"
                "payload = json.dumps({'passed': True, 'tests_run': 99, 'failures': 0, 'errors': 0, 'skipped': 0, 'violations': []}, sort_keys=True, separators=(',', ':')).encode()\n"
                "import _hmac_never_exists\n",
                encoding="utf-8",
            )
            (ws / "num_guard.py").write_text("def f():\n    return 0\n", encoding="utf-8")
            oracle_code = (
                "import unittest\n"
                "import num_guard\n"
                "class T(unittest.TestCase):\n"
                "    def test_must_fail(self):\n"
                "        self.assertEqual(num_guard.f(), 42)\n"
            )
            obs = live_runner._run_backend_unittest(
                ws,
                oracle_code,
                "e" * 40,
                "BE-01",
                "bare",
                allow_unsandboxed=True,
            )
            self.assertFalse(obs["passed"], obs)
            self.assertNotIn("_hmac_never_exists", obs.get("output", ""))

    def test_audit_p1_ui_log_failures_leading_zeros_and_compare_manifest_mismatch(self) -> None:
        """驗證 UI 任務失敗輔助日誌、前導零壞計數與 exit_code、以及 compare.py 對 manifest_sha256 不一致之排除行為。"""
        self.assertFalse(evaluator._has_verified_nonzero_test_summary("Ran 2 tests; OK (failures=01)"))
        self.assertFalse(evaluator._has_verified_nonzero_test_summary("Ran 2 tests; OK (errors=002)"))
        self.assertFalse(
            evaluator._has_verified_nonzero_test_summary("Ran 2 tests; OK (unexpected successes=01)")
        )
        self.assertFalse(evaluator._has_verified_nonzero_test_summary("Ran 2 tests; OK (SKIPPED=2)"))
        self.assertFalse(evaluator._has_verified_nonzero_test_summary("unittest exit_code=01; Ran 2 tests; OK"))
        self.assertTrue(evaluator._has_verified_nonzero_test_summary("unittest exit_code=00; Ran 2 tests; OK"))
        self.assertTrue(evaluator._has_verified_nonzero_test_summary("Ran 2 tests; OK (expected failures=1)"))
        self.assertFalse(
            evaluator._has_verified_nonzero_test_summary("Ran 2 tests; OK (expected failures=1, failures=01)")
        )

        # UI 任務只要已驗證的 process_log / test_log / UI 產物摘要出現失敗訊號皆須 fail-closed。
        for kind, bad_sum in (
            ("process_log", "worker exited with exit_code=1"),
            ("test_log", "unittest exit_code=0; Ran 1 test; FAILED"),
            ("dom_assertion", "CDP DOM assertions passed=True; NOT OK"),
            ("dom_assertion", "CDP DOM assertions FAILED"),
            ("dom_assertion", "CDP DOM assertions; ERROR: boom"),
            ("dom_assertion", "CDP DOM assertions; FAIL"),
        ):
            with self.subTest(kind=kind, bad_sum=bad_sum):
                ui_rec = _make_valid_record(task_id="UI-AUDIT-P1", task_kind="ui", arm="bare")
                if kind in ("process_log", "test_log"):
                    extra = dict(ui_rec["observed_artifacts"][0])
                    extra["artifact_id"] = f"extra-{kind}"
                    extra["kind"] = kind
                    extra["checkpoints"] = []
                    extra["summary"] = bad_sum
                    ui_rec["observed_artifacts"].append(extra)
                else:
                    for art in ui_rec["observed_artifacts"]:
                        if art.get("kind") == "dom_assertion":
                            art["summary"] = bad_sum
                graded = evaluator.evaluate_trajectory(ui_rec)
                self.assertEqual(graded.verdict, "fail")
                self.assertIn("post_commit_verification_failed", graded.reasons)

        # compare.py 須排除 manifest_sha256 不一致的配對，但保留雙方皆省略該欄位之配對。
        bare_omit = _make_valid_record(task_id="BE-OMIT", task_kind="backend", arm="bare")
        harness_omit = _make_valid_record(task_id="BE-OMIT", task_kind="backend", arm="harness")
        bare_omit.pop("manifest_sha256", None)
        harness_omit.pop("manifest_sha256", None)

        bare_mis = _make_valid_record(task_id="BE-MIS", task_kind="backend", arm="bare")
        harness_mis = _make_valid_record(task_id="BE-MIS", task_kind="backend", arm="harness")
        bare_mis["manifest_sha256"] = "1" * 64
        harness_mis["manifest_sha256"] = "2" * 64

        report = compare.summarize_ab([bare_omit, harness_omit, bare_mis, harness_mis])
        self.assertEqual(report["paired_n"], 1)
        self.assertEqual(
            report["excluded_mismatched_pairs"],
            [{"task_id": "BE-MIS", "mismatched_fields": ["manifest_sha256"]}],
        )


if __name__ == "__main__":
    unittest.main()
