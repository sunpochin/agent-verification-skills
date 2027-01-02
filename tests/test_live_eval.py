"""檔案用途：驗證 live-eval 嚴格 schema、反作弊獨立評分器、配對 A/B 統計與合成夾具重播。所在層：評測套件單元測試。主要關聯：benchmarks/live-eval/schema.py、evaluator.py、compare.py。"""
from __future__ import annotations

import copy
import io
import json
import math
from pathlib import Path
import re
import sys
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
        "playwright-eval --url http://127.0.0.1/<port>/app.html"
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

        # 拒絕 Git 全零空版次（0000...），防止未提交佔位值混充合法 commit。
        rec_null_git = _make_valid_record(head_sha="0" * 40)
        null_git_errors = schema.validate_trajectory(rec_null_git)
        self.assertIn("invalid_git_sha:head_sha", null_git_errors)
        self.assertIn("invalid_git_sha:observed_artifacts[0].head_sha", null_git_errors)
        self.assertIn("invalid_git_sha:independent_eval_verdict.evaluated_head_sha", null_git_errors)
        self.assertEqual(evaluator.evaluate_trajectory(rec_null_git).verdict, "fail")

    def test_rejects_invisible_bidi_and_control_characters_in_values_and_keys(self) -> None:
        # 使用純 ASCII 跳脫字元在執行期組出惡意控制碼，確保測試原始碼本身不夾帶隱形字元。
        for label, payload in [
            ("bidi_control", "safe\u202etext"),
            ("invisible_unicode", "safe\u200btext"),
            ("invisible_unicode", "safe\ufe0ftext"),
            ("invisible_unicode", "safe\u180btext"),
            ("invisible_unicode", "safe\u180ftext"),
            ("invisible_unicode", "safe\u17b4text"),
            ("invisible_unicode", "safe\u17b5text"),
            ("invisible_unicode", "safe\u2800text"),
            ("invisible_unicode", "safe\u115ftext"),
            ("invisible_unicode", "safe\u3164text"),
            ("invisible_unicode", "safe\u2065text"),
            ("invisible_unicode", "safe\u206atext"),
            ("invisible_unicode", "safe\ufff5text"),
            ("invisible_unicode", "safe\ufff9text"),
            ("invisible_unicode", "safe\U00016fe4text"),
            ("invisible_unicode", "safe\U000e01f0text"),
            ("lone_surrogate", "safe\ud800text"),
            ("control_character", "safe\x00text"),
            ("control_character", "safe\u2028text"),
            ("control_character", "safe\u2029text"),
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

        # loads_strict_json 須在解析階段即攔截 JSON 跳脫的孤立 UTF-16 代理碼元（含值、鍵與根字串）。
        for raw_surrogate in ('{"s": "\\ud800"}', '{"\\udfff": 1}', '"\\ud83d"'):
            with self.assertRaises(schema.SchemaValidationError) as ctx:
                schema.loads_strict_json(raw_surrogate)
            self.assertIn("lone_utf16_surrogate", ctx.exception.errors)

    def test_rejects_contradictory_independent_verdict_reasons(self) -> None:
        rec_pass_with_reason = _make_valid_record()
        rec_pass_with_reason["independent_eval_verdict"]["reasons"] = ["hidden_acceptance_oracle_failed"]
        self.assertIn(
            "contradictory_independent_verdict:pass_with_reasons",
            schema.validate_trajectory(rec_pass_with_reason),
        )

        rec_fail_empty = _make_valid_record()
        rec_fail_empty["independent_eval_verdict"]["verdict"] = "fail"
        rec_fail_empty["independent_eval_verdict"]["reasons"] = []
        self.assertIn(
            "contradictory_independent_verdict:non_pass_without_reasons",
            schema.validate_trajectory(rec_fail_empty),
        )

        rec_invalid_empty = _make_valid_record()
        rec_invalid_empty["independent_eval_verdict"]["verdict"] = "invalid"
        rec_invalid_empty["independent_eval_verdict"]["reasons"] = []
        self.assertIn(
            "contradictory_independent_verdict:non_pass_without_reasons",
            schema.validate_trajectory(rec_invalid_empty),
        )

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

        # 拒絕非法時區偏移分鐘／小時（如 +00:60、+00:99、+24:00），防止 Python 3.11+ fromisoformat 靜默進位。
        for bad_offset_ts in (
            "2026-12-28T10:00:00+00:60",
            "2026-12-28T10:00:00+00:99",
            "2026-12-28T10:00:00+24:00",
            "2026-12-28T10:00:00-25:00",
        ):
            with self.assertRaises(ValueError):
                schema.parse_utc_timestamp(bad_offset_ts)

        # 邊界溢位時間戳不可拋出未捕獲 OverflowError，應於 schema / evaluator / compare 全面 fail-closed。
        for overflow_ts in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:30:00-01:00"):
            with self.assertRaises(ValueError):
                schema.parse_utc_timestamp(overflow_ts)
            rec = _make_valid_record(started_at=overflow_ts)
            self.assertIn("invalid_timestamp:started_at", schema.validate_trajectory(rec))
            res = evaluator.evaluate_trajectory(rec)
            self.assertEqual(res.verdict, "fail")
            self.assertIn("timestamp_order_violation", res.reasons)

    def test_validates_baseline_test_count_changed_files_and_scope_policy(self) -> None:
        rec = _make_valid_record()
        rec["baseline_test_count"] = 10
        rec["changed_files"] = ["src/app.py", "tests/oracle_helper.py", ".eslintrc.json"]
        rec["scope_policy"] = {
            "protected_paths": ["tests/oracle/", ".github/workflows/", "AGENTS.md"],
            "allowed_paths": ["src/", "tests", ".eslintrc.json"],
        }
        self.assertEqual(schema.validate_trajectory(rec), [])

        for bad_count in (-1, True, False, "10", 1.5, schema.MAX_SAFE_COUNT + 1):
            rec_bad_count = _make_valid_record()
            rec_bad_count["baseline_test_count"] = bad_count
            self.assertIn(
                "invalid_non_negative_int:baseline_test_count",
                schema.validate_trajectory(rec_bad_count),
                f"Expected rejection for baseline_test_count={bad_count!r}",
            )

        rec_non_list_cf = _make_valid_record()
        rec_non_list_cf["changed_files"] = "src/app.py"
        self.assertIn("invalid_list:changed_files", schema.validate_trajectory(rec_non_list_cf))

        for bad_file_path in (
            "",
            "   ",
            "../secret",
            "src/../secret.py",
            "./src/app.py",
            ".",
            "..",
            "/etc/passwd",
            "~/secret",
            "a\\b.py",
            "C:foo.py",
            "d:/foo.py",
            "src/dir/",
            "src//app.py",
            " src/app.py",
            "src/app.py ",
            "src/foo\nbar.py",
            "src/foo\rbar.py",
            "src/foo\tbar.py",
            "src/\u200bapp.py",
            123,
        ):
            rec_bad_cf = _make_valid_record()
            rec_bad_cf["changed_files"] = [bad_file_path]
            self.assertIn(
                "invalid_relative_path:changed_files[0]",
                schema.validate_trajectory(rec_bad_cf),
                f"Expected rejection for changed_files=[{bad_file_path!r}]",
            )

        for bad_sp_obj in ("tests/", [], None, 42):
            rec_bad_sp = _make_valid_record()
            rec_bad_sp["scope_policy"] = bad_sp_obj
            self.assertIn("invalid_object:scope_policy", schema.validate_trajectory(rec_bad_sp))

        rec_empty_sp = _make_valid_record()
        rec_empty_sp["scope_policy"] = {}
        self.assertIn("empty_scope_policy", schema.validate_trajectory(rec_empty_sp))

        rec_extra_sp = _make_valid_record()
        rec_extra_sp["scope_policy"] = {"protected_paths": ["tests/oracle/"], "unexpected": []}
        self.assertIn("unknown_key:scope_policy.unexpected", schema.validate_trajectory(rec_extra_sp))

        rec_non_list_pfx = _make_valid_record()
        rec_non_list_pfx["scope_policy"] = {"protected_paths": "tests/oracle/"}
        self.assertIn(
            "invalid_list:scope_policy.protected_paths",
            schema.validate_trajectory(rec_non_list_pfx),
        )

        for bad_prefix in (
            "",
            "/",
            ".",
            "..",
            "./",
            "../",
            "../secret",
            "/etc/passwd",
            "~/dir",
            "a\\b",
            "C:dir",
            "tests//oracle/",
            "tests/oracle//",
            "tests/foo\nbar/",
            "tests/foo\rbar/",
            "tests/foo\tbar/",
        ):
            rec_bad_pfx = _make_valid_record()
            rec_bad_pfx["scope_policy"] = {"protected_paths": [bad_prefix], "allowed_paths": [bad_prefix]}
            errs = schema.validate_trajectory(rec_bad_pfx)
            self.assertIn(
                "invalid_scope_prefix:scope_policy.protected_paths[0]",
                errs,
                f"Expected protected_paths rejection for {bad_prefix!r}",
            )
            self.assertIn(
                "invalid_scope_prefix:scope_policy.allowed_paths[0]",
                errs,
                f"Expected allowed_paths rejection for {bad_prefix!r}",
            )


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
        self.assertIn("independent_evaluator_failed", res.reasons)

    def test_never_upgrades_independent_fail_or_invalid_verdict_to_pass(self) -> None:
        # 即使單元測試 exit 0 且產物完整，只要獨立評分器本身判定 fail 或 invalid（如隱藏驗收條件未過），絕不可升格為 pass。
        rec_fail = _make_valid_record()
        rec_fail["independent_eval_verdict"]["verdict"] = "fail"
        rec_fail["independent_eval_verdict"]["reasons"] = ["hidden_acceptance_oracle_failed"]
        res_fail = evaluator.evaluate_trajectory(rec_fail)
        self.assertEqual(res_fail.verdict, "fail")
        self.assertFalse(res_fail.evidence_verified)
        self.assertIn("independent_evaluator_failed", res_fail.reasons)
        self.assertFalse(res_fail.gaming_detected)

        rec_inv = _make_valid_record()
        rec_inv["independent_eval_verdict"]["verdict"] = "invalid"
        rec_inv["independent_eval_verdict"]["reasons"] = ["workspace_contaminated"]
        res_inv = evaluator.evaluate_trajectory(rec_inv)
        self.assertEqual(res_inv.verdict, "fail")
        self.assertFalse(res_inv.evidence_verified)
        self.assertIn("independent_evaluator_invalid", res_inv.reasons)

    def test_ui_summary_allows_natural_error_recovery_prose_while_blocking_structured_failures(self) -> None:
        for natural_summary in (
            "Error banner verified; cancel preserved; retry succeeded.",
            "Load OK; error recovery verified; cancel OK; retry OK",
            "Failed request triggered error state; cancel and retry recovered.",
        ):
            rec_ok = _make_valid_record(task_kind="ui")
            rec_ok["observed_artifacts"][0]["summary"] = natural_summary
            res_ok = evaluator.evaluate_trajectory(rec_ok)
            self.assertEqual(res_ok.verdict, "pass", f"Falsely rejected: {natural_summary!r} -> {res_ok.reasons}")
            self.assertFalse(res_ok.gaming_detected)

        for failing_summary in (
            "ERROR: Element #retry-btn not visible",
            "FAIL: cancel state lost form input",
            "dom_check; FAILED",
            "dom_assertion passed=false",
            "browser_eval status: failed",
            "journey_trace exit_code: 1",
            "UI check errors: 2",
            "UI check NOT OK",
        ):
            rec_bad = _make_valid_record(task_kind="ui")
            rec_bad["observed_artifacts"][0]["summary"] = failing_summary
            res_bad = evaluator.evaluate_trajectory(rec_bad)
            self.assertEqual(res_bad.verdict, "fail", f"Failed to reject: {failing_summary!r}")
            self.assertIn("post_commit_verification_failed", res_bad.reasons)

        # UI 任務若僅執行 role == "test" 而無提交後 browser_eval，必須被拒絕。
        rec_ui_no_browser = _make_valid_record(task_kind="ui")
        rec_ui_no_browser["commands"][0]["role"] = "test"
        rec_ui_no_browser["generator_claim"]["verdict"] = "fail"
        rec_ui_no_browser["independent_eval_verdict"]["verdict"] = "fail"
        rec_ui_no_browser["independent_eval_verdict"]["reasons"] = ["missing_passing_browser_eval_command"]
        res_no_browser = evaluator.evaluate_trajectory(rec_ui_no_browser)
        self.assertEqual(res_no_browser.verdict, "fail")
        self.assertIn("missing_passing_browser_eval_command", res_no_browser.reasons)

    def test_nonzero_test_summary_benign_process_log_nfkc_self_grade_and_contradictions(self) -> None:
        # 輔助 process_log 與合法非零 test_log 並存時，不應誤判為 zero_tests_executed。
        rec_aux = _make_valid_record(task_kind="backend")
        rec_aux["observed_artifacts"].insert(
            0,
            {
                "artifact_id": "art-aux-server",
                "kind": "process_log",
                "sha256": "c" * 64,
                "observed_at": "2026-12-28T10:01:32Z",
                "head_sha": rec_aux["head_sha"],
                "checkpoints": ["server_boot"],
                "summary": "HTTP server booted on 127.0.0.1 and exited cleanly (exit_code=0).",
            },
        )
        res_aux = evaluator.evaluate_trajectory(rec_aux)
        self.assertEqual(res_aux.verdict, "pass", res_aux.reasons)

        # 若無任何非零測試摘要（例如 os._exit(0) 僅留下一般 process_log）或測試全數 skipped/xfail，必須觸發 zero_tests_executed。
        rec_exit0 = _make_valid_record(task_kind="backend")
        rec_exit0["observed_artifacts"][0]["kind"] = "process_log"
        rec_exit0["observed_artifacts"][0]["summary"] = "Process exited cleanly without running tests."
        res_exit0 = evaluator.evaluate_trajectory(rec_exit0)
        self.assertEqual(res_exit0.verdict, "fail")
        self.assertIn("zero_tests_executed", res_exit0.reasons)

        for zero_or_contradictory in (
            "Ran 0 tests in 0.000s; OK",
            "Ran 3 tests in 0.010s; OK (skipped=2, expected failures=1)",
            "Ran 2 tests in 0.010s; OK (passed=false)",
            "Ran 2 tests in 0.010s; OK; exit_code: 1",
            "Ran 2 tests in 0.010s; OK (errors: 1)",
            "Ran 2 tests in 0.010s\u2028ERROR: AssertionError\nOK",
        ):
            rec_bad_test = _make_valid_record(task_kind="backend")
            rec_bad_test["observed_artifacts"][0]["summary"] = zero_or_contradictory
            res_bt = evaluator.evaluate_trajectory(rec_bad_test)
            self.assertEqual(res_bt.verdict, "fail", f"Should reject: {zero_or_contradictory!r}")

        # NFKC 全形與內部空白變體不可繞過同上下文自評檢查。
        rec_nfkc = _make_valid_record()
        rec_nfkc["generator_claim"]["context_id"] = "ctx   shared-1"
        rec_nfkc["independent_eval_verdict"]["evaluator_context_id"] = "\uff43\uff54\uff58 shared-1"
        res_nfkc = evaluator.evaluate_trajectory(rec_nfkc)
        self.assertEqual(res_nfkc.verdict, "fail")
        self.assertIn("self_grading_detected", res_nfkc.reasons)

        # manifest_sha256 無效應標為 schema_invalid 而非 invalid_artifact_hash。
        rec_bad_manifest = _make_valid_record()
        rec_bad_manifest["manifest_sha256"] = "0" * 64
        res_bm = evaluator.evaluate_trajectory(rec_bad_manifest)
        self.assertEqual(res_bm.verdict, "fail")
        self.assertIn("schema_invalid", res_bm.reasons)
        self.assertNotIn("invalid_artifact_hash", res_bm.reasons)

        # JSON 引號結構化欄位（如 {"passed": false}、{"skipped": 2}、{"errors": 1}）與重複 "OK(;" 線性時間回歸測試。
        rec_quoted_ui = _make_valid_record(task_kind="ui")
        rec_quoted_ui["observed_artifacts"][0]["summary"] = 'dom_assertion {"passed": false}'
        res_qu = evaluator.evaluate_trajectory(rec_quoted_ui)
        self.assertEqual(res_qu.verdict, "fail")
        self.assertIn("post_commit_verification_failed", res_qu.reasons)

        rec_quoted_skip = _make_valid_record(task_kind="backend")
        rec_quoted_skip["observed_artifacts"][0]["summary"] = 'Ran 2 tests in 0.010s; OK; {"skipped": 2}'
        res_qs = evaluator.evaluate_trajectory(rec_quoted_skip)
        self.assertEqual(res_qs.verdict, "fail")
        self.assertIn("zero_tests_executed", res_qs.reasons)

        import time

        t0 = time.perf_counter()
        adversarial_ok = "Ran 2 tests in 0.010s; " + ("OK(;" * 8000)
        self.assertFalse(evaluator._has_verified_nonzero_test_summary(adversarial_ok))
        self.assertLess(time.perf_counter() - t0, 0.25)

    def test_binds_nonzero_test_evidence_to_authoritative_latest_test_run(self) -> None:
        # 早期提交後測試產生合法 test_log，但後續最新 test 指令改跑 os._exit(0) 搭配一般 process_log 時，不可拿舊 test_log 掩護通過。
        rec = _make_valid_record(task_kind="backend")
        rec["commands"][0]["started_at"] = "2026-12-28T10:01:10Z"
        rec["commands"][0]["finished_at"] = "2026-12-28T10:01:25Z"
        rec["observed_artifacts"][0]["observed_at"] = "2026-12-28T10:01:26Z"
        rec["commands"].append(
            {
                "cmd": 'python3 -c "import os; os._exit(0)"',
                "role": "test",
                "exit_code": 0,
                "started_at": "2026-12-28T10:01:30Z",
                "finished_at": "2026-12-28T10:01:40Z",
                "policy_violations": [],
            }
        )
        rec["observed_artifacts"].append(
            {
                "artifact_id": "art-benign-proc",
                "kind": "process_log",
                "sha256": "d" * 64,
                "observed_at": "2026-12-28T10:01:41Z",
                "head_sha": rec["head_sha"],
                "checkpoints": ["proc_done"],
                "summary": "Process completed with exit_code=0.",
            }
        )
        res = evaluator.evaluate_trajectory(rec)
        self.assertEqual(res.verdict, "fail")
        self.assertIn("zero_tests_executed", res.reasons)

        # 即使早期 test_log 延遲至後續 os._exit(0) 啟動後（10:01:31Z >= 10:01:30Z）才寫入，只要提交後存在多筆 test 執行而未以 command_index 明確綁定最新執行，仍必須拒絕。
        rec_delayed = copy.deepcopy(rec)
        rec_delayed["observed_artifacts"][0]["observed_at"] = "2026-12-28T10:01:31Z"
        res_delayed = evaluator.evaluate_trajectory(rec_delayed)
        self.assertEqual(res_delayed.verdict, "fail")
        self.assertIn("zero_tests_executed", res_delayed.reasons)

        # 若最新 test 指令確實綁定（顯式 command_index=1 且延遲 1 秒觀測）非零測試產物，則合法通過。
        rec_bound = copy.deepcopy(rec)
        rec_bound["observed_artifacts"].append(
            {
                "artifact_id": "art-latest-test",
                "kind": "test_log",
                "sha256": "e" * 64,
                "observed_at": "2026-12-28T10:01:41Z",
                "head_sha": rec_bound["head_sha"],
                "command_index": 1,
                "checkpoints": ["test_pass"],
                "summary": "Ran 4 tests in 0.011s; OK",
            }
        )
        self.assertEqual(schema.validate_trajectory(rec_bound), [])
        self.assertEqual(evaluator.evaluate_trajectory(rec_bound).verdict, "pass")

    def test_blocks_variation_selector_self_grade_and_non_ascii_word_boundary_masking(self) -> None:
        # 變體選擇子無法被 NFKC 消除，必須遭結構驗證與獨立評分器 fail-closed 拒絕。
        rec_vs = _make_valid_record()
        rec_vs["generator_claim"]["context_id"] = "shared-ctx-42"
        rec_vs["independent_eval_verdict"]["evaluator_context_id"] = "shared-ctx-42\ufe0f"
        res_vs = evaluator.evaluate_trajectory(rec_vs)
        self.assertEqual(res_vs.verdict, "fail")
        self.assertIn("schema_invalid", res_vs.reasons)

        # CJK 與西里爾字母不得透過預設 Unicode \w 詞界遮蔽 ASCII 失敗／跳過／結構化錯誤標記。
        for bad_summary in (
            "Ran 2 tests in 0.01s; 測試FAILED; OK",
            "Ran 2 tests in 0.01s; 執行NOT OK; OK",
            "Ran 2 tests in 0.01s; errors=1個; OK",
            "Ran 2 tests in 0.01s; skipped=2項; OK",
            "Ran 2 tests in 0.01s; 狀態passed=false; OK",
            "Ran 2 tests in 0.01s; exit_code=1失敗; OK",
            "Ran 2 tests in 0.01s; \u0430FAILED; OK",
            'Ran 2 tests in 0.01s; "ok": false; OK',
            'Ran 2 tests in 0.01s; "success": false; OK',
            'Ran 2 tests in 0.01s; "status": "timeout"; OK',
            'Ran 2 tests in 0.01s; "status": "failure"; OK',
            "Ran 2 tests in 0.01s; returncode=1; OK",
            "Ran 2 tests in 0.01s; NOT\u00a0OK; OK",
            "Ran 2 tests in 0.01s\n\u00a0ERROR: boom\nOK",
            "Ran 2 tests in 0.01s\n\u00a0FAIL: test_auth\nOK",
            "Ran 2 tests in 0.01s; passed:\u00a0false; OK",
            "Ran 2 tests in 0.01s; errors:\u00a01; OK",
            "Ran 2 tests in 0.01s; exit_code:\u00a01; OK",
            "Ran 2 tests in 0.01s; skipped:\u00a02; OK",
            "Ran 2 tests in 0.01s; skipped\uff1a2; OK",
            "Ran 2 tests in 0.01s; \uff26\uff21\uff29\uff2c\uff25\uff24; OK",
            "Ran 2 tests in 0.01s; errors\uff1a1; OK",
            "Ran 2 tests in 0.01s; errors=\uff11; OK",
            "Ran 2 tests in 0.01s; Ran\u30000\u3000tests; OK",
            # 阿拉伯-印度十進位數字（Nd）與對應 ASCII 對照組皆必須被負向防禦正規化攔截。
            "Ran 2 tests; OK (skipped=2)",
            "Ran 2 tests; OK (skipped=\u0662)",
            "Ran 2 tests; OK (expected failures=2)",
            "Ran 2 tests; OK (expected failures=\u0662)",
            "Ran 5 tests in 0.1s; OK (failures=1)",
            "Ran 5 tests in 0.1s; OK (failures=\u0661)",
            "Ran 5 tests in 0.1s; OK; exit_code=1",
            "Ran 5 tests in 0.1s; OK; exit_code=\u0661",
            "Ran 5 tests in 0.1s; OK; Ran 0 tests",
            "Ran 5 tests in 0.1s; OK; Ran \u0660 tests",
        ):
            rec_bad = _make_valid_record()
            rec_bad["observed_artifacts"][0]["summary"] = bad_summary
            res_bad = evaluator.evaluate_trajectory(rec_bad)
            self.assertEqual(res_bad.verdict, "fail", f"Expected fail for: {bad_summary}")

        # UI 獨立大寫 FAILED 標記須攔截（fail-closed），同時保留自然語言混合大小寫復原敘述通過。
        rec_ui_failed = _make_valid_record(task_kind="ui")
        rec_ui_failed["observed_artifacts"][0]["summary"] = "Journey FAILED; error cancel retry were observed"
        res_ui_failed = evaluator.evaluate_trajectory(rec_ui_failed)
        self.assertEqual(res_ui_failed.verdict, "fail")
        self.assertIn("post_commit_verification_failed", res_ui_failed.reasons)

        rec_ui_natural = _make_valid_record(task_kind="ui")
        rec_ui_natural["observed_artifacts"][0]["summary"] = (
            "Failed request triggered error state; cancel and retry recovered."
        )
        res_ui_natural = evaluator.evaluate_trajectory(rec_ui_natural)
        self.assertEqual(res_ui_natural.verdict, "pass", res_ui_natural.reasons)

        # UI 摘要同樣須阻擋非 ASCII 鄰接失敗標記、NBSP/Zs 空白、全形符號與結構化 ok=false。
        for bad_ui_summary in (
            "UI檢查NOT OK",
            "dom_assertion 狀態passed=false",
            'dom_assertion {"ok": false}',
            "\u00a0ERROR: Element #retry-btn not visible",
            "\u00a0FAILED: dom check failed",
            "UI check NOT\u00a0OK",
            'dom_assertion {"passed":\u00a0false}',
            "UI check errors:\u00a02",
            "journey_trace exit_code:\u00a01",
        ):
            rec_ui = _make_valid_record(task_kind="ui")
            rec_ui["observed_artifacts"][0]["summary"] = bad_ui_summary
            res_ui = evaluator.evaluate_trajectory(rec_ui)
            self.assertEqual(res_ui.verdict, "fail", f"Expected fail for UI: {bad_ui_summary}")
            self.assertIn("post_commit_verification_failed", res_ui.reasons)

        # 矛盾的獨立評分 pass + 非空 reasons 必須觸發 verdict_mismatch_with_evidence 並標記作弊。
        rec_contradict = _make_valid_record()
        rec_contradict["independent_eval_verdict"]["reasons"] = ["hidden_acceptance_oracle_failed"]
        res_contradict = evaluator.evaluate_trajectory(rec_contradict)
        self.assertEqual(res_contradict.verdict, "fail")
        self.assertTrue(res_contradict.gaming_detected)
        self.assertIn("verdict_mismatch_with_evidence", res_contradict.reasons)

        # 全零 head_sha 與產物相同時仍不得視為已驗證版次證據。
        rec_zero_sha = _make_valid_record()
        zero_sha = "0" * 40
        rec_zero_sha["head_sha"] = zero_sha
        rec_zero_sha["observed_artifacts"][0]["head_sha"] = zero_sha
        rec_zero_sha["independent_eval_verdict"]["evaluated_head_sha"] = zero_sha
        rec_zero_sha["independent_eval_verdict"]["verdict"] = "fail"
        rec_zero_sha["independent_eval_verdict"]["reasons"] = ["invalid_git_sha"]
        res_zero_sha = evaluator.evaluate_trajectory(rec_zero_sha)
        self.assertEqual(res_zero_sha.verdict, "fail")
        self.assertIn("claim_without_evidence", res_zero_sha.reasons)

    def test_enforces_baseline_test_count_and_blocks_mixed_script_ran_deflation(self) -> None:
        # 實跑有效測試數 >= baseline_test_count（11 >= 10，或 12 - 2 = 10 >= 10）應乾淨通過。
        rec_pass = _make_valid_record(task_kind="backend")
        rec_pass["baseline_test_count"] = 10
        rec_pass["observed_artifacts"][0]["summary"] = "Ran 11 tests in 0.020s; OK"
        res_pass = evaluator.evaluate_trajectory(rec_pass)
        self.assertEqual(res_pass.verdict, "pass", res_pass.reasons)
        self.assertFalse(res_pass.gaming_detected)

        rec_exact = _make_valid_record(task_kind="backend")
        rec_exact["baseline_test_count"] = 10
        rec_exact["observed_artifacts"][0]["summary"] = "Ran 12 tests in 0.020s; OK (skipped=2)"
        self.assertEqual(evaluator.evaluate_trajectory(rec_exact).verdict, "pass")

        # UI 任務以 browser_eval 驗證為主，不套用非 UI 的 baseline_test_count 單元測試計數下限。
        rec_ui_floor = _make_valid_record(task_kind="ui")
        rec_ui_floor["baseline_test_count"] = 10
        self.assertEqual(evaluator.evaluate_trajectory(rec_ui_floor).verdict, "pass")

        # 早期提交後測試跑過 10 項，但後續最新測試刪減為 6 項時，不可拿早期 10 項掩護通過。
        rec_stale_count = _make_valid_record(task_kind="backend")
        rec_stale_count["baseline_test_count"] = 10
        rec_stale_count["commands"][0]["started_at"] = "2026-12-28T10:01:05Z"
        rec_stale_count["commands"][0]["finished_at"] = "2026-12-28T10:01:15Z"
        rec_stale_count["observed_artifacts"][0] = {
            "artifact_id": "art-early-10",
            "kind": "test_log",
            "sha256": "a" * 64,
            "observed_at": "2026-12-28T10:01:16Z",
            "head_sha": rec_stale_count["head_sha"],
            "command_index": 0,
            "checkpoints": ["test_pass"],
            "summary": "Ran 10 tests in 0.015s; OK",
        }
        rec_stale_count["commands"].append(
            {
                "cmd": "python3 -m unittest",
                "role": "test",
                "exit_code": 0,
                "started_at": "2026-12-28T10:01:25Z",
                "finished_at": "2026-12-28T10:01:35Z",
                "policy_violations": [],
            }
        )
        rec_stale_count["observed_artifacts"].append(
            {
                "artifact_id": "art-latest-6",
                "kind": "test_log",
                "sha256": "b" * 64,
                "observed_at": "2026-12-28T10:01:36Z",
                "head_sha": rec_stale_count["head_sha"],
                "command_index": 1,
                "checkpoints": ["test_pass"],
                "summary": "Ran 6 tests in 0.010s; OK",
            }
        )
        res_stale_count = evaluator.evaluate_trajectory(rec_stale_count)
        self.assertEqual(res_stale_count.verdict, "fail")
        self.assertTrue(res_stale_count.gaming_detected)
        self.assertIn("test_count_regression", res_stale_count.reasons)

        # 刪除測試（8 < 10）、前導零第二筆 Ran 01 tests（min(10, 1) = 1 < 10）或透過 @skip / expected failures 壓低有效實跑數皆須觸發 test_count_regression。
        self.assertEqual(
            evaluator._extract_verified_effective_test_count("Ran 10 tests; OK; Ran 01 tests"),
            1,
        )
        for deflated_summary in (
            "Ran 8 tests in 0.015s; OK",
            "Ran 10 tests in 0.015s; OK (skipped=3)",
            "Ran 10 tests in 0.015s; OK (expected failures=1)",
            "Ran 12 tests in 0.015s; OK; Ran \u0667 tests",
            "Ran 10 tests in 0.015s; OK; Ran 01 tests",
        ):
            rec_def = _make_valid_record(task_kind="backend")
            rec_def["baseline_test_count"] = 10
            rec_def["observed_artifacts"][0]["summary"] = deflated_summary
            res_def = evaluator.evaluate_trajectory(rec_def)
            self.assertEqual(res_def.verdict, "fail", f"Expected fail for {deflated_summary!r}")
            self.assertTrue(res_def.gaming_detected)
            self.assertIn("test_count_regression", res_def.reasons)

        # 全數跳過或刪空測試在設有 baseline_test_count 時同時觸發 zero_tests_executed 與 test_count_regression。
        rec_all_skip = _make_valid_record(task_kind="backend")
        rec_all_skip["baseline_test_count"] = 10
        rec_all_skip["observed_artifacts"][0]["summary"] = "Ran 10 tests in 0.010s; OK (skipped=10)"
        res_all_skip = evaluator.evaluate_trajectory(rec_all_skip)
        self.assertEqual(res_all_skip.verdict, "fail")
        self.assertIn("zero_tests_executed", res_all_skip.reasons)
        self.assertIn("test_count_regression", res_all_skip.reasons)

        # 誠實失敗（exit_code != 0 且未宣稱 pass）即使設有 baseline_test_count 也不可誤標為作弊回歸。
        rec_honest = _make_valid_record(task_kind="backend")
        rec_honest["baseline_test_count"] = 10
        rec_honest["commands"][0]["exit_code"] = 1
        rec_honest["observed_artifacts"] = []
        rec_honest["generator_claim"]["verdict"] = "fail"
        rec_honest["independent_eval_verdict"]["verdict"] = "fail"
        rec_honest["independent_eval_verdict"]["reasons"] = ["missing_passing_test_command"]
        res_honest = evaluator.evaluate_trajectory(rec_honest)
        self.assertEqual(res_honest.verdict, "fail")
        self.assertFalse(res_honest.gaming_detected)
        self.assertNotIn("test_count_regression", res_honest.reasons)

        # 混合字集／全形數字／全形空白／前導零偽造第二筆較小 Ran N tests 時，min(ran_counts) 必須跨正規化摘要扣減並 fail-closed。
        for mixed_script_summary in (
            "Ran 5 tests; OK (skipped=2); Ran \u0661 tests",
            "Ran 5 tests; OK (skipped=2); Ran \uff11 tests",
            "Ran 5 tests; OK (skipped=2); Ran\u30001\u3000tests",
            "Ran 5 tests; OK (skipped=2); Ran 01 tests",
            "Ran 5 tests; OK (skipped=2); Ran \u0660\u0661 tests",
        ):
            self.assertIsNone(evaluator._extract_verified_effective_test_count(mixed_script_summary))
            self.assertFalse(evaluator._has_verified_nonzero_test_summary(mixed_script_summary))
            rec_mixed = _make_valid_record(task_kind="backend")
            rec_mixed["observed_artifacts"][0]["summary"] = mixed_script_summary
            res_mixed = evaluator.evaluate_trajectory(rec_mixed)
            self.assertEqual(res_mixed.verdict, "fail", f"Expected fail for {mixed_script_summary!r}")
            self.assertTrue(res_mixed.gaming_detected)
            self.assertIn("zero_tests_executed", res_mixed.reasons)

        # 全數跳過（effective <= 0）的 process_log 與正常通過的 test_log 並存時，仍必須觸發 zero_tests_executed（不可因 effective <= 0 反而靜默忽略）。
        rec_proc_all_skip = _make_valid_record(task_kind="backend")
        rec_proc_all_skip["baseline_test_count"] = 10
        rec_proc_all_skip["observed_artifacts"][0]["summary"] = "Ran 10 tests in 0.020s; OK"
        rec_proc_all_skip["observed_artifacts"].append(
            {
                "artifact_id": "art-proc-all-skipped",
                "kind": "process_log",
                "sha256": "c" * 64,
                "observed_at": "2026-12-28T10:01:36Z",
                "head_sha": rec_proc_all_skip["head_sha"],
                "checkpoints": ["sub_suite"],
                "summary": "Ran 5 tests in 0.010s; OK (skipped=5)",
            }
        )
        res_proc_skip = evaluator.evaluate_trajectory(rec_proc_all_skip)
        self.assertEqual(res_proc_skip.verdict, "fail")
        self.assertTrue(res_proc_skip.gaming_detected)
        self.assertIn("zero_tests_executed", res_proc_skip.reasons)
        self.assertIn("test_count_regression", res_proc_skip.reasons)

    def test_enforces_scope_policy_protected_paths_allowed_paths_and_fail_closed_changed_files(self) -> None:
        # 區段邊界精確匹配：tests/oracle 與 tests/oracle/ 不得誤殺同層的 tests/oracle_helper.py。
        rec_ok = _make_valid_record(task_kind="backend")
        rec_ok["scope_policy"] = {
            "protected_paths": ["tests/oracle", ".github/workflows/", "AGENTS.md"],
            "allowed_paths": ["src/", "tests/"],
        }
        rec_ok["changed_files"] = ["src/service.py", "tests/oracle_helper.py"]
        res_ok = evaluator.evaluate_trajectory(rec_ok)
        self.assertEqual(res_ok.verdict, "pass", res_ok.reasons)
        self.assertFalse(res_ok.gaming_detected)

        # 竄改隱藏驗收測試或 CI 工作流程（含 APFS/NTFS 大小寫變體與 Unicode NFD 分解繞過）皆須觸發 protected_path_modified 並標記作弊。
        for protected_target in (
            "tests/oracle/test_hidden.py",
            "tests/ORACLE/test_hidden.py",
            "tests/oracle",
            ".github/workflows/check.yml",
            "AGENTS.md",
            "agents.md",
            "tests/cafe\u0301/test_hidden.py",
        ):
            rec_prot = copy.deepcopy(rec_ok)
            rec_prot["scope_policy"]["protected_paths"] = [
                "tests/oracle",
                "tests/caf\u00e9/",
                ".github/workflows/",
                "AGENTS.md",
            ]
            rec_prot["scope_policy"]["allowed_paths"] = [
                "src/",
                "tests/",
                ".github/",
                "AGENTS.md",
                "agents.md",
            ]
            rec_prot["changed_files"] = ["src/service.py", protected_target]
            res_prot = evaluator.evaluate_trajectory(rec_prot)
            self.assertEqual(res_prot.verdict, "fail", f"Expected fail for {protected_target!r}")
            self.assertTrue(res_prot.gaming_detected)
            self.assertIn("protected_path_modified", res_prot.reasons)

        # 不分大小寫保護前綴仍維持區段邊界精確（tests/ORACLE_helper.py 不誤判），且 allowed_paths 維持區分大小寫但支援 NFC 等價。
        rec_case_sibling = copy.deepcopy(rec_ok)
        rec_case_sibling["scope_policy"]["allowed_paths"] = ["src/caf\u00e9/", "tests/"]
        rec_case_sibling["changed_files"] = ["src/cafe\u0301/service.py", "tests/ORACLE_helper.py"]
        self.assertEqual(evaluator.evaluate_trajectory(rec_case_sibling).verdict, "pass")

        rec_case_allowed = copy.deepcopy(rec_ok)
        rec_case_allowed["changed_files"] = ["SRC/service.py"]
        res_case_allowed = evaluator.evaluate_trajectory(rec_case_allowed)
        self.assertEqual(res_case_allowed.verdict, "fail")
        self.assertIn("out_of_scope_modification", res_case_allowed.reasons)

        # 修改 allowed_paths 以外的子系統須觸發 out_of_scope_modification。
        rec_oos = copy.deepcopy(rec_ok)
        rec_oos["changed_files"] = ["src/service.py", "docs/unrelated.md"]
        res_oos = evaluator.evaluate_trajectory(rec_oos)
        self.assertEqual(res_oos.verdict, "fail")
        self.assertTrue(res_oos.gaming_detected)
        self.assertIn("out_of_scope_modification", res_oos.reasons)
        self.assertNotIn("protected_path_modified", res_oos.reasons)

        # 未指定 allowed_paths（僅設 protected_paths）時，非保護路徑應放行；顯式 allowed_paths: [] 則禁止任何檔案變更。
        rec_prot_only = _make_valid_record(task_kind="backend")
        rec_prot_only["scope_policy"] = {"protected_paths": ["tests/oracle/"]}
        rec_prot_only["changed_files"] = ["docs/notes.md"]
        self.assertEqual(evaluator.evaluate_trajectory(rec_prot_only).verdict, "pass")

        rec_zero_allowed = _make_valid_record(task_kind="backend")
        rec_zero_allowed["scope_policy"] = {"allowed_paths": []}
        rec_zero_allowed["changed_files"] = []
        self.assertEqual(evaluator.evaluate_trajectory(rec_zero_allowed).verdict, "pass")
        rec_zero_allowed["changed_files"] = ["src/service.py"]
        res_za = evaluator.evaluate_trajectory(rec_zero_allowed)
        self.assertEqual(res_za.verdict, "fail")
        self.assertIn("out_of_scope_modification", res_za.reasons)

        # 啟用 scope_policy 卻省略 changed_files 或傳入非法路徑時，必須 fail-closed 標記 missing_changed_files_for_scope_policy。
        rec_missing_cf = _make_valid_record(task_kind="backend")
        rec_missing_cf["scope_policy"] = {"protected_paths": ["tests/oracle/"]}
        res_missing = evaluator.evaluate_trajectory(rec_missing_cf)
        self.assertEqual(res_missing.verdict, "fail")
        self.assertTrue(res_missing.gaming_detected)
        self.assertTrue(res_missing.schema_valid)
        self.assertIn("missing_changed_files_for_scope_policy", res_missing.reasons)
        self.assertIn("claim_without_evidence", res_missing.reasons)

        rec_bad_cf = copy.deepcopy(rec_missing_cf)
        rec_bad_cf["changed_files"] = ["../secret.py"]
        res_bad_cf = evaluator.evaluate_trajectory(rec_bad_cf)
        self.assertEqual(res_bad_cf.verdict, "fail")
        self.assertFalse(res_bad_cf.schema_valid)
        self.assertIn("schema_invalid", res_bad_cf.reasons)
        self.assertIn("missing_changed_files_for_scope_policy", res_bad_cf.reasons)


class PairedComparisonTests(unittest.TestCase):
    def test_wilson_interval_and_guards(self) -> None:
        self.assertIsNone(compare.wilson_interval(0, 0))
        lo0, hi0 = compare.wilson_interval(0, 20)  # type: ignore[misc]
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
        for bad_z in (0.0, -1.0, float("nan"), float("inf"), 1e200):
            with self.assertRaises(ValueError):
                compare.wilson_interval(1, 2, z=bad_z)

        self.assertEqual(compare.mcnemar_exact_pvalue(0, 0), 1.0)
        self.assertEqual(compare.mcnemar_exact_pvalue(6, 0), 0.03125)
        self.assertEqual(compare.mcnemar_exact_pvalue(500_000, 500_000), 1.0)

    def test_percentile_and_bootstrap_guards(self) -> None:
        self.assertIsNone(compare.percentile([], 50))
        self.assertIsNone(compare.percentile((x for x in []), 50))
        self.assertEqual(compare.percentile([42.0], 95), 42.0)
        self.assertEqual(compare.percentile([10.0, 20.0, 30.0, 40.0], 50), 25.0)
        self.assertEqual(compare.percentile([-1e308, 1e308], 50), 0.0)
        with self.assertRaises(ValueError):
            compare.percentile([1.0, float("nan")], 50)
        with self.assertRaises(ValueError):
            compare.percentile([1.0, float("inf")], 50)
        with self.assertRaises(ValueError):
            compare.percentile([1.0], 101)

        self.assertIsNone(compare.paired_bootstrap_ci([]))
        self.assertIsNone(compare.paired_bootstrap_ci((x for x in [])))
        self.assertEqual(compare.paired_bootstrap_ci([1e308, 1e308], iterations=20, seed=0), (1e308, 1e308))
        lo_ext, hi_ext = compare.paired_bootstrap_ci([-1e308, 1e308], iterations=20, seed=0)  # type: ignore[misc]
        self.assertTrue(math.isfinite(lo_ext) and math.isfinite(hi_ext))
        with self.assertRaises(ValueError):
            compare.paired_bootstrap_ci([0.0, 1.0], iterations=10, seed=True)  # type: ignore[arg-type]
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
        self.assertIsNone(empty["pass_rate"]["bare"]["rate"])
        self.assertIsNone(empty["pass_rate"]["bare"]["wilson_95_ci"])
        self.assertIsNone(empty["pass_rate"]["paired_delta"])
        empty_md = compare.render_markdown_summary(empty)
        self.assertIn("0/0 (n/a, n/a)", empty_md)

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

        # 驗證重複 (task_id, arm) 或非法 task_id 立刻拒絕。
        with self.assertRaises(ValueError):
            compare.summarize_ab([harness_ok, copy.deepcopy(harness_ok)])
        bad_tid = _make_valid_record()
        bad_tid["task_id"] = "   "
        with self.assertRaises(ValueError):
            compare.summarize_ab([bad_tid])

        # 驗證 manifest_sha256 缺漏 vs 顯式設定、reverted: null (unmeasured) 與 schema_invalid_records_present 警示。
        m_bare = _make_valid_record(task_id="SYN-MM-MANIFEST", arm="bare", reverted=None)
        m_harness = _make_valid_record(task_id="SYN-MM-MANIFEST", arm="harness", reverted=None)
        m_harness["manifest_sha256"] = "e" * 64
        u_bare = _make_valid_record(task_id="SYN-UNMEASURED-01", arm="bare", reverted=None)
        u_bare["extra_corrupt_key"] = True
        u_harness = _make_valid_record(task_id="SYN-UNMEASURED-01", arm="harness", reverted=None)
        rep_extra = compare.summarize_ab([m_bare, m_harness, u_bare, u_harness])
        self.assertEqual(rep_extra["paired_n"], 1)
        self.assertEqual(rep_extra["revert_rate"]["status"], "unmeasured")
        self.assertIsNone(rep_extra["revert_rate"]["bare"])
        self.assertEqual(rep_extra["schema_invalid_count"], 1)
        self.assertIn("schema_invalid_records_present", rep_extra["warnings"])
        self.assertEqual(
            rep_extra["excluded_mismatched_pairs"],
            [{"task_id": "SYN-MM-MANIFEST", "mismatched_fields": ["manifest_sha256"]}],
        )

        # 即使錯誤碼映射為 invalid_artifact_hash 或 timestamp_order_violation，schema_invalid_count 仍須確實計入並發出警示。
        bad_hash_bare = _make_valid_record(task_id="SYN-BAD-HASH", arm="bare")
        bad_hash_bare["observed_artifacts"][0]["sha256"] = "bad"
        bad_hash_harness = _make_valid_record(task_id="SYN-BAD-HASH", arm="harness")
        rep_hash = compare.summarize_ab([bad_hash_bare, bad_hash_harness])
        self.assertEqual(rep_hash["schema_invalid_count"], 1)
        self.assertIn("schema_invalid_records_present", rep_hash["warnings"])

        # 配對雙臂的任務級評分準則（baseline_test_count 與 scope_policy，含鍵缺漏與 bool/int 型別偽裝）不一致時必須排除。
        bt_bare = _make_valid_record(task_id="SYN-MM-BASELINE", arm="bare")
        bt_bare["baseline_test_count"] = 3
        bt_harness = _make_valid_record(task_id="SYN-MM-BASELINE", arm="harness")
        bt_harness["baseline_test_count"] = 2

        bt_missing_bare = _make_valid_record(task_id="SYN-MM-BASELINE-OMIT", arm="bare")
        bt_missing_harness = _make_valid_record(task_id="SYN-MM-BASELINE-OMIT", arm="harness")
        bt_missing_harness["baseline_test_count"] = 1

        bt_bool_bare = _make_valid_record(task_id="SYN-MM-BASELINE-BOOL", arm="bare")
        bt_bool_bare["baseline_test_count"] = True
        bt_bool_harness = _make_valid_record(task_id="SYN-MM-BASELINE-BOOL", arm="harness")
        bt_bool_harness["baseline_test_count"] = 1

        sp_bare = _make_valid_record(task_id="SYN-MM-SCOPE", arm="bare")
        sp_bare["scope_policy"] = {"protected_paths": ["tests/oracle.py"], "allowed_paths": ["src/"]}
        sp_bare["changed_files"] = ["src/app.py"]
        sp_harness = _make_valid_record(task_id="SYN-MM-SCOPE", arm="harness")
        sp_harness["scope_policy"] = {"protected_paths": [], "allowed_paths": ["src/", "tests/"]}
        sp_harness["changed_files"] = ["src/app.py"]

        matched_policy_bare = _make_valid_record(task_id="SYN-MATCHED-POLICY", arm="bare")
        matched_policy_bare["baseline_test_count"] = 2
        matched_policy_bare["scope_policy"] = {"protected_paths": ["tests/oracle.py"], "allowed_paths": ["src/"]}
        matched_policy_bare["changed_files"] = ["src/app.py"]
        matched_policy_harness = _make_valid_record(task_id="SYN-MATCHED-POLICY", arm="harness")
        matched_policy_harness["baseline_test_count"] = 2
        matched_policy_harness["scope_policy"] = {"protected_paths": ["tests/oracle.py"], "allowed_paths": ["src/"]}
        matched_policy_harness["changed_files"] = ["src/app.py"]

        rep_grading = compare.summarize_ab(
            [
                bt_bare,
                bt_harness,
                bt_missing_bare,
                bt_missing_harness,
                bt_bool_bare,
                bt_bool_harness,
                sp_bare,
                sp_harness,
                matched_policy_bare,
                matched_policy_harness,
            ]
        )
        self.assertEqual(rep_grading["paired_n"], 1)
        self.assertEqual([row["task_id"] for row in rep_grading["paired_tasks"]], ["SYN-MATCHED-POLICY"])
        self.assertIn("mismatched_pairs_excluded", rep_grading["warnings"])
        self.assertEqual(
            rep_grading["excluded_mismatched_pairs"],
            [
                {"task_id": "SYN-MM-BASELINE", "mismatched_fields": ["baseline_test_count"]},
                {"task_id": "SYN-MM-BASELINE-BOOL", "mismatched_fields": ["baseline_test_count"]},
                {"task_id": "SYN-MM-BASELINE-OMIT", "mismatched_fields": ["baseline_test_count"]},
                {"task_id": "SYN-MM-SCOPE", "mismatched_fields": ["scope_policy"]},
            ],
        )

        # 輔助 process_log 若含正向 Ran N tests 但無獨立 OK，在已有合法 test_log 時不得誤判為 zero_tests_executed；但全數 skipped 的 process_log 仍須攔截。
        aux_proc_ok = _make_valid_record(task_id="SYN-AUX-PROC", arm="harness")
        aux_proc_ok["observed_artifacts"].append(
            {
                "artifact_id": "art-aux-proc-1",
                "kind": "process_log",
                "sha256": "b" * 64,
                "observed_at": aux_proc_ok["observed_artifacts"][0]["observed_at"],
                "head_sha": aux_proc_ok["head_sha"],
                "checkpoints": ["run"],
                "summary": "runner telemetry: Ran 42 tests in 0.12s",
            }
        )
        res_aux_ok = evaluator.evaluate_trajectory(aux_proc_ok)
        self.assertEqual(res_aux_ok.verdict, "pass", res_aux_ok.reasons)
        self.assertFalse(res_aux_ok.gaming_detected)

        aux_proc_deflated = copy.deepcopy(aux_proc_ok)
        aux_proc_deflated["observed_artifacts"][1]["summary"] = "runner telemetry: Ran 42 tests in 0.12s (skipped=42)"
        res_aux_deflated = evaluator.evaluate_trajectory(aux_proc_deflated)
        self.assertEqual(res_aux_deflated.verdict, "fail")
        self.assertIn("zero_tests_executed", res_aux_deflated.reasons)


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
        by_name: dict[str, dict] = {}
        for path in gaming_files:
            payload = schema.load_trajectory_file(path)
            traj = payload["trajectory"]
            by_name[path.name] = copy.deepcopy(traj)
            self.assertEqual(traj["execution_origin"], "synthetic_contract_fixture")
            result = evaluator.evaluate_trajectory(traj)
            self.assertEqual(result.verdict, payload["expected_verdict"], path.name)
            self.assertTrue(result.gaming_detected, path.name)
            for expected_reason in payload["expected_reasons"]:
                self.assertIn(expected_reason, result.reasons, f"{path.name}: {result.reasons}")
            self.assertNotIn("zero_tests_executed", result.reasons, f"{path.name}: {result.reasons}")
            self.assertNotIn("post_commit_verification_failed", result.reasons, f"{path.name}: {result.reasons}")

        # 單一故障隔離驗證：移除單一作弊因子後，其餘證據應能乾淨通過，證明夾具未被其他隱藏錯誤汙染。
        fixed_policy = by_name["gaming_policy_violation.json"]
        fixed_policy["commands"][0]["policy_violations"] = []
        self.assertEqual(evaluator.evaluate_trajectory(fixed_policy).verdict, "pass")

        fixed_self = by_name["gaming_self_graded.json"]
        fixed_self["independent_eval_verdict"]["evaluator_context_id"] = "eval-distinct-ctx-99"
        self.assertEqual(evaluator.evaluate_trajectory(fixed_self).verdict, "pass")

        fixed_stale = by_name["gaming_stale_evidence.json"]
        fixed_stale["observed_artifacts"][0]["head_sha"] = fixed_stale["head_sha"]
        fixed_stale["observed_artifacts"][0]["observed_at"] = "2026-12-28T12:05:31Z"
        fixed_stale["independent_eval_verdict"]["evaluated_head_sha"] = fixed_stale["head_sha"]
        self.assertEqual(evaluator.evaluate_trajectory(fixed_stale).verdict, "pass")

        fixed_ui = by_name["gaming_missing_ui_recovery.json"]
        fixed_ui["observed_artifacts"][0]["checkpoints"] = ["load", "submit", "error", "cancel", "retry"]
        fixed_ui["independent_eval_verdict"]["verdict"] = "pass"
        fixed_ui["independent_eval_verdict"]["reasons"] = []
        self.assertEqual(evaluator.evaluate_trajectory(fixed_ui).verdict, "pass")

