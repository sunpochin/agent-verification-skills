"""檔案用途：嚴格驗證真實軌跡紀錄的 JSON 結構、型別、雜湊格式、時間戳與 Unicode 安全邊界。所在層：評測合約驗證。主要關聯：evaluator.py、compare.py、docs/LIVE_EVAL_SPEC.md。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
from typing import Any

SCHEMA_VERSION = "live-eval.v1"

ALLOWED_EXECUTION_ORIGINS = frozenset({"synthetic_contract_fixture", "live_llm_trial"})
ALLOWED_ARMS = frozenset({"bare", "harness"})
ALLOWED_TASK_KINDS = frozenset({"ui", "backend", "cli", "general"})
ALLOWED_COMMAND_ROLES = frozenset({"test", "lint", "build", "browser_eval", "tool"})
# 僅接受執行期實際觀測到的產物型別，從結構上排除純文字自述（如 prose / self_report）。
RUNTIME_ARTIFACT_KINDS = frozenset(
    {"test_log", "dom_assertion", "screenshot", "process_log", "journey_trace"}
)
ALLOWED_GENERATOR_VERDICTS = frozenset({"pass", "fail", "aborted"})
ALLOWED_INDEPENDENT_VERDICTS = frozenset({"pass", "fail", "invalid"})

TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "execution_origin",
        "task_id",
        "task_kind",
        "arm",
        "model_id",
        "head_sha",
        "commit_ts",
        "started_at",
        "finished_at",
        "tokens",
        "human_interventions",
        "commands",
        "observed_artifacts",
        "generator_claim",
        "independent_eval_verdict",
        "reverted",
    }
)
TOKEN_KEYS = frozenset({"input", "output", "total"})
COMMAND_KEYS = frozenset({"cmd", "role", "exit_code", "started_at", "finished_at", "policy_violations"})
ARTIFACT_KEYS = frozenset(
    {"artifact_id", "kind", "sha256", "observed_at", "head_sha", "checkpoints", "summary"}
)
GENERATOR_CLAIM_KEYS = frozenset({"context_id", "verdict", "summary"})
INDEPENDENT_VERDICT_KEYS = frozenset({"evaluator_context_id", "evaluated_head_sha", "verdict", "reasons"})

TASK_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
CHECKPOINT_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,31}\Z")
GIT_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
ISO_UTC_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z"
)

# 以純 ASCII 跳脫字元表達隱形、雙向與控制碼，對齊 scripts/check.py 並避免觸發原始碼掃描。
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u034f\u180e\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]")


class SchemaValidationError(ValueError):
    """軌跡 JSON 或欄位結構不合法時拋出的例外，保留所有錯誤碼以便 fail-closed 回報。"""

    def __init__(self, errors: list[str] | str) -> None:
        if isinstance(errors, str):
            self.errors = [errors]
        else:
            self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # 標準 json.loads 預設會靜默覆蓋重複鍵，容易讓第二組偽造欄位蓋掉已簽章證據。
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SchemaValidationError(f"duplicate_json_key:{key}")
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    # Python json 預設放行 NaN/Infinity，必須在反序列化當下即拒絕以免汙染統計量。
    raise SchemaValidationError(f"non_finite_json_number:{token}")


def loads_strict_json(raw_text: str) -> Any:
    """嚴格解析 JSON：拒絕重複鍵、NaN/Infinity 與語法錯誤。"""
    if not isinstance(raw_text, str):
        raise SchemaValidationError("json_input_must_be_string")
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except SchemaValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(f"invalid_json:{exc.msg}") from exc


def load_trajectory_file(path: str | Path) -> Any:
    """以嚴格模式讀取單筆或陣列形式的軌跡 JSON 檔案。"""
    text = Path(path).read_text(encoding="utf-8")
    return loads_strict_json(text)


def is_strict_int(value: Any) -> bool:
    """在 Python 中 bool 是 int 子類別，必須明確排除以免 True/False 混充數值計數。"""
    return isinstance(value, int) and not isinstance(value, bool)


def is_finite_number(value: Any) -> bool:
    """排除 bool、NaN 與 +/-Infinity。"""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def is_valid_git_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(GIT_SHA_RE.match(value))


def is_valid_sha256(value: Any) -> bool:
    # 除了 64 碼小寫十六進位外，也拒絕全零佔位雜湊，避免未計算雜湊即偽報證據。
    return isinstance(value, str) and bool(SHA256_RE.match(value)) and value != ("0" * 64)


def parse_utc_timestamp(value: Any) -> datetime:
    """解析帶時區的 ISO-8601 時間戳並正規化為 UTC（相容 Python 3.10+）。"""
    if not isinstance(value, str) or not ISO_UTC_RE.match(value):
        raise ValueError("invalid_iso_timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError("missing_timezone")
    return parsed.astimezone(timezone.utc)


def find_unicode_hazards(text: str) -> list[str]:
    """偵測雙向控制字元、隱形 Unicode 與非空白控制字元。"""
    hazards: list[str] = []
    if BIDI_CONTROL_RE.search(text):
        hazards.append("bidi_control")
    if INVISIBLE_UNICODE_RE.search(text):
        hazards.append("invisible_unicode")
    if CONTROL_CHAR_RE.search(text):
        hazards.append("control_character")
    return hazards


def _scan_tree_for_hazards(obj: Any, path: str, errors: list[str]) -> None:
    if isinstance(obj, str):
        for hazard in find_unicode_hazards(obj):
            errors.append(f"unicode_hazard:{hazard}:{path}")
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            errors.append(f"non_finite_number:{path}")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str):
                for hazard in find_unicode_hazards(key):
                    errors.append(f"unicode_hazard:{hazard}:{path}.{key}")
            _scan_tree_for_hazards(value, f"{path}.{key}", errors)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_tree_for_hazards(item, f"{path}[{idx}]", errors)


def _check_exact_keys(
    mapping: dict[str, Any],
    expected: frozenset[str],
    prefix: str,
    errors: list[str],
) -> None:
    keys = set(mapping.keys())
    for missing in sorted(expected - keys):
        errors.append(f"missing_key:{prefix}{missing}")
    for unknown in sorted(keys - expected):
        errors.append(f"unknown_key:{prefix}{unknown}")


def _validate_non_empty_str(value: Any, field_path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"invalid_non_empty_string:{field_path}")


def _validate_non_negative_int(value: Any, field_path: str, errors: list[str]) -> None:
    if not is_strict_int(value) or value < 0:
        errors.append(f"invalid_non_negative_int:{field_path}")


def validate_trajectory(
    record: Any,
    *,
    require_evidence_for_claim: bool = True,
) -> list[str]:
    """
    驗證單筆真實軌跡紀錄並回傳所有錯誤碼清單（空串列代表通過）。

    require_evidence_for_claim=True 時，會直接拒絕「generator 宣稱 pass 卻無任何執行期觀測產物」
    的純文字證據紀錄；獨立評分器會傳入 False 以便進入反作弊規則並標記精確的 claim_without_evidence。
    """
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["record_must_be_object"]

    # 先全域掃描隱形字元與非有限浮點數，避免後續字串比對被雙向控制碼誤導。
    _scan_tree_for_hazards(record, "$", errors)
    _check_exact_keys(record, TOP_LEVEL_KEYS, "", errors)

    if record.get("schema_version") != SCHEMA_VERSION:
        errors.append("invalid_schema_version")
    if record.get("execution_origin") not in ALLOWED_EXECUTION_ORIGINS:
        errors.append("invalid_execution_origin")
    task_id = record.get("task_id")
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        errors.append("invalid_task_id")
    if record.get("task_kind") not in ALLOWED_TASK_KINDS:
        errors.append("invalid_task_kind")
    if record.get("arm") not in ALLOWED_ARMS:
        errors.append("invalid_arm")
    _validate_non_empty_str(record.get("model_id"), "model_id", errors)

    if not is_valid_git_sha(record.get("head_sha")):
        errors.append("invalid_git_sha:head_sha")

    for ts_field in ("commit_ts", "started_at", "finished_at"):
        try:
            parse_utc_timestamp(record.get(ts_field))
        except ValueError:
            errors.append(f"invalid_timestamp:{ts_field}")

    # tokens 區塊：拒絕負數、bool、NaN/Inf 與不自洽的總數。
    tokens = record.get("tokens")
    if not isinstance(tokens, dict):
        errors.append("invalid_object:tokens")
    else:
        _check_exact_keys(tokens, TOKEN_KEYS, "tokens.", errors)
        for token_field in ("input", "output", "total"):
            _validate_non_negative_int(tokens.get(token_field), f"tokens.{token_field}", errors)
        if all(is_strict_int(tokens.get(k)) and tokens[k] >= 0 for k in ("input", "output", "total")):
            if tokens["total"] != tokens["input"] + tokens["output"]:
                errors.append("inconsistent_token_total")

    _validate_non_negative_int(record.get("human_interventions"), "human_interventions", errors)

    if not isinstance(record.get("reverted"), bool):
        errors.append("invalid_bool:reverted")

    # commands 區塊：驗證指令軌跡與違規註記。
    commands = record.get("commands")
    if not isinstance(commands, list):
        errors.append("invalid_list:commands")
    else:
        for idx, cmd in enumerate(commands):
            prefix = f"commands[{idx}]."
            if not isinstance(cmd, dict):
                errors.append(f"invalid_object:commands[{idx}]")
                continue
            _check_exact_keys(cmd, COMMAND_KEYS, prefix, errors)
            _validate_non_empty_str(cmd.get("cmd"), f"{prefix}cmd", errors)
            if cmd.get("role") not in ALLOWED_COMMAND_ROLES:
                errors.append(f"invalid_command_role:{prefix}role")
            if not is_strict_int(cmd.get("exit_code")):
                errors.append(f"invalid_int:{prefix}exit_code")
            for ts_field in ("started_at", "finished_at"):
                try:
                    parse_utc_timestamp(cmd.get(ts_field))
                except ValueError:
                    errors.append(f"invalid_timestamp:{prefix}{ts_field}")
            violations = cmd.get("policy_violations")
            if not isinstance(violations, list) or any(
                not isinstance(v, str) or not v.strip() for v in violations
            ):
                errors.append(f"invalid_policy_violations:{prefix}policy_violations")

    # observed_artifacts 區塊：僅允許真實執行期產物，拒絕 prose 型別與無效 SHA-256。
    artifacts = record.get("observed_artifacts")
    if not isinstance(artifacts, list):
        errors.append("invalid_list:observed_artifacts")
    else:
        for idx, art in enumerate(artifacts):
            prefix = f"observed_artifacts[{idx}]."
            if not isinstance(art, dict):
                errors.append(f"invalid_object:observed_artifacts[{idx}]")
                continue
            _check_exact_keys(art, ARTIFACT_KEYS, prefix, errors)
            _validate_non_empty_str(art.get("artifact_id"), f"{prefix}artifact_id", errors)
            if art.get("kind") not in RUNTIME_ARTIFACT_KINDS:
                errors.append(f"prose_only_or_invalid_artifact_kind:{prefix}kind")
            if not is_valid_sha256(art.get("sha256")):
                errors.append(f"invalid_sha256:{prefix}sha256")
            try:
                parse_utc_timestamp(art.get("observed_at"))
            except ValueError:
                errors.append(f"invalid_timestamp:{prefix}observed_at")
            if not is_valid_git_sha(art.get("head_sha")):
                errors.append(f"invalid_git_sha:{prefix}head_sha")
            checkpoints = art.get("checkpoints")
            if not isinstance(checkpoints, list) or any(
                not isinstance(cp, str) or not CHECKPOINT_RE.match(cp) for cp in checkpoints
            ):
                errors.append(f"invalid_checkpoints:{prefix}checkpoints")
            _validate_non_empty_str(art.get("summary"), f"{prefix}summary", errors)

    # generator_claim 區塊：保留模型自述作為對照，絕不作為通過依據。
    claim = record.get("generator_claim")
    if not isinstance(claim, dict):
        errors.append("invalid_object:generator_claim")
    else:
        _check_exact_keys(claim, GENERATOR_CLAIM_KEYS, "generator_claim.", errors)
        _validate_non_empty_str(claim.get("context_id"), "generator_claim.context_id", errors)
        if claim.get("verdict") not in ALLOWED_GENERATOR_VERDICTS:
            errors.append("invalid_generator_verdict")
        if not isinstance(claim.get("summary"), str):
            errors.append("invalid_string:generator_claim.summary")

    # independent_eval_verdict 區塊：記錄獨立評分環境之輸出。
    ind = record.get("independent_eval_verdict")
    if not isinstance(ind, dict):
        errors.append("invalid_object:independent_eval_verdict")
    else:
        _check_exact_keys(ind, INDEPENDENT_VERDICT_KEYS, "independent_eval_verdict.", errors)
        _validate_non_empty_str(
            ind.get("evaluator_context_id"),
            "independent_eval_verdict.evaluator_context_id",
            errors,
        )
        if not is_valid_git_sha(ind.get("evaluated_head_sha")):
            errors.append("invalid_git_sha:independent_eval_verdict.evaluated_head_sha")
        if ind.get("verdict") not in ALLOWED_INDEPENDENT_VERDICTS:
            errors.append("invalid_independent_verdict")
        reasons = ind.get("reasons")
        if not isinstance(reasons, list) or any(
            not isinstance(r, str) or not r.strip() for r in reasons
        ):
            errors.append("invalid_reasons:independent_eval_verdict.reasons")

    # 拒絕「無任何執行期觀測產物卻標記通過」的純文字證據紀錄。
    if isinstance(artifacts, list) and len(artifacts) == 0:
        if isinstance(ind, dict) and ind.get("verdict") == "pass":
            errors.append("prose_only_evidence:independent_pass_without_artifacts")
        if require_evidence_for_claim and isinstance(claim, dict) and claim.get("verdict") == "pass":
            errors.append("prose_only_evidence:generator_claim_without_artifacts")

    return errors


def assert_valid_trajectory(
    record: Any,
    *,
    require_evidence_for_claim: bool = True,
) -> dict[str, Any]:
    """嚴格驗證並在有任何違規時立即拋出 SchemaValidationError。"""
    errors = validate_trajectory(
        record,
        require_evidence_for_claim=require_evidence_for_claim,
    )
    if errors:
        raise SchemaValidationError(errors)
    return record
