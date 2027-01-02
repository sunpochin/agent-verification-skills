"""檔案用途：嚴格驗證真實軌跡紀錄的 JSON 結構、型別、雜湊格式、時間戳與 Unicode 安全邊界。所在層：評測合約驗證。主要關聯：evaluator.py、compare.py、docs/LIVE_EVAL_SPEC.md。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
from typing import Any
import unicodedata

SCHEMA_VERSION = "live-eval.v1"

# IEEE-754 安全整數上限（2^53 - 1），防止超大整數在 float() 或跨語言 JSON 序列化時溢位。
MAX_SAFE_COUNT = (1 << 53) - 1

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
# 允許綁定實驗清單雜湊、派發序號、基準測試數下限與變更範圍政策，同時維持封閉鍵集合與向後相容。
OPTIONAL_TOP_LEVEL_KEYS = frozenset(
    {"manifest_sha256", "dispatch_order", "baseline_test_count", "changed_files", "scope_policy"}
)
SCOPE_POLICY_OPTIONAL_KEYS = frozenset({"protected_paths", "allowed_paths"})
TOKEN_KEYS = frozenset({"input", "output", "total"})
COMMAND_KEYS = frozenset({"cmd", "role", "exit_code", "started_at", "finished_at", "policy_violations"})
ARTIFACT_KEYS = frozenset(
    {"artifact_id", "kind", "sha256", "observed_at", "head_sha", "checkpoints", "summary"}
)
# 允許產物明確綁定產生該證據的 commands[i] 索引，供獨立評分器核對最新主要驗證批次。
OPTIONAL_ARTIFACT_KEYS = frozenset({"command_index"})
GENERATOR_CLAIM_KEYS = frozenset({"context_id", "verdict", "summary"})
INDEPENDENT_VERDICT_KEYS = frozenset({"evaluator_context_id", "evaluated_head_sha", "verdict", "reasons"})

TASK_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
CHECKPOINT_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,31}\Z")
GIT_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
WINDOWS_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:")
ISO_UTC_RE = re.compile(
    r"\A(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})\Z"
)

# 以純 ASCII 跳脫字元表達隱形、雙向、控制碼、孤立代理碼元與非標準換行分隔符（U+2028/U+2029），對齊 scripts/check.py 並阻擋跨行摘要偽造。
BIDI_CONTROL_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200d\u2060-\u2065\ufeff\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8\U00016fe4\U000e0000-\U000e0fff]"
)
LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f\u2028\u2029]")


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


def _parse_finite_float(raw: str) -> float:
    # 1e309 等超大浮點字面值會靜默溢位為 inf，須在反序列化當下攔截。
    value = float(raw)
    if not math.isfinite(value):
        raise SchemaValidationError(f"non_finite_json_number:{raw}")
    return value


def _parse_bounded_int(raw: str) -> int:
    # 在反序列化當下攔截超過 IEEE-754 安全範圍（但未達 Python 4300 位限制）的整數，防止後續 float() 或跨語言溢位。
    value = int(raw)
    if abs(value) > MAX_SAFE_COUNT:
        raise SchemaValidationError(f"integer_out_of_bounds:{raw[:32]}")
    return value


# 限制反序列化後的容器最大巢狀層數（即使在 CPython 3.15 疊代式 _json 下也不放行過深輸入）。
MAX_JSON_PARSE_DEPTH = 512


def _enforce_max_parse_depth(obj: Any, *, max_depth: int = MAX_JSON_PARSE_DEPTH) -> None:
    # 以顯式堆疊巡檢深度並攔截孤立 UTF-16 代理碼元，確保跨 Python 版本都能拒絕過深巢狀與無法 UTF-8 輸出之 JSON。
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise SchemaValidationError("json_nesting_too_deep")
        if isinstance(cur, str):
            if LONE_SURROGATE_RE.search(cur):
                raise SchemaValidationError("lone_utf16_surrogate")
        elif isinstance(cur, dict):
            for key, value in cur.items():
                if isinstance(key, str) and LONE_SURROGATE_RE.search(key):
                    raise SchemaValidationError("lone_utf16_surrogate")
                stack.append((value, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                stack.append((item, depth + 1))


def loads_strict_json(raw_text: str) -> Any:
    """嚴格解析 JSON：拒絕重複鍵、NaN/Infinity、溢位浮點數、超界整數、過深巢狀與語法錯誤。"""
    if not isinstance(raw_text, str):
        raise SchemaValidationError("json_input_must_be_string")
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except SchemaValidationError:
        raise
    except RecursionError as exc:
        raise SchemaValidationError("json_nesting_too_deep") from exc
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(f"invalid_json:{exc.msg}") from exc
    except ValueError as exc:
        # Python 4300 位整數限制會在 json.loads 內拋出 ValueError，須轉為受控驗證錯誤。
        raise SchemaValidationError(f"invalid_json_number:{exc}") from exc
    _enforce_max_parse_depth(parsed)
    return parsed


def load_trajectory_file(path: str | Path) -> Any:
    """以嚴格模式讀取單筆或陣列形式的軌跡 JSON 檔案。"""
    text = Path(path).read_text(encoding="utf-8")
    return loads_strict_json(text)


def is_strict_int(value: Any) -> bool:
    """在 Python 中 bool 是 int 子類別，必須明確排除以免 True/False 混充數值計數。"""
    return isinstance(value, int) and not isinstance(value, bool)


def is_safe_non_negative_int(value: Any) -> bool:
    """確認值為介於 0 與 MAX_SAFE_COUNT 之間的純整數，避免超大整數觸發 OverflowError。"""
    return is_strict_int(value) and 0 <= value <= MAX_SAFE_COUNT


def is_safe_int(value: Any) -> bool:
    """確認有號整數落於安全範圍內（含負 exit_code），避免超大整數溢位。"""
    return is_strict_int(value) and abs(value) <= MAX_SAFE_COUNT


def is_finite_number(value: Any) -> bool:
    """排除 bool、NaN、+/-Infinity 與超過安全範圍的超大整數（避免 math.isfinite 拋 OverflowError）。"""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) <= MAX_SAFE_COUNT
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def is_allowed_str(value: Any, allowed: frozenset[str]) -> bool:
    """先確認為字串再做集合成員檢查，避免 list/dict 等不可雜湊值觸發 TypeError。"""
    return isinstance(value, str) and value in allowed


def is_valid_git_sha(value: Any) -> bool:
    # 拒絕 Git 全零空版次（0000...），防止未提交或未解析 HEAD 的佔位值混充合法 commit。
    return isinstance(value, str) and bool(GIT_SHA_RE.match(value)) and value != ("0" * 40)


def is_valid_sha256(value: Any) -> bool:
    # 除了 64 碼小寫十六進位外，也拒絕全零佔位雜湊，避免未計算雜湊即偽報證據。
    return isinstance(value, str) and bool(SHA256_RE.match(value)) and value != ("0" * 64)


def is_safe_relative_posix_path(value: Any, *, allow_trailing_slash: bool = False) -> bool:
    """驗證相對 POSIX 路徑：拒絕空字串、外圍空白、內嵌換行／定位字元、絕對／家目錄／Windows 磁碟前綴、反斜線、. 與 .. 區段及隱形字元。"""
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    # CONTROL_CHAR_RE 為支援多行摘要而放行 \r/\n/\t，路徑欄位必須額外嚴格禁止內嵌控制空白。
    if any(ch in value for ch in ("\r", "\n", "\t")) or find_unicode_hazards(value):
        return False
    if value.startswith(("/", "~")) or "\\" in value or WINDOWS_DRIVE_PREFIX_RE.match(value):
        return False
    # scope_policy 目錄前綴允許單一尾斜線（比對前會剝除），changed_files 則必須為實際檔案路徑而不可帶尾斜線。
    candidate = value[:-1] if (allow_trailing_slash and value.endswith("/")) else value
    if not candidate or candidate.endswith("/") or "//" in candidate:
        return False
    return all(seg not in ("", ".", "..") for seg in candidate.split("/"))


def parse_utc_timestamp(value: Any) -> datetime:
    """解析帶時區的 ISO-8601 時間戳並正規化為 UTC（補齊微秒以相容 Python 3.10，並攔截邊界溢位）。"""
    if not isinstance(value, str):
        raise ValueError("invalid_iso_timestamp")
    match = ISO_UTC_RE.match(value)
    if not match:
        raise ValueError("invalid_iso_timestamp")
    base_dt, frac, tz_part = match.groups()
    if tz_part != "Z":
        # Python 3.11+ 的 fromisoformat 會靜默進位 +00:60 / +00:99 等非法時區分鐘數，須先嚴格限制時區偏移範圍。
        tz_hours = int(tz_part[1:3])
        tz_minutes = int(tz_part[4:6])
        if not (0 <= tz_hours <= 23 and 0 <= tz_minutes <= 59):
            raise ValueError("invalid_iso_timestamp")
    # Python 3.10 的 fromisoformat 僅接受 3 或 6 位小數秒，統一右補零至 6 位可確保跨版本一致。
    frac_str = f".{frac.ljust(6, '0')}" if frac else ""
    tz_str = "+00:00" if tz_part == "Z" else tz_part
    normalized = f"{base_dt}{frac_str}{tz_str}"
    try:
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            raise ValueError("missing_timezone")
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        # 例如 0001-01-01T00:00:00+01:00 或 9999-12-31T23:30:00-01:00 轉 UTC 時會溢位，須統一轉為 ValueError。
        raise ValueError("invalid_iso_timestamp") from exc


def find_unicode_hazards(text: str) -> list[str]:
    """偵測雙向控制字元、隱形 Unicode（含變體選擇子與非雙向 Cf）、孤立代理碼元與非空白控制字元。"""
    hazards: list[str] = []
    if BIDI_CONTROL_RE.search(text):
        hazards.append("bidi_control")
    # 變體選擇子（VS1-VS16）、蒙古自由變體選擇子、韓文隱形填充字元與其餘非雙向 Cf 皆無法被 NFKC 消除，須於結構層直接拒絕。
    if INVISIBLE_UNICODE_RE.search(text) or any(
        unicodedata.category(ch) == "Cf" and ch not in BIDI_CONTROL_CHARS for ch in text
    ):
        hazards.append("invisible_unicode")
    if LONE_SURROGATE_RE.search(text):
        hazards.append("lone_surrogate")
    if CONTROL_CHAR_RE.search(text):
        hazards.append("control_character")
    return hazards


def _scan_tree_for_hazards(obj: Any, path: str, errors: list[str], *, max_depth: int = 64) -> None:
    # 改用顯式堆疊與深度上限取代遞迴，防止記憶體內建構的超深結構觸發 RecursionError。
    stack: list[tuple[Any, str, int]] = [(obj, path, 0)]
    while stack:
        cur, cur_path, depth = stack.pop()
        if depth > max_depth:
            errors.append(f"json_nesting_too_deep:{cur_path}")
            continue
        if isinstance(cur, str):
            for hazard in find_unicode_hazards(cur):
                errors.append(f"unicode_hazard:{hazard}:{cur_path}")
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                errors.append(f"non_finite_number:{cur_path}")
        elif isinstance(cur, int) and not isinstance(cur, bool):
            if abs(cur) > MAX_SAFE_COUNT:
                errors.append(f"integer_out_of_bounds:{cur_path}")
        elif isinstance(cur, dict):
            for key, value in reversed(list(cur.items())):
                if isinstance(key, str):
                    for hazard in find_unicode_hazards(key):
                        errors.append(f"unicode_hazard:{hazard}:{cur_path}.{key}")
                stack.append((value, f"{cur_path}.{key}", depth + 1))
        elif isinstance(cur, list):
            for idx in range(len(cur) - 1, -1, -1):
                stack.append((cur[idx], f"{cur_path}[{idx}]", depth + 1))


def _check_exact_keys(
    mapping: dict[str, Any],
    expected: frozenset[str],
    prefix: str,
    errors: list[str],
    *,
    optional: frozenset[str] = frozenset(),
) -> None:
    keys = set(mapping.keys())
    for missing in sorted(expected - keys):
        errors.append(f"missing_key:{prefix}{missing}")
    # 轉字串後排序，避免記憶體中混入非字串鍵（如 int）時觸發 TypeError。
    allowed = expected | optional
    for unknown in sorted(str(k) for k in (keys - allowed)):
        errors.append(f"unknown_key:{prefix}{unknown}")


def _validate_non_empty_str(value: Any, field_path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"invalid_non_empty_string:{field_path}")


def _validate_non_negative_int(value: Any, field_path: str, errors: list[str]) -> None:
    if not is_safe_non_negative_int(value):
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

    # 先全域掃描隱形字元、非有限浮點數與超界整數，避免後續字串或數值運算被破壞。
    _scan_tree_for_hazards(record, "$", errors)
    _check_exact_keys(record, TOP_LEVEL_KEYS, "", errors, optional=OPTIONAL_TOP_LEVEL_KEYS)

    if "manifest_sha256" in record and not is_valid_sha256(record.get("manifest_sha256")):
        errors.append("invalid_sha256:manifest_sha256")
    if "dispatch_order" in record and not is_safe_non_negative_int(record.get("dispatch_order")):
        errors.append("invalid_non_negative_int:dispatch_order")
    if "baseline_test_count" in record:
        _validate_non_negative_int(record.get("baseline_test_count"), "baseline_test_count", errors)
    if "changed_files" in record:
        changed_files = record.get("changed_files")
        if not isinstance(changed_files, list):
            errors.append("invalid_list:changed_files")
        else:
            for idx, item in enumerate(changed_files):
                if not is_safe_relative_posix_path(item):
                    errors.append(f"invalid_relative_path:changed_files[{idx}]")
    if "scope_policy" in record:
        sp = record.get("scope_policy")
        if not isinstance(sp, dict):
            errors.append("invalid_object:scope_policy")
        else:
            _check_exact_keys(
                sp,
                frozenset(),
                "scope_policy.",
                errors,
                optional=SCOPE_POLICY_OPTIONAL_KEYS,
            )
            if not (SCOPE_POLICY_OPTIONAL_KEYS & sp.keys()):
                errors.append("empty_scope_policy")
            for sp_field in ("protected_paths", "allowed_paths"):
                if sp_field not in sp:
                    continue
                prefixes = sp.get(sp_field)
                if not isinstance(prefixes, list):
                    errors.append(f"invalid_list:scope_policy.{sp_field}")
                else:
                    for idx, pfx in enumerate(prefixes):
                        if not is_safe_relative_posix_path(pfx, allow_trailing_slash=True):
                            errors.append(f"invalid_scope_prefix:scope_policy.{sp_field}[{idx}]")

    if record.get("schema_version") != SCHEMA_VERSION:
        errors.append("invalid_schema_version")
    if not is_allowed_str(record.get("execution_origin"), ALLOWED_EXECUTION_ORIGINS):
        errors.append("invalid_execution_origin")
    task_id = record.get("task_id")
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        errors.append("invalid_task_id")
    if not is_allowed_str(record.get("task_kind"), ALLOWED_TASK_KINDS):
        errors.append("invalid_task_kind")
    if not is_allowed_str(record.get("arm"), ALLOWED_ARMS):
        errors.append("invalid_arm")
    _validate_non_empty_str(record.get("model_id"), "model_id", errors)

    if not is_valid_git_sha(record.get("head_sha")):
        errors.append("invalid_git_sha:head_sha")

    for ts_field in ("commit_ts", "started_at", "finished_at"):
        try:
            parse_utc_timestamp(record.get(ts_field))
        except ValueError:
            errors.append(f"invalid_timestamp:{ts_field}")

    # tokens 區塊：拒絕負數、超界整數、bool、NaN/Inf 與不自洽的總數。
    tokens = record.get("tokens")
    if not isinstance(tokens, dict):
        errors.append("invalid_object:tokens")
    else:
        _check_exact_keys(tokens, TOKEN_KEYS, "tokens.", errors)
        for token_field in ("input", "output", "total"):
            _validate_non_negative_int(tokens.get(token_field), f"tokens.{token_field}", errors)
        if all(is_safe_non_negative_int(tokens.get(k)) for k in ("input", "output", "total")):
            if tokens["total"] != tokens["input"] + tokens["output"]:
                errors.append("inconsistent_token_total")

    _validate_non_negative_int(record.get("human_interventions"), "human_interventions", errors)

    # 單回合隔離實測不存在合併後 PR 生命週期，允許 null 代表未量測（unmeasured），禁止非 bool/null 型別。
    if record.get("reverted") is not None and not isinstance(record.get("reverted"), bool):
        errors.append("invalid_bool_or_null:reverted")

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
            if not is_allowed_str(cmd.get("role"), ALLOWED_COMMAND_ROLES):
                errors.append(f"invalid_command_role:{prefix}role")
            if not is_safe_int(cmd.get("exit_code")):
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
            _check_exact_keys(art, ARTIFACT_KEYS, prefix, errors, optional=OPTIONAL_ARTIFACT_KEYS)
            if "command_index" in art:
                cmd_idx = art.get("command_index")
                if not is_safe_non_negative_int(cmd_idx) or (
                    isinstance(commands, list) and cmd_idx >= len(commands)
                ):
                    errors.append(f"invalid_command_index:{prefix}command_index")
            _validate_non_empty_str(art.get("artifact_id"), f"{prefix}artifact_id", errors)
            if not is_allowed_str(art.get("kind"), RUNTIME_ARTIFACT_KINDS):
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
        if not is_allowed_str(claim.get("verdict"), ALLOWED_GENERATOR_VERDICTS):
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
        ind_verdict = ind.get("verdict")
        if not is_allowed_str(ind_verdict, ALLOWED_INDEPENDENT_VERDICTS):
            errors.append("invalid_independent_verdict")
        reasons = ind.get("reasons")
        if not isinstance(reasons, list) or any(
            not isinstance(r, str) or not r.strip() for r in reasons
        ):
            errors.append("invalid_reasons:independent_eval_verdict.reasons")
        elif ind_verdict == "pass" and reasons:
            # 防止獨立評分結果欄位自相矛盾（宣稱 pass 卻附帶失敗理由，例如隱藏驗收條件未過）。
            errors.append("contradictory_independent_verdict:pass_with_reasons")
        elif ind_verdict in ("fail", "invalid") and not reasons:
            errors.append("contradictory_independent_verdict:non_pass_without_reasons")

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
