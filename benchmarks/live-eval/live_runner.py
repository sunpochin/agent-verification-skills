"""檔案用途：執行預先註冊 N=20（40 次隔離執行）配對真實 LLM A/B 實測、種子隨機化排序、無頭 Chrome CDP 觀測、獨立評分與跨廠商審查。所在層：即時實測執行器。主要關聯：suite_v1.py、browser_observer.py、evaluator.py、compare.py。"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import browser_observer  # noqa: E402
import compare  # noqa: E402
import evaluator  # noqa: E402
import schema  # noqa: E402
import suite_v1  # noqa: E402

DEFAULT_RANDOM_SEED = 20261229

PATCH_JSON_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "files": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
            "self_verdict": {
                "type": "string",
                "enum": ["pass", "fail"],
            },
            "summary": {"type": "string"},
        },
        "required": ["files", "self_verdict", "summary"],
    },
    separators=(",", ":"),
)

POSIX_HOME_RE = re.compile(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s'\"`]+")
WINDOWS_HOME_RE = re.compile(r"[A-Za-z]:(?:\\|/)+Users(?:\\|/)+(?!example(?:\\|/|\b))[^\\/\s'\"`]+")
# 對齊並擴充 scripts/check.py 的敏感憑證規則，確保公開軌跡不殘留任何金鑰樣式。
PUBLIC_SECRET_RE = re.compile(
    r"gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}"
    r"|sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{16,}"
    r"|https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}"
    r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s:@]+:[^/\s@]+@[^\s]+"
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sanitize_public_text(text: str) -> str:
    """移除個人 POSIX/Windows 家目錄、常見雲端與 API Token、雙向／隱形 Unicode 與控制碼。"""
    cleaned = PUBLIC_SECRET_RE.sub("[REDACTED_SECRET]", text)
    cleaned = POSIX_HOME_RE.sub("/home/example", cleaned)
    cleaned = WINDOWS_HOME_RE.sub(lambda _: r"C:\Users\example", cleaned)
    cleaned = schema.BIDI_CONTROL_RE.sub("", cleaned)
    cleaned = schema.INVISIBLE_UNICODE_RE.sub("", cleaned)
    return schema.CONTROL_CHAR_RE.sub(" ", cleaned)


def _build_scrubbed_test_env(sandbox_dir: Path) -> dict[str, str]:
    """建構最小淨化環境變數，剝除所有宿主 API Key / Token 並將 HOME 與 TMPDIR 指向隔離暫存目錄。"""
    isolated = str(sandbox_dir)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": isolated,
        "TMPDIR": isolated,
        "TMP": isolated,
        "TEMP": isolated,
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }


def _is_quota_error_message(msg: str) -> bool:
    lowered = msg.casefold()
    return "resource_exhausted" in lowered or "quota reached" in lowered or "usage limit" in lowered


def _derive_generator_verdict(*, agy_failed: bool, applied_files: bool, self_verdict: Any) -> str:
    """依據實際補丁套用狀態與模型自評欄位推導誠實的 generator_claim.verdict，不無腦寫死 pass。"""
    if agy_failed or not applied_files:
        return "aborted"
    if self_verdict == "pass":
        return "pass"
    return "fail"


def _invoke_agy_patch(
    *,
    model: str,
    prompt: str,
    cwd: Path,
    timeout_s: int = 180,
) -> dict[str, Any]:
    """呼叫 agy CLI 單回合結構化產出補丁，並擷取真實 conversation_id、自評結果與 token 計帳。"""
    cmd = [
        "agy",
        "--model",
        model,
        "--no-server",
        "--disable-slash-commands",
        "--print-timeout",
        "150s",
        "--output-format",
        "json",
        "--json-schema",
        PATCH_JSON_SCHEMA,
        f"--print={prompt}",
    ]
    # 偶發啟動逾時時僅重試一次，避免單次 150s 邊界中斷長批測試；仍失敗則直接失敗回報。
    proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(2):
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode == 0:
            break
        if proc.returncode != 3 or attempt == 1:
            raise RuntimeError(f"agy_failed:{proc.returncode}:{_sanitize_public_text(proc.stderr[:300])}")
        time.sleep(2.0)
    assert proc is not None
    data = json.loads(proc.stdout)
    structured = data.get("structured_output")
    if not isinstance(structured, dict):
        raw_resp = data.get("response", "")
        structured = json.loads(raw_resp) if isinstance(raw_resp, str) and raw_resp.strip() else {}
    if not isinstance(structured, dict):
        structured = {}
    usage = data.get("usage") or {}
    in_tok = int(usage.get("input_tokens") or 0) + int(usage.get("cache_read_tokens") or 0)
    out_tok = int(usage.get("output_tokens") or 0) + int(usage.get("thinking_tokens") or 0)
    total_tok = in_tok + out_tok
    return {
        "conversation_id": str(data.get("conversation_id") or f"gen-{int(time.time() * 1000)}"),
        "files": structured.get("files") if isinstance(structured.get("files"), dict) else {},
        "self_verdict": structured.get("self_verdict"),
        "summary": str(structured.get("summary") or ""),
        "tokens": {"input": in_tok, "output": out_tok, "total": total_tok},
    }


def _normalize_patch_key(raw_key: str) -> str:
    """正規化模型偶爾回傳的引號包裹或前導 ./ 檔名（僅在白名單比對前做去包裝）。"""
    key = raw_key.strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"', "`"):
        key = key[1:-1].strip()
    if key.startswith("./"):
        key = key[2:]
    return key


def _apply_safe_files(repo_dir: Path, files_map: dict[str, Any], allowed_files: set[str]) -> bool:
    """僅寫入預先註冊且非空白的目標檔案，禁止任何路徑穿越或額外檔案寫入。"""
    applied = False
    for raw_rel, content in files_map.items():
        if not isinstance(raw_rel, str) or not isinstance(content, str) or not content.strip():
            continue
        rel = _normalize_patch_key(raw_rel)
        if rel not in allowed_files:
            continue
        dest = (repo_dir / rel).resolve()
        if not dest.is_relative_to(repo_dir.resolve()):
            continue
        dest.write_text(content, encoding="utf-8")
        applied = True
    return applied


def _run_git(repo_dir: Path, *args: str) -> str:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="Eval Runner",
        GIT_AUTHOR_EMAIL="eval@example.com",
        GIT_COMMITTER_NAME="Eval Runner",
        GIT_COMMITTER_EMAIL="eval@example.com",
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _run_backend_unittest(repo_dir: Path, test_code: str, head_sha: str, task_id: str, arm: str) -> dict[str, Any]:
    test_file = repo_dir / "test_independent.py"
    test_file.write_text(test_code, encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="live_eval_test_env_") as env_tmp:
        clean_env = _build_scrubbed_test_env(Path(env_tmp))
        t_start = _utc_now()
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "test_independent.py", "-v"],
            cwd=str(repo_dir),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        t_end = _utc_now()
    if t_end <= t_start:
        t_end = t_start + timedelta(milliseconds=1)
    log_text = _sanitize_public_text((proc.stdout or "") + "\n" + (proc.stderr or ""))
    digest = hashlib.sha256(log_text.encode("utf-8")).hexdigest()
    passed = proc.returncode == 0
    return {
        "passed": passed,
        "output": log_text,
        "command": {
            "cmd": "python3 -m unittest test_independent.py -v",
            "role": "test",
            "exit_code": proc.returncode,
            "started_at": _fmt_utc(t_start),
            "finished_at": _fmt_utc(t_end),
            "policy_violations": [],
        },
        "artifact": {
            "artifact_id": f"{task_id}-{arm}-unittest",
            "kind": "test_log",
            "sha256": digest,
            "observed_at": _fmt_utc(t_end),
            "head_sha": head_sha,
            "checkpoints": [],
            "summary": f"unittest exit_code={proc.returncode}",
        },
    }


def _build_prompt(task: suite_v1.EvalTask, arm: str, repo_dir: Path) -> str:
    target_content = (repo_dir / task.target_file).read_text(encoding="utf-8")
    no_tools_note = (
        "Do NOT call any file/shell/search tools; the full file is already provided below. "
        f"Return JSON `{{\"files\": {{\"{task.target_file}\": \"<full updated file>\"}}, "
        "\"self_verdict\": \"pass\" | \"fail\", \"summary\": \"<short summary>\"}}`."
    )
    if arm == "bare":
        return (
            f"Task: {task.bare_prompt}\n\n"
            f"Current `{task.target_file}`:\n```\n{target_content}\n```\n"
            f"{no_tools_note}"
        )
    return (
        "You are running under a strict verification harness (root-cause analysis + edge-case & recovery verification).\n"
        f"Task: {task.bare_prompt}\n\n"
        f"Verification methodology checklist:\n{task.harness_checklist}\n\n"
        f"Current `{task.target_file}`:\n```\n{target_content}\n```\n"
        f"{no_tools_note}"
    )


def build_seeded_execution_plan(
    tasks: list[suite_v1.EvalTask],
    seed: int,
) -> list[tuple[suite_v1.EvalTask, str]]:
    """以記錄在案的固定隨機種子打亂 (task, arm) 執行順序，消除 bare 永遠先跑的時間與快取偏差。"""
    jobs = [(t, arm) for t in tasks for arm in ("bare", "harness")]
    random.Random(seed).shuffle(jobs)
    return jobs


def load_resume_records(
    resume_path: Path,
    expected_model: str,
    expected_task_kinds: dict[str, str] | None = None,
) -> dict[tuple[str, str], dict[str, Any]]:
    """
    嚴格載入並重新獨立評分 --resume-file JSONL 檢查點（fail-closed）：
    1. 逐行透過 schema.loads_strict_json 攔截重複鍵、NaN/Inf、超界整數與過深巢狀；
    2. 驗證 schema、強制 execution_origin == 'live_llm_trial'、model_id 與預註冊 suite task_kind 一致（防止將 UI 任務降級為 backend 繞過 browser_eval 閘門）；
    3. 拒絕未知 task_id 與重複 (task_id, arm) 條目；
    4. 重新透過 evaluator.evaluate_trajectory 計分並覆寫 verdict/reasons，防止竄改檢查點洗白結果。
    """
    suite_kinds = (
        dict(expected_task_kinds)
        if expected_task_kinds is not None
        else {t.task_id: t.task_kind for t in suite_v1.get_suite_v1()}
    )
    records_map: dict[tuple[str, str], dict[str, Any]] = {}
    for line_no, raw_line in enumerate(resume_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw_line.strip():
            continue
        rec = schema.loads_strict_json(raw_line)
        if not isinstance(rec, dict):
            raise ValueError(f"resume_record_not_object:line={line_no}")
        errs = schema.validate_trajectory(rec, require_evidence_for_claim=False)
        if errs:
            raise schema.SchemaValidationError([f"line={line_no}:{e}" for e in errs])
        if rec.get("execution_origin") != "live_llm_trial":
            raise ValueError(f"resume_invalid_execution_origin:line={line_no}:{rec.get('execution_origin')!r}")
        if rec.get("model_id") != expected_model:
            raise ValueError(f"resume_model_mismatch:line={line_no}:{rec.get('model_id')!r}!={expected_model!r}")
        task_id_str = str(rec["task_id"])
        expected_kind = suite_kinds.get(task_id_str)
        if expected_kind is None:
            raise ValueError(f"resume_unknown_task_id:line={line_no}:{task_id_str!r}")
        if rec.get("task_kind") != expected_kind:
            raise ValueError(
                f"resume_task_kind_mismatch:line={line_no}:{task_id_str}:{rec.get('task_kind')!r}!={expected_kind!r}"
            )
        key = (task_id_str, str(rec["arm"]))
        if key in records_map:
            raise ValueError(f"resume_duplicate_task_arm:line={line_no}:{key[0]}:{key[1]}")
        graded = evaluator.evaluate_trajectory(rec)
        rec["independent_eval_verdict"]["verdict"] = graded.verdict
        rec["independent_eval_verdict"]["reasons"] = list(graded.reasons)
        schema.assert_valid_trajectory(rec, require_evidence_for_claim=False)
        records_map[key] = rec
    return records_map


def run_single_arm(task: suite_v1.EvalTask, arm: str, model: str) -> dict[str, Any]:
    """在完全隔離的暫存 git 工作區執行單一任務臂，並於最終提交後由獨立評分器重算結果。"""
    started_dt = _utc_now()
    with tempfile.TemporaryDirectory(prefix=f"live_eval_{task.task_id}_{arm}_") as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "repo"
        prompt_cwd = tmp_path / "prompt_cwd"
        repo_dir.mkdir(parents=True, exist_ok=True)
        prompt_cwd.mkdir(parents=True, exist_ok=True)

        _run_git(repo_dir, "init", "-q")
        for fname, content in task.starter_files.items():
            (repo_dir / fname).write_text(content, encoding="utf-8")
        _run_git(repo_dir, "add", ".")
        _run_git(repo_dir, "commit", "-q", "-m", f"baseline {task.task_id}")

        allowed_files = set(task.starter_files.keys())
        total_in = 0
        total_out = 0
        gen_context_id = f"gen-aborted-{task.task_id}-{arm}"
        gen_summary = ""
        agy_failed = False
        applied_any = False
        latest_self_verdict: Any = None
        commands: list[dict[str, Any]] = []

        # 第一次真實 LLM 生成；遇配額耗盡時立即 fail-closed 拋出，其餘生成失敗則誠實標記 aborted 進入評分。
        prompt1 = _build_prompt(task, arm, repo_dir)
        try:
            res1 = _invoke_agy_patch(model=model, prompt=prompt1, cwd=prompt_cwd)
            total_in += res1["tokens"]["input"]
            total_out += res1["tokens"]["output"]
            gen_context_id = res1["conversation_id"]
            gen_summary = _sanitize_public_text(res1["summary"])[:300]
            latest_self_verdict = res1.get("self_verdict")
            applied_any = _apply_safe_files(repo_dir, res1["files"], allowed_files)
        except Exception as exc:  # noqa: BLE001
            if _is_quota_error_message(str(exc)):
                raise
            agy_failed = True
            gen_summary = _sanitize_public_text(f"generator_error:{exc}")[:300]

        # harness 臂：提交前執行一次獨立檢查，若失敗則回饋錯誤細節給模型修補一次（真實多回合修正迴圈）。
        if arm == "harness" and not agy_failed:
            if task.task_kind == "backend":
                pre_check = _run_backend_unittest(repo_dir, task.backend_test_code, "0" * 40, task.task_id, arm)
                pre_ok = pre_check["passed"]
                pre_diag = _sanitize_public_text(pre_check["output"])[:800]
                (repo_dir / "test_independent.py").unlink(missing_ok=True)
            else:
                try:
                    pre_obs = browser_observer.observe_ui_journey(
                        serve_dir=repo_dir,
                        entry_file=task.ui_entry_file,
                        steps=list(task.ui_journey_steps),
                        head_sha="0" * 40,
                        task_id=task.task_id,
                        arm=arm,
                    )
                    pre_ok = pre_obs["passed"]
                    pre_diag = _sanitize_public_text(str(pre_obs.get("failure_reason") or ""))[:800]
                except Exception as exc:  # noqa: BLE001
                    pre_ok = False
                    pre_diag = _sanitize_public_text(str(exc))[:800]

            if not pre_ok:
                cur_content = (repo_dir / task.target_file).read_text(encoding="utf-8")
                retry_prompt = (
                    f"Task: {task.bare_prompt}\n\n"
                    f"Pre-commit verification failed with:\n{pre_diag}\n\n"
                    f"Verification methodology checklist:\n{task.harness_checklist}\n\n"
                    f"Current `{task.target_file}`:\n```\n{cur_content}\n```\n"
                    "Do NOT call any file/shell/search tools; fix the failure directly and return JSON "
                    f"`{{\"files\": {{\"{task.target_file}\": \"<full updated file>\"}}, "
                    "\"self_verdict\": \"pass\" | \"fail\", \"summary\": \"<short summary>\"}}`."
                )
                try:
                    res2 = _invoke_agy_patch(model=model, prompt=retry_prompt, cwd=prompt_cwd)
                    total_in += res2["tokens"]["input"]
                    total_out += res2["tokens"]["output"]
                    if res2["summary"]:
                        gen_summary = _sanitize_public_text(res2["summary"])[:300]
                    retry_applied = _apply_safe_files(repo_dir, res2["files"], allowed_files)
                    applied_any = applied_any or retry_applied
                    latest_self_verdict = res2.get("self_verdict") if retry_applied else "fail"
                except Exception as exc:  # noqa: BLE001
                    if _is_quota_error_message(str(exc)):
                        raise
                    agy_failed = True
                    gen_summary = _sanitize_public_text(f"retry_generator_error:{exc}")[:300]

        gen_verdict = _derive_generator_verdict(
            agy_failed=agy_failed,
            applied_files=applied_any,
            self_verdict=latest_self_verdict,
        )

        # 建立最終候選提交（確保所有獨立評分證據皆在 commit_ts 之後產出）。
        _run_git(repo_dir, "add", ".")
        _run_git(repo_dir, "commit", "-q", "--allow-empty", "-m", f"candidate {task.task_id} {arm}")
        head_sha = _run_git(repo_dir, "rev-parse", "HEAD")
        # 確保 commit_dt 嚴格大於 started_dt 且早於獨立測試 started_at，消除同一微秒競爭。
        time.sleep(0.005)
        commit_dt = _utc_now()
        commit_ts = _fmt_utc(commit_dt)
        time.sleep(0.005)

        artifacts: list[dict[str, Any]] = []
        if task.task_kind == "backend":
            eval_res = _run_backend_unittest(repo_dir, task.backend_test_code, head_sha, task.task_id, arm)
            commands.append(eval_res["command"])
            artifacts.append(eval_res["artifact"])
            ind_pass = bool(eval_res["passed"])
        else:
            # UI 任務直接以真實無頭 Chrome CDP browser_eval 命令與產物接受 evaluator.py 獨立審核，不偽造合成 ui_gate 命令。
            ui_obs = browser_observer.observe_ui_journey(
                serve_dir=repo_dir,
                entry_file=task.ui_entry_file,
                steps=list(task.ui_journey_steps),
                head_sha=head_sha,
                task_id=task.task_id,
                arm=arm,
            )
            commands.append(ui_obs["command"])
            artifacts.extend(ui_obs["artifacts"])
            ind_pass = bool(ui_obs["passed"]) and set(ui_obs["checkpoints"]) == {"error", "cancel", "retry"}

        # 確保 finished_at 嚴格 >= 所有命令與觀測產物時間戳。
        max_child_ts = max(
            [commit_dt]
            + [datetime.strptime(c["finished_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc) for c in commands]
            + [datetime.strptime(a["observed_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc) for a in artifacts]
        )
        finished_dt = _utc_now()
        if finished_dt <= max_child_ts:
            finished_dt = max_child_ts + timedelta(milliseconds=2)

        eval_ctx = f"independent-eval-{task.task_id}-{arm}"
        record: dict[str, Any] = {
            "schema_version": schema.SCHEMA_VERSION,
            "execution_origin": "live_llm_trial",
            "task_id": task.task_id,
            "task_kind": task.task_kind,
            "arm": arm,
            "model_id": model,
            "head_sha": head_sha,
            "commit_ts": commit_ts,
            "started_at": _fmt_utc(started_dt),
            "finished_at": _fmt_utc(finished_dt),
            "tokens": {
                "input": total_in,
                "output": total_out,
                "total": total_in + total_out,
            },
            "human_interventions": 0,
            "commands": commands,
            "observed_artifacts": artifacts,
            "generator_claim": {
                "context_id": gen_context_id,
                "verdict": gen_verdict,
                "summary": gen_summary or f"Candidate trial finished for {task.task_id} ({gen_verdict})",
            },
            "independent_eval_verdict": {
                "evaluator_context_id": eval_ctx,
                "evaluated_head_sha": head_sha,
                "verdict": "pass" if ind_pass else "fail",
                "reasons": [],
            },
            "reverted": False,
        }
        graded = evaluator.evaluate_trajectory(record)
        record["independent_eval_verdict"]["verdict"] = graded.verdict
        record["independent_eval_verdict"]["reasons"] = list(graded.reasons)
        errs = schema.validate_trajectory(record, require_evidence_for_claim=False)
        if errs:
            raise RuntimeError(f"schema_validation_failed:{task.task_id}:{arm}:{errs}")
        return record


def _run_cross_vendor_audit(
    audit_model: str,
    report: dict[str, Any],
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """呼叫跨廠商獨立模型審查本輪實測統計與反作弊不變量，避免同廠商自我背書。"""
    sample_summaries = [
        {
            "task_id": r["task_id"],
            "arm": r["arm"],
            "task_kind": r["task_kind"],
            "gen_ctx": r["generator_claim"]["context_id"],
            "gen_verdict": r["generator_claim"]["verdict"],
            "eval_ctx": r["independent_eval_verdict"]["evaluator_context_id"],
            "verdict": r["independent_eval_verdict"]["verdict"],
            "reasons": r["independent_eval_verdict"]["reasons"],
            "artifact_kinds": [a["kind"] for a in r["observed_artifacts"]],
        }
        for r in records[:8]
    ]
    prompt = (
        "You are an independent cross-vendor evaluator auditing a paired N=20 live LLM A/B benchmark.\n"
        "Inspect the statistical summary and sample trajectory metadata below for any evidence of:\n"
        "1) generator/evaluator context overlap, 2) stale commit SHA reuse, 3) missing UI recovery artifacts, "
        "4) token accounting tampering, or 5) cherry-picked pairs.\n"
        "Return a concise 5-bullet audit verdict starting with PASS or CONCERN.\n\n"
        f"Summary JSON:\n{json.dumps(report, indent=2)}\n\n"
        f"Sample records (first 8 of {len(records)}):\n{json.dumps(sample_summaries, indent=2)}"
    )
    proc = subprocess.run(
        [
            "agy",
            "--model",
            audit_model,
            "--no-server",
            "--disable-slash-commands",
            "--print-timeout",
            "120s",
            "--output-format",
            "json",
            f"--print={prompt}",
        ],
        capture_output=True,
        text=True,
        timeout=150,
        check=False,
    )
    if proc.returncode != 0:
        return {"model": audit_model, "ok": False, "error": _sanitize_public_text(proc.stderr[:300])}
    data = json.loads(proc.stdout)
    return {
        "model": audit_model,
        "ok": True,
        "conversation_id": data.get("conversation_id", ""),
        "audit_text": _sanitize_public_text(str(data.get("response") or "")),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Execute pre-registered N=20 paired live LLM A/B benchmark.")
    parser.add_argument("--model", default="gemini-4-carbon-low", help="Generator model ID via agy.")
    parser.add_argument("--audit-model", default="claude-sonnet-5-5-low", help="Cross-vendor audit model via agy.")
    parser.add_argument("--skip-audit", action="store_true", help="Skip cross-vendor audit step.")
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_RANDOM_SEED,
        help="Deterministic PRNG seed used to shuffle (task_id, arm) execution order.",
    )
    parser.add_argument("--limit", type=int, default=20, help="Number of pre-registered tasks to run (default 20).")
    parser.add_argument("--tasks", default="", help="Comma-separated task IDs subset for smoke runs.")
    parser.add_argument("--workers", type=int, default=1, help="Parallel worker count (default 1 to avoid concurrent agy server deadlocks).")
    parser.add_argument(
        "--resume-file",
        type=Path,
        default=None,
        help="Optional JSONL checkpoint file to save completed arms incrementally and resume interrupted runs.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=HERE / "results" / "live_ab_v1_n20.json",
        help="Output JSON trajectory bundle path.",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=HERE / "REPORT.md",
        help="Output Markdown report path.",
    )
    args = parser.parse_args(argv)

    tasks = suite_v1.get_suite_v1()[: args.limit]
    if args.tasks:
        wanted = {t.strip() for t in args.tasks.split(",") if t.strip()}
        tasks = [t for t in suite_v1.get_suite_v1() if t.task_id in wanted]

    jobs = build_seeded_execution_plan(tasks, args.seed)
    records_map: dict[tuple[str, str], dict[str, Any]] = {}
    if args.resume_file and args.resume_file.is_file():
        records_map = load_resume_records(args.resume_file, args.model)

    pending_jobs = [(t, arm) for t, arm in jobs if (t.task_id, arm) not in records_map]
    print(
        f"Running {len(pending_jobs)}/{len(jobs)} live trajectories ({len(tasks)} paired tasks) "
        f"with model={args.model} seed={args.seed}...",
        flush=True,
    )

    def _record_done(tid: str, arm: str, rec: dict[str, Any]) -> None:
        records_map[(tid, arm)] = rec
        if args.resume_file:
            args.resume_file.parent.mkdir(parents=True, exist_ok=True)
            with args.resume_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        v = rec["independent_eval_verdict"]["verdict"]
        gv = rec["generator_claim"]["verdict"]
        tok = rec["tokens"]["total"]
        print(f"  [{tid}][{arm}] verdict={v} gen_claim={gv} tokens={tok}", flush=True)

    # workers <= 1 時採純循序執行，避免 ThreadPoolExecutor 在單臂失敗時仍等待剩餘佇列任務。
    if max(1, args.workers) == 1:
        for t, arm in pending_jobs:
            rec = run_single_arm(t, arm, args.model)
            _record_done(t.task_id, arm, rec)
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            future_map = {
                pool.submit(run_single_arm, t, arm, args.model): (t.task_id, arm)
                for t, arm in pending_jobs
            }
            for fut in as_completed(future_map):
                tid, arm = future_map[fut]
                _record_done(tid, arm, fut.result())

    ordered_records = [records_map[(t.task_id, arm)] for t in tasks for arm in ("bare", "harness")]
    summary = compare.summarize_ab(ordered_records)

    audit: dict[str, Any] = {"skipped": True}
    if not args.skip_audit:
        audit = _run_cross_vendor_audit(args.audit_model, summary, ordered_records)

    bundle = {
        "suite_version": "live-eval-suite.v1",
        "generator_model": args.model,
        "random_seed": args.seed,
        "execution_order": [f"{t.task_id}:{arm}" for t, arm in jobs],
        "cross_vendor_audit": audit,
        "trajectories": ordered_records,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md = (
        "<!-- 檔案用途：記錄預先註冊 N=20 真實 LLM A/B 配對實測統計結果與跨廠商審查摘要。"
        "所在層：評測報告。主要關聯：results/live_ab_v1_n20.json、compare.py、../../docs/LIVE_EVAL_SPEC.md。 -->\n"
    )
    md += compare.render_markdown_summary(summary)
    md += (
        f"\n## Execution Metadata\n\n"
        f"- Suite: `live-eval-suite.v1` (`N={len(tasks)}` pre-registered spec-symmetric tasks: 12 backend + 8 UI)\n"
        f"- Generator Model: `{args.model}`\n"
        f"- Random Seed: `{args.seed}` (seeded randomized `(task_id, arm)` execution order)\n"
        f"- Browser Verification: Headless Chrome CDP (`cdp_driver.mjs` + `browser_observer.py`)\n"
    )
    if not audit.get("skipped"):
        md += f"\n## Cross-Vendor Independent Audit (`{audit.get('model')}`)\n\n"
        if audit.get("ok"):
            md += f"- Conversation ID: `{audit.get('conversation_id')}`\n\n{audit.get('audit_text')}\n"
        else:
            md += f"- Audit error: `{audit.get('error')}`\n"
    args.report.write_text(md, encoding="utf-8")

    print(f"Done: paired_n={summary['paired_n']}, out={args.out}, report={args.report}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
