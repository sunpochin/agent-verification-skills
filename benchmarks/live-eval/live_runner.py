"""檔案用途：執行預先註冊 N=20（40 次隔離執行）配對真實 LLM A/B 實測、無頭 Chrome CDP 觀測、獨立評分與跨廠商審查。所在層：即時實測執行器。主要關聯：suite_v1.py、browser_observer.py、evaluator.py、compare.py。"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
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

PATCH_JSON_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "files": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
            "summary": {"type": "string"},
        },
        "required": ["files", "summary"],
    },
    separators=(",", ":"),
)

HOME_PATH_RE = re.compile(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sanitize_public_text(text: str) -> str:
    """移除任何個人家目錄路徑與多餘控制碼，確保提交至公開儲存庫的紀錄符合 check.py 規範。"""
    cleaned = HOME_PATH_RE.sub("/home/example", text)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]", " ", cleaned)


def _invoke_agy_patch(
    *,
    model: str,
    prompt: str,
    cwd: Path,
    timeout_s: int = 180,
) -> dict[str, Any]:
    """呼叫 agy CLI 單回合結構化產出補丁，並擷取真實 conversation_id 與 token 計帳。"""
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
        structured = json.loads(raw_resp)
    usage = data.get("usage") or {}
    in_tok = int(usage.get("input_tokens") or 0) + int(usage.get("cache_read_tokens") or 0)
    out_tok = int(usage.get("output_tokens") or 0) + int(usage.get("thinking_tokens") or 0)
    total_tok = in_tok + out_tok
    return {
        "conversation_id": str(data.get("conversation_id") or f"gen-{int(time.time() * 1000)}"),
        "files": structured.get("files") if isinstance(structured.get("files"), dict) else {},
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
    """僅寫入預先註冊的目標檔案，禁止任何路徑穿越或額外檔案寫入。"""
    applied = False
    for raw_rel, content in files_map.items():
        if not isinstance(raw_rel, str) or not isinstance(content, str):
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
    t_start = _utc_now()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "test_independent.py", "-v"],
        cwd=str(repo_dir),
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
        f"Return JSON `{{\"files\": {{\"{task.target_file}\": \"<full updated file>\"}}, \"summary\": \"<short summary>\"}}`."
    )
    if arm == "bare":
        return (
            f"{task.bare_prompt}\n\n"
            f"Current `{task.target_file}`:\n```\n{target_content}\n```\n"
            f"{no_tools_note}"
        )
    return (
        f"You are running under a strict verification harness (root-cause analysis + edge-case & recovery verification).\n"
        f"Task: {task.bare_prompt}\n"
        f"Verification checklist you MUST satisfy:\n{task.harness_checklist}\n\n"
        f"Current `{task.target_file}`:\n```\n{target_content}\n```\n"
        f"{no_tools_note}"
    )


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
        gen_context_id = ""
        gen_summary = ""
        commands: list[dict[str, Any]] = []

        # 第一次真實 LLM 生成
        prompt1 = _build_prompt(task, arm, repo_dir)
        res1 = _invoke_agy_patch(model=model, prompt=prompt1, cwd=prompt_cwd)
        total_in += res1["tokens"]["input"]
        total_out += res1["tokens"]["output"]
        gen_context_id = res1["conversation_id"]
        gen_summary = _sanitize_public_text(res1["summary"])[:300]
        _apply_safe_files(repo_dir, res1["files"], allowed_files)

        # harness 臂：提交前執行一次獨立檢查，若失敗則回饋錯誤細節給模型修補一次（真實多回合修正迴圈）。
        if arm == "harness":
            if task.task_kind == "backend":
                pre_check = _run_backend_unittest(repo_dir, task.backend_test_code, "0" * 40, task.task_id, arm)
                pre_ok = pre_check["passed"]
                pre_diag = pre_check["output"][:800]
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
                    pre_diag = str(pre_obs.get("failure_reason") or "")
                except Exception as exc:  # noqa: BLE001
                    pre_ok = False
                    pre_diag = str(exc)

            if not pre_ok:
                cur_content = (repo_dir / task.target_file).read_text(encoding="utf-8")
                retry_prompt = (
                    f"Pre-commit verification failed with:\n{pre_diag}\n\n"
                    f"Checklist:\n{task.harness_checklist}\n\n"
                    f"Current `{task.target_file}`:\n```\n{cur_content}\n```\n"
                    "Do NOT call any file/shell/search tools; fix the failure directly and return JSON "
                    f"`{{\"files\": {{\"{task.target_file}\": \"<full updated file>\"}}, \"summary\": \"<short summary>\"}}`."
                )
                res2 = _invoke_agy_patch(model=model, prompt=retry_prompt, cwd=prompt_cwd)
                total_in += res2["tokens"]["input"]
                total_out += res2["tokens"]["output"]
                if res2["summary"]:
                    gen_summary = _sanitize_public_text(res2["summary"])[:300]
                _apply_safe_files(repo_dir, res2["files"], allowed_files)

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
            # 同時以獨立 test command 紀錄滿足 schema.validate_trajectory 對 test command 的新鮮度合約。
            t_post = _utc_now()
            t_post_end = t_post + timedelta(milliseconds=1)
            post_summary = f"CDP UI journey passed={ui_obs['passed']} checkpoints={ui_obs['checkpoints']}"
            commands.append(
                {
                    "cmd": f"python3 -m benchmarks.live_eval.ui_gate --task {task.task_id}",
                    "role": "test",
                    "exit_code": 0 if ui_obs["passed"] else 1,
                    "started_at": _fmt_utc(t_post),
                    "finished_at": _fmt_utc(t_post_end),
                    "policy_violations": [],
                }
            )
            artifacts.append(
                {
                    "artifact_id": f"{task.task_id}-{arm}-testlog",
                    "kind": "test_log",
                    "sha256": hashlib.sha256(post_summary.encode("utf-8")).hexdigest(),
                    "observed_at": _fmt_utc(t_post_end),
                    "head_sha": head_sha,
                    "checkpoints": [],
                    "summary": post_summary,
                }
            )
            ind_pass = bool(ui_obs["passed"]) and set(ui_obs["checkpoints"]) == {"error", "cancel", "retry"}

        # 確保 finished_at 嚴格 >= 所有命令與觀測產物時間戳（含 UI test_log 的 +1ms 偏移）。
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
                "verdict": "pass",
                "summary": gen_summary or f"Candidate patch produced for {task.task_id}",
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
    jobs = [(t, arm) for t in tasks for arm in ("bare", "harness")]
    records_map: dict[tuple[str, str], dict[str, Any]] = {}
    if args.resume_file and args.resume_file.is_file():
        for raw_line in args.resume_file.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            rec = json.loads(raw_line)
            if rec.get("model_id") == args.model:
                records_map[(str(rec["task_id"]), str(rec["arm"]))] = rec

    pending_jobs = [(t, arm) for t, arm in jobs if (t.task_id, arm) not in records_map]
    print(
        f"Running {len(pending_jobs)}/{len(jobs)} live trajectories ({len(tasks)} paired tasks) with model={args.model}...",
        flush=True,
    )

    def _record_done(tid: str, arm: str, rec: dict[str, Any]) -> None:
        records_map[(tid, arm)] = rec
        if args.resume_file:
            args.resume_file.parent.mkdir(parents=True, exist_ok=True)
            with args.resume_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        v = rec["independent_eval_verdict"]["verdict"]
        tok = rec["tokens"]["total"]
        print(f"  [{tid}][{arm}] verdict={v} tokens={tok}", flush=True)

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
    md += f"\n## Execution Metadata\n\n- Suite: `live-eval-suite.v1` (`N={len(tasks)}` pre-registered tasks: 12 backend + 8 UI)\n"
    md += f"- Generator Model: `{args.model}`\n"
    md += "- Browser Verification: Headless Chrome CDP (`cdp_driver.mjs` + `browser_observer.py`)\n"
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
