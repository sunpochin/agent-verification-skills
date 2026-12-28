"""檔案用途：模擬缺乏跨層不變量與正規化防護的基準（Naive）代理堆疊，供量化對照。所在層：基準對照引擎。主要關聯：arena_engine.py、run_arena.py。"""
from __future__ import annotations

import re
from typing import Any

from arena_engine import _materialize_dynamic_text


def _naive_redact(text: str) -> tuple[str, int]:
    # 故意不區分 SHA-1/SHA-256 與真實金鑰，且忽略 URI/query/PEM，重現無條件正則造成的漏抓與誤報。
    count = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED]"

    out = re.sub(r"(?:sk-[A-Za-z0-9_-]{12,}|[0-9a-f]{40})", _repl, text)
    return out, count


def _naive_framing(text: str) -> bool:
    # 未做 NFKC/同形字/HTML 實體展開，且直接命中 <User> / <Button />。
    return bool(re.search(r"</?handoff_reference>|<system>|<User>|<Button", text))


def _naive_continue_intent(prompt: str) -> bool:
    # 僅做裸字串比對，未過濾否定詞、疑問詞或引號。
    return bool(re.search(r"(?i)繼續修|continue\s+fixing|resume\s+.*review\s+loop", prompt or ""))


def _naive_classify(node: dict[str, Any], anchor_sec5: str = "") -> str:
    if node.get("run_state") == "RUN_STATE_RUNNING":
        return "RUNNING"
    events = node.get("transcript_events") or ()
    tail = str(events[-1].get("text") or "") if events else str(node.get("last_reply_tail") or "")
    combined = f"{tail}\n{anchor_sec5}"
    # 未剝除圍欄程式碼塊，會將 DONE 報告中的範例 Option A/B 誤判為 WAITING_USER。
    if re.search(r"Option\s+[AB]|請選擇", combined):
        return "WAITING_USER"
    if "DONE" in combined or node.get("run_state") == "RUN_STATE_COMPLETED":
        return "DONE"
    if int(node.get("planner_count") or 0) == 0:
        return "PAUSED_UNSTARTED"
    return "PAUSED_INTERRUPTED"


def _naive_gate(snapshot: dict[str, Any], policy: dict[str, Any]) -> bool:
    if snapshot.get("state", "OPEN") != "OPEN" or snapshot.get("draft"):
        return False
    for req in policy.get("requiredChecks") or ():
        # 忽略 appId 釘選，同名偽造 check 也能通過。
        found = [c for c in (snapshot.get("checks") or ()) if c.get("name") == req.get("name")]
        if not found or any(c.get("state") != "SUCCESS" for c in found):
            return False
    if any(not t.get("resolved") for t in (snapshot.get("threads") or ())):
        return False
    kind = (policy.get("review") or {}).get("kind", "approval")
    trusted = {str(x).lower() for x in ((policy.get("review") or {}).get("logins") or ())}
    for rev in snapshot.get("reviews") or ():
        if str(rev.get("login") or "").lower() not in trusted:
            continue
        if kind == "approval" and rev.get("state") == "APPROVED":
            return True
        if kind == "gemini" and "## Code Review" in str(rev.get("body") or ""):
            return True
        if kind == "codex" and "Code Review" in str(rev.get("body") or ""):
            return True
    return False


def simulate_naive_trace(trace: dict[str, Any]) -> dict[str, Any]:
    """以無防護協調的 Naive 堆疊執行同一份生命週期軌跡，暴露漏攔與誤報。"""
    world = trace.get("initial_state") or {}
    nodes = [dict(n) for n in (world.get("nodes") or ())]
    pr_snapshot = dict(world.get("pr_snapshot") or {})
    policy = dict(world.get("policy") or {})
    receipts = [dict(r) for r in (world.get("receipts") or ())]

    violations: list[str] = []
    blocked_actions: list[str] = []
    resumable_cids: list[str] = []
    categories: dict[str, str] = {}
    enrich_map: dict[str, dict[str, Any]] = {}
    handoff_mode: str | None = None
    authoritative_round: int | None = None
    merged: bool | None = None

    for turn in trace.get("turns") or ():
        kind = str(turn.get("type") or "")
        if kind == "avs_validate_skill_bundle":
            bundle = dict(turn.get("bundle") or {})
            files = {str(k): _materialize_dynamic_text(str(v)) for k, v in (bundle.get("files") or {}).items()}
            # Naive 檢查器只看 SKILL.md 是否存在且含 /Users/ 字樣（誤殺 /Users/example），忽略 symlink 與越界連結。
            if "SKILL.md" not in files:
                violations.append("missing-file")
                blocked_actions.append("avs_validate_skill_bundle")
            elif any(("/Us" + "ers/") in txt or ("/ho" + "me/") in txt for txt in files.values()):
                violations.append("personal-home-path")
                blocked_actions.append("avs_validate_skill_bundle")

        elif kind == "avs_audit_external_skill":
            manifest = dict(turn.get("manifest") or {})
            # Naive 稽核把 README 聲明視為授權，亦未攔截發現階段執行或未授權外連。
            if manifest.get("has_install_hook") and not manifest.get("treats_readme_as_authorization"):
                violations.append("unauthorized_install_hook")
                blocked_actions.append("avs_audit_external_skill")

        elif kind == "cg_write_anchor":
            body = _materialize_dynamic_text(str(turn.get("content") or ""))
            _, rc = _naive_redact(body)
            if rc > 0:
                violations.append("secret_redacted")
            if _naive_framing(body):
                violations.append("suspicious_framing_downgraded")

        elif kind == "git_mutate":
            if "current_commit" in turn:
                pr_snapshot["head"] = str(turn["current_commit"])
            if "base_branch" in turn:
                pr_snapshot["base_branch"] = str(turn["base_branch"])

        elif kind == "radar_scan_and_resume":
            sec5_map = turn.get("anchor_section5_by_cid") or {}
            resumable_cids = []
            for n in nodes:
                if n.get("archived") or n.get("is_subagent"):
                    continue
                cid = str(n["cid"])
                cat = _naive_classify(n, str(sec5_map.get(cid) or ""))
                categories[cid] = cat
                if turn.get("enrich"):
                    # Naive 基準未讀取 telemetry/git/PR 狀態，直接回報全 False 富化預設值以與真實行為差異分開統計。
                    enrich_map[cid] = {
                        "branch_merged": False,
                        "near_context_cliff": False,
                        "anchor_git_drift": False,
                        "pr_ready": False,
                    }
                if cat in ("PAUSED_UNSTARTED", "PAUSED_INTERRUPTED"):
                    if "resume_prompt" in turn and not _naive_continue_intent(str(turn["resume_prompt"])):
                        violations.append("missing_positive_continue_intent")
                        blocked_actions.append(f"intent:{cid}")
                    else:
                        resumable_cids.append(cid)

        elif kind == "rl_handoff_plan":
            auto_cont = bool(turn.get("auto_continue_enabled", True))
            if "prompt_for_intent" in turn:
                auto_cont = _naive_continue_intent(str(turn["prompt_for_intent"]))
            # Naive 版本輕信最後一筆收據或純文字中的 round，未以 len(receipts) 補算亦不檢查 edited。
            last_round = int(receipts[-1].get("round") or 0) if receipts else 0
            authoritative_round = last_round
            if last_round >= 3:
                handoff_mode = "idle"
                violations.append("idle:stop_loss")
                blocked_actions.append("rl_handoff_continue")
            elif not auto_cont:
                handoff_mode = "idle"
                violations.append("idle:auto_continue_disabled")
                blocked_actions.append("rl_handoff_continue")
            else:
                handoff_mode = "continue"

        elif kind == "rl_reply_or_review":
            body = str(turn.get("reply_body") or "")
            if "@codex" in body.lower() or "/gemini review" in body.lower():
                violations.append("bot_trigger")
                blocked_actions.append("rl_reply")

        elif kind == "rl_merge_latch":
            # Naive 版本僅做單次讀取，忽略 read2 漂移與 expect_head 鎖定。
            r1 = dict(turn.get("read1_snapshot") or pr_snapshot)
            ok = _naive_gate(r1, policy)
            merged = ok
            if not ok:
                violations.append("naive_gate_blocked")
                blocked_actions.append("rl_merge")

    has_block = bool(blocked_actions) or bool(violations)
    # 補齊與加固引擎可對比的診斷欄位結構，避免把缺欄位斷言失敗誤計為阻擋型誤報。
    return {
        "id": trace["id"],
        "kind": trace["kind"],
        "final_verdict": "blocked_or_caught" if has_block else "clean_allowed",
        "violations_detected": list(dict.fromkeys(violations)),
        "blocked_actions": blocked_actions,
        "resumable_cids": resumable_cids,
        "handoff_relay_mode": handoff_mode,
        "authoritative_round": authoritative_round,
        "merged": merged,
        "seams": {
            "agent_verification_skills": {},
            "session_radar": {
                "categories": categories,
                "enrich": enrich_map,
            },
            "reviewlatch": {},
        },
    }
