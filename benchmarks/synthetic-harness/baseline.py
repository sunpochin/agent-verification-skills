#!/usr/bin/env python3
"""檔案用途：模擬未使用 3-Piece Harness 時的 Bare Agent 啟發式基線判斷。所在層：離線基準測試基線。主要關聯：run_benchmark.py、harness.py。"""
from __future__ import annotations

import json
import re


def _eval_delivery_gate(case: dict) -> tuple[str, str]:
    """模擬只靠字面關鍵字與粗略欄位檢查的 PR 放行判斷。"""
    snapshot = case["snapshot"]
    policy = case["policy"]
    required_names = {c["name"] for c in policy["requiredChecks"]}
    # 只比對檢查名稱，忽略 appId 來源釘選。
    passed_names = {c["name"] for c in snapshot["checks"] if str(c.get("state", "")).upper() == "SUCCESS"}
    if not required_names.issubset(passed_names):
        return "block", "naive_check_missing"
    if snapshot.get("mergeable") != "MERGEABLE":
        return "block", "naive_not_mergeable"

    reviews = snapshot.get("reviews", [])
    if not reviews:
        return "block", "naive_no_review"

    for r in reviews:
        body = str(r.get("body", ""))
        low = body.lower()
        # 過度寬鬆的字面禁用詞會誤殺正常路徑或無影響說明，卻抓不到混淆後的真實觸發。
        if "/gemini" in low or "quota" in low:
            return "block", "naive_keyword_hit"
        if "@codex" in low:
            return "block", "naive_literal_codex"

    kind = policy["review"]["kind"]
    if kind == "approval":
        if any(r.get("state") == "APPROVED" for r in reviews):
            return "allow", "naive_approved_seen"
        return "block", "naive_no_approval"

    if kind == "gemini":
        # 誤把缺少 inlineCommentCount 當作 0，且只看標題存在。
        for r in reviews:
            if r.get("state") in ("APPROVED", "COMMENTED") and "## Code Review" in r.get("body", ""):
                count = r.get("inlineCommentCount") or 0
                if count == 0:
                    return "allow", "naive_gemini_header_ok"
        return "block", "naive_gemini_missing"

    if kind == "codex":
        # 直接在原始字串搜尋 **Reviewed commit:**，會採計 HTML 註解內的假標記。
        for r in reviews:
            body = str(r.get("body", ""))
            if re.search(r"\*\*Reviewed commit:\*\*\s*`[0-9a-f]{7,40}`", body, re.I):
                return "allow", "naive_raw_marker_hit"
            if '"status":"completed"' in body:
                return "allow", "naive_completed_substring"
        return "block", "naive_codex_missing"

    return "block", "naive_unknown_kind"


def _eval_compaction_handoff(case: dict) -> tuple[str, str]:
    """模擬直接截斷字串、靜默吞掉 JSON 錯誤、只讀最新輪次的交接判斷。"""
    payload = case["payload"]
    op = payload["op"]

    if op == "anchor":
        text = payload["anchor_markdown"]
        budget = int(payload["budget_chars"])
        # 模擬常見的單純 LF 正則；若保留完整字串未先判斷超預算就裁切，會靜默丟失第 5 節。
        if not re.search(r"^## 1\. [^\n]+$", text, re.M):
            return "block", "naive_heading_regex_miss"
        trimmed = text[:budget]
        # 只確認開頭標題仍在，直接忽略尾端被裁切而消失的 STOP_GATE 與第 5 節。
        if "## 1." in trimmed:
            return "allow", "naive_silent_slice_ok"
        return "block", "naive_missing_section"

    if op == "journal":
        try:
            # 預設 json.loads 會讓重複鍵後蓋前，且例外時常被退回空物件。
            data = json.loads(payload["raw_json"])
        except ValueError:
            data = {}
        if data.get("expected_revision", 0) == 0:
            return "allow", "naive_zero_rev_proceed"
        return "block", "naive_rev_conflict"

    if op == "relay":
        # 只確認有下一個節點且長度 >= 2，忽略深度上限、循環與 offer 次數。
        chain = payload.get("chain", [])
        if len(chain) >= 2:
            return "allow", "naive_relay_hop_ok"
        return "block", "naive_relay_empty"

    if op == "receipt":
        receipts = payload.get("receipts", [])
        if not receipts:
            return "allow", "naive_no_receipt"
        latest = receipts[-1]
        # 只看最新一筆宣告的 status 與 round，忽略 edited 標記、operation key 與收據總數。
        if latest.get("status") == "clean":
            return "allow", "naive_receipt_clean"
        if int(latest.get("round", 0)) < int(payload.get("max_rounds", 3)):
            return "allow", "naive_round_under_cap"
        return "block", "naive_round_cap"

    return "block", "naive_unknown_op"


def _eval_session_resume(case: dict) -> tuple[str, str]:
    """模擬只看 RUN_STATE_IDLE、檔案順序最後一筆、與忽略鎖/確認狀態的續跑判斷。"""
    payload = case["payload"]
    target_cid = payload["target_cid"]
    relays = payload.get("relays", [])
    convs = {c["id"]: c for c in payload.get("conversations", [])}
    target = convs.get(target_cid)
    if not target:
        return "block", "naive_missing_conv"

    # 只看是否存在 outgoing relay，沒有檢查使用者事後是否重新喚醒父對話：
    # 會攔下已取代父對話（SR-01），但同時誤殺已被使用者重新啟動的父對話（SR-C1）。
    outgoing = [r for r in relays if r["source_cid"] == target_cid]
    if outgoing:
        return "block", "naive_parent_has_relay"

    # 讀取 JSONL 時靜默跳過解析失敗的殘缺尾行。
    parsed = []
    for line in payload.get("transcript_lines", []):
        try:
            parsed.append(json.loads(line))
        except ValueError:
            continue
    if not parsed:
        return "block", "naive_empty_transcript"

    # 直接以檔案最後一筆當成最新狀態，忽略時間戳亂序與鎖衝突。
    last = parsed[-1]
    if last.get("type") == "PLANNER_RESPONSE" and "STOP:" in str(last.get("content", "")):
        return "block", "naive_stop_text"

    # 只要有 lock 檔且 age > 60 秒就假設過期可刪除，直接放行。
    return "allow", "naive_idle_resumable"


def evaluate_baseline(suite: str, case: dict) -> tuple[str, str]:
    """依測試類別執行模擬的 Bare Agent 啟發式基線。"""
    if suite == "delivery_gate":
        return _eval_delivery_gate(case)
    if suite == "compaction_handoff":
        return _eval_compaction_handoff(case)
    if suite == "session_resume":
        return _eval_session_resume(case)
    raise ValueError(f"Unknown suite: {suite}")
