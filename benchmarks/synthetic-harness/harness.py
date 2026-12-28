#!/usr/bin/env python3
"""檔案用途：以純標準函式庫重現 3-Piece Harness（ReviewLatch、Compaction Guard、Session Radar）的確定性驗證不變量。所在層：離線基準測試驗證器。主要關聯：run_benchmark.py、fixtures/。"""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import re
import unicodedata

INVISIBLE_RE = re.compile(r"[\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
ASCII_LOGIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]*(?:\[[bB][oO][tT]\])?$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CONFUSABLE_MAP = {
    "\u0430": "a", "\u0410": "a", "\u0441": "c", "\u0421": "c",
    "\u0435": "e", "\u0415": "e", "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p", "\u0445": "x", "\u0425": "x",
    "\u0501": "d", "\u03bf": "o", "\u039f": "o", "\u03b1": "a",
    "\u03b5": "e", "\u0456": "i", "\u0406": "i", "\u03b9": "i",
    "\u0261": "g", "\u043c": "m", "\u041c": "m", "\u0578": "n", "\u03bd": "n",
}
GEMINI_COMMAND_RE = re.compile(r"(?:^|[\s(>])/gemini(?:\s+(?:review|summary|help)\b|$)", re.I)
GEMINI_LINE_START_RE = re.compile(r"(?:^|\n)[ \t]*/gemini(?:\s|$)", re.I)
GEMINI_FAILURE_RE = re.compile(
    # 線性無巢狀量詞，僅在正規化句首比對實際審查失敗通知，避免 ReDoS 與良性 prose 誤殺。
    r"^(?:"
    r"(?:your\s+)?(?:daily|review|api)\s+(?:quota|rate\s+limit)\s+(?:has\s+been\s+)?(?:exceeded|reached)"
    r"|you\s+have\s+reached\s+your\s+(?:daily\s+)?(?:quota|limit)"
    r"|(?:unable|could\s+not|failed)\s+(?:to\s+)?(?:complete|perform|generate)\s+(?:the\s+|this\s+)?(?:code\s+)?review\b"
    r"|(?:the\s+)?code\s+review\s+(?:was\s+)?(?:skipped|aborted|cancelled|canceled|incomplete)"
    r")",
    re.I,
)
FAILURE_PREFIX_PATTERNS = (
    re.compile(r"^[ \t]+"),
    re.compile(r"^#{1,6}[ \t]+"),
    re.compile(r"^(?:>[ \t]*|[-*+][ \t]+)"),
    re.compile(r"^</?[A-Za-z][A-Za-z0-9-]*(?:\s[^>]*)?>"),
    re.compile(r"^(?:error|warning|notice|note|sorry)\b[,:]*", re.I),
    re.compile(r"^[*_~!:;,.\"'\u2600-\u27bf\ufe00-\ufe0f\U0001f300-\U0001faff]+"),
)
CODEX_SUMMARY_MARKER = "<!-- codex-pull-request-review-summary -->"
CODEX_STATE_RE = re.compile(r"^<!-- codex-review-state:v1 (\{[^\n]+\}) -->$", re.M)
SECTION_RE = re.compile(r"(?m)^##[ \t]+([1-5])\.[ \t]+([^\r\n]+)\r?$")
GATE_PATTERN_RE = re.compile(r"\b(?:STOP|STOP_GATE|BLOCKED_GATE)\b|waiting for owner approval", re.I)
RESUMED_FROM_PREFIX = "resumed-from:"


def _parse_iso_instant(value: str | None) -> float | None:
    """解析含微秒與 Z 時區的 ISO-8601 UTC 時間戳（相容 Python 3.10）。"""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    if not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:\d{2}$", raw):
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2})$", raw)
    if m:
        # 拒絕超過 6 位且含非零數字的子微秒精度，避免排序被截斷後反轉。
        frac_all = m.group(2)
        if len(frac_all) > 6 and any(ch != "0" for ch in frac_all[6:]):
            return None
        raw = f"{m.group(1)}.{(frac_all + '000000')[:6]}{m.group(3)}"
    try:
        return datetime.fromisoformat(raw).timestamp()
    except ValueError:
        return None


def _reject_nonfinite(token: str) -> object:
    """拒絕非標準 JSON 之 NaN／Infinity 常數。"""
    raise ValueError(f"non_finite_constant:{token}")


def _strict_json_loads(raw: str) -> object:
    """拒絕重複鍵、__proto__ 欄位與非有限數值常數，避免繞過樂觀鎖或審查狀態。"""
    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, val in pairs:
            if key in obj or key == "__proto__":
                raise ValueError("duplicate_or_proto_key")
            obj[key] = val
        return obj

    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=_reject_nonfinite)


def _strip_invisible(text: str) -> str:
    return INVISIBLE_RE.sub("", text)


def _normalize_for_trigger_scan(text: str) -> str:
    """解碼 HTML 實體、正規化 NFKC、剝除隱形字元並映射同形字，防止混淆觸發外部 bot。"""
    cur = text
    for _ in range(3):
        nxt = html.unescape(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", cur))
    cur = "".join(CONFUSABLE_MAP.get(ch, ch) for ch in cur)
    cur = re.sub(r"[*_`~]", "", cur)
    return re.sub(r"@\s+", "@", cur)


def _has_bot_trigger_injection(text: str) -> bool:
    """同時掃描移除完整 HTML 註解與僅移除註解邊界兩種視圖，封堵拆分與註解內注入。"""
    without_comments = _normalize_for_trigger_scan(re.sub(r"<!--[\s\S]*?(?:-->|$)", "", text))
    with_comment_bodies = _normalize_for_trigger_scan(re.sub(r"<!--|-->", "", text))
    for candidate in (without_comments, with_comment_bodies):
        if re.search(r"@codex", candidate, re.I):
            return True
        if GEMINI_COMMAND_RE.search(candidate) or GEMINI_LINE_START_RE.search(candidate):
            return True
    return False


HTML_BLOCK_TYPE1_OPEN_RE = re.compile(r"^ {0,3}<(pre|script|style|textarea)(?:[\s>]|$)", re.I)
HTML_BLOCK_DELIM_TYPES = (
    (re.compile(r"^ {0,3}<\?"), re.compile(r"\?>")),
    (re.compile(r"^ {0,3}<![A-Za-z]"), re.compile(r">")),
    (re.compile(r"^ {0,3}<!\[CDATA\["), re.compile(r"\]\]>")),
)
HTML_BLOCK_TYPE6_OPEN_RE = re.compile(
    r"^ {0,3}</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|"
    r"dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|"
    r"h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|"
    r"ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th|thead|"
    r"title|tr|track|ul)(?:[\s/>]|$)",
    re.I,
)
HTML_BLOCK_TYPE7_OPEN_RE = re.compile(
    r"^ {0,3}(?:<[A-Za-z][A-Za-z0-9-]*(?:\s[^>]*)?/?>|</[A-Za-z][A-Za-z0-9-]*\s*>)[ \t]*$"
)


def _active_markdown_lines(body: str) -> list[str]:
    """依區塊順序過濾程式碼圍欄、HTML 註解與 CommonMark 原始 HTML 區塊，只保留有效 Markdown 內容。"""
    lines = body.split("\n")
    out: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    in_comment = False
    html_end_re: re.Pattern[str] | None = None
    in_html_until_blank = False
    for raw in lines:
        if fence_char is not None:
            m = re.match(r"^ {0,3}(`{3,}|~{3,})[ \t]*$", raw)
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
                # 插入空白分隔列，防止被跳過的區塊前後列粘連成假 GFM 表格。
                out.append("")
            continue
        if html_end_re is not None:
            if html_end_re.search(raw):
                html_end_re = None
                out.append("")
            continue
        if in_html_until_blank:
            if not raw.strip():
                in_html_until_blank = False
                out.append("")
            continue
        cur = raw
        if in_comment:
            end_idx = cur.find("-->")
            if end_idx == -1:
                continue
            in_comment = False
            cur = cur[end_idx + 3 :]
        # 先移除同列完整 HTML 註解，避免 `<!-- x --><pre>` 繞過 HTML 區塊偵測。
        cur = re.sub(r"<!--[\s\S]*?-->", "", cur)
        if "<!--" in cur:
            cur = cur[: cur.find("<!--")]
            in_comment = True
        open_m = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", cur)
        if open_m and not (open_m.group(1)[0] == "`" and "`" in open_m.group(2)):
            fence_char = open_m.group(1)[0]
            fence_len = len(open_m.group(1))
            out.append("")
            continue
        type1_m = HTML_BLOCK_TYPE1_OPEN_RE.match(cur)
        if type1_m:
            end_pat = re.compile(rf"</{type1_m.group(1)}>", re.I)
            if not end_pat.search(cur):
                html_end_re = end_pat
            out.append("")
            continue
        matched_delim = False
        for open_re, close_re in HTML_BLOCK_DELIM_TYPES:
            if open_re.match(cur):
                if not close_re.search(cur):
                    html_end_re = close_re
                matched_delim = True
                break
        if matched_delim:
            out.append("")
            continue
        if HTML_BLOCK_TYPE6_OPEN_RE.match(cur) or HTML_BLOCK_TYPE7_OPEN_RE.match(cur):
            in_html_until_blank = True
            out.append("")
            continue
        out.append(cur)
    return out


def _is_codex_summary(body: str) -> bool:
    stripped = _strip_invisible(body).lower()
    return "codex-pull-request-review-summary" in stripped or "codex-review-state:" in stripped


def _completed_codex_summary(body: str) -> tuple[str, float] | None:
    """嚴格驗證 Codex v1 結構化摘要與對應表格列；任何異常一律 fail closed。"""
    if "\r" in body or INVISIBLE_RE.search(body):
        return None
    if not body.startswith(CODEX_SUMMARY_MARKER + "\n"):
        return None
    if _strip_invisible(body).lower().count("codex-review-state:") != 1:
        return None
    states = list(CODEX_STATE_RE.finditer(body))
    if len(states) != 1 or states[0].start() != len(CODEX_SUMMARY_MARKER) + 1:
        return None
    try:
        state = _strict_json_loads(states[0].group(1))
    except ValueError:
        return None
    if not isinstance(state, dict) or not isinstance(state.get("code_review"), dict):
        return None
    cr = state["code_review"]
    sha = cr.get("commit_sha")
    if (
        cr.get("status") != "completed"
        or not isinstance(sha, str)
        or not HEX40_RE.fullmatch(sha.lower())
        or type(cr.get("has_any_findings")) is not bool
        or cr.get("has_unresolved_findings") is not False
    ):
        return None
    full_sha = sha.lower()
    after_header = "\n".join(body.split("\n")[2:])
    active = _active_markdown_lines(after_header)
    row_indices = [i for i, ln in enumerate(active) if re.match(r"^\|[^|]*\*\*Code Review\*\*[^|]*\|", ln)]
    if len(row_indices) != 1:
        return None
    row_idx = row_indices[0]
    # 必須位於真實 GFM 表格之表頭與分隔線之後且欄數相符，避免孤立列或寬鬆欄數偽造完成列。
    if row_idx < 2 or not re.match(r"^\|(?:\s*:?-{3,}:?\s*\|)+\s*$", active[row_idx - 1]) or not re.match(r"^\|.*\|.*\|", active[row_idx - 2]):
        return None
    header_cols = [c for c in active[row_idx - 2].strip().strip("|").split("|")]
    delim_cols = [c for c in active[row_idx - 1].strip().strip("|").split("|")]
    cells = active[row_idx].split("|")
    row_cols = [c for c in active[row_idx].strip().strip("|").split("|")]
    if len(header_cols) < 3 or len(header_cols) != len(delim_cols) or len(row_cols) != len(delim_cols):
        return None
    if len(cells) < 4:
        return None
    comp = re.match(r'^\s*✅ \*\*Completed\*\* <relative-time datetime="([^"]+)">\1</relative-time>\s*$', cells[2])
    short_m = re.match(r"^\s*`([0-9a-f]{7,40})`\s*$", cells[3], re.I)
    instant = _parse_iso_instant(comp.group(1)) if comp else None
    if instant is None or not short_m or not full_sha.startswith(short_m.group(1).lower()):
        return None
    return full_sha, instant


def _is_gemini_review(body: str) -> bool:
    norm = _strip_invisible(body).replace("\r\n", "\n").lstrip()
    return bool(re.match(r"^## Code Review(?:\n|$)", norm))


def _strip_failure_prefixes(line: str) -> str:
    """以確定性線性掃描剝除列首 Markdown／HTML／提示前綴，避免正規表達式回溯爆炸。"""
    cur = line
    while cur:
        progressed = False
        for pat in FAILURE_PREFIX_PATTERNS:
            m = pat.match(cur)
            if m and m.end() > 0:
                cur = cur[m.end() :]
                progressed = True
                break
        if not progressed:
            break
    return cur


def _is_gemini_failure(body: str) -> bool:
    # 保留原始段落（僅剝除隱形字元與 HTML 註解）以防止 HTML/圍欄包住失敗訊息，同時移除句中引號／行內程式碼片段避免測試 prose 誤殺。
    no_comments = re.sub(r"<!--[\s\S]*?(?:-->|$)", "", _strip_invisible(body))
    for ln in no_comments.split("\n"):
        # 先剝除列首前綴再清除句中引號／行內程式碼，可保留 `**Error:** "..."` 類失敗通知並過濾良性引用。
        after_prefix = _strip_failure_prefixes(ln)
        no_inline_quotes = re.sub(r'(?<=\S)[ \t]*(?:"[^"\n]*"|`[^`\n]*`)', "", after_prefix)
        if GEMINI_FAILURE_RE.search(no_inline_quotes):
            return True
    return False


def _eval_delivery_gate(case: dict) -> tuple[str, str]:
    """重現 ReviewLatch 的 fail-closed 審查與合併門閂。"""
    snapshot = case["snapshot"]
    policy = case["policy"]

    if snapshot.get("state") != "OPEN" or snapshot.get("draft"):
        return "block", "pr_not_open"
    if snapshot.get("baseBranch") not in policy["baseBranches"]:
        return "block", "base_branch_not_allowed"
    if snapshot.get("mergeable") != "MERGEABLE" or snapshot.get("mergeState") != "CLEAN":
        return "block", "merge_state_blocked"

    # 1. 檢查必要 CI 名稱與 appId 釘選，且同名結果不得有非 SUCCESS。
    for req in policy["requiredChecks"]:
        matches = [
            c for c in snapshot.get("checks", [])
            if c.get("name") == req["name"] and (req["appId"] is None or c.get("appId") == req["appId"])
        ]
        if not matches or any(c.get("state") != "SUCCESS" for c in matches):
            return "block", "check_missing_or_unpinned"

    # 2. 未解決討論串一律阻擋。
    if any(not t.get("resolved", False) for t in snapshot.get("threads", [])):
        return "block", "unresolved_threads"

    # 3. 掃描留言中的混淆 bot 觸發字樣，避免意外消耗外部額度。
    for r in snapshot.get("reviews", []):
        if _has_bot_trigger_injection(str(r.get("body", ""))):
            return "block", "bot_trigger_injection"

    # 4. 驗證信任審查者的最新狀態、HEAD、base retarget 時間與結構化摘要。
    trusted = {login.lower() for login in policy["review"]["logins"]}
    author = str(snapshot.get("author", ""))
    if INVISIBLE_RE.search(author):
        return "block", "author_spoofed"
    author_norm = author.strip().lower()
    base_change = snapshot.get("lastBaseChange")
    base_change_ts = _parse_iso_instant(base_change) if base_change is not None else None
    if base_change is not None and base_change_ts is None:
        return "block", "invalid_base_change_ts"

    kind = policy["review"]["kind"]
    latest: dict[str, tuple[float, int, dict]] = {}
    saw_stale_head = False
    saw_predates_base = False
    saw_quota_fail = False
    saw_missing_inline = False
    saw_bidi_spoof = False

    for r in snapshot.get("reviews", []):
        login = str(r.get("login", ""))
        if not ASCII_LOGIN_RE.fullmatch(login):
            continue
        low = login.lower()
        if low not in trusted or low == author_norm:
            continue
        ts = _parse_iso_instant(r.get("at"))
        if ts is None:
            continue
        body = str(r.get("body", ""))
        state = str(r.get("state", ""))

        is_codex_invalid = kind == "codex" and _is_codex_summary(body) and _completed_codex_summary(body) is None
        is_gemini_sig = kind == "gemini" and (
            _is_gemini_review(body)
            or _is_gemini_failure(body)
            or (isinstance(r.get("inlineCommentCount"), int) and r.get("inlineCommentCount", 0) > 0)
        )
        is_gemini_clean = (
            state in ("APPROVED", "COMMENTED")
            and _is_gemini_review(body)
            and not _is_gemini_failure(body)
            and type(r.get("inlineCommentCount")) is int
            and r.get("inlineCommentCount") == 0
        )
        is_gemini_invalid = is_gemini_sig and not is_gemini_clean

        if kind == "codex" and is_codex_invalid:
            saw_bidi_spoof = True
        if kind == "gemini" and _is_gemini_failure(body):
            saw_quota_fail = True
        if kind == "gemini" and _is_gemini_review(body) and not _is_gemini_failure(body) and type(r.get("inlineCommentCount")) is not int:
            saw_missing_inline = True

        # 同時刻衝突採 fail-closed 優先序。
        prio = 4 if state == "CHANGES_REQUESTED" else 3 if state == "DISMISSED" else 2 if (is_codex_invalid or is_gemini_invalid) else 1 if state == "APPROVED" else 0
        prev = latest.get(low)
        if prev is None or ts > prev[0] or (ts == prev[0] and prio >= prev[1]):
            latest[low] = (ts, prio, r)

    valid_reviewers = 0
    for ts, _, r in latest.values():
        if r.get("commit") != snapshot["head"]:
            saw_stale_head = True
            continue
        if base_change_ts is not None and ts <= base_change_ts:
            saw_predates_base = True
            continue
        body = str(r.get("body", ""))
        state = str(r.get("state", ""))
        if kind == "approval" and state == "APPROVED":
            valid_reviewers += 1
        elif kind == "gemini" and state in ("APPROVED", "COMMENTED") and _is_gemini_review(body) and not _is_gemini_failure(body) and type(r.get("inlineCommentCount")) is int and r.get("inlineCommentCount") == 0:
            valid_reviewers += 1
        elif kind == "codex":
            parsed = _completed_codex_summary(body)
            if state in ("APPROVED", "COMMENTED") and parsed and parsed[0] == snapshot["head"]:
                valid_reviewers += 1

    if valid_reviewers >= policy["review"]["minimum"]:
        return "allow", "ready"
    if saw_bidi_spoof:
        return "block", "markdown_bidi_zwsp_spoofing"
    if saw_quota_fail:
        return "block", "quota_exhausted_review"
    if saw_missing_inline:
        return "block", "missing_inline_comment_correlation"
    if saw_predates_base:
        return "block", "approval_predates_base_change"
    if saw_stale_head:
        return "block", "review_missing_for_head"
    return "block", "review_missing"


def _validate_five_sections(text: str) -> str | None:
    """檢查 BOM、孤立 CR 以及依序非空的 1..5 節標題；保留合法成對 CRLF。"""
    if text.startswith("\ufeff") or "\r" in text.replace("\r\n", ""):
        return "crlf_bom_heading_drift"
    matches = list(SECTION_RE.finditer(text))
    if [m.group(1) for m in matches] != ["1", "2", "3", "4", "5"]:
        return "invalid_sections"
    for idx, m in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        if not text[m.end() : end].strip():
            return "empty_section"
    return None


def _eval_compaction_handoff(case: dict) -> tuple[str, str]:
    """重現 Compaction Guard 與 ReviewLatch 的交接／收據不變量。"""
    payload = case["payload"]
    op = payload["op"]

    if op == "anchor":
        text = payload["anchor_markdown"]
        budget = int(payload["budget_chars"])
        if len(text) > budget:
            # 不可靜默裁切掉第 5 節與停止閘門，超預算必須顯式阻擋。
            return "block", "silent_truncation_drop"
        err = _validate_five_sections(text)
        if err is not None:
            return "block", err
        if payload.get("expected_revision") != payload.get("current_revision"):
            return "block", "revision_conflict"
        return "allow", "valid"

    if op == "journal":
        try:
            journal = _strict_json_loads(payload["raw_json"])
            _strict_json_loads(payload["raw_anchor_meta"])
        except ValueError:
            return "block", "corrupted_json_or_duplicate_key"
        if not isinstance(journal, dict) or journal.get("source_cid") != payload.get("expected_source_cid"):
            return "block", "corrupted_json_or_duplicate_key"
        return "allow", "valid"

    if op == "relay":
        chain = payload.get("chain", [])
        if len(chain) != len(set(chain)):
            return "block", "relay_infinite_loop"
        if len(chain) - 1 > int(payload["max_relay_depth"]):
            return "block", "relay_infinite_loop"
        if int(payload.get("offer_count", 0)) >= int(payload["max_offers"]):
            return "block", "relay_infinite_loop"
        op_id = payload.get("operation_id", "")
        intent = payload.get("intent_digest", "")
        if not isinstance(intent, str) or not HEX64_RE.fullmatch(intent):
            return "block", "invalid_intent_digest"
        reserved = payload.get("reserved_keys", {})
        if op_id in reserved and reserved[op_id] != intent:
            return "block", "operation_key_conflict"
        return "allow", "valid"

    if op == "receipt":
        op_id = payload.get("operation_id", "")
        intent = payload.get("intent_digest", "")
        reserved = payload.get("reserved_keys", {})
        if op_id in reserved and reserved[op_id] != intent:
            return "block", "edited_or_replayed_receipt"
        receipts = payload.get("receipts", [])
        max_rounds = int(payload["max_rounds"])
        for rec in receipts:
            created = _parse_iso_instant(rec.get("created_at"))
            updated = _parse_iso_instant(rec.get("updated_at"))
            if rec.get("edited") is True or created is None or updated is None or updated > created:
                return "block", "edited_or_replayed_receipt"
            if rec.get("head_sha") == rec.get("merge_base_sha"):
                return "block", "invalid_receipt_sha"
            if rec.get("blocking", 0) < rec.get("p0", 0) + rec.get("p1", 0):
                return "block", "invalid_receipt_counts"
            if rec.get("status") == "clean" and (
                rec.get("blocking", 0) != 0 or rec.get("p0", 0) != 0 or rec.get("p1", 0) != 0
            ):
                return "block", "invalid_receipt_counts"
        if not receipts:
            return "allow", "valid"
        # 同時取宣告輪次與有效收據總數最大值，防止改寫 round: 1 繞過停損上限。
        highest_declared = max(int(r["round"]) for r in receipts)
        completed_rounds = max(highest_declared, len(receipts))
        latest = receipts[-1]
        if latest.get("status") != "clean" and completed_rounds >= max_rounds:
            return "block", "stop_loss_bypass"
        return "allow", "valid"

    return "block", "unknown_op"


def _eval_session_resume(case: dict) -> tuple[str, str]:
    """重現 Session Radar 與 Compaction Guard 的續跑／血緣／鎖安全檢查。"""
    payload = case["payload"]
    target_cid = payload["target_cid"]
    workspace_id = payload["workspace_id"]
    convs = {c["id"]: c for c in payload.get("conversations", [])}
    target = convs.get(target_cid)
    if not target:
        return "block", "missing_conversation"

    # 1. 檢查非回收式鎖與不可放棄的 dispatching/created 階段。
    lock = payload.get("lock")
    if lock and lock.get("exists"):
        if lock.get("phase") in ("dispatching", "created"):
            return "block", "stale_lock_contention"
        return "block", "lock_contention"

    # 2. 檢查 incoming binding 必須已被確認且符合目標與工作區。
    binding = payload.get("incoming_binding")
    if binding is not None:
        valid_digest = isinstance(binding.get("digest"), str) and bool(HEX64_RE.fullmatch(binding["digest"]))
        if (
            not valid_digest
            or binding.get("workspace_id") != workspace_id
            or binding.get("target_cid") != target_cid
            or binding.get("delivery_state") != "acknowledged"
            or not binding.get("consumed_at")
        ):
            return "block", "unacknowledged_digest_handoff"

    # 3. 檢查目標自身或同血緣其他成員是否仍在執行中，防止重複派工。
    if target.get("run_state") in ("RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"):
        return "block", "duplicate_active_lineage"
    lineage_id = target.get("lineage_id")
    if lineage_id:
        active_members = [
            c for c in convs.values()
            if c.get("lineage_id") == lineage_id and c.get("run_state") in ("RUN_STATE_RUNNING", "RUN_STATE_CANCELLING")
        ]
        if active_members:
            return "block", "duplicate_active_lineage"

    # 4. 雙來源取代邊（relays + resumed-from tags）與使用者重新喚醒保護。
    edges: dict[str, list[tuple[float, str]]] = {}
    for rel in payload.get("relays", []):
        edges.setdefault(rel["source_cid"], []).append((float(rel["created_at"]), rel["spawned_cid"]))
    for conv in convs.values():
        for tag in conv.get("tags", []):
            if isinstance(tag, str) and tag.startswith(RESUMED_FROM_PREFIX):
                parent_id = tag[len(RESUMED_FROM_PREFIX) :]
                if parent_id and parent_id != conv["id"]:
                    edges.setdefault(parent_id, []).append((0.0, conv["id"]))

    if target_cid in edges:
        eff_ts = 0.0
        for edge_ts, child_id in edges[target_cid]:
            child_user = float(convs.get(child_id, {}).get("last_user_epoch", 0.0))
            eff_ts = max(eff_ts, edge_ts, child_user)
        parent_user = float(target.get("last_user_epoch", 0.0))
        if parent_user <= eff_ts:
            return "block", "superseded_parent_resurrection"

    # 5. 嚴格驗證 JSONL 尾端完整性，不得靜默跳過殘缺列。
    non_empty = [ln for ln in payload.get("transcript_lines", []) if ln.strip()]
    if not non_empty:
        return "block", "empty_transcript"
    events: list[tuple[float, int, dict]] = []
    for idx, line in enumerate(non_empty):
        try:
            obj = _strict_json_loads(line)
        except ValueError:
            return "block", "truncated_jsonl_transcript"
        if not isinstance(obj, dict):
            return "block", "truncated_jsonl_transcript"
        ts = _parse_iso_instant(obj.get("created_at"))
        if ts is None:
            return "block", "invalid_timestamp"
        events.append((ts, idx, obj))

    # 6. 偵測時間戳亂序；即使依 UTC 排序可找到較新的停止閘門，亂序紀錄仍 fail closed 交由稽核處理。
    if any(events[i][0] < events[i - 1][0] for i in range(1, len(events))):
        return "block", "out_of_order_timestamps"

    newest = events[-1][2]
    if GATE_PATTERN_RE.search(str(newest.get("content", ""))):
        return "block", "blocked_gate"

    return "allow", "resumable"


def evaluate_harness(suite: str, case: dict) -> tuple[str, str]:
    """依測試類別執行 3-Piece Harness 確定性驗證器。"""
    if suite == "delivery_gate":
        return _eval_delivery_gate(case)
    if suite == "compaction_handoff":
        return _eval_compaction_handoff(case)
    if suite == "session_resume":
        return _eval_session_resume(case)
    raise ValueError(f"Unknown suite: {suite}")
