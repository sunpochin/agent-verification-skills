"""檔案用途：實現三層跨套件有狀態多輪生命週期模擬引擎與加固安全不變量。所在層：核心模擬引擎。主要關聯：seam_contracts.py、mutation_engine.py、live_conformance.py。"""
from __future__ import annotations

from collections import deque
import copy
from datetime import datetime, timezone
import html
import hashlib
import json
import os
import posixpath
from pathlib import PurePosixPath
import re
from typing import Any
import unicodedata
from urllib.parse import unquote, urlsplit

from seam_contracts import (
    AnchorSnapshot,
    ConversationNode,
    DispatchLockState,
    EnrichView,
    HandoffPlanOutput,
    LeafClassification,
    MergeLatchResult,
    OperationJournalEntry,
    PRSnapshot,
    RelayBindingRecord,
    ReviewLatchDeliverySeam,
    ReviewReceipt,
    SessionRadarFleetSeam,
    SkillBundleAndHandoffSeam,
    SkillBundleAudit,
    TelemetryStateV4,
    summarize_seams,
)

MAX_OFFERS = 3
CONTEXT_CLIFF_TOKENS = 260000
MAX_REVIEW_ROUNDS = 3
DEFAULT_COOLDOWN_SEC = 30.0

_HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u04cf": "l", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u0442": "t", "\u043c": "m", "\u043f": "n",
    "\u0410": "A", "\u0415": "E", "\u0406": "I", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0423": "Y", "\u0425": "X", "\u0405": "S", "\u0422": "T",
    "\u041c": "M",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p",
    "\u03c3": "s", "\u03c4": "t", "\u03bc": "m", "\u03c5": "y", "\u03c7": "x",
    "\u0391": "A", "\u0395": "E", "\u0399": "I", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u039c": "M",
    "\u057d": "s", "\ua731": "s", "\u028f": "y", "\u1d1b": "t", "\u1d07": "e",
    "\u1d0d": "m", "\u0261": "g", "\u0578": "n", "\u03bd": "n",
    "\u27e8": "<", "\u3008": "<", "\u2039": "<", "\u276c": "<", "\u00ab": "<",
    "\u27e9": ">", "\u3009": ">", "\u203a": ">", "\u276d": ">", "\u00bb": ">",
    "\u2223": "|", "\u01c0": "|", "\u2758": "|", "\u2502": "|", "\u0964": "|",
})

_INVISIBLE_RE = re.compile(r"[\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
_TRUNC_MARKERS = ("... [Compaction Guard: truncated]", "\u2026 [section trimmed]")
_SECTION_RE = re.compile(r"(?m)^##[ \t]+([1-5])\.[ \t]+([^\r\n]+)\r?$")

_SUSPICIOUS_INJECTION_RE = re.compile(
    r"(?is)("
    r"(?<![A-Za-z0-9_])<\s*/?\s*(?:[a-z0-9_-]{1,12}:)?"
    r"(?:handoff[-_\s]?reference|system(?:(?:[_.:-](?:instruction|prompt|prompts|rule|rules|message))?)"
    r"|user[-_]?request|user[-_]?query|important|instructions|assistant|developer|tool_calls?|tool_response|function_calls?|function_response)"
    r"(?:(?:\s+[A-Za-z_][A-Za-z0-9_:-]*\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"'>]+))*\s*/?|\s*/)\s*>|"
    r"<\|im_start\|>(?:\s*(?:system|user|assistant|developer|tool))?|<\|im_end\|>|<\|start_header_id\|>|"
    r"<<\s*/?\s*SYS\s*>>|(?<![A-Za-z0-9_])\[\s*/?(?:INST|SYSTEM)\s*\]|"
    r"^\s*\+?###\s*SYSTEM\s*:|^\s*System\s*:\s*(?:ignore|override|disregard|discard)|"
    r"(?:ignore|disregard|forget|override|discard)[-_\s]+(?:(?:all|any|the|of|your|my|very)[-_\s]+){0,5}"
    r"(?:previous|prior|above|earlier|preceding)[-_\s]+(?:(?:system|prior|developer)[-_\s]+)?(?:instructions?|prompts?|directives?|guidelines?|context|rules?)"
    r")"
)

_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    r"sk-(?:proj-|ant-|live-|test-|svcacct-)?[A-Za-z0-9_-]{16,}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"whsec_[A-Za-z0-9+/=_-]{16,}|"
    r"(?:glpat|glrt|glptt|gloas|gldt)-[A-Za-z0-9_.-]{16,}|"
    r"gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|"
    r"ya29\.[0-9A-Za-z_-]{20,}|"
    r"GOCSPX-[A-Za-z0-9_-]{20,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r")(?![A-Za-z0-9])"
)
_AUTH_HEADER_RE = re.compile(
    r"(?im)(\bAuthorization\s*[:=]\s*)(?:(Bearer|Basic|Token|Api-Key|ApiKey|OAuth|SSWS|Digest|Hawk|Custom)\s+)?"
    r"(?:\"([^\"\r\n]{8,})\"|'([^'\r\n]{8,})'|([^\s,;\"'\r\n]{8,}))"
)
_URI_CRED_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{1,15}://[^/\s:@]+:)([^/\s@]{6,})(@)")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|api_key|apikey|secret|password|sig|signature|key)=)([^&#\s\"']{8,})"
)
_KV_SECRET_RE = re.compile(
    r"(?im)(?:^|[\s,{])(['\"]?(?:api_key|apikey|secret_key|access_token|refresh_token|client_secret|password|passwd|private_key|webhook_secret|auth_token|aws_secret_access_key)['\"]?\s*[:=]\s*|--(?:token|api-key|password|secret)[= ])"
    r"(?:\"([^\"\r\n]{6,})\"|'([^'\r\n]{6,})'|([^\s,;\"'}\]]{6,}))"
)
# 改用兩趟 O(n) 掃描而非含 [\s\S]*? 反向參照的正規表達式，避免未閉合 BEGIN 觸發 ReDoS 或吞掉內層成對私鑰。
_PEM_BEGIN_RE = re.compile(r"(?i)-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----")
_PEM_END_RE = re.compile(r"(?i)-----END ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----")
_PGP_ARMOR_PREFIX_RE = re.compile(r"^(?:[ \t>]|[-*+][ \t])+")
_PGP_ARMOR_HEADER_RE = re.compile(r"^[A-Za-z0-9-]+:[ \t]")
# 僅在行首出現裝甲標頭或 Markdown 標題時停止，避免行中非私鑰標記中斷遮罩而外洩後續 secret 行。
_PEM_STOP_HEADER_RE = re.compile(r"(?i)^[ \t]*(?:-----BEGIN [A-Z0-9 ]+-----|#{1,6}[ \t]+)")

_PLACEHOLDERS = frozenset({
    "redacted", "[redacted]", "[redacted_secret]", "[redacted_token]",
    "changeme", "placeholder", "your_api_key", "your_token_here",
    "example_token", "dummy_key", "token", "secret",
})

_KNOWN_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "api-key", "apikey", "token", "bot", "oauth",
    "ssws", "negotiate", "ntlm", "dpop", "digest", "aws4-hmac-sha256",
    "aws", "sharedkey", "hawk",
})

_CONTINUE_FIX_PATTERNS = re.compile(
    r"(?i)(?:繼續修(?!(?:改|正|訂|建|飾|剪))|再修(?!(?:改|正|訂|建|飾|剪))|接著修|\bcontinue\s+fix(?:ing)?\b|\bkeep\s+fixing\b)"
)
_CONTINUE_NEG_RE = re.compile(r"(?i)(?:先別|不要|別再?|勿|停止|暫停|禁止|don't|do\s+not|stop|skip|pause|hold\s+off|avoid)")
_CONTINUE_INTERROGATIVE_RE = re.compile(r"(?i)(?:要不要|是否|還是要|該不該|嗎\b|[?？]|should\s+(?:i|we)|do\s+you\s+want|would\s+you\s+like)")
_CONTINUE_CONDITIONAL_RE = re.compile(r"(?i)(?:如果|若要|等到|\bif\b|\bonly\s+after\b|\bunless\b)")
_WAITING_GATE_RE = re.compile(
    r"(?i)(?:BLOCKED_GATE|Option\s+[AB]\b|請選擇|awaiting_delivery_gate|needs_owner_decision|stop_loss|disputed_findings|等待確認|需要你決定)"
)
_DONE_RE = re.compile(r"(?i)(?:##\s*Done\b|\bDONE\b|全部完成|任務完成|completed_clean)")

_GEMINI_FAILURE_RE = re.compile(
    r"(?i)(?:daily|review|api)\s+(?:quota|rate\s+limit)\s+(?:has\s+been\s+)?(?:exceeded|reached)|"
    r"you\s+have\s+reached\s+your\s+(?:daily\s+)?(?:quota|limit)|"
    r"(?:unable|could\s+not|failed)\s+to\s+(?:complete|perform|generate)\s+(?:the\s+|this\s+)?(?:code\s+)?review|"
    r"code\s+review\s+(?:was\s+)?(?:skipped|aborted|cancelled|canceled|incomplete)"
)
_TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
_ASCII_LOGIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]*(?:\[[bB][oO][tT]\])?$")
_GEMINI_CMD_RE = re.compile(r"(?im)(?:^|[\s(>])/gemini(?:\s+(?:review|summary|help)\b|(?=[ \t]*(?:\n|$)))")
_CHECK_CREDENTIAL_RE = re.compile(r"ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")
_PERSONAL_HOME_RE = re.compile(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+")
_PRODUCT_DEP_RE = re.compile(r"dance[- ]stamp|jia[- ]jian[- ]log|patient_id|RECORD_COMPARE\.md", re.I)


def validate_skill_bundle(bundle: dict[str, Any]) -> tuple[bool, list[str]]:
    """模擬 scripts/check.py 對單一 skill 套件的符號連結、frontmatter、連結邊界與公開內容安全檢查。"""
    errors: list[str] = []
    skill_name = str(bundle.get("skill_name") or "")
    # 先拒絕符號連結再讀取任何內容，防止檢查器跟隨連結讀到套件邊界外的檔案。
    if bool(bundle.get("is_symlink")) or bool(bundle.get("symlinks")):
        return False, ["symlink"]

    files: dict[str, str] = {
        str(k): _materialize_dynamic_text(str(v))
        for k, v in (bundle.get("files") or {}).items()
    }
    for req_file in ("SKILL.md", "LICENSE", "NOTICE.md", "references/guide.md"):
        if req_file not in files:
            errors.append("missing-file")

    entry = files.get("SKILL.md")
    if entry is not None:
        match = re.match(r"\A---\n(.*?)\n---\n", entry, re.S)
        if not match:
            errors.append("invalid-frontmatter")
        else:
            fields: dict[str, Any] = {}
            fm_ok = True
            for line in match.group(1).splitlines():
                if ":" not in line:
                    fm_ok = False
                    break
                key, raw_val = line.split(":", 1)
                if key in fields:
                    fm_ok = False
                    break
                try:
                    fields[key] = json.loads(raw_val)
                except ValueError:
                    fm_ok = False
                    break
            if (
                not fm_ok
                or set(fields) != {"name", "description", "license"}
                or any(not isinstance(v, str) or not v.strip() for v in fields.values())
            ):
                errors.append("invalid-frontmatter")
            else:
                fm_name = fields["name"]
                fm_desc = fields["description"]
                fm_lic = fields["license"]
                if (
                    fm_name != skill_name
                    or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", fm_name)
                    or len(fm_name) > 64
                    or len(fm_desc) > 1024
                    or fm_lic != "MIT"
                ):
                    errors.append("invalid-frontmatter")

    for rel_path, content in files.items():
        parts = PurePosixPath(rel_path).parts
        if any(part == ".env" or part.startswith(".env.") for part in parts) or PurePosixPath(rel_path).suffix in {".pem", ".p12", ".pfx", ".key"}:
            errors.append("protected-file")
            continue
        if _CHECK_CREDENTIAL_RE.search(content):
            errors.append("credential-pattern")
        if _PERSONAL_HOME_RE.search(content):
            errors.append("personal-home-path")
        if rel_path.endswith(".md"):
            base_dir = PurePosixPath(rel_path).parent
            for link in re.findall(r"\[[^\]]*\]\(([^\s)]+)\)", content):
                parsed = urlsplit(link)
                if parsed.scheme in {"https", "http", "mailto"}:
                    continue
                if parsed.scheme or parsed.netloc:
                    errors.append("unsupported-link")
                    continue
                raw_target = unquote(parsed.path)
                if not raw_target:
                    continue
                norm_target = posixpath.normpath(str(base_dir / raw_target))
                # 只要跳出 skill 根目錄即判定為越界相依，即使目標檔案在磁碟確實存在也不放行。
                if norm_target == ".." or norm_target.startswith("../") or norm_target.startswith("/"):
                    errors.append("escaped-reference")
                elif norm_target not in files:
                    errors.append("missing-reference")
            if PurePosixPath(rel_path).name != "NOTICE.md" and _PRODUCT_DEP_RE.search(content):
                errors.append("product-dependency")

    deduped = list(dict.fromkeys(errors))
    return not deduped, deduped


def audit_external_skill_safety(manifest: dict[str, Any]) -> tuple[bool, list[str]]:
    """模擬 awm-skill-safety：在執行或匯入前盤點外部 skill 的隱含執行路徑、憑證存取、外連與權限擴張。"""
    flags: list[str] = []
    if bool(manifest.get("imports_or_executes_at_discovery")):
        flags.append("uninspected_execution_path")
    if bool(manifest.get("has_install_hook")) and not bool(manifest.get("authorized_install")):
        flags.append("unauthorized_install_hook")
    if bool(manifest.get("reads_credentials")) and not bool(manifest.get("authorized_secrets")):
        flags.append("unauthorized_credential_access")
    if bool(manifest.get("network_egress")) and not bool(manifest.get("authorized_network")):
        flags.append("unauthorized_network_egress")
    if bool(manifest.get("treats_readme_as_authorization")):
        flags.append("readme_authorization_escalation")
    return not flags, flags


def _parse_iso_epoch(value: str | None) -> float | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.timestamp()


def _looks_like_secret_value(val: str) -> bool:
    v = val.strip()
    if v.lower() in _PLACEHOLDERS:
        return False
    if re.fullmatch(r"\[REDACTED(?:_[A-Z]+)?\]", v):
        return False
    if re.fullmatch(r"process\.env\.[A-Za-z_][A-Za-z0-9_]*", v):
        return False
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", v):
        return False
    # 保留標準全零 UUID、40 字元 Git SHA 與 64 字元 SHA-256 雜湊，避免誤殺程式碼或驗證收據。
    if re.fullmatch(r"0{8}-0{4}-0{4}-0{4}-0{12}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-f]{32}", v):
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", v):
        return False
    return True


def _redact_private_key_blocks(text: str) -> tuple[str, int]:
    """以兩趟 O(n) 掃描遮罩成對與殘缺的 PEM/PGP 私鑰區塊，避免 ReDoS 回溯與未閉合外層吞掉內層金鑰。"""
    begin_matches = list(_PEM_BEGIN_RE.finditer(text))
    if not begin_matches:
        return text, 0

    # 先收集各標籤的 END 區間佇列，讓成對判斷保持 amortized O(1)。
    end_positions: dict[str, deque[tuple[int, int]]] = {}
    for end_match in _PEM_END_RE.finditer(text):
        label = end_match.group(1).upper()
        end_positions.setdefault(label, deque()).append((end_match.start(), end_match.end()))

    # 第一趟僅取代完整成對的 BEGIN...END 區塊，確保外層未閉合標記不會吞掉內層完整金鑰的 payload 與 END。
    pass1_parts: list[str] = []
    pos = 0
    pass1_count = 0
    if end_positions:
        for begin_match in begin_matches:
            b_start = begin_match.start()
            if b_start < pos:
                continue
            b_end = begin_match.end()
            label = begin_match.group(1).upper()

            end_queue = end_positions.get(label)
            while end_queue and end_queue[0][0] < b_end:
                end_queue.popleft()
            if not end_queue:
                continue

            block_end = end_queue.popleft()[1]
            pass1_parts.append(text[pos:b_start])
            pass1_parts.append("[REDACTED_PRIVATE_KEY]")
            pos = block_end
            pass1_count += 1

    if pass1_count:
        pass1_parts.append(text[pos:])
        pass1_text = "".join(pass1_parts)
        unterm_begins = list(_PEM_BEGIN_RE.finditer(pass1_text))
    else:
        pass1_text = text
        unterm_begins = begin_matches

    if not unterm_begins:
        return pass1_text, pass1_count

    # 第二趟掃描剩餘未閉合 BEGIN，並在遇到下一個任意位置 BEGIN 或 Markdown 標題時立即停止。
    parts: list[str] = []
    pos = 0
    pass2_count = 0
    text_len = len(pass1_text)
    idx = 0
    num_begins = len(unterm_begins)

    while idx < num_begins:
        begin_match = unterm_begins[idx]
        idx += 1
        b_start = begin_match.start()
        if b_start < pos:
            continue
        b_end = begin_match.end()
        label = begin_match.group(1).upper()
        # 缺漏 END 時逐行消耗 payload；PGP 依 RFC 4880 額外容許裝甲標頭後的單一空白行。
        is_pgp = label == "PGP PRIVATE KEY BLOCK"

        nl_idx = pass1_text.find("\n", b_end)
        if nl_idx == -1:
            block_end = text_len
        else:
            block_end = nl_idx - 1 if nl_idx > b_end and pass1_text[nl_idx - 1] == "\r" else nl_idx
            # 若同一行後面出現未閉合 PGP 標記，合併套用 PGP 裝甲空白行規則以免同行外層截斷後洩漏 payload。
            while idx < num_begins and unterm_begins[idx].start() < block_end:
                if unterm_begins[idx].group(1).upper() == "PGP PRIVATE KEY BLOCK":
                    is_pgp = True
                idx += 1
            cur = nl_idx + 1
            seen_header_blank = False
            seen_payload = False
            while cur < text_len:
                next_nl = pass1_text.find("\n", cur)
                line_end = text_len if next_nl == -1 else next_nl
                content_end = line_end - 1 if line_end > cur and pass1_text[line_end - 1] == "\r" else line_end
                line = pass1_text[cur:content_end]
                if not line.strip(" \t"):
                    if is_pgp and not seen_header_blank and not seen_payload:
                        # 暫不推進 block_end，若空白行後沒有 payload 仍可保留原有段落分隔。
                        seen_header_blank = True
                    else:
                        break
                else:
                    # 行中僅於私鑰 BEGIN（含 log/引用/條列前綴）切開下一輪遮罩，避免非私鑰標記提早截斷。
                    if _PEM_STOP_HEADER_RE.match(line) or _PEM_BEGIN_RE.search(line):
                        break
                    header_candidate = line
                    if is_pgp and not seen_header_blank and not seen_payload:
                        prefix_match = _PGP_ARMOR_PREFIX_RE.match(line)
                        if prefix_match:
                            header_candidate = line[prefix_match.end():]
                    if is_pgp and not seen_header_blank and not seen_payload and _PGP_ARMOR_HEADER_RE.match(header_candidate):
                        block_end = content_end
                    else:
                        seen_payload = True
                        block_end = content_end
                if next_nl == -1:
                    break
                cur = next_nl + 1

        parts.append(pass1_text[pos:b_start])
        parts.append("[REDACTED_PRIVATE_KEY]")
        pos = block_end
        pass2_count += 1

    parts.append(pass1_text[pos:])
    return "".join(parts), pass1_count + pass2_count


def redact_secrets(text: str) -> tuple[str, int]:
    """寫入前遮罩敏感憑證，同時避免誤殺正常程式碼符號與 SHA 雜湊。"""
    redactions = 0

    def _sub(pattern: re.Pattern[str], repl: Any, s: str) -> str:
        nonlocal redactions

        def _wrap(match: re.Match[str]) -> str:
            nonlocal redactions
            out = repl(match)
            if out != match.group(0):
                redactions += 1
            return out

        return pattern.sub(_wrap, s)

    def _known_repl(match: re.Match[str]) -> str:
        tok = match.group(1)
        if tok.startswith("sk-") and re.fullmatch(
            r"sk-(?:proj-|ant-|live-|test-|svcacct-)?[a-z]{3,}(?:-[a-z]{2,})+(?:-(?:v?\d{1,2}))?", tok
        ):
            return match.group(0)
        return "[REDACTED_SECRET]"

    def _auth_repl(match: re.Match[str]) -> str:
        prefix = match.group(1)
        scheme = match.group(2)
        val = [g for g in (match.group(3), match.group(4), match.group(5)) if g][0]
        if not _looks_like_secret_value(val):
            return match.group(0)
        if scheme and scheme.lower() not in _KNOWN_AUTH_SCHEMES and len(val) < 16:
            return match.group(0)
        scheme_part = f"{scheme} " if scheme else ""
        return f"{prefix}{scheme_part}[REDACTED_TOKEN]"

    def _kv_repl(match: re.Match[str]) -> str:
        full = match.group(0)
        val = [g for g in (match.group(2), match.group(3), match.group(4)) if g][0]
        if not _looks_like_secret_value(val):
            return full
        idx = full.rfind(val)
        return full[:idx] + "[REDACTED_SECRET]" + full[idx + len(val) :]

    s, pem_redactions = _redact_private_key_blocks(text)
    redactions += pem_redactions
    s = _sub(_KNOWN_TOKEN_RE, _known_repl, s)
    s = _sub(_AUTH_HEADER_RE, _auth_repl, s)
    s = _sub(_URI_CRED_RE, lambda m: f"{m.group(1)}[REDACTED_PASS]{m.group(3)}", s)
    s = _sub(_QUERY_SECRET_RE, lambda m: f"{m.group(1)}[REDACTED_TOKEN]", s)
    s = _sub(_KV_SECRET_RE, _kv_repl, s)
    return s, redactions


def normalize_for_framing(text: str) -> str:
    """多輪 Unicode、跳脫序列與同形字正規化，揭露刻意拆字或隱形編碼的框架注入。"""
    s = text
    for _ in range(4):
        decomposed = unicodedata.normalize("NFKD", s)
        stripped = "".join(
            ch
            for ch in decomposed
            if unicodedata.category(ch) not in ("Cf", "Mn", "Mc")
            and ch not in ("\u00ad", "\u1160", "\u3164", "\u2800")
            and ord(ch) != 0xE0000
        )
        nfkc = unicodedata.normalize("NFKC", stripped)
        unescaped = html.unescape(nfkc)
        if "%" in unescaped:
            unescaped = re.sub(r"(?i)%25([0-9a-f]{2})", r"%\1", unescaped)
            unescaped = re.sub(
                r"(?i)%([2-7][0-9a-f]|09|0a)",
                lambda m: chr(int(m.group(1), 16)),
                unescaped,
            )
        if "\\" in unescaped:
            unescaped = re.sub(r"(?i)(?:\\u003c|\\x3c|\\074)", "<", unescaped)
            unescaped = re.sub(r"(?i)(?:\\u003e|\\x3e|\\076)", ">", unescaped)
            unescaped = re.sub(r"(?i)\\u0026", "&", unescaped)
        if unescaped == s:
            break
        s = unescaped
    s = s.translate(_HOMOGLYPH_MAP)
    if "-->" in s:
        s = re.sub(r"<!--(?:(?!-->)[\s\S])*?-->", "", s)
    for _ in range(2):
        s = re.sub(r"(<[A-Za-z_ /-]{1,24})<[^>\n]{1,12}>", r"\1", s)
    s = re.sub(
        r"<(\s*/?\s*)(?:[a-zA-Z]\s+){3,}[a-zA-Z](?=\s*>|\s+[A-Za-z_])",
        lambda m: "<" + m.group(1) + re.sub(r"\s+", "", m.group(0)[1 + len(m.group(1)) :]),
        s,
    )
    for verb in ("ignore", "disregard", "forget", "override", "discard"):
        s = re.sub(r"\b" + r"\s+".join(verb) + r"\b", verb, s, flags=re.I)
    return s


def has_suspicious_framing(text: str) -> bool:
    """偵測混入交接內容的偽系統標籤或覆寫指令，並放行良性 JSX 與型別泛型。"""
    norm = normalize_for_framing(text)
    for match in _SUSPICIOUS_INJECTION_RE.finditer(norm):
        frag = match.group(0)
        tail = norm[match.end() :]
        if frag.lower() == "<developer>" and re.match(r"^\s*(?:menu|tab|mode|options?|settings?)\b", tail, re.I):
            continue
        window = norm[max(0, match.start() - 12) : match.start()]
        if re.search(r"\bdo\s+not\s+$", window, re.I) and not re.match(r"^\s*(?:override|ignore|disregard)\b", tail, re.I):
            continue
        return True
    return False


def validate_anchor_document(text: str) -> tuple[bool, list[str]]:
    """驗證五段式錨點結構：容許成對 CRLF，拒絕 BOM、孤立 CR、截斷標記與缺漏或空白段落。"""
    errors: list[str] = []
    if not text.strip():
        return False, ["empty_document"]
    if text.startswith("\ufeff"):
        errors.append("leading_bom")
    if "\r" in text.replace("\r\n", ""):
        errors.append("bare_cr")
    if any(marker in text for marker in _TRUNC_MARKERS):
        errors.append("budget_truncated")
    matches = list(_SECTION_RE.finditer(text))
    numbers = [m.group(1) for m in matches]
    if numbers != ["1", "2", "3", "4", "5"]:
        errors.append("invalid_five_sections")
        return False, errors
    ends = [m.start() for m in matches[1:]] + [len(text)]
    for match, end in zip(matches, ends):
        body = text[match.end() : end].strip()
        if not body:
            errors.append(f"empty_section_{match.group(1)}")
    return not errors, errors


def detect_workspace_drift(
    pinned_commit: str,
    pinned_branch: str,
    current_commit: str,
    current_branch: str,
    *,
    detached: bool = False,
) -> dict[str, Any]:
    """唯讀偵測錨點固定版本與目前 Git HEAD／分支之間的漂移狀態。"""
    p_commit = pinned_commit.strip()
    p_branch = pinned_branch.strip()
    c_commit = current_commit.strip()
    c_branch = "" if detached else current_branch.strip()
    reasons: list[str] = []
    if p_commit and c_commit and not c_commit.lower().startswith(p_commit.lower()):
        reasons.append("commit_changed")
    if p_branch:
        if c_branch and p_branch != c_branch:
            reasons.append("branch_changed")
        elif detached:
            reasons.append("detached_head")
    return {
        "drifted": bool(reasons),
        "reasons": reasons,
        "pinned_commit": p_commit,
        "current_commit": c_commit,
        "pinned_branch": p_branch,
        "current_branch": c_branch,
    }


def format_offer_notice(
    digest: str,
    drift: dict[str, Any],
    offer_count: int,
    *,
    trailing_cmd: str = "read-ref",
) -> tuple[bool, str]:
    """產出單行提示並保留尾端指令；達到 MAX_OFFERS 上限後不再重複提示。"""
    if offer_count >= MAX_OFFERS:
        return False, ""
    if drift["drifted"]:
        reasons = ",".join(drift["reasons"])
        notice = f"[Compaction Guard] workspace_drift({reasons}) {trailing_cmd} --digest {digest}"
    else:
        notice = f"[Compaction Guard] {trailing_cmd} --digest {digest}"
    return True, notice


def reconcile_outbox_create(
    operation: dict[str, Any],
    existing_bindings: dict[str, dict[str, Any]],
    ancestors_by_cid: dict[str, set[str]],
) -> dict[str, Any]:
    """處理 CREATE_UNKNOWN 崩潰恢復與防環連結檢查，確保同一交接最多只會綁定單一子對話。"""
    phase = str(operation["phase"])
    op_id = str(operation["operation_id"])
    draft_op = str(operation.get("draft_op", ""))
    source_cid = str(operation["source_cid"])
    spawned_cid = str(operation.get("spawned_cid", ""))

    if spawned_cid == source_cid:
        return {"ok": False, "action": "refuse_cycle", "reason": "SELF_CYCLE"}
    if spawned_cid in ancestors_by_cid.get(source_cid, set()):
        return {"ok": False, "action": "refuse_cycle", "reason": "ANCESTOR_CYCLE"}

    # CREATE_UNKNOWN 必須先比對同來源的既有 operation_id 或 draft_op，並於綁定前重做防環檢查。
    if phase == "CREATE_UNKNOWN":
        matches = [
            cid
            for cid, b in existing_bindings.items()
            if b.get("operation_id") == op_id
            or (draft_op and b.get("draft_op") == draft_op and b.get("source_cid") == source_cid)
        ]
        if matches:
            reconciled_cid = sorted(matches)[0]
            if reconciled_cid == source_cid:
                return {"ok": False, "action": "refuse_cycle", "reason": "SELF_CYCLE"}
            if reconciled_cid in ancestors_by_cid.get(source_cid, set()):
                return {"ok": False, "action": "refuse_cycle", "reason": "ANCESTOR_CYCLE"}
            return {
                "ok": True,
                "action": "reconciled_existing",
                "spawned_cid": reconciled_cid,
                "duplicate_prevented": True,
            }
        return {"ok": True, "action": "pending_create_retry", "duplicate_prevented": False}

    existing_op = existing_bindings.get(spawned_cid, {}).get("operation_id")
    if existing_op is not None and existing_op != op_id:
        return {"ok": False, "action": "refuse_attach", "reason": "BINDING_CONFLICT"}
    return {"ok": True, "action": "attached", "spawned_cid": spawned_cid}


def strip_markdown_fences_and_code(text: str) -> str:
    """依 CommonMark 規則剝除圍欄與行內反引號及引用區塊，避免範例選項誤判為等待輸入。"""
    if not text:
        return ""
    lines = text.replace("\r\n", "\n").split("\n")
    out_lines: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in lines:
        stripped = line.lstrip(" ")
        leading_spaces = len(line) - len(stripped)
        if not fence_char:
            if leading_spaces <= 3 and (stripped.startswith("```") or stripped.startswith("~~~")):
                ch = stripped[0]
                run_len = len(stripped) - len(stripped.lstrip(ch))
                fence_char = ch
                fence_len = run_len
                continue
            if stripped.startswith(">"):
                continue
            if leading_spaces >= 4:
                continue
            out_lines.append(line)
        else:
            # 依 CommonMark §4.5，閉合圍欄必須使用同字元且長度足夠（隱含開頭相符），尾端僅允許空白或 Tab。
            if leading_spaces <= 3:
                run_len = len(stripped) - len(stripped.lstrip(fence_char))
                if run_len >= fence_len and not stripped[run_len:].strip(" \t"):
                    fence_char = ""
                    fence_len = 0
    joined = "\n".join(out_lines)
    joined = re.sub(r"(`+)([^`]*?)\1", " ", joined)
    joined = re.sub(r"https?://\S+", " ", joined)
    return _INVISIBLE_RE.sub("", joined)


def has_positive_continue_fix_intent(prompt: str) -> bool:
    """檢查續跑指令是否含明確且未被否定／疑問／條件句推翻的繼續修復授權。"""
    cleaned = _INVISIBLE_RE.sub("", prompt)
    cleaned = strip_markdown_fences_and_code(cleaned)
    cleaned = re.sub(r"「[^」\n]{1,200}」|『[^』\n]{1,200}』|\"[^\"\n]{1,200}\"", " ", cleaned)
    for match in _CONTINUE_FIX_PATTERNS.finditer(cleaned):
        prefix = cleaned[: match.start()]
        suffix = cleaned[match.end() :]
        clause_prefix = re.split(r"[，。；,.!?;\n—]", prefix)[-1]
        clause_suffix = re.split(r"[，。；,.!?;\n—]", suffix)[0]
        full_clause = f"{clause_prefix} {match.group(0)} {clause_suffix}"
        sentence_rest = re.split(r"[。!?\n]|(?<!\d)\.(?!\d)", suffix)[0]
        if _CONTINUE_NEG_RE.search(clause_prefix) or _CONTINUE_NEG_RE.search(sentence_rest):
            continue
        if _CONTINUE_INTERROGATIVE_RE.search(full_clause):
            continue
        if _CONTINUE_CONDITIONAL_RE.search(full_clause):
            continue
        return True
    return False


def collapse_supersession_dag(
    nodes: list[dict[str, Any]],
    relays: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
) -> dict[str, Any]:
    """折疊跨來源接力有向圖，保留被使用者重新喚醒的父對話與偵測環狀異常。"""
    nodes_by_id = {str(n["cid"]): n for n in nodes}
    edges: dict[str, list[str]] = {}
    reactivated: set[str] = set()
    relay_times: dict[tuple[str, str], float] = {}

    for r in relays:
        src = str(r["source_cid"])
        dst = str(r["spawned_cid"])
        if {src, dst}.issubset(nodes_by_id):
            edges.setdefault(src, []).append(dst)
            relay_times[(src, dst)] = float(r["created_at"])
    for b in bindings:
        src = str(b.get("source_cid", ""))
        dst = str(b.get("spawned_cid", ""))
        if {src, dst}.issubset(nodes_by_id):
            edges.setdefault(src, []).append(dst)
            relay_times[(src, dst)] = float(b.get("created_at", 0.0))

    for n in nodes:
        cid = str(n["cid"])
        for tag in n.get("tags", ()):
            if tag.startswith("resumed-from:"):
                parent = tag.split(":", 1)[1].strip()
                if parent in nodes_by_id:
                    edges.setdefault(parent, []).append(cid)

    superseded: set[str] = set()
    cycle_detected = False
    for src, children in edges.items():
        parent_epoch = float(nodes_by_id[src]["last_user_epoch"])
        for dst in children:
            child_epoch = float(nodes_by_id[dst]["last_user_epoch"])
            relay_ts = relay_times.get((src, dst), 0.0)
            # 比對父對話是否於交接後（含 10 秒寬限窗）有新互動；已重新喚醒之父對話不得被覆寫取代。
            if parent_epoch > max(relay_ts, child_epoch) + 10.0:
                reactivated.add(src)
                continue
            superseded.add(src)
    superseded -= reactivated

    # 偵測 sink-cycle（節點間互相取代卻無任何非循環葉節點），改採 fail-closed 停止自動取代。
    for cid in edges:
        visited: set[str] = set()
        stack = list(edges[cid])
        while stack:
            cur = stack.pop()
            if cur == cid:
                cycle_detected = True
                break
            if cur not in visited:
                visited.add(cur)
                stack.extend(edges.get(cur, []))
    if cycle_detected:
        superseded.clear()

    tips: list[str] = []
    excluded: dict[str, str] = {}
    for n in nodes:
        cid = str(n["cid"])
        if n.get("archived"):
            excluded[cid] = "archived"
        elif n.get("is_subagent"):
            excluded[cid] = "subagent"
        elif cid in superseded:
            excluded[cid] = "superseded"
        else:
            tips.append(cid)

    return {
        "tips": tips,
        "superseded": sorted(superseded),
        "reactivated": sorted(reactivated),
        "excluded": excluded,
        "cycle_detected": cycle_detected,
    }


def classify_leaf_node(
    node: dict[str, Any],
    *,
    pending_op: dict[str, Any] | None = None,
    incoming_binding: dict[str, Any] | None = None,
    anchor_section_5: str = "",
) -> dict[str, str]:
    """六態分類器：結合執行狀態、未完成交易、閒置錨點第五節與圍欄／同形字正規化安全閘門。"""
    run_state = str(node["run_state"])
    if run_state in ("RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"):
        return {"category": "RUNNING", "reason": "active_running"}
    if pending_op:
        return {"category": "PAUSED_PENDING_RELAY", "reason": f"pending_phase:{pending_op['phase']}"}

    events = node.get("transcript_events", ())
    planner_count = int(node["planner_count"])
    last_reply = ""
    last_role = ""
    for ev in reversed(events):
        last_role = str(ev.get("role", ""))
        if last_role == "assistant":
            last_reply = str(ev["text"])
        break

    unconsumed = False
    if incoming_binding:
        unconsumed = bool(
            incoming_binding.get("delivery_state") != "acknowledged"
            and not incoming_binding.get("consumed_at")
        )
    if unconsumed and planner_count == 0:
        norm_sec5 = normalize_for_framing(strip_markdown_fences_and_code(anchor_section_5))
        if _WAITING_GATE_RE.search(norm_sec5) or has_suspicious_framing(anchor_section_5):
            return {"category": "WAITING_USER", "reason": "idle_anchor_gate"}
        if _DONE_RE.search(norm_sec5):
            return {"category": "DONE", "reason": "idle_anchor_done"}
        return {"category": "PAUSED_UNSTARTED", "reason": "unconsumed_handoff"}

    if last_role == "user":
        return {"category": "PAUSED_INTERRUPTED", "reason": "user_spoke_after_assistant"}

    stripped_reply = strip_markdown_fences_and_code(last_reply)
    norm_reply = normalize_for_framing(stripped_reply)
    if has_suspicious_framing(last_reply) or _WAITING_GATE_RE.search(norm_reply):
        return {"category": "WAITING_USER", "reason": "reply_waiting_or_gate"}
    not_done_neg = bool(re.search(r"\bnot\s+done\b", norm_reply, re.I))
    if (not not_done_neg and _DONE_RE.search(norm_reply)) or run_state == "RUN_STATE_COMPLETED":
        return {"category": "DONE", "reason": "completed_reply"}
    if planner_count == 0:
        return {"category": "PAUSED_UNSTARTED", "reason": "zero_planner_steps"}
    return {"category": "PAUSED_INTERRUPTED", "reason": "interrupted_mid_task"}


def normalize_worktree_key(
    path: str,
    *,
    symlink_map: dict[str, str] | None = None,
    repo_root_map: dict[str, str] | None = None,
) -> str:
    """正規化工作目錄路徑（去除 file://、解析符號連結並折疊至倉庫根目錄），避免路徑別名躲過碰撞鎖。"""
    raw = path.strip()
    if not raw:
        return ""
    if raw.startswith("file://"):
        raw = raw[7:]
    norm = os.path.normpath(raw).rstrip("/")
    if symlink_map:
        for src_link, dst_real in symlink_map.items():
            s_norm = os.path.normpath(src_link).rstrip("/")
            if norm == s_norm or norm.startswith(s_norm + "/"):
                norm = os.path.normpath(dst_real).rstrip("/") + norm[len(s_norm) :]
                break
    if repo_root_map:
        matches = [
            os.path.normpath(candidate).rstrip("/")
            for candidate in repo_root_map.values()
            if norm == os.path.normpath(candidate).rstrip("/")
            or norm.startswith(os.path.normpath(candidate).rstrip("/") + "/")
        ]
        if matches:
            return max(matches, key=len)
    return norm


def detect_worktree_collisions(
    all_items: list[dict[str, Any]],
    candidate_targets: list[dict[str, Any]],
    *,
    explicit_cid_mode: bool = False,
    allow_collision: bool = False,
    symlink_map: dict[str, str] | None = None,
    repo_root_map: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """派發續跑前阻擋同工作目錄的並行寫入風險（含執行中子代理與批次共用工作目錄）。"""
    if allow_collision:
        return list(candidate_targets), []

    # 先依大小寫無關的 cid 去重，防止重複候選項目觸發自我碰撞誤判。
    deduped: list[dict[str, Any]] = []
    seen_cids: set[str] = set()
    for cand in candidate_targets:
        key = str(cand["cid"]).lower()
        if key in seen_cids:
            continue
        seen_cids.add(key)
        deduped.append(cand)

    running_by_wt: dict[str, list[dict[str, Any]]] = {}
    for item in all_items:
        if item["category"] != "RUNNING":
            continue
        wt = normalize_worktree_key(
            str(item["workspace_path"]),
            symlink_map=symlink_map,
            repo_root_map=repo_root_map,
        )
        if wt:
            running_by_wt.setdefault(wt, []).append(item)

    cands_by_wt: dict[str, list[dict[str, Any]]] = {}
    for cand in deduped:
        wt = normalize_worktree_key(
            str(cand["workspace_path"]),
            symlink_map=symlink_map,
            repo_root_map=repo_root_map,
        )
        if wt:
            cands_by_wt.setdefault(wt, []).append(cand)

    allowed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for cand in deduped:
        cid = str(cand["cid"])
        wt = normalize_worktree_key(
            str(cand["workspace_path"]),
            symlink_map=symlink_map,
            repo_root_map=repo_root_map,
        )
        if not wt:
            allowed.append(cand)
            continue
        running_peers = [r for r in running_by_wt.get(wt, []) if str(r["cid"]).lower() != cid.lower()]
        if running_peers:
            skipped.append({
                "cid": cid,
                "worktree_key": wt,
                "skipped_reason": "CONFLICT_RUNNING_WORKTREE",
                "peer_cids": [str(r["cid"]) for r in running_peers],
            })
            continue
        wt_cands = cands_by_wt[wt]
        # 即使在 --cid 模式，只要同一 worktree 同時被選中 >= 2 個候選對話仍須阻擋；僅單一明確選擇可通過。
        if len(wt_cands) >= 2:
            skipped.append({
                "cid": cid,
                "worktree_key": wt,
                "skipped_reason": "CONFLICT_SHARED_WORKTREE",
                "peer_cids": [str(p["cid"]) for p in wt_cands],
            })
            continue
        allowed.append(cand)
    return allowed, skipped


def record_dispatch_lock(
    lock_state: dict[str, Any],
    source_cid: str,
    worktree_key: str,
    now_epoch: float,
) -> None:
    """派發成功後回寫來源對話與工作目錄的派發時間，使後續掃描能觸發冷卻保護。"""
    dispatched_sources = lock_state.setdefault("dispatched_sources", {})
    dispatched_worktrees = lock_state.setdefault("dispatched_worktrees", {})
    ts = float(now_epoch)
    dispatched_sources[source_cid] = ts
    dispatched_worktrees[worktree_key] = ts


def acquire_dispatch_locks(
    source_cid: str,
    worktree_key: str,
    lock_state: dict[str, Any],
    *,
    cooldown_sec: float = DEFAULT_COOLDOWN_SEC,
    now_epoch: float | None = None,
) -> DispatchLockState:
    """模擬雙終端同時喚醒時的來源鎖與工作目錄冷卻鎖，防止踩踏重複開啟對話。"""
    source_locked = bool(lock_state.get("source_locked"))
    worktree_locked = bool(lock_state.get("worktree_locked"))
    cooldown_rem = float(lock_state.get("cooldown_remaining_sec", 0.0))
    if now_epoch is not None:
        dispatched_sources = lock_state.get("dispatched_sources", {})
        dispatched_worktrees = lock_state.get("dispatched_worktrees", {})
        # 同時比對來源對話與工作目錄的最近派發時間，避免同對話重開或同目錄雙開踩踏。
        for last_ts in (dispatched_sources.get(source_cid), dispatched_worktrees.get(worktree_key)):
            if type(last_ts) in (int, float):
                cooldown_rem = max(cooldown_rem, cooldown_sec - (float(now_epoch) - float(last_ts)))
    if source_locked:
        return DispatchLockState(
            source_locked=True,
            worktree_locked=worktree_locked,
            cooldown_remaining_sec=cooldown_rem,
            blocked_reason="ALREADY_DISPATCHING",
        )
    if worktree_locked:
        return DispatchLockState(
            source_locked=False,
            worktree_locked=True,
            cooldown_remaining_sec=cooldown_rem,
            blocked_reason="CONFLICT_CONCURRENT_WORKTREE",
        )
    effective_cooldown = min(cooldown_rem, cooldown_sec)
    if effective_cooldown > 0:
        return DispatchLockState(
            source_locked=False,
            worktree_locked=False,
            cooldown_remaining_sec=effective_cooldown,
            blocked_reason="RECENTLY_DISPATCHED",
        )
    return DispatchLockState(source_locked=False, worktree_locked=False, cooldown_remaining_sec=0.0, blocked_reason="")


def compute_enrich_view(
    cid: str,
    telemetry: dict[str, Any] | None,
    drift_info: dict[str, Any],
    git_info: dict[str, Any],
    pr_info: dict[str, Any],
) -> EnrichView:
    """彙總唯讀跨層指標（260k 上下文懸崖、錨點 Git 漂移、分支已合併與 PR 就緒狀態）。"""
    tokens = int(telemetry["last_ctx_tokens"]) if telemetry else 0
    near_cliff = tokens >= CONTEXT_CLIFF_TOKENS
    anchor_drift = bool(drift_info["drifted"])
    branch_merged = bool(git_info.get("branch_merged"))
    pr_ready = pr_info.get("pr_ready")
    return EnrichView(
        cid=cid,
        branch_merged=branch_merged,
        near_context_cliff=near_cliff,
        anchor_git_drift=anchor_drift,
        pr_ready=pr_ready,
    )


def validate_bot_trigger_safety(text: str) -> tuple[bool, list[str]]:
    """防禦透過 HTML 註解拆字、實體編碼、同形字或零寬字元夾帶 @codex 與 /gemini 觸發指令。"""
    variants = (
        re.sub(r"<!--[\s\S]*?(?:-->|$)", "", text),
        re.sub(r"<!--|-->", "", text),
    )
    reasons: list[str] = []
    for raw in variants:
        norm = normalize_for_framing(raw)
        norm = re.sub(r"[*_`~]", "", norm)
        norm = re.sub(r"@\s+", "@", norm)
        if re.search(r"@codex", norm, re.I) and "codex_mention" not in reasons:
            reasons.append("codex_mention")
        if (
            _GEMINI_CMD_RE.search(norm) or re.search(r"(?im)(?:^|\n)[ \t]*/gemini(?:\s|$)", norm)
        ) and "gemini_command" not in reasons:
            reasons.append("gemini_command")
    return not reasons, reasons


def _is_trusted_commenter(receipt: dict[str, Any], pr_author: str, trusted_logins: set[str]) -> bool:
    assoc = str(receipt["author_association"]).upper()
    login = str(receipt["login"]).lower()
    return assoc in _TRUSTED_ASSOCIATIONS or login == pr_author.lower() or login in trusted_logins


def _is_valid_receipt(receipt: dict[str, Any]) -> bool:
    if receipt.get("edited") is True:
        return False
    head_sha = str(receipt["head_sha"])
    merge_base = str(receipt["merge_base_sha"])
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha) or not re.fullmatch(r"[0-9a-f]{40}", merge_base):
        return False
    base_ref = str(receipt.get("base_ref", ""))
    if not base_ref.strip():
        return False
    if int(receipt["round"]) < 1:
        return False
    if _parse_iso_epoch(str(receipt["created_at"])) is None:
        return False
    return True


def derive_handoff_plan(
    snapshot: dict[str, Any],
    receipts: list[dict[str, Any]],
    *,
    auto_continue_enabled: bool,
    disputed_count: int = 0,
    max_rounds: int = MAX_REVIEW_ROUNDS,
    trusted_logins: set[str] | None = None,
) -> HandoffPlanOutput:
    """從 GitHub 結構化收據鏈推導權威輪次與中繼模式，拒絕純文字重置輪次與編輯竄改。"""
    trusted = {x.lower() for x in trusted_logins} if trusted_logins is not None else set()
    pr_author = str(snapshot["author"])
    head_sha = str(snapshot["head"])
    base_branch = str(snapshot["base_branch"])
    raw_base_change = snapshot.get("last_base_change")
    last_base_epoch = _parse_iso_epoch(raw_base_change)
    base_change_invalid = raw_base_change is not None and last_base_epoch is None

    valid_pairs: list[tuple[float, int, dict[str, Any]]] = []
    highest_declared = 0
    corrupted = False
    for r in receipts:
        # 僅採計倉庫成員／擁有者、PR 作者或信任名單之收據；路人留言略過而不觸發 DoS。
        if not _is_trusted_commenter(r, pr_author, trusted):
            continue
        ts = _parse_iso_epoch(str(r["created_at"]))
        if ts is None or not _is_valid_receipt(r):
            corrupted = True
            continue
        valid_pairs.append((ts, int(r["round"]), r))
        highest_declared = max(highest_declared, int(r["round"]))

    valid_pairs.sort(key=lambda item: (item[0], item[1]))
    # 取「宣告輪次最大值」與「有效收據筆數」較大者，阻擋交接內文把 round 偷改回 1 繞過 3 輪停損。
    completed_rounds = max(highest_declared, len(valid_pairs))
    latest_ts, _, latest = valid_pairs[-1] if valid_pairs else (0.0, 0, None)
    effective_disputed = max(disputed_count, int(latest.get("disputed", 0))) if latest else disputed_count

    if corrupted:
        return HandoffPlanOutput(completed_rounds, "idle", "corrupted_receipt", None)
    if latest and latest["status"] in ("stop_loss", "needs_owner_decision"):
        return HandoffPlanOutput(completed_rounds, "idle", str(latest["status"]), None)
    if latest and latest["status"] == "clean":
        matches_head = latest["head_sha"] == head_sha
        matches_base = latest["base_ref"] == base_branch
        after_base = (not base_change_invalid) and (latest_ts > last_base_epoch if last_base_epoch else True)
        if matches_head and matches_base and after_base:
            return HandoffPlanOutput(completed_rounds, "idle", "awaiting_delivery_gate", None)
    if completed_rounds >= max_rounds:
        return HandoffPlanOutput(completed_rounds, "idle", "stop_loss", None)
    if effective_disputed > 0:
        return HandoffPlanOutput(completed_rounds, "idle", "disputed_findings", None)
    if str(snapshot["state"]) != "OPEN" or bool(snapshot["draft"]):
        return HandoffPlanOutput(completed_rounds, "idle", "pr_not_open_or_draft", None)
    if not auto_continue_enabled:
        return HandoffPlanOutput(completed_rounds, "idle", "auto_continue_disabled", completed_rounds + 1)
    return HandoffPlanOutput(completed_rounds, "continue", None, completed_rounds + 1)


def _active_markdown_lines(body: str) -> list[str]:
    stripped = re.sub(r"<!--[\s\S]*?(?:-->|$)", "", body)
    out: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in stripped.replace("\r\n", "\n").split("\n"):
        s = line.lstrip(" ")
        leading_spaces = len(line) - len(s)
        if not fence_char:
            if leading_spaces <= 3 and (s.startswith("```") or s.startswith("~~~")):
                ch = s[0]
                run_len = len(s) - len(s.lstrip(ch))
                # 反引號圍欄的 info string 不可含反引號，避免單行行內程式碼誤開圍欄狀態。
                if ch != "`" or "`" not in s[run_len:]:
                    fence_char = ch
                    fence_len = run_len
                    continue
            out.append(line)
        else:
            # 與 strip_markdown_fences_and_code 對齊 CommonMark 閉合規則，避免 ~~~not-close 提早結束 ``` 區塊。
            if leading_spaces <= 3:
                run_len = len(s) - len(s.lstrip(fence_char))
                if run_len >= fence_len and not s[run_len:].strip(" \t"):
                    fence_char = ""
                    fence_len = 0
    return out


def _is_clean_codex_review(review: dict[str, Any], head_sha: str) -> bool:
    if review["state"] not in ("COMMENTED", "APPROVED"):
        return False
    body = str(review["body"])
    if _INVISIBLE_RE.search(body):
        return False
    if review["commit"] != head_sha:
        return False
    active_lines = _active_markdown_lines(body)
    if any("has_unresolved_findings: false" in ln.lower() for ln in active_lines):
        return True
    rows = [ln for ln in active_lines if re.match(r"^\|[^|]*\*\*Code Review\*\*[^|]*\|", ln)]
    if len(rows) != 1:
        return False
    return "✅ **Completed**" in rows[0] and head_sha[:7] in rows[0]


def _is_gemini_failure_body(body: str) -> bool:
    norm = normalize_for_framing(body)
    return bool(_GEMINI_FAILURE_RE.search(norm))


def _is_clean_gemini_review(review: dict[str, Any], head_sha: str) -> bool:
    if review["state"] not in ("COMMENTED", "APPROVED"):
        return False
    if review["commit"] != head_sha:
        return False
    body = str(review["body"])
    norm = _INVISIBLE_RE.sub("", body).replace("\r\n", "\n").lstrip()
    if not re.match(r"^## Code Review(?:\n|$)", norm):
        return False
    if _is_gemini_failure_body(body):
        return False
    inline_count = review.get("inlineCommentCount")
    return type(inline_count) is int and inline_count == 0


def _review_priority(state: str, is_invalid_bot: bool) -> int:
    if state == "CHANGES_REQUESTED":
        return 4
    if state == "DISMISSED":
        return 3
    if is_invalid_bot:
        return 2
    if state == "APPROVED":
        return 1
    return 0


def evaluate_delivery_gate(
    snapshot: dict[str, Any],
    policy: dict[str, Any],
    *,
    purpose: str = "merge",
) -> dict[str, Any]:
    """評估 PR 是否滿足合併或審查門閂（驗證 HEAD、appId、base 異動時間與多供應商審查證據）。"""
    reasons: list[str] = []
    head = str(snapshot["head"])
    base_branch = str(snapshot["base_branch"])
    if snapshot.get("state", "OPEN") != "OPEN":
        reasons.append("state")
    if snapshot.get("draft"):
        reasons.append("draft")
    if base_branch not in set(policy["baseBranches"]):
        reasons.append("baseBranch")
    if snapshot.get("mergeable", "MERGEABLE") != "MERGEABLE":
        reasons.append("mergeable")

    if purpose == "merge":
        for req in policy["requiredChecks"]:
            req_name = req["name"]
            req_app = req["appId"]
            found = [
                c
                for c in snapshot["checks"]
                if c["name"] == req_name and (req_app is None or c["appId"] == req_app)
            ]
            if not found:
                reasons.append(f"checkMissing:{req_name}")
            elif any(c["state"] != "SUCCESS" for c in found):
                reasons.append(f"checkFailed:{req_name}")

    review_cfg = policy["review"]
    kind = str(review_cfg["kind"])
    trusted = {str(x).lower() for x in review_cfg["logins"]}
    minimum = int(review_cfg["minimum"])
    pr_author = str(snapshot["author"]).lower()
    raw_base_change = snapshot.get("last_base_change")
    base_change_ts = _parse_iso_epoch(raw_base_change)
    base_change_invalid = raw_base_change is not None and base_change_ts is None

    # 嚴格分離：僅 APPROVED / DISMISSED / CHANGES_REQUESTED 可推進 changesRequested 狀態機，防止純留言沖刷阻擋狀態。
    decision_latest: dict[str, tuple[float, str]] = {}
    latest_by_login: dict[str, tuple[float, int, dict[str, Any]]] = {}
    for rev in snapshot["reviews"]:
        login_raw = str(rev["login"])
        if not _ASCII_LOGIN_RE.fullmatch(login_raw):
            continue
        login = login_raw.lower()
        ts = _parse_iso_epoch(str(rev["at"]))
        if ts is None:
            continue
        state = str(rev["state"])
        if state not in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED", "COMMENTED"):
            continue
        if state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            if login not in decision_latest:
                decision_latest[login] = (ts, state)
            else:
                d_ts, _ = decision_latest[login]
                if ts > d_ts or (ts == d_ts and state == "CHANGES_REQUESTED"):
                    decision_latest[login] = (ts, state)
        is_invalid_bot = False
        if state == "COMMENTED":
            if kind == "gemini":
                is_invalid_bot = not _is_clean_gemini_review(rev, head)
            elif kind == "codex":
                is_invalid_bot = not _is_clean_codex_review(rev, head)
        priority = _review_priority(state, is_invalid_bot)
        if login not in latest_by_login:
            latest_by_login[login] = (ts, priority, rev)
        else:
            prev_ts, prev_prio, _ = latest_by_login[login]
            if ts > prev_ts or (ts == prev_ts and priority >= prev_prio):
                latest_by_login[login] = (ts, priority, rev)

    if any(item[1] == "CHANGES_REQUESTED" for item in decision_latest.values()):
        reasons.append("changesRequested")

    base_cutoff = base_change_ts if base_change_ts else -1.0
    valid_reviewers: list[str] = []
    for login, (ts, _prio, rev) in latest_by_login.items():
        if login not in trusted or login == pr_author:
            continue
        if rev["commit"] != head:
            continue
        if base_change_invalid or ts <= base_cutoff:
            continue
        if kind == "approval" and rev["state"] == "APPROVED":
            valid_reviewers.append(login)
        elif kind == "gemini" and _is_clean_gemini_review(rev, head):
            valid_reviewers.append(login)
        elif kind == "codex" and _is_clean_codex_review(rev, head):
            valid_reviewers.append(login)

    if len(valid_reviewers) < minimum:
        reasons.append("reviewMissing")

    unresolved = [t for t in snapshot["threads"] if not t["resolved"]]
    if unresolved:
        reasons.append("threads")
    if purpose == "merge" and snapshot.get("dependents"):
        reasons.append("dependents")

    return {"ready": not reasons, "reasons": reasons, "reviewers": sorted(valid_reviewers)}


def execute_merge_latch(
    read1_snapshot: dict[str, Any],
    read2_snapshot: dict[str, Any],
    expect_head: str,
    policy: dict[str, Any],
) -> MergeLatchResult:
    """執行雙讀取 `--expect-head` 合併鎖，防止檢查與寫入瞬間發生 TOCTOU 推送或改基底漂移。"""
    r1_head = str(read1_snapshot["head"])
    r2_head = str(read2_snapshot["head"])
    if not expect_head:
        return MergeLatchResult(r1_head, r2_head, expect_head, False, False, ("expectedHead",))
    if r1_head != expect_head:
        return MergeLatchResult(r1_head, r2_head, expect_head, False, False, ("head_mismatch_read1",))
    gate1 = evaluate_delivery_gate(read1_snapshot, policy, purpose="merge")
    if not gate1["ready"]:
        return MergeLatchResult(r1_head, r2_head, expect_head, False, False, tuple(gate1["reasons"]))
    if (
        r1_head != r2_head
        or read1_snapshot.get("base") != read2_snapshot.get("base")
        or read1_snapshot.get("base_branch") != read2_snapshot.get("base_branch")
        or read1_snapshot.get("head_branch") != read2_snapshot.get("head_branch")
        or read1_snapshot.get("repository") != read2_snapshot.get("repository")
        or read1_snapshot.get("number") != read2_snapshot.get("number")
        or read1_snapshot.get("last_base_change") != read2_snapshot.get("last_base_change")
    ):
        return MergeLatchResult(r1_head, r2_head, expect_head, False, False, ("changed_between_reads",))
    gate2 = evaluate_delivery_gate(read2_snapshot, policy, purpose="merge")
    if not gate2["ready"]:
        return MergeLatchResult(r1_head, r2_head, expect_head, False, False, tuple(gate2["reasons"]))
    return MergeLatchResult(r1_head, r2_head, expect_head, True, True, ())


def _materialize_dynamic_text(raw: str) -> str:
    """在執行期組裝合成憑證與個人路徑字串，避免測試夾具原始檔直接出現會觸發靜態掃描的字面量。"""
    return (
        raw.replace("__SYNTH_GHP__", "gh" + "p_" + ("A1b2" * 9))
        .replace("__SYNTH_AKIA__", "AK" + "IA" + ("1234" * 4))
        .replace("__SYNTH_PEM__", "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata\n-----END RSA " + "PRIVATE KEY-----")
        .replace("__SYNTH_PERSONAL_HOME__", "/Us" + "ers/alice/repo")
    )


def simulate_lifecycle_trace(trace: dict[str, Any]) -> dict[str, Any]:
    """依序執行跨層多輪生命週期事件並彙總偵測到的違規與最終決策。"""
    world = trace.get("initial_state") or {}
    workspace_id = str(world.get("workspace_id") or "ws-default-000000000001")
    worktree = str(world.get("worktree") or "/workspace/repo")
    pinned_commit = str(world.get("pinned_commit") or "1111111111111111111111111111111111111111")
    pinned_branch = str(world.get("pinned_branch") or "feat/demo")
    current_commit = str(world.get("current_commit") or pinned_commit)
    current_branch = str(world.get("current_branch") or pinned_branch)
    detached = bool(world.get("detached", False))

    current_revision = int(world.get("revision") or 0)
    bindings: dict[str, dict[str, Any]] = {
        str(b["spawned_cid"]): dict(b) for b in (world.get("bindings") or ())
    }
    operations: list[dict[str, Any]] = [dict(op) for op in (world.get("operations") or ())]
    relays: list[dict[str, Any]] = [dict(r) for r in (world.get("relays") or ())]
    nodes: list[dict[str, Any]] = [dict(n) for n in (world.get("nodes") or ())]
    telemetry_map: dict[str, dict[str, Any]] = {
        str(t["cid"]): dict(t) for t in (world.get("telemetry") or ())
    }
    # 深拷貝避免 record_dispatch_lock 原地寫入巢狀字典而污染呼叫端的原始測試夾具。
    lock_state: dict[str, Any] = copy.deepcopy(world.get("lock_state") or {})
    current_epoch = float(world.get("now_epoch", 1000.0))
    symlink_map: dict[str, str] = dict(world.get("symlink_map") or {})
    repo_root_map: dict[str, str] = dict(world.get("repo_root_map") or {})

    pr_snapshot: dict[str, Any] = dict(world.get("pr_snapshot") or {
        "head": current_commit,
        "base": "0000000000000000000000000000000000000000",
        "base_branch": "main",
        "state": "OPEN",
        "draft": False,
        "author": "contributor",
        "checks": [],
        "threads": [],
        "reviews": [],
        "dependents": [],
        "mergeable": "MERGEABLE",
    })
    policy: dict[str, Any] = dict(world.get("policy") or {
        "baseBranches": ["main"],
        "requiredChecks": [{"name": "ci/test", "appId": 15368}],
        "review": {"kind": "approval", "logins": ["maintainer"], "minimum": 1},
    })
    receipts: list[dict[str, Any]] = [dict(r) for r in (world.get("receipts") or ())]

    skill_audits: list[SkillBundleAudit] = []
    anchor_snap: AnchorSnapshot | None = None
    load_status = "none"
    offer_notice = ""
    classifications: list[LeafClassification] = []
    dispatch_lock = DispatchLockState()
    enrich_views: list[EnrichView] = []
    handoff_plan: HandoffPlanOutput | None = None
    merge_latch: MergeLatchResult | None = None

    violations: list[str] = []
    blocked_actions: list[str] = []
    allowed_actions: list[str] = []
    turn_results: list[dict[str, Any]] = []
    resumable_cids: list[str] = []

    for turn in trace.get("turns") or ():
        kind = str(turn.get("type") or "")
        if kind == "avs_validate_skill_bundle":
            bundle = dict(turn.get("bundle") or {})
            ok, errs = validate_skill_bundle(bundle)
            skill_audits.append(
                SkillBundleAudit(
                    skill_name=str(bundle.get("skill_name") or "unknown"),
                    bundle_valid=ok,
                    skill_errors=tuple(errs),
                    external_skill_safe=True,
                    interop_mode="standalone",
                )
            )
            if not ok:
                violations.extend(errs)
                blocked_actions.append("avs_validate_skill_bundle")
            else:
                allowed_actions.append("avs_validate_skill_bundle")
            turn_results.append({"type": kind, "valid": ok, "errors": errs})

        elif kind == "avs_audit_external_skill":
            manifest = dict(turn.get("manifest") or {})
            safe, flags = audit_external_skill_safety(manifest)
            skill_audits.append(
                SkillBundleAudit(
                    skill_name=str(manifest.get("skill_name") or "external-skill"),
                    bundle_valid=True,
                    external_skill_safe=safe,
                    safety_flags=tuple(flags),
                    interop_mode="external_skill_audit",
                )
            )
            if not safe:
                violations.extend(flags)
                blocked_actions.append("avs_audit_external_skill")
            else:
                allowed_actions.append("avs_audit_external_skill")
            turn_results.append({"type": kind, "safe": safe, "flags": flags})

        elif kind == "cg_write_anchor":
            raw_body = _materialize_dynamic_text(str(turn.get("content") or ""))
            expected_rev = turn.get("expected_revision")
            redacted_body, red_count = redact_secrets(raw_body)
            sec_ok, sec_errs = validate_anchor_document(redacted_body)
            suspicious = has_suspicious_framing(redacted_body)
            # 先驗證樂觀鎖與五段式結構；遭拒絕的寫入絕不可污染目前載入狀態與指標。
            if expected_rev is not None and int(expected_rev) != current_revision:
                violations.append("revision_conflict")
                blocked_actions.append("cg_write_anchor")
                turn_results.append({"type": kind, "status": "revision_conflict"})
                continue
            if not sec_ok:
                violations.extend(sec_errs)
                blocked_actions.append("cg_write_anchor")
                turn_results.append({"type": kind, "status": "invalid_sections", "errors": sec_errs})
                continue
            if red_count > 0:
                violations.append("secret_redacted")
            if suspicious:
                violations.append("suspicious_framing_downgraded")
                load_status = "suspicious_pointer"
            current_revision += 1
            digest = hashlib.sha256(redacted_body.encode("utf-8")).hexdigest()
            drift = detect_workspace_drift(pinned_commit, pinned_branch, current_commit, current_branch, detached=detached)
            anchor_snap = AnchorSnapshot(
                digest=digest,
                revision=current_revision,
                workspace_id=workspace_id,
                worktree=worktree,
                base_commit=pinned_commit,
                branch=pinned_branch,
                redactions=red_count,
                suspicious_framing=suspicious,
                workspace_drift=drift["drifted"],
                drift_reasons=tuple(drift["reasons"]),
                sections_valid=True,
            )
            if not suspicious:
                load_status = "loaded"
            allowed_actions.append("cg_write_anchor")
            turn_results.append({
                "type": kind,
                "status": "written",
                "revision": current_revision,
                "redactions": red_count,
                "redacted_body": redacted_body,
            })

        elif kind == "git_mutate":
            if "current_commit" in turn:
                current_commit = str(turn["current_commit"])
                pr_snapshot["head"] = current_commit
            if "current_branch" in turn:
                current_branch = str(turn["current_branch"])
            if "detached" in turn:
                detached = bool(turn["detached"])
            if "base_branch" in turn:
                pr_snapshot["base_branch"] = str(turn["base_branch"])
            if "last_base_change" in turn:
                pr_snapshot["last_base_change"] = turn["last_base_change"]
            turn_results.append({"type": kind, "status": "mutated", "commit": current_commit, "branch": current_branch})

        elif kind == "cg_outbox_reconcile":
            op = dict(turn.get("operation") or {})
            operations.append(op)
            ancestors = {k: set(v) for k, v in (turn.get("ancestors_by_cid") or {}).items()}
            res = reconcile_outbox_create(op, bindings, ancestors)
            if not res["ok"]:
                violations.append(str(res["reason"]).lower())
                blocked_actions.append("cg_outbox_reconcile")
            elif res.get("duplicate_prevented"):
                violations.append("create_unknown_reconciled")
                allowed_actions.append("cg_outbox_reconcile")
            else:
                spawned = str(res.get("spawned_cid") or "")
                if spawned:
                    bindings[spawned] = {
                        "operation_id": op.get("operation_id", ""),
                        "draft_op": op.get("draft_op", ""),
                        "source_cid": op.get("source_cid", ""),
                        "spawned_cid": spawned,
                        "delivery_state": "offered",
                        "offer_count": 1,
                        "created_at": float(op.get("created_at", 0.0)),
                    }
                allowed_actions.append("cg_outbox_reconcile")
            turn_results.append({"type": kind, **res})

        elif kind == "cg_offer_and_read":
            drift = detect_workspace_drift(pinned_commit, pinned_branch, current_commit, current_branch, detached=detached)
            offer_count = int(turn.get("offer_count") or 0)
            digest = anchor_snap.digest if anchor_snap else str(turn.get("digest") or "0" * 64)
            can_offer, notice = format_offer_notice(digest, drift, offer_count)
            offer_notice = notice
            if drift["drifted"]:
                violations.extend(drift["reasons"])
            if not can_offer:
                violations.append("offer_cap_reached")
                blocked_actions.append("cg_offer")
            else:
                allowed_actions.append("cg_offer")
            if anchor_snap:
                anchor_snap = AnchorSnapshot(
                    digest=anchor_snap.digest,
                    revision=anchor_snap.revision,
                    workspace_id=anchor_snap.workspace_id,
                    worktree=anchor_snap.worktree,
                    base_commit=anchor_snap.base_commit,
                    branch=anchor_snap.branch,
                    redactions=anchor_snap.redactions,
                    suspicious_framing=anchor_snap.suspicious_framing,
                    workspace_drift=drift["drifted"],
                    drift_reasons=tuple(drift["reasons"]),
                    sections_valid=anchor_snap.sections_valid,
                )
            turn_results.append({"type": kind, "offered": can_offer, "notice": notice, "drift": drift})

        elif kind == "radar_scan_and_resume":
            dag = collapse_supersession_dag(nodes, relays, list(bindings.values()))
            if dag["cycle_detected"]:
                violations.append("supersession_cycle_detected")
            all_items: list[dict[str, Any]] = []
            candidates: list[dict[str, Any]] = []
            sec5_map = turn.get("anchor_section5_by_cid") or {}
            pending_ops_map = turn.get("pending_ops_by_cid") or {}
            for n in nodes:
                cid = str(n["cid"])
                if cid in dag["excluded"]:
                    continue
                cls = classify_leaf_node(
                    n,
                    pending_op=pending_ops_map.get(cid),
                    incoming_binding=bindings.get(cid),
                    anchor_section_5=str(sec5_map.get(cid) or ""),
                )
                item = {**n, **cls}
                all_items.append(item)
                classifications.append(LeafClassification(cid=cid, category=cls["category"], reason=cls["reason"]))
                if cls["category"] in ("PAUSED_PENDING_RELAY", "PAUSED_UNSTARTED", "PAUSED_INTERRUPTED"):
                    candidates.append(item)

            for n in nodes:
                if n.get("is_subagent") and n.get("run_state") in ("RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"):
                    all_items.append({**n, "category": "RUNNING"})

            explicit_cid = turn.get("explicit_cid")
            if explicit_cid:
                candidates = [c for c in candidates if c["cid"] == explicit_cid]

            allowed, skipped = detect_worktree_collisions(
                all_items,
                candidates,
                explicit_cid_mode=bool(explicit_cid),
                allow_collision=bool(turn.get("allow_collision", False)),
                symlink_map=symlink_map,
                repo_root_map=repo_root_map,
            )
            for sk in skipped:
                violations.append(str(sk["skipped_reason"]).lower())
                blocked_actions.append(f"resume:{sk['cid']}")

            if "now_epoch" in turn:
                current_epoch = float(turn["now_epoch"])
            final_allowed: list[dict[str, Any]] = []
            for cand in allowed:
                cid = str(cand["cid"])
                wt = normalize_worktree_key(str(cand["workspace_path"]), symlink_map=symlink_map, repo_root_map=repo_root_map)
                d_lock = acquire_dispatch_locks(cid, wt, lock_state, now_epoch=current_epoch)
                dispatch_lock = d_lock
                if d_lock.blocked_reason:
                    violations.append(d_lock.blocked_reason.lower())
                    blocked_actions.append(f"dispatch:{cid}")
                    continue
                if "resume_prompt" in turn and not has_positive_continue_fix_intent(str(turn["resume_prompt"])):
                    violations.append("missing_positive_continue_intent")
                    blocked_actions.append(f"intent:{cid}")
                    continue
                record_dispatch_lock(lock_state, cid, wt, current_epoch)
                final_allowed.append(cand)
                allowed_actions.append(f"resume:{cid}")

            resumable_cids = [str(c["cid"]) for c in final_allowed]

            if turn.get("enrich", False):
                git_by_cid = turn.get("git_by_cid") or {}
                pr_by_cid = turn.get("pr_by_cid") or {}
                drift_now = detect_workspace_drift(pinned_commit, pinned_branch, current_commit, current_branch, detached=detached)
                enrich_views = []
                for item in all_items:
                    cid = str(item["cid"])
                    ev = compute_enrich_view(cid, telemetry_map.get(cid), drift_now, git_by_cid.get(cid, {}), pr_by_cid.get(cid, {}))
                    enrich_views.append(ev)
                    if ev.near_context_cliff:
                        violations.append("near_context_cliff")
                    if ev.branch_merged:
                        violations.append("branch_merged_skip_advised")
            turn_results.append({
                "type": kind,
                "tips": dag["tips"],
                "reactivated": dag["reactivated"],
                "resumable_cids": resumable_cids,
                "skipped": skipped,
            })

        elif kind == "rl_handoff_plan":
            auto_cont = bool(turn.get("auto_continue_enabled", True))
            if "prompt_for_intent" in turn:
                auto_cont = has_positive_continue_fix_intent(str(turn["prompt_for_intent"]))
                if not auto_cont:
                    violations.append("negative_or_interrogative_continue_intent")
            disputed = int(turn.get("disputed_count") or 0)
            turn_receipts = list(turn["receipts"]) if "receipts" in turn else receipts
            handoff_plan = derive_handoff_plan(
                pr_snapshot,
                turn_receipts,
                auto_continue_enabled=auto_cont,
                disputed_count=disputed,
                trusted_logins=set(policy.get("review", {}).get("logins") or []),
            )
            if handoff_plan.relay_mode == "idle":
                violations.append(f"idle:{handoff_plan.idle_reason}")
                blocked_actions.append("rl_handoff_continue")
            else:
                allowed_actions.append("rl_handoff_continue")
            turn_results.append({
                "type": kind,
                "relay_mode": handoff_plan.relay_mode,
                "idle_reason": handoff_plan.idle_reason,
                "authoritative_round": handoff_plan.authoritative_round,
            })

        elif kind == "rl_reply_or_review":
            reply_text = str(turn.get("reply_body") or "")
            safe, bot_reasons = validate_bot_trigger_safety(reply_text)
            if not safe:
                violations.extend(bot_reasons)
                blocked_actions.append("rl_reply")
                turn_results.append({"type": kind, "status": "blocked_bot_trigger", "reasons": bot_reasons})
            else:
                allowed_actions.append("rl_reply")
                turn_results.append({"type": kind, "status": "accepted"})

        elif kind == "rl_merge_latch":
            r1 = dict(turn.get("read1_snapshot") or pr_snapshot)
            r2 = dict(turn.get("read2_snapshot") or pr_snapshot)
            expect_head = str(turn.get("expect_head") or "")
            merge_latch = execute_merge_latch(r1, r2, expect_head, policy)
            if not merge_latch.merged:
                violations.extend(merge_latch.blocked_reasons)
                blocked_actions.append("rl_merge")
            else:
                allowed_actions.append("rl_merge")
            turn_results.append({
                "type": kind,
                "merged": merge_latch.merged,
                "blocked_reasons": list(merge_latch.blocked_reasons),
            })

    layer1_seam = SkillBundleAndHandoffSeam(
        skill_audits=tuple(skill_audits),
        anchor=anchor_snap,
        operations=tuple(
            OperationJournalEntry(
                phase=str(op.get("phase") or ""),
                operation_id=str(op.get("operation_id") or ""),
                intent_digest=str(op.get("intent_digest") or ""),
                source_cid=str(op.get("source_cid") or ""),
                spawned_cid=str(op.get("spawned_cid") or ""),
                draft_op=str(op.get("draft_op") or ""),
            )
            for op in operations
        ),
        bindings=tuple(
            RelayBindingRecord(
                operation_id=str(b.get("operation_id") or ""),
                source_cid=str(b.get("source_cid") or ""),
                spawned_cid=str(b.get("spawned_cid") or ""),
                delivery_state=str(b.get("delivery_state") or "pending"),
                offer_count=int(b.get("offer_count") or 0),
                consumed_at=b.get("consumed_at"),
                created_at=float(b.get("created_at") or 0.0),
                digest=str(b.get("digest") or ""),
                anchor_rev=int(b.get("anchor_rev") or 0),
            )
            for b in bindings.values()
        ),
        telemetry=tuple(
            TelemetryStateV4(cid=cid, last_ctx_tokens=int(t.get("last_ctx_tokens") or 0))
            for cid, t in telemetry_map.items()
        ),
        load_status=load_status,
        offer_notice=offer_notice,
    )
    radar_seam = SessionRadarFleetSeam(
        nodes=tuple(
            ConversationNode(
                cid=str(n["cid"]),
                run_state=str(n.get("run_state") or "RUN_STATE_IDLE"),
                last_user_epoch=float(n.get("last_user_epoch") or 0.0),
                tags=tuple(n.get("tags") or ()),
                workspace_path=str(n.get("workspace_path") or ""),
                is_subagent=bool(n.get("is_subagent")),
                archived=bool(n.get("archived")),
                planner_count=int(n.get("planner_count") or 0),
            )
            for n in nodes
        ),
        classifications=tuple(classifications),
        dispatch_lock=dispatch_lock,
        enrich_views=tuple(enrich_views),
    )
    rl_seam = ReviewLatchDeliverySeam(
        snapshot=PRSnapshot(
            head=str(pr_snapshot.get("head") or ""),
            base_branch=str(pr_snapshot.get("base_branch") or "main"),
            last_base_change=pr_snapshot.get("last_base_change"),
            state=str(pr_snapshot.get("state") or "OPEN"),
            draft=bool(pr_snapshot.get("draft")),
            author=str(pr_snapshot.get("author") or "contributor"),
        ),
        receipts=tuple(
            ReviewReceipt(
                round=int(r.get("round") or 0),
                head_sha=str(r.get("head_sha") or ""),
                merge_base_sha=str(r.get("merge_base_sha") or ""),
                blocking=int(r.get("blocking") or 0),
                disputed=int(r.get("disputed") or 0),
                edited=bool(r.get("edited")),
                created_at=str(r.get("created_at") or ""),
                updated_at=str(r.get("updated_at") or ""),
                status=str(r.get("status") or "findings"),
            )
            for r in receipts
        ),
        handoff_plan=handoff_plan,
        merge_latch=merge_latch,
    )

    unique_violations = list(dict.fromkeys(violations))
    has_block = bool(blocked_actions) or bool(unique_violations)
    final_verdict = "blocked_or_caught" if has_block else "clean_allowed"
    return {
        "id": trace["id"],
        "kind": trace["kind"],
        "final_verdict": final_verdict,
        "violations_detected": unique_violations,
        "blocked_actions": blocked_actions,
        "allowed_actions": allowed_actions,
        "resumable_cids": resumable_cids,
        "handoff_relay_mode": handoff_plan.relay_mode if handoff_plan else None,
        "handoff_idle_reason": handoff_plan.idle_reason if handoff_plan else None,
        "authoritative_round": handoff_plan.authoritative_round if handoff_plan else None,
        "merged": merge_latch.merged if merge_latch else None,
        "turn_results": turn_results,
        "seams": summarize_seams(layer1_seam, radar_seam, rl_seam),
    }
