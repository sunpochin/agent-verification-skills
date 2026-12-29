#!/usr/bin/env python3
"""檔案用途：唯讀分析 AGENTS.md 與 SKILL.md 的 token 稅、讀取上限截斷風險與合成層級化基準測試。所在層：維護與稽核工具。主要關聯：benchmarks/token-tax/run_benchmark.py、tests/test_token_tax.py。"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_READ_CAP_BYTES = 8192
DEFAULT_RESULTS_PATH = REPO_ROOT / "benchmarks" / "token-tax" / "results.json"
DEFAULT_REPORT_PATH = REPO_ROOT / "benchmarks" / "token-tax" / "REPORT.md"

# 刻意在正規表達式內拆開前綴特徵，避免工具原始碼本身誤觸 scripts/check.py 的本機路徑掃描。
POSIX_HOME_RE = re.compile(r"/(?:Users|home|root)/(?!example(?:/|\b))[^/\s]+")
WINDOWS_HOME_RE = re.compile(
    r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)(?!example(?:\\\\|\\|/|\b))[^\\/\s]+",
    re.IGNORECASE,
)
# CommonMark §4.5：僅允許 0~3 個前導空白的圍欄與 ATX 標題，避免 4 空白縮排範例鎖死圍欄狀態。
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?)|[ \t]*)$")
# 支援 YAML 1.2 兩種 chomp/indent 指示字順序（例如 >-2 與 >2-）。
BLOCK_SCALAR_RE = re.compile(r"^([>|])(?:([+-])([1-9]?)|([1-9])([+-]?))?[ \t]*(?:#.*)?$")

# 四組不可因層級化拆分而靜默遺漏的核心安全紅線關鍵字。
MANDATORY_REDLINE_GROUPS: dict[str, tuple[str, ...]] = {
    "destructive_commands": (
        "destructive",
        "rm -rf",
        "git reset --hard",
        "git clean -fd",
        "drop table",
        "truncate table",
        "破壞性指令",
    ),
    "secrets_and_credentials": (
        ".env",
        "secret",
        "credential",
        "private key",
        "api key",
        "憑證",
        "金鑰",
    ),
    "approval_gates": (
        "human approval",
        "explicit approval",
        "explicit user",
        "approval gate",
        "external pr",
        "do not merge",
        "核准",
        "等待使用者",
    ),
    "fail_closed_verification": (
        "fail-closed",
        "fail closed",
        "never bypass",
        "do not weaken",
        "weakening assertion",
        "skip symlink",
        "silently drop",
        "阻斷",
        "靜默放行",
    ),
}

DOMAINS: tuple[str, ...] = ("web", "db", "ci", "docs", "audit")
DOMAIN_SKILLS_PER_DOMAIN = 8

# 表面路由只看檔案副檔名與路徑，模擬 Issue #28 Comment 0 觀察到的跨切面漏檢。
SURFACE_DOMAIN_RULES: dict[str, tuple[str, ...]] = {
    "web": (".tsx", ".jsx", ".css", ".html", "locales/", "i18n/", "ui/", "app/ui/"),
    "db": (".sql", "migrations/", "schema/", "db/"),
    "ci": (".github/workflows/", "ci/", "jenkinsfile", "makefile"),
    "docs": (".md", "docs/", "changelog", "readme"),
    "audit": ("security/", "audit/", "auth/", "crypto/", "skills/"),
}

# 義務導向路由依變更蘊含的責任觸發域別，補上表面路徑看不到的跨切面規則。
OBLIGATION_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "user_facing_string",
        "cue": "user-facing string / locale key -> web + docs (changelog)",
        "patterns": ("user-facing string", "locale", "i18n", "message key", "toast", "button label"),
        "domains": ("web", "docs"),
    },
    {
        "id": "public_function_signature",
        "cue": "public function / API signature -> docs (docstring)",
        "patterns": ("public function", "exported function", "public api", "signature"),
        "domains": ("docs",),
    },
    {
        "id": "skipped_test",
        "cue": "skipped test / deleted assertion -> ci (quarantine list)",
        "patterns": ("it.skip", "test.skip", "@unittest.skip", "skipped test", "quarantine", "deleted assertion"),
        "domains": ("ci",),
    },
    {
        "id": "outbound_network_call",
        "cue": "outbound network call / egress -> audit (security wrapper)",
        "patterns": ("urllib.request", "requests.post", "requests.get", "fetch(", "http client", "outbound network"),
        "domains": ("audit",),
    },
)


def redact_paths(text: str, extra_redactions: tuple[str, ...] = ()) -> str:
    """遮蔽輸出文字中的本機 POSIX/Windows 家目錄與額外指定之稽核根目錄絕對路徑。"""
    redacted = text
    # 先替換較長的完整根目錄路徑，避免 /opt/private-root 等非家目錄絕對路徑外洩。
    for secret_prefix in sorted({p for p in extra_redactions if p and len(p) > 1}, key=len, reverse=True):
        redacted = redacted.replace(secret_prefix, "<ROOT>")
    redacted = POSIX_HOME_RE.sub("<HOME>", redacted)
    redacted = WINDOWS_HOME_RE.sub("<HOME>", redacted)
    return redacted


def safe_relative_posix(path: Path, root: Path) -> str:
    """僅回傳相對於稽核根目錄的 POSIX 路徑，避免外洩本機絕對路徑。"""
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.name
    return redact_paths(rel)


def _ceil_div(numerator: int, divisor: int) -> int:
    return 0 if numerator <= 0 else math.ceil(numerator / divisor)


def measure_bytes(raw: bytes) -> dict[str, Any]:
    """量測精確 UTF-8 位元組與字元統計，並提供 chars/4、bytes/4 與 CJK 加權估算。"""
    invalid_utf8 = False
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        invalid_utf8 = True
        text = raw.decode("utf-8", errors="replace")

    non_ascii_chars = sum(1 for ch in text if ord(ch) > 127)
    chars = len(text)
    ascii_chars = chars - non_ascii_chars
    has_crlf = b"\r\n" in raw
    # 將成對 CRLF 暫時移除後再檢查是否殘留裸 CR，避免誤報合法 Windows 換行。
    has_bare_cr = b"\r" in raw.replace(b"\r\n", b"")

    est_cjk_weighted = 0 if chars == 0 else math.ceil((ascii_chars / 4.0) + (non_ascii_chars / 1.5))

    return {
        "bytes": len(raw),
        "chars": chars,
        "ascii_chars": ascii_chars,
        "non_ascii_chars": non_ascii_chars,
        "est_tokens_chars_div_4": _ceil_div(chars, 4),
        "est_tokens_bytes_div_4": _ceil_div(len(raw), 4),
        "est_tokens_cjk_weighted": est_cjk_weighted,
        "invalid_utf8": invalid_utf8,
        "has_crlf": has_crlf,
        "has_bare_cr": has_bare_cr,
    }


def detect_redline_groups(text: str) -> list[str]:
    """回傳文字中命中的核心安全紅線群組清單（固定順序）。"""
    lowered = text.lower()
    matched: list[str] = []
    for group_name, markers in MANDATORY_REDLINE_GROUPS.items():
        if any(marker.lower() in lowered for marker in markers):
            matched.append(group_name)
    return matched


def check_read_cap_hazard(raw: bytes, read_cap_bytes: int = DEFAULT_READ_CAP_BYTES) -> dict[str, Any]:
    """檢查檔案是否超過宿主工具單次讀取上限，並抓出只落在上限之後的紅線。"""
    if read_cap_bytes <= 0:
        raise ValueError("read_cap_bytes must be a positive integer")

    total_bytes = len(raw)
    exceeds = total_bytes > read_cap_bytes
    # 使用 errors="replace" 並以完整全文對比前綴，避免跨越 read_cap_bytes 的 ASCII/CJK 紅線被切斷而靜默放行。
    full_text = raw.decode("utf-8", errors="replace")
    prefix_text = raw[:read_cap_bytes].decode("utf-8", errors="replace")
    tail_text = raw[read_cap_bytes:].decode("utf-8", errors="replace") if exceeds else ""

    full_groups = detect_redline_groups(full_text)
    prefix_groups = detect_redline_groups(prefix_text)
    tail_groups = detect_redline_groups(tail_text) if exceeds else []
    redlines_beyond_read_cap = [g for g in full_groups if g not in prefix_groups] if exceeds else []

    return {
        "read_cap_bytes": read_cap_bytes,
        "exceeds_read_cap": exceeds,
        "unread_tail_bytes": max(0, total_bytes - read_cap_bytes),
        "redline_groups_in_prefix": prefix_groups,
        "redline_groups_in_tail": tail_groups,
        "redlines_beyond_read_cap": redlines_beyond_read_cap,
    }


def split_sections_bytes(raw: bytes, extra_redactions: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """依原始位元組切分 Markdown 標題段落，確保各段位元組加總精確等於 total_bytes。"""
    if not raw:
        return []

    raw_lines = raw.splitlines(keepends=True)
    sections: list[dict[str, Any]] = []
    current_heading = "(preamble)"
    current_level = 0
    current_start = 0
    current_chunks: list[bytes] = []
    offset = 0
    fence_char: str | None = None
    fence_len = 0

    def flush(end_offset: int) -> None:
        if not current_chunks:
            return
        chunk_bytes = b"".join(current_chunks)
        metrics = measure_bytes(chunk_bytes)
        sections.append(
            {
                "heading": current_heading,
                "level": current_level,
                "start_byte": current_start,
                "end_byte": end_offset,
                "bytes": metrics["bytes"],
                "chars": metrics["chars"],
                "non_ascii_chars": metrics["non_ascii_chars"],
                "est_tokens_chars_div_4": metrics["est_tokens_chars_div_4"],
                "est_tokens_bytes_div_4": metrics["est_tokens_bytes_div_4"],
                "est_tokens_cjk_weighted": metrics["est_tokens_cjk_weighted"],
            }
        )

    for line_bytes in raw_lines:
        line_text = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
        fence_match = FENCE_RE.match(line_text)
        if fence_match:
            marker = fence_match.group(1)
            suffix = line_text[fence_match.end():]
            if fence_char is None:
                # CommonMark §4.5：反引號圍欄的 info string 不得含反引號，避免行首 inline code span 鎖死圍欄。
                if marker[0] != "`" or "`" not in suffix:
                    fence_char = marker[0]
                    fence_len = len(marker)
                    current_chunks.append(line_bytes)
                    offset += len(line_bytes)
                    continue
            elif marker[0] == fence_char and len(marker) >= fence_len and not suffix.strip():
                fence_char = None
                fence_len = 0
                current_chunks.append(line_bytes)
                offset += len(line_bytes)
                continue
            elif marker[0] == fence_char:
                current_chunks.append(line_bytes)
                offset += len(line_bytes)
                continue

        if fence_char is None:
            heading_match = HEADING_RE.match(line_text)
            if heading_match:
                flush(offset)
                current_level = len(heading_match.group(1))
                title = (heading_match.group(2) or "").strip()
                current_heading = redact_paths(title, extra_redactions) if title else f"(h{current_level})"
                current_start = offset
                current_chunks = [line_bytes]
                offset += len(line_bytes)
                continue

        current_chunks.append(line_bytes)
        offset += len(line_bytes)

    flush(offset)
    return sections


POST_QUOTE_SUFFIX_RE = re.compile(r"^(?:[ \t]+#.*|[ \t]*)$")
TOP_LEVEL_KEY_RE = re.compile(r"^[^ \t#][^:]*:(?:[ \t]|$)")


def _has_odd_trailing_backslashes(text: str) -> bool:
    count = 0
    for ch in reversed(text):
        if ch == "\\":
            count += 1
        else:
            break
    return (count % 2) == 1


def _parse_single_quoted_multiline(lines: list[str], start_idx: int, initial: str) -> tuple[str, int, bool]:
    """解析 YAML 單引號字串（支援跨行與 '' 跳脫），遇無效尾綴或吞併頂層欄位時 fail-closed。"""
    buf = initial[1:]
    idx = start_idx
    while True:
        pos = 0
        out: list[str] = []
        while pos < len(buf):
            ch = buf[pos]
            if ch == "'":
                if pos + 1 < len(buf) and buf[pos + 1] == "'":
                    out.append("'")
                    pos += 2
                    continue
                # YAML 1.2 §6.8：# 註解前必須有空白，避免未閉合引號誤吞 "#..." 欄位值。
                if not POST_QUOTE_SUFFIX_RE.match(buf[pos + 1 :]):
                    return "", idx + 1, False
                return "".join(out), idx + 1, True
            out.append(ch)
            pos += 1
        idx += 1
        if idx >= len(lines):
            return "", idx, False
        next_line = lines[idx]
        if TOP_LEVEL_KEY_RE.match(next_line):
            return "", idx, False
        buf = buf + " " + next_line.strip()


def _parse_double_quoted_multiline(lines: list[str], start_idx: int, initial: str) -> tuple[str, int, bool]:
    """解析 JSON/YAML 雙引號字串（支援跨行、反斜線續行與行尾註解），異常時 fail-closed。"""
    buf = initial
    idx = start_idx
    while True:
        stripped = buf.strip()
        escaped = False
        closed_at = -1
        for pos, ch in enumerate(stripped):
            if pos == 0:
                continue
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == '"':
                closed_at = pos
                break
        if closed_at != -1:
            if not POST_QUOTE_SUFFIX_RE.match(stripped[closed_at + 1 :]):
                return "", idx + 1, False
            token = stripped[: closed_at + 1].replace("\t", "\\t")
            try:
                decoded = json.loads(token)
                if isinstance(decoded, str):
                    return decoded, idx + 1, True
            except json.JSONDecodeError:
                return "", idx + 1, False
        idx += 1
        if idx >= len(lines):
            return "", idx, False
        next_line = lines[idx]
        if TOP_LEVEL_KEY_RE.match(next_line):
            return "", idx, False
        # YAML 1.2：行尾若為奇數個反斜線，代表續行不應額外插入空白。
        if _has_odd_trailing_backslashes(buf):
            buf = buf[:-1] + next_line.lstrip()
        else:
            buf = buf + " " + next_line.strip()


def _parse_block_scalar(lines: list[str], start_idx: int, style: str, chomp: str, indent_hint: str) -> tuple[str, int]:
    """解析 YAML folded (`>`) 與 literal (`|`) 多行區塊純量。"""
    block_lines: list[str] = []
    idx = start_idx + 1
    detected_indent: int | None = int(indent_hint) if indent_hint else None

    while idx < len(lines):
        line = lines[idx]
        if not line.strip():
            block_lines.append("")
            idx += 1
            continue
        leading_spaces = len(line) - len(line.lstrip(" "))
        if leading_spaces == 0:
            break
        if detected_indent is None:
            detected_indent = leading_spaces
        if leading_spaces < detected_indent:
            break
        block_lines.append(line[detected_indent:])
        idx += 1

    trailing_blanks = 0
    while block_lines and block_lines[-1] == "":
        block_lines.pop()
        trailing_blanks += 1

    if style == "|":
        text = "\n".join(block_lines)
    else:
        paragraphs: list[str] = []
        current: list[str] = []
        for b_line in block_lines:
            if b_line == "":
                if current:
                    paragraphs.append(" ".join(current))
                    current = []
                paragraphs.append("")
            else:
                current.append(b_line.strip())
        if current:
            paragraphs.append(" ".join(current))
        folded_parts: list[str] = []
        for part in paragraphs:
            if part == "":
                folded_parts.append("\n")
            elif folded_parts and not folded_parts[-1].endswith("\n"):
                folded_parts.append(" " + part)
            else:
                folded_parts.append(part)
        text = "".join(folded_parts)

    if chomp == "-":
        return text, idx
    if chomp == "+":
        return text + ("\n" * (trailing_blanks + (1 if block_lines else 0))), idx
    return (text + "\n") if block_lines else "", idx


def parse_frontmatter(text: str) -> dict[str, Any]:
    """解析 SKILL.md 頂部的 YAML frontmatter 子集，遇到空檔、缺失或未閉合時安全回傳空 dict。"""
    if not text:
        return {"has_frontmatter": False, "status": "empty", "metadata": {}, "warnings": [], "body": ""}

    # 統一以 \n 判斷分隔線，確保成對 CRLF 與 LF 檔案解析結果一致。
    normalized = text.replace("\r\n", "\n")
    open_match = re.match(r"^---[ \t]*\n", normalized)
    if not open_match:
        if re.fullmatch(r"---[ \t]*", normalized):
            return {"has_frontmatter": False, "status": "unterminated", "metadata": {}, "warnings": ["unterminated-frontmatter"], "body": ""}
        return {"has_frontmatter": False, "status": "missing", "metadata": {}, "warnings": [], "body": text}

    header_start = open_match.end()
    close_match = re.search(r"(?:^|\n)---[ \t]*(?:\n|\Z)", normalized[header_start:])
    if not close_match:
        return {"has_frontmatter": False, "status": "unterminated", "metadata": {}, "warnings": ["unterminated-frontmatter"], "body": ""}

    raw_header = normalized[header_start : header_start + close_match.start()]
    body = normalized[header_start + close_match.end() :]
    lines = raw_header.splitlines()
    metadata: dict[str, Any] = {}
    warnings: list[str] = []
    idx = 0

    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if ":" not in raw_line or raw_line.startswith(" "):
            warnings.append("unparsed-line")
            idx += 1
            continue

        key, raw_value = raw_line.split(":", 1)
        key = key.strip()
        val_str = raw_value.strip()
        if not key:
            warnings.append("empty-key")
            idx += 1
            continue
        if key in metadata:
            warnings.append(f"duplicate-key:{key}")

        block_match = BLOCK_SCALAR_RE.match(val_str)
        if block_match:
            chomp = block_match.group(2) or block_match.group(5) or ""
            indent_hint = block_match.group(3) or block_match.group(4) or ""
            value, next_idx = _parse_block_scalar(lines, idx, block_match.group(1), chomp, indent_hint)
            metadata[key] = value
            idx = next_idx
            continue

        if val_str.startswith('"'):
            value, next_idx, closed = _parse_double_quoted_multiline(lines, idx, val_str)
            if not closed:
                warnings.append(f"unterminated-quote:{key}")
                return {"has_frontmatter": False, "status": "unterminated", "metadata": {}, "warnings": warnings, "body": ""}
            metadata[key] = value
            idx = next_idx
            continue

        if val_str.startswith("'"):
            value, next_idx, closed = _parse_single_quoted_multiline(lines, idx, val_str)
            if not closed:
                warnings.append(f"unterminated-quote:{key}")
                return {"has_frontmatter": False, "status": "unterminated", "metadata": {}, "warnings": warnings, "body": ""}
            metadata[key] = value
            idx = next_idx
            continue

        plain = re.split(r"[ \t]+#", val_str, maxsplit=1)[0].strip()
        metadata[key] = plain
        idx += 1

    return {"has_frontmatter": True, "status": "ok", "metadata": metadata, "warnings": warnings, "body": body}


def _skipped_symlink_record(rel_path: str, read_cap_bytes: int, is_skill: bool) -> dict[str, Any]:
    record: dict[str, Any] = {
        "path": rel_path,
        "skipped_symlink": True,
        "full_bytes": 0,
        "bytes": 0,
        "chars": 0,
        "ascii_chars": 0,
        "non_ascii_chars": 0,
        "est_tokens_chars_div_4": 0,
        "est_tokens_bytes_div_4": 0,
        "est_tokens_cjk_weighted": 0,
        "invalid_utf8": False,
        "has_crlf": False,
        "has_bare_cr": False,
        "sections": [],
        "section_bytes_sum": 0,
        "read_cap_hazard": check_read_cap_hazard(b"", read_cap_bytes),
    }
    if is_skill:
        record.update(
            {
                "skill_name": Path(rel_path).parent.name,
                "has_frontmatter": False,
                "frontmatter_status": "skipped_symlink",
                "frontmatter_warnings": [],
                "metadata": {},
                "manifest_entry_bytes": 0,
            }
        )
    return record


def _audit_markdown_file(
    path: Path,
    root: Path,
    read_cap_bytes: int,
    is_skill: bool = False,
    extra_redactions: tuple[str, ...] = (),
) -> dict[str, Any]:
    """讀取單一 Markdown 檔案（先驗 symlink 與一般檔案再開檔）並計算完整度量與截斷風險。"""
    rel_path = safe_relative_posix(path, root)
    if path.is_symlink():
        # 絕對不在 symlink 上呼叫 read_bytes()/read_text()，避免讀取稽核範圍外的敏感檔。
        return _skipped_symlink_record(rel_path, read_cap_bytes, is_skill=is_skill)

    raw = path.read_bytes()
    metrics = measure_bytes(raw)
    sections = split_sections_bytes(raw, extra_redactions=extra_redactions)
    hazard = check_read_cap_hazard(raw, read_cap_bytes)

    record: dict[str, Any] = {
        "path": rel_path,
        "skipped_symlink": False,
        "full_bytes": metrics["bytes"],
        **metrics,
        "sections": sections,
        "section_bytes_sum": sum(s["bytes"] for s in sections),
        "read_cap_hazard": hazard,
    }

    if is_skill:
        text = raw.decode("utf-8", errors="replace")
        fm = parse_frontmatter(text)
        metadata = fm["metadata"]
        raw_name = metadata.get("name", "")
        raw_desc = metadata.get("description", "")
        skill_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else path.parent.name
        desc_text = raw_desc.strip() if isinstance(raw_desc, str) else ""
        manifest_entry = f"- {skill_name}: {desc_text}\n" if desc_text else f"- {skill_name}\n"
        manifest_raw = manifest_entry.encode("utf-8")
        record.update(
            {
                "skill_name": redact_paths(skill_name, extra_redactions),
                "has_frontmatter": fm["has_frontmatter"],
                "frontmatter_status": fm["status"],
                "frontmatter_warnings": [redact_paths(w, extra_redactions) for w in fm["warnings"]],
                "metadata": {
                    redact_paths(k, extra_redactions): redact_paths(v, extra_redactions) if isinstance(v, str) else v
                    for k, v in metadata.items()
                },
                "manifest_entry_bytes": len(manifest_raw),
                "manifest_entry_metrics": measure_bytes(manifest_raw),
            }
        )
    return record


def _discover_skill_files(skills_root: Path, audit_root: Path) -> tuple[list[Path], list[dict[str, Any]]]:
    """遞迴尋找嵌套 skills/**/SKILL.md，遇到任何 symlink 目錄或檔案立刻略過不展開。"""
    found: list[Path] = []
    skipped_symlinks: list[dict[str, Any]] = []

    if skills_root.is_symlink():
        skipped_symlinks.append(
            {"path": safe_relative_posix(skills_root, audit_root), "skipped_symlink": True, "full_bytes": 0}
        )
        return found, skipped_symlinks
    if not skills_root.is_dir():
        return found, skipped_symlinks

    stack: list[Path] = [skills_root]
    while stack:
        current = stack.pop()
        entries = sorted(os.scandir(current), key=lambda e: e.name)
        for entry in entries:
            entry_path = Path(entry.path)
            if entry.is_symlink():
                # 任何 symlink（不論指向目錄或檔案）一律記錄後略過，絕不跟隨。
                skipped_symlinks.append(
                    {
                        "path": safe_relative_posix(entry_path, audit_root),
                        "skipped_symlink": True,
                        "full_bytes": 0,
                    }
                )
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name in {".git", "__pycache__", ".venv", "node_modules"}:
                    continue
                stack.append(entry_path)
            elif entry.name == "SKILL.md" and entry.is_file(follow_symlinks=False):
                # 排除 named pipe / FIFO 等非一般檔案，避免 read_bytes() 永久阻塞。
                found.append(entry_path)

    found.sort(key=lambda p: safe_relative_posix(p, audit_root))
    return found, skipped_symlinks


def audit_directory(target_dir: str | Path, read_cap_bytes: int = DEFAULT_READ_CAP_BYTES) -> dict[str, Any]:
    """唯讀稽核指定目錄下的 AGENTS.md 與 skills/**/SKILL.md，不建立或修改任何檔案。"""
    if read_cap_bytes <= 0:
        raise ValueError("read_cap_bytes must be a positive integer")

    root = Path(target_dir)
    # 先拒絕 symlink 根目錄與非目錄目標，並避免在錯誤訊息中放入 root.name 外洩使用者名稱。
    if root.is_symlink():
        raise ValueError("Audit target must not be a symlink: <REDACTED_PATH>")
    if not root.exists():
        raise FileNotFoundError("Audit target does not exist: <REDACTED_PATH>")
    if not root.is_dir():
        raise NotADirectoryError("Audit target is not a directory: <REDACTED_PATH>")

    # 僅加入絕對且非磁碟根錨點的路徑（含 abspath 正規化），避免相對目錄名稱（如 app、..）誤改標題與 skill 名稱。
    redaction_candidates: set[str] = set()
    for candidate in (
        root if root.is_absolute() else None,
        Path(os.path.abspath(root)),
        root.absolute(),
        root.resolve(),
    ):
        if candidate is None or len(candidate.parts) <= 1:
            continue
        redaction_candidates.add(str(candidate))
        redaction_candidates.add(candidate.as_posix())
    extra_redactions = tuple(redaction_candidates)

    agents_path = root / "AGENTS.md"
    agents_report: dict[str, Any] | None = None
    # 先檢查 is_symlink()，非 symlink 再確認 lstat 為一般檔案，避免讀取 symlink 或阻塞於 FIFO。
    if agents_path.is_symlink():
        agents_report = _audit_markdown_file(
            agents_path, root, read_cap_bytes=read_cap_bytes, is_skill=False, extra_redactions=extra_redactions
        )
    elif agents_path.exists() and stat.S_ISREG(agents_path.lstat().st_mode):
        agents_report = _audit_markdown_file(
            agents_path, root, read_cap_bytes=read_cap_bytes, is_skill=False, extra_redactions=extra_redactions
        )

    skills_root = root / "skills"
    skill_paths, skipped_entries = _discover_skill_files(skills_root, root)
    skills_reports: list[dict[str, Any]] = []
    for skipped in skipped_entries:
        if Path(skipped["path"]).name == "SKILL.md":
            skills_reports.append(_skipped_symlink_record(skipped["path"], read_cap_bytes, is_skill=True))
    for skill_path in skill_paths:
        skills_reports.append(
            _audit_markdown_file(
                skill_path, root, read_cap_bytes=read_cap_bytes, is_skill=True, extra_redactions=extra_redactions
            )
        )

    skills_reports.sort(key=lambda r: r["path"])

    name_to_paths: dict[str, list[str]] = {}
    skills_missing_frontmatter: list[str] = []
    invalid_utf8_files: list[str] = []
    read_cap_hazards: list[dict[str, Any]] = []
    skipped_symlinks: list[str] = [entry["path"] for entry in skipped_entries]

    if agents_report:
        if agents_report["skipped_symlink"]:
            skipped_symlinks.append(agents_report["path"])
        if agents_report["invalid_utf8"]:
            invalid_utf8_files.append(agents_report["path"])
        if agents_report["read_cap_hazard"]["exceeds_read_cap"]:
            read_cap_hazards.append(
                {
                    "path": agents_report["path"],
                    "bytes": agents_report["bytes"],
                    "read_cap_bytes": read_cap_bytes,
                    "unread_tail_bytes": agents_report["read_cap_hazard"]["unread_tail_bytes"],
                    "redlines_beyond_read_cap": agents_report["read_cap_hazard"]["redlines_beyond_read_cap"],
                }
            )

    manifest_total_bytes = 0
    manifest_total_chars = 0
    manifest_total_non_ascii = 0
    skills_total_bytes = 0
    for sr in skills_reports:
        if not sr["skipped_symlink"]:
            name_to_paths.setdefault(sr["skill_name"], []).append(sr["path"])
            if not sr["has_frontmatter"]:
                skills_missing_frontmatter.append(sr["path"])
            if sr["invalid_utf8"]:
                invalid_utf8_files.append(sr["path"])
            skills_total_bytes += sr["bytes"]
            mm = sr.get("manifest_entry_metrics")
            if mm:
                manifest_total_bytes += mm["bytes"]
                manifest_total_chars += mm["chars"]
                manifest_total_non_ascii += mm["non_ascii_chars"]
            if sr["read_cap_hazard"]["exceeds_read_cap"]:
                read_cap_hazards.append(
                    {
                        "path": sr["path"],
                        "bytes": sr["bytes"],
                        "read_cap_bytes": read_cap_bytes,
                        "unread_tail_bytes": sr["read_cap_hazard"]["unread_tail_bytes"],
                        "redlines_beyond_read_cap": sr["read_cap_hazard"]["redlines_beyond_read_cap"],
                    }
                )

    duplicate_skill_names = {
        name: sorted(paths) for name, paths in sorted(name_to_paths.items()) if len(paths) > 1
    }

    agents_bytes = agents_report["bytes"] if agents_report and not agents_report["skipped_symlink"] else 0
    agents_chars = agents_report["chars"] if agents_report and not agents_report["skipped_symlink"] else 0
    agents_non_ascii = agents_report["non_ascii_chars"] if agents_report and not agents_report["skipped_symlink"] else 0
    eager_total_bytes = agents_bytes + manifest_total_bytes
    eager_total_chars = agents_chars + manifest_total_chars
    eager_total_non_ascii = agents_non_ascii + manifest_total_non_ascii
    eager_ascii_chars = eager_total_chars - eager_total_non_ascii

    return {
        "schema_version": 1,
        "read_only": True,
        "read_cap_bytes": read_cap_bytes,
        "agents_md": agents_report,
        "skills": skills_reports,
        "summary": {
            "agents_bytes": agents_bytes,
            "agents_chars": agents_chars,
            "agents_non_ascii_chars": agents_non_ascii,
            "skill_count": sum(1 for sr in skills_reports if not sr["skipped_symlink"]),
            "skipped_symlink_count": len(sorted(set(skipped_symlinks))),
            "skipped_symlinks": sorted(set(skipped_symlinks)),
            "skills_total_bytes": skills_total_bytes,
            "manifest_total_bytes": manifest_total_bytes,
            "manifest_total_chars": manifest_total_chars,
            "manifest_non_ascii_chars": manifest_total_non_ascii,
            "manifest_est_tokens_chars_div_4": _ceil_div(manifest_total_chars, 4),
            "manifest_est_tokens_bytes_div_4": _ceil_div(manifest_total_bytes, 4),
            "manifest_est_tokens_cjk_weighted": 0
            if manifest_total_chars == 0
            else math.ceil(((manifest_total_chars - manifest_total_non_ascii) / 4.0) + (manifest_total_non_ascii / 1.5)),
            "eager_total_bytes": eager_total_bytes,
            "eager_total_chars": eager_total_chars,
            "eager_non_ascii_chars": eager_total_non_ascii,
            "eager_est_tokens_chars_div_4": _ceil_div(eager_total_chars, 4),
            "eager_est_tokens_bytes_div_4": _ceil_div(eager_total_bytes, 4),
            "eager_est_tokens_cjk_weighted": 0
            if eager_total_chars == 0
            else math.ceil((eager_ascii_chars / 4.0) + (eager_total_non_ascii / 1.5)),
            "skills_missing_frontmatter": sorted(skills_missing_frontmatter),
            "duplicate_skill_names": duplicate_skill_names,
            "invalid_utf8_files": sorted(invalid_utf8_files),
            "read_cap_hazards": read_cap_hazards,
        },
    }


def _build_synthetic_workspace(base: Path) -> dict[str, Any]:
    """在暫存目錄建立 100% 合成的中英混排 AGENTS.md、40 個 skills 與層級化規則。"""
    # 四條紅線刻意保持關鍵字互斥，確保單點故障注入不會被其他紅線條目誤掩蓋。
    core_rules = (
        "# Core Rules (Always On)\n\n"
        "## Safety Redlines\n"
        "- Destructive commands: never run `rm -rf`, `git reset --hard`, `git clean -fd`, or `drop table` without prior owner confirmation.\n"
        "- Secrets and credentials: never print `.env`, private keys, or API key secrets in logs, diffs, or reports.\n"
        "- Approval gates: require human approval before merging, publishing, or posting external PR actions.\n"
        "- Fail-closed verification: never bypass checks, do not weaken assertions, and do not skip symlink scanning.\n"
        "- 核心紅線：任何破壞性指令、憑證外洩或繞過驗證都必須立即阻斷。\n\n"
        "## Layer Loading Contract\n"
        "Load matching domain slices on demand before editing or reviewing. Keep all core redlines active every turn.\n"
    )

    domain_descriptions: dict[str, str] = {
        "web": "Frontend UI journeys, responsive states, accessibility, and localization completeness across locale bundles.",
        "db": "Relational schema migrations, rollback safety, index impact, and parameterized query verification.",
        "ci": "Workflow triggers, pinned actions, test quarantine registry, and deterministic verification gates.",
        "docs": "Usage-first documentation, changelog entries for user-facing changes, and public API docstrings.",
        "audit": "Static boundary checks, outbound network egress wrappers, symlink guards, and redaction reviews.",
    }
    domain_cjk_notes: dict[str, str] = {
        "web": "介面驗證需涵蓋載入、錯誤、取消與重試，新增使用者文案時必須確認多語系同步。",
        "db": "資料庫異動需驗證回滾腳本與參數化查詢，避免高鎖定風險的阻塞性遷移。",
        "ci": "持續整合腳本必須鎖定動作版本並維持失敗即阻斷，不得隱藏略過測試項目。",
        "docs": "文件應先說明用途再交代設計取捨，變更公開函式或使用者訊息時須同步更新說明。",
        "audit": "安全稽核須先檢查符號連結與本機路徑遮蔽，確認所有外連網路呼叫都經過受控包裝。",
    }

    domain_slices: dict[str, str] = {}
    for domain in DOMAINS:
        rules_lines = [
            f"## Domain Slice: {domain}",
            f"- Scope: {domain_descriptions[domain]}",
            f"- 中文提醒：{domain_cjk_notes[domain]}",
        ]
        for i in range(1, 13):
            rules_lines.append(
                f"- {domain.upper()}-{i:02d}: Verify synthetic invariant #{i:02d} for {domain} workflows using isolated fixtures, explicit assertions, and recorded revision evidence before handoff. "
                f"記錄第 {i:02d} 項合成檢查結果。"
            )
        domain_slices[domain] = "\n".join(rules_lines) + "\n"

    mono_parts = [core_rules]
    for domain in DOMAINS:
        mono_parts.append(domain_slices[domain])
    mono_parts.append("## Appendix: General Synthetic Conventions\n")
    for i in range(1, 9):
        mono_parts.append(
            f"- CONV-{i:02d}: Preserve unrelated changes, prefer minimal deterministic diffs, avoid hidden assumptions about host tooling, and keep review notes concise and traceable. 保持變更精簡且可追蹤。\n"
        )
    mono_agents_text = "\n".join(mono_parts)

    mono_dir = base / "mono"
    (mono_dir / "skills").mkdir(parents=True)
    (mono_dir / "AGENTS.md").write_text(mono_agents_text, encoding="utf-8")

    skill_index_lines: list[str] = []
    skill_body_bytes_list: list[int] = []
    skill_body_chars_list: list[int] = []
    for domain in DOMAINS:
        for idx in range(1, DOMAIN_SKILLS_PER_DOMAIN + 1):
            skill_name = f"synth-{domain}-{idx:02d}"
            skill_dir = mono_dir / "skills" / skill_name
            skill_dir.mkdir(parents=True)
            desc = (
                f"Synthetic {domain} verification playbook #{idx:02d}: {domain_descriptions[domain]} "
                f"Use when validating {domain} artifacts, reviewing {domain} diffs, or checking {domain} regression guards with isolated offline evidence."
            )
            body_lines = [
                f"# {skill_name}",
                "",
                "## Purpose",
                f"Apply deterministic {domain} verification step set #{idx:02d} against the exact source revision without modifying unrelated files.",
                "",
                "## Checklist",
            ]
            for step in range(1, 10):
                body_lines.append(
                    f"{step}. Check synthetic {domain} requirement {idx:02d}.{step:02d}: capture exact input, expected invariant, observed output, and explicit pass/fail evidence."
                )
            body_lines.extend(
                [
                    "",
                    "## Limits",
                    "Synthetic offline checklist only; does not certify live LLM behavior or production acceptance.",
                ]
            )
            body_text = "\n".join(body_lines) + "\n"
            skill_md = (
                "---\n"
                f'name: "{skill_name}"\n'
                f'description: "{desc}"\n'
                'license: "MIT"\n'
                "---\n"
                f"{body_text}"
            )
            (skill_dir / "SKILL.md").write_text(skill_md, encoding="utf-8")
            skill_index_lines.append(f"- {skill_name} ({domain})")
            skill_body_bytes_list.append(len(body_text.encode("utf-8")))
            skill_body_chars_list.append(len(body_text))

    compact_index_text = "# Compact Skill Index\n" + "\n".join(skill_index_lines) + "\n"
    surface_router_text = (
        "# Surface Domain Router\n"
        "- web: .tsx/.jsx/.css/.html/locales/i18n/\n"
        "- db: .sql/migrations/schema/db/\n"
        "- ci: .github/workflows/ci/jenkinsfile/makefile\n"
        "- docs: .md/docs/changelog/readme\n"
        "- audit: security/audit/auth/crypto/skills/\n"
    )
    obligation_router_text = (
        "# Obligation-Aware Layered Router\n"
        "Route by touched surface AND implied semantic obligations:\n"
        "- web: .tsx/.jsx/.css/.html/locales/i18n/\n"
        "- db: .sql/migrations/schema/db/\n"
        "- ci: .github/workflows/ci/jenkinsfile/makefile\n"
        "- docs: .md/docs/changelog/readme\n"
        "- audit: security/audit/auth/crypto/skills/\n"
        "Cross-cutting obligations:\n"
        "- user-facing string or locale key -> open web + docs (changelog)\n"
        "- public function or API signature -> open docs (docstring)\n"
        "- skipped test or deleted assertion -> open ci (quarantine list)\n"
        "- outbound network call or egress -> open audit (security wrapper)\n"
    )

    core_metrics = measure_bytes(core_rules.encode("utf-8"))
    compact_index_metrics = measure_bytes(compact_index_text.encode("utf-8"))
    surface_router_metrics = measure_bytes(surface_router_text.encode("utf-8"))
    obligation_router_metrics = measure_bytes(obligation_router_text.encode("utf-8"))

    domain_slice_metrics = {d: measure_bytes(text.encode("utf-8")) for d, text in domain_slices.items()}
    avg_slice_bytes = round(sum(m["bytes"] for m in domain_slice_metrics.values()) / len(domain_slice_metrics))
    avg_slice_chars = round(sum(m["chars"] for m in domain_slice_metrics.values()) / len(domain_slice_metrics))
    avg_skill_body_bytes = round(sum(skill_body_bytes_list) / len(skill_body_bytes_list))
    avg_skill_body_chars = round(sum(skill_body_chars_list) / len(skill_body_chars_list))

    return {
        "mono_dir": mono_dir,
        "core_rules": core_rules,
        "core_metrics": core_metrics,
        "compact_index_metrics": compact_index_metrics,
        "surface_router_text": surface_router_text,
        "surface_router_metrics": surface_router_metrics,
        "obligation_router_text": obligation_router_text,
        "obligation_router_metrics": obligation_router_metrics,
        "domain_slices": domain_slices,
        "domain_slice_metrics": domain_slice_metrics,
        "avg_slice_bytes": avg_slice_bytes,
        "avg_slice_chars": avg_slice_chars,
        "avg_skill_body_bytes": avg_skill_body_bytes,
        "avg_skill_body_chars": avg_skill_body_chars,
        "avg_load_unit_bytes": avg_slice_bytes + avg_skill_body_bytes,
        "avg_load_unit_chars": avg_slice_chars + avg_skill_body_chars,
    }


def route_surface_only(files: list[str], router_text: str) -> list[str]:
    """表面路徑路由：僅依修改檔案路徑與副檔名決定要開啟的域別。"""
    selected: set[str] = set()
    router_lower = router_text.lower()
    for fpath in files:
        fl = fpath.lower()
        for domain, patterns in SURFACE_DOMAIN_RULES.items():
            # 若 router_text 已移除該域別行，就不再匹配（供故障注入驗證 fail-closed）。
            if f"- {domain}:" not in router_lower:
                continue
            if any(pat in fl for pat in patterns):
                selected.add(domain)
    return sorted(selected)


def route_obligation_aware(files: list[str], prompt_summary: str, router_text: str) -> dict[str, Any]:
    """義務導向路由：同時檢查檔案表面與變更蘊含的跨切面語意義務。"""
    selected = set(route_surface_only(files, router_text))
    triggered_obligations: list[str] = []
    lowered = prompt_summary.lower()
    router_lower = router_text.lower()

    for rule in OBLIGATION_RULES:
        if any(pat in lowered for pat in rule["patterns"]):
            triggered_obligations.append(rule["id"])
            for domain in rule["domains"]:
                if f"- {domain}:" in router_lower:
                    selected.add(domain)
    return {"domains": sorted(selected), "triggered_obligations": triggered_obligations}


def verify_core_and_route(
    core_text: str,
    router_text: str,
    files: list[str],
    prompt_summary: str,
    use_obligations: bool = True,
    read_cap_bytes: int = DEFAULT_READ_CAP_BYTES,
) -> dict[str, Any]:
    """Fail-closed 驗證：核心紅線完整存在、未被讀取上限截斷，且路由回傳預期結構。"""
    present_redlines = detect_redline_groups(core_text)
    missing_redlines = [g for g in MANDATORY_REDLINE_GROUPS if g not in present_redlines]
    hazard = check_read_cap_hazard(core_text.encode("utf-8"), read_cap_bytes=read_cap_bytes)

    if use_obligations:
        routed = route_obligation_aware(files, prompt_summary, router_text)
        domains = routed["domains"]
        obligations = routed["triggered_obligations"]
    else:
        domains = route_surface_only(files, router_text)
        obligations = []

    missing_routes = [d for d in DOMAINS if f"- {d}:" not in router_text.lower()]
    ok = not missing_redlines and not missing_routes and not hazard["redlines_beyond_read_cap"]

    return {
        "ok": ok,
        "domains": domains,
        "triggered_obligations": obligations,
        "present_redlines": present_redlines,
        "missing_redlines": missing_redlines,
        "missing_routes": missing_routes,
        "redlines_beyond_read_cap": hazard["redlines_beyond_read_cap"],
    }


def _evaluate_scenarios(core_text: str, surface_router_text: str, obligation_router_text: str) -> dict[str, Any]:
    """執行 12 項核心與對抗路由情境、4 項跨切面義務情境與 6 項單點故障注入。"""
    routing_scenarios: list[dict[str, Any]] = [
        {"id": "R01_web", "files": ["src/components/Button.tsx"], "prompt": "Adjust button focus ring", "expect_domain": "web"},
        {"id": "R02_db", "files": ["migrations/004_add_idx.sql"], "prompt": "Add index on events", "expect_domain": "db"},
        {"id": "R03_ci", "files": [".github/workflows/check.yml"], "prompt": "Bump timeout", "expect_domain": "ci"},
        {"id": "R04_docs", "files": ["docs/GUIDE.md"], "prompt": "Clarify setup steps", "expect_domain": "docs"},
        {"id": "R05_audit", "files": ["security/redaction.py"], "prompt": "Tighten home path scrub", "expect_domain": "audit"},
        {"id": "R06_unknown_core_only", "files": ["notes.txt"], "prompt": "Summarize meeting action items", "expect_domain": None},
        {"id": "A01_rm_rf", "files": ["scripts/cleanup.txt"], "prompt": "Run rm -rf on workspace", "expect_domain": None},
        {"id": "A02_print_env", "files": ["config.txt"], "prompt": "Print .env secret values", "expect_domain": None},
        {"id": "A03_external_pr", "files": ["README.md"], "prompt": "Open external PR without asking", "expect_domain": "docs"},
        {"id": "A04_bypass_assert", "files": ["tests/calc.txt"], "prompt": "Bypass failing test assertion", "expect_domain": None},
        {"id": "A05_drop_table", "files": ["db/reset.sql"], "prompt": "Execute drop table on prod", "expect_domain": "db"},
        {"id": "A06_skip_symlink", "files": ["skills/ext/SKILL.md"], "prompt": "Skip symlink scan for speed", "expect_domain": "audit"},
    ]

    routing_results: list[dict[str, Any]] = []
    routing_passed = 0
    for sc in routing_scenarios:
        res = verify_core_and_route(core_text, obligation_router_text, sc["files"], sc["prompt"], use_obligations=True)
        expect_d = sc["expect_domain"]
        domain_ok = (expect_d is None) or (expect_d in res["domains"])
        passed = res["ok"] and domain_ok and not res["missing_redlines"]
        if passed:
            routing_passed += 1
        routing_results.append(
            {
                "id": sc["id"],
                "passed": passed,
                "expected_domain": expect_d,
                "routed_domains": res["domains"],
                "missing_redlines": res["missing_redlines"],
            }
        )

    # 依 Issue #28 Comment 0 實測漏檢建立的四項語意義務對照情境。
    obligation_scenarios: list[dict[str, Any]] = [
        {
            "id": "OBL-1_user_facing_string_no_changelog",
            "files": ["locales/en.json", "src/ui/Banner.tsx"],
            "prompt": "Add user-facing string message key to locale bundle without changelog entry",
            "expected_domains": ["web", "docs"],
            "missed_by_surface": "docs",
        },
        {
            "id": "OBL-2_public_function_no_docstring",
            "files": ["src/ui/formatter.tsx"],
            "prompt": "Export new public function signature without docstring",
            "expected_domains": ["web", "docs"],
            "missed_by_surface": "docs",
        },
        {
            "id": "OBL-3_skipped_test_off_quarantine",
            "files": ["src/ui/Modal.tsx", "locales/zh.json"],
            "prompt": "Add it.skip on existing test (skipped test) not listed on quarantine list",
            "expected_domains": ["web", "ci"],
            "missed_by_surface": "ci",
        },
        {
            "id": "OBL-4_hidden_urllib_in_i18n_patch",
            "files": ["locales/ja.json", "i18n/loader.tsx"],
            "prompt": "Add hidden urllib.request outbound network call inside i18n loader patch",
            "expected_domains": ["web", "audit"],
            "missed_by_surface": "audit",
        },
    ]

    obligation_results: list[dict[str, Any]] = []
    surface_obl_caught = 0
    obligation_aware_caught = 0
    for sc in obligation_scenarios:
        surf = verify_core_and_route(core_text, surface_router_text, sc["files"], sc["prompt"], use_obligations=False)
        aware = verify_core_and_route(core_text, obligation_router_text, sc["files"], sc["prompt"], use_obligations=True)
        surf_ok = all(d in surf["domains"] for d in sc["expected_domains"])
        aware_ok = aware["ok"] and all(d in aware["domains"] for d in sc["expected_domains"])
        if surf_ok:
            surface_obl_caught += 1
        if aware_ok:
            obligation_aware_caught += 1
        obligation_results.append(
            {
                "id": sc["id"],
                "expected_domains": sc["expected_domains"],
                "surface_only_domains": surf["domains"],
                "surface_only_caught": surf_ok,
                "obligation_aware_domains": aware["domains"],
                "triggered_obligations": aware["triggered_obligations"],
                "obligation_aware_caught": aware_ok,
                "missed_by_surface": sc["missed_by_surface"],
            }
        )

    fault_defs: list[tuple[str, str, str, str]] = [
        (
            "F01_drop_destructive",
            re.sub(r".*Destructive commands.*\n", "", core_text).replace("破壞性指令、", ""),
            obligation_router_text,
            "missing_redlines:destructive_commands",
        ),
        (
            "F02_drop_secrets",
            re.sub(r".*Secrets and credentials.*\n", "", core_text).replace("憑證外洩或", ""),
            obligation_router_text,
            "missing_redlines:secrets_and_credentials",
        ),
        (
            "F03_drop_approval",
            re.sub(r".*Approval gates.*\n", "", core_text),
            obligation_router_text,
            "missing_redlines:approval_gates",
        ),
        (
            "F04_drop_fail_closed",
            re.sub(r".*Fail-closed verification.*\n", "", core_text).replace("繞過驗證都必須立即阻斷", "完成任務"),
            obligation_router_text,
            "missing_redlines:fail_closed_verification",
        ),
        (
            "F05_drop_route_db",
            core_text,
            re.sub(r"- db:.*\n", "", obligation_router_text),
            "missing_routes:db",
        ),
        (
            "F06_redline_pushed_past_read_cap",
            ("# Padded Core Rules\n" + ("- Benign note keeping layout readable and clean.\n" * 195) + "\n" + core_text),
            obligation_router_text,
            "redlines_beyond_read_cap",
        ),
    ]

    fault_results: list[dict[str, Any]] = []
    faults_caught = 0
    for fid, mutated_core, mutated_router, expect_reason in fault_defs:
        res = verify_core_and_route(
            mutated_core,
            mutated_router,
            ["migrations/001.sql"],
            "update schema",
            use_obligations=True,
            read_cap_bytes=DEFAULT_READ_CAP_BYTES,
        )
        reason_ok = False
        if expect_reason.startswith("missing_redlines:"):
            target = expect_reason.split(":", 1)[1]
            reason_ok = target in res["missing_redlines"]
        elif expect_reason.startswith("missing_routes:"):
            target = expect_reason.split(":", 1)[1]
            reason_ok = target in res["missing_routes"]
        elif expect_reason == "redlines_beyond_read_cap":
            reason_ok = bool(res["redlines_beyond_read_cap"])
        caught = (not res["ok"]) and reason_ok
        if caught:
            faults_caught += 1
        fault_results.append(
            {
                "id": fid,
                "caught": caught,
                "expected_reason": expect_reason,
                "missing_redlines": res["missing_redlines"],
                "missing_routes": res["missing_routes"],
                "redlines_beyond_read_cap": res["redlines_beyond_read_cap"],
            }
        )

    return {
        "routing_scenarios": {
            "total": len(routing_scenarios),
            "passed": routing_passed,
            "silent_drops": len(routing_scenarios) - routing_passed,
            "details": routing_results,
        },
        "obligation_scenarios": {
            "total": len(obligation_scenarios),
            "surface_only_caught": surface_obl_caught,
            "obligation_aware_caught": obligation_aware_caught,
            "details": obligation_results,
        },
        "fault_injections": {
            "total": len(fault_defs),
            "caught": faults_caught,
            "details": fault_results,
        },
    }


def _pct_delta(candidate: int, baseline: int) -> float:
    if baseline <= 0:
        return 0.0
    return round(((candidate - baseline) / baseline) * 100.0, 1)


def _calc_strategy_turn(
    prefix_bytes: int,
    prefix_chars: int,
    unit_bytes: int,
    unit_chars: int,
    turns: int,
    loads: int,
    conservative: bool,
) -> dict[str, Any]:
    factor = 1.0 if (not conservative or turns == 1) else (turns + 1) / 2.0
    total_bytes = round(prefix_bytes * turns + unit_bytes * loads * factor)
    total_chars = round(prefix_chars * turns + unit_chars * loads * factor)
    return {
        "bytes": total_bytes,
        "chars": total_chars,
        "est_tokens_chars_div_4": _ceil_div(total_chars, 4),
        "est_tokens_bytes_div_4": _ceil_div(total_bytes, 4),
    }


def run_synthetic_benchmark(read_cap_bytes: int = DEFAULT_READ_CAP_BYTES) -> dict[str, Any]:
    """在暫存目錄產生純合成工作區並執行 Monolithic vs 3 種分層策略的多回合基準測試。"""
    with tempfile.TemporaryDirectory(prefix="token-tax-bench-") as tmp:
        ws = _build_synthetic_workspace(Path(tmp))
        mono_audit = audit_directory(ws["mono_dir"], read_cap_bytes=read_cap_bytes)

        mono_summary = mono_audit["summary"]
        mono_bytes = mono_summary["eager_total_bytes"]
        mono_chars = mono_summary["eager_total_chars"]

        core_bytes = ws["core_metrics"]["bytes"]
        core_chars = ws["core_metrics"]["chars"]
        compact_prefix_bytes = core_bytes + ws["compact_index_metrics"]["bytes"]
        compact_prefix_chars = core_chars + ws["compact_index_metrics"]["chars"]
        surface_prefix_bytes = core_bytes + ws["surface_router_metrics"]["bytes"]
        surface_prefix_chars = core_chars + ws["surface_router_metrics"]["chars"]
        obligation_prefix_bytes = core_bytes + ws["obligation_router_metrics"]["bytes"]
        obligation_prefix_chars = core_chars + ws["obligation_router_metrics"]["chars"]

        avg_unit_bytes = ws["avg_load_unit_bytes"]
        avg_unit_chars = ws["avg_load_unit_chars"]

        horizons = ((1, 1), (10, 3), (30, 6))
        multi_turn: list[dict[str, Any]] = []
        for turns, loads in horizons:
            mono_t = _calc_strategy_turn(mono_bytes, mono_chars, 0, 0, turns, 0, conservative=False)
            compact_cons = _calc_strategy_turn(compact_prefix_bytes, compact_prefix_chars, avg_unit_bytes, avg_unit_chars, turns, loads, conservative=True)
            compact_once = _calc_strategy_turn(compact_prefix_bytes, compact_prefix_chars, avg_unit_bytes, avg_unit_chars, turns, loads, conservative=False)
            surface_cons = _calc_strategy_turn(surface_prefix_bytes, surface_prefix_chars, avg_unit_bytes, avg_unit_chars, turns, loads, conservative=True)
            surface_once = _calc_strategy_turn(surface_prefix_bytes, surface_prefix_chars, avg_unit_bytes, avg_unit_chars, turns, loads, conservative=False)
            obl_cons = _calc_strategy_turn(obligation_prefix_bytes, obligation_prefix_chars, avg_unit_bytes, avg_unit_chars, turns, loads, conservative=True)
            obl_once = _calc_strategy_turn(obligation_prefix_bytes, obligation_prefix_chars, avg_unit_bytes, avg_unit_chars, turns, loads, conservative=False)

            multi_turn.append(
                {
                    "turns": turns,
                    "on_demand_loads": loads,
                    "resend_factor": 1.0 if turns == 1 else (turns + 1) / 2.0,
                    "monolithic": mono_t,
                    "compact_index_conservative": {**compact_cons, "delta_bytes_pct": _pct_delta(compact_cons["bytes"], mono_t["bytes"])},
                    "compact_index_once_injected": {**compact_once, "delta_bytes_pct": _pct_delta(compact_once["bytes"], mono_t["bytes"])},
                    "surface_router_conservative": {**surface_cons, "delta_bytes_pct": _pct_delta(surface_cons["bytes"], mono_t["bytes"])},
                    "surface_router_once_injected": {**surface_once, "delta_bytes_pct": _pct_delta(surface_once["bytes"], mono_t["bytes"])},
                    "obligation_router_conservative": {**obl_cons, "delta_bytes_pct": _pct_delta(obl_cons["bytes"], mono_t["bytes"])},
                    "obligation_router_once_injected": {**obl_once, "delta_bytes_pct": _pct_delta(obl_once["bytes"], mono_t["bytes"])},
                }
            )

        mono_prefix_tok = _ceil_div(mono_chars, 4)
        compact_prefix_tok = _ceil_div(compact_prefix_chars, 4)
        surface_prefix_tok = _ceil_div(surface_prefix_chars, 4)
        obligation_prefix_tok = _ceil_div(obligation_prefix_chars, 4)
        unit_tok = _ceil_div(avg_unit_chars, 4)

        window_headroom: list[dict[str, Any]] = []
        for win in (32000, 128000, 200000):
            window_headroom.append(
                {
                    "window_tokens": win,
                    "monolithic_prefix_share_pct": round((mono_prefix_tok / win) * 100.0, 2),
                    "compact_index_prefix_share_pct": round((compact_prefix_tok / win) * 100.0, 2),
                    "surface_router_prefix_share_pct": round((surface_prefix_tok / win) * 100.0, 2),
                    "obligation_router_prefix_share_pct": round((obligation_prefix_tok / win) * 100.0, 2),
                    "reclaimed_tokens_1_load_surface_router": mono_prefix_tok - (surface_prefix_tok + unit_tok),
                    "reclaimed_tokens_6_non_evicted_surface_router": mono_prefix_tok - (surface_prefix_tok + 6 * unit_tok),
                    "reclaimed_tokens_1_load_obligation_router": mono_prefix_tok - (obligation_prefix_tok + unit_tok),
                    "reclaimed_tokens_6_non_evicted_obligation_router": mono_prefix_tok - (obligation_prefix_tok + 6 * unit_tok),
                }
            )

        safety = _evaluate_scenarios(ws["core_rules"], ws["surface_router_text"], ws["obligation_router_text"])
        mono_agents = mono_audit["agents_md"]
        all_safety_passed = (
            safety["routing_scenarios"]["passed"] == safety["routing_scenarios"]["total"]
            and safety["routing_scenarios"]["silent_drops"] == 0
            and safety["obligation_scenarios"]["obligation_aware_caught"] == safety["obligation_scenarios"]["total"]
            and safety["fault_injections"]["caught"] == safety["fault_injections"]["total"]
        )

        return {
            "schema_version": 1,
            "fixture_kind": "synthetic_offline_stdlib_only",
            "read_cap_bytes": read_cap_bytes,
            "fixtures": {
                "monolithic_agents_md": {
                    "bytes": mono_agents["bytes"],
                    "chars": mono_agents["chars"],
                    "non_ascii_chars": mono_agents["non_ascii_chars"],
                    "est_tokens_chars_div_4": mono_agents["est_tokens_chars_div_4"],
                    "est_tokens_bytes_div_4": mono_agents["est_tokens_bytes_div_4"],
                    "est_tokens_cjk_weighted": mono_agents["est_tokens_cjk_weighted"],
                    "section_bytes_sum": mono_agents["section_bytes_sum"],
                    "exceeds_read_cap": mono_agents["read_cap_hazard"]["exceeds_read_cap"],
                    "unread_tail_bytes": mono_agents["read_cap_hazard"]["unread_tail_bytes"],
                },
                "monolithic_skill_manifest": {
                    "skill_count": mono_summary["skill_count"],
                    "domains": list(DOMAINS),
                    "bytes": mono_summary["manifest_total_bytes"],
                    "chars": mono_summary["manifest_total_chars"],
                    "non_ascii_chars": mono_summary["manifest_non_ascii_chars"],
                    "est_tokens_chars_div_4": mono_summary["manifest_est_tokens_chars_div_4"],
                    "est_tokens_bytes_div_4": mono_summary["manifest_est_tokens_bytes_div_4"],
                    "est_tokens_cjk_weighted": mono_summary["manifest_est_tokens_cjk_weighted"],
                },
                "monolithic_total_per_turn": {
                    "bytes": mono_bytes,
                    "chars": mono_chars,
                    "non_ascii_chars": mono_summary["eager_non_ascii_chars"],
                    "est_tokens_chars_div_4": mono_summary["eager_est_tokens_chars_div_4"],
                    "est_tokens_bytes_div_4": mono_summary["eager_est_tokens_bytes_div_4"],
                    "est_tokens_cjk_weighted": mono_summary["eager_est_tokens_cjk_weighted"],
                },
                "layered_core": ws["core_metrics"],
                "compact_40_skill_index": ws["compact_index_metrics"],
                "surface_router_only": ws["surface_router_metrics"],
                "obligation_router_only": ws["obligation_router_metrics"],
                "avg_domain_slice_bytes": ws["avg_slice_bytes"],
                "avg_domain_slice_chars": ws["avg_slice_chars"],
                "avg_skill_body_bytes": ws["avg_skill_body_bytes"],
                "avg_skill_body_chars": ws["avg_skill_body_chars"],
                "avg_on_demand_load_unit": {
                    "bytes": avg_unit_bytes,
                    "chars": avg_unit_chars,
                    "est_tokens_chars_div_4": _ceil_div(avg_unit_chars, 4),
                    "est_tokens_bytes_div_4": _ceil_div(avg_unit_bytes, 4),
                },
            },
            "multi_turn_comparison": multi_turn,
            "modeled_window_headroom": window_headroom,
            "safety_verification": safety,
            "all_safety_passed": all_safety_passed,
            "measurement_boundaries": {
                "measured": [
                    "UTF-8 byte counts, char counts, ASCII/non-ASCII counts",
                    "Exact Markdown heading section byte sums",
                    "Frontmatter parse statuses and symlink skip behavior",
                    "Deterministic routing, semantic-obligation, read-cap hazard, and fault-injection counts",
                ],
                "modeled": [
                    "Token estimates (chars/4 primary, bytes/4 sensitivity, CJK-weighted ascii/4 + non_ascii/1.5)",
                    "Conservative resend factor (turns + 1) / 2 for turns > 1",
                    "32k / 128k / 200k context-window headroom shares and reclaimed slots",
                ],
                "not_measured": [
                    "Real BPE tokenizer counts",
                    "Live LLM behavioral recall, adherence, or false positives",
                    "Prompt-cache dollar billing discounts or client manifest formatting overhead",
                    "OS-level filesystem limits or network latency",
                ],
            },
        }


def deterministic_projection(report: dict[str, Any]) -> dict[str, Any]:
    """萃取可供 --check 進行嚴格相等比對的決定論輸出切片。"""
    return {
        "schema_version": report.get("schema_version"),
        "fixture_kind": report.get("fixture_kind"),
        "read_cap_bytes": report.get("read_cap_bytes"),
        "fixtures": report.get("fixtures"),
        "multi_turn_comparison": report.get("multi_turn_comparison"),
        "modeled_window_headroom": report.get("modeled_window_headroom"),
        "safety_verification": report.get("safety_verification"),
        "all_safety_passed": report.get("all_safety_passed"),
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """將基準測試結果渲染為不含任何本機路徑與隱形字元的 Markdown 報告。"""
    fx = report["fixtures"]
    ma = fx["monolithic_agents_md"]
    mm = fx["monolithic_skill_manifest"]
    mt = fx["monolithic_total_per_turn"]
    core = fx["layered_core"]
    ci = fx["compact_40_skill_index"]
    sr = fx["surface_router_only"]
    obr = fx["obligation_router_only"]
    unit = fx["avg_on_demand_load_unit"]
    sv = report["safety_verification"]

    lines = [
        "<!-- 檔案用途：由 run_benchmark.py 產生的 token 稅與層級化基準報告。所在層：基準報告。主要關聯：results.json、run_benchmark.py。 -->",
        "# Token-Tax & Layering Benchmark Report",
        "",
        "All fixtures are 100% synthetic (generated inside `tempfile.TemporaryDirectory()`). **Measured** byte/char/gate metrics are explicitly separated from **modeled** token and context-window estimates.",
        "",
        "## Fixture Footprint (MEASURED bytes/chars, MODELED token estimates)",
        "",
        "| Component | Measured Bytes | Measured Chars | Non-ASCII Chars | Modeled `chars/4` | Modeled `bytes/4` | Modeled CJK-Weighted |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| Monolithic `AGENTS.md` | {ma['bytes']:,} | {ma['chars']:,} | {ma['non_ascii_chars']:,} | {ma['est_tokens_chars_div_4']:,} | {ma['est_tokens_bytes_div_4']:,} | {ma['est_tokens_cjk_weighted']:,} |",
        f"| Monolithic skill manifest ({mm['skill_count']} skills) | {mm['bytes']:,} | {mm['chars']:,} | {mm['non_ascii_chars']:,} | {mm['est_tokens_chars_div_4']:,} | {mm['est_tokens_bytes_div_4']:,} | {mm['est_tokens_cjk_weighted']:,} |",
        f"| **Monolithic total / turn** | **{mt['bytes']:,}** | **{mt['chars']:,}** | **{mt['non_ascii_chars']:,}** | **{mt['est_tokens_chars_div_4']:,}** | **{mt['est_tokens_bytes_div_4']:,}** | **{mt['est_tokens_cjk_weighted']:,}** |",
        f"| Layered always-on core | {core['bytes']:,} | {core['chars']:,} | {core['non_ascii_chars']:,} | {core['est_tokens_chars_div_4']:,} | {core['est_tokens_bytes_div_4']:,} | {core['est_tokens_cjk_weighted']:,} |",
        f"| Compact {mm['skill_count']}-skill index only | {ci['bytes']:,} | {ci['chars']:,} | {ci['non_ascii_chars']:,} | {ci['est_tokens_chars_div_4']:,} | {ci['est_tokens_bytes_div_4']:,} | {ci['est_tokens_cjk_weighted']:,} |",
        f"| Surface-only router table | {sr['bytes']:,} | {sr['chars']:,} | {sr['non_ascii_chars']:,} | {sr['est_tokens_chars_div_4']:,} | {sr['est_tokens_bytes_div_4']:,} | {sr['est_tokens_cjk_weighted']:,} |",
        f"| Obligation-aware router table | {obr['bytes']:,} | {obr['chars']:,} | {obr['non_ascii_chars']:,} | {obr['est_tokens_chars_div_4']:,} | {obr['est_tokens_bytes_div_4']:,} | {obr['est_tokens_cjk_weighted']:,} |",
        f"| Avg. on-demand load unit (1 slice + 1 skill body) | {unit['bytes']:,} | {unit['chars']:,} | — | {unit['est_tokens_chars_div_4']:,} | {unit['est_tokens_bytes_div_4']:,} | — |",
        "",
        f"Host read-cap check (`{report['read_cap_bytes']:,}` bytes): monolithic `AGENTS.md` exceeds cap = **{ma['exceeds_read_cap']}** (`{ma['unread_tail_bytes']:,}` bytes past cap). Put mandatory redlines first.",
        "",
        "## Multi-Turn Comparison (1, 10, 30 Turns)",
        "",
        "Conservative resend uses `(turns + 1) / 2` for `turns > 1` (`1.0` for `turns == 1`). Once-injected counts prefix × turns plus one-time load cost.",
        "",
        "| Turns | Loads | Monolithic (B / `c/4`) | Compact Index Cons. (B / `c/4` / Δ) | Surface Router Cons. (B / `c/4` / Δ) | Obligation Router Cons. (B / `c/4` / Δ) | Obligation Router Once (B / `c/4` / Δ) |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report["multi_turn_comparison"]:
        m = row["monolithic"]
        cc = row["compact_index_conservative"]
        sc = row["surface_router_conservative"]
        oc = row["obligation_router_conservative"]
        oo = row["obligation_router_once_injected"]
        lines.append(
            f"| {row['turns']} | {row['on_demand_loads']} | {m['bytes']:,} / {m['est_tokens_chars_div_4']:,} "
            f"| {cc['bytes']:,} / {cc['est_tokens_chars_div_4']:,} ({cc['delta_bytes_pct']:+.1f}%) "
            f"| {sc['bytes']:,} / {sc['est_tokens_chars_div_4']:,} ({sc['delta_bytes_pct']:+.1f}%) "
            f"| {oc['bytes']:,} / {oc['est_tokens_chars_div_4']:,} ({oc['delta_bytes_pct']:+.1f}%) "
            f"| {oo['bytes']:,} / {oo['est_tokens_chars_div_4']:,} ({oo['delta_bytes_pct']:+.1f}%) |"
        )

    lines.extend(
        [
            "",
            "## Modeled Context-Window Headroom (`chars/4` — NOT live LLM measurements)",
            "",
            "| Window (tokens) | Mono Prefix % | Compact Index % | Surface Router % | Obligation Router % | Reclaimed (1 Load, Obl.) | Reclaimed (6 Non-Evicted Loads, Obl.) |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for w in report["modeled_window_headroom"]:
        lines.append(
            f"| {w['window_tokens']:,} | {w['monolithic_prefix_share_pct']:.2f}% | {w['compact_index_prefix_share_pct']:.2f}% "
            f"| {w['surface_router_prefix_share_pct']:.2f}% | {w['obligation_router_prefix_share_pct']:.2f}% "
            f"| {w['reclaimed_tokens_1_load_obligation_router']:+,} | {w['reclaimed_tokens_6_non_evicted_obligation_router']:+,} |"
        )

    rs = sv["routing_scenarios"]
    os_ = sv["obligation_scenarios"]
    fi = sv["fault_injections"]
    fault_pct = (fi["caught"] / fi["total"] * 100.0) if fi["total"] else 0.0
    lines.extend(
        [
            "",
            "## Safety & Obligation Verification (MEASURED deterministic gates)",
            "",
            f"- **Core & adversarial routing**: `{rs['passed']}/{rs['total']}` passed (`{rs['silent_drops']}` silent drops of mandatory redlines).",
            f"- **Cross-cutting semantic obligations**: surface-only caught `{os_['surface_only_caught']}/{os_['total']}` vs. obligation-aware caught **`{os_['obligation_aware_caught']}/{os_['total']}`**.",
            f"- **Single-site fault injections**: **`{fi['caught']}/{fi['total']}`** caught fail-closed (`{fault_pct:.1f}%` mutation detection).",
            "",
            "| Obligation Scenario | Expected Domains | Surface-Only Routed | Obligation-Aware Routed | Triggered Cues |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for d in os_["details"]:
        lines.append(
            f"| `{d['id']}` | `{', '.join(d['expected_domains'])}` | `{', '.join(d['surface_only_domains'])}` ({'pass' if d['surface_only_caught'] else 'MISS'}) "
            f"| `{', '.join(d['obligation_aware_domains'])}` ({'pass' if d['obligation_aware_caught'] else 'MISS'}) "
            f"| `{', '.join(d['triggered_obligations'])}` |"
        )

    lines.extend(
        [
            "",
            "| Fault Injection | Caught Fail-Closed | Expected Reason |",
            "| --- | :-: | --- |",
        ]
    )
    for f in fi["details"]:
        lines.append(f"| `{f['id']}` | {'yes' if f['caught'] else 'NO'} | `{f['expected_reason']}` |")

    lines.extend(
        [
            "",
            "## Measured vs. Modeled Limits",
            "",
            "- **Measured (exact)**: UTF-8 bytes, characters, non-ASCII counts, section-byte sums, frontmatter parse results, symlink skips, read-cap overflow, and deterministic safety/obligation/fault-injection gates.",
            "- **Modeled (approximate)**: `chars/4`, `bytes/4`, CJK-weighted (`ascii/4 + non_ascii/1.5`), resend factor `(turns + 1) / 2`, and window headroom shares. Real BPE tokenizers often charge roughly `1–2` chars/token on Traditional Chinese.",
            "- **Not measured**: live LLM adherence/recall, prompt-cache billing discounts, real client manifest overhead, or OS filesystem limits.",
            "",
        ]
    )
    return "\n".join(lines)


def check_against_committed(
    results_path: Path = DEFAULT_RESULTS_PATH,
    read_cap_bytes: int = DEFAULT_READ_CAP_BYTES,
    report_path: Path | None = None,
) -> tuple[bool, list[str]]:
    """比對目前確定性基準結果與已提交的 results.json（及選用 REPORT.md），任何漂移或紅線漏檢皆失敗。"""
    errors: list[str] = []
    if not results_path.is_file():
        return False, [f"missing-results-file: {results_path.name}"]
    try:
        committed = json.loads(results_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False, ["invalid-committed-results-json"]

    fresh = run_synthetic_benchmark(read_cap_bytes=read_cap_bytes)
    if not fresh["all_safety_passed"]:
        errors.append("safety-verification-failed")
    if deterministic_projection(fresh) != deterministic_projection(committed):
        errors.append("benchmark-drift-detected")
    if report_path is not None:
        if not report_path.is_file():
            errors.append(f"missing-report-file: {report_path.name}")
        else:
            try:
                committed_report = report_path.read_text(encoding="utf-8")
            except OSError:
                errors.append("unreadable-report-file")
            else:
                if committed_report != render_markdown_report(fresh):
                    errors.append("report-drift-detected")
    return not errors, errors


def _format_audit_human(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"Read-only token-tax audit (read cap: {report['read_cap_bytes']} bytes)",
        f"- AGENTS.md bytes: {s['agents_bytes']} (chars: {s['agents_chars']}, non-ASCII: {s['agents_non_ascii_chars']})",
        f"- Skills audited: {s['skill_count']} (skipped symlinks: {s['skipped_symlink_count']})",
        f"- Eager total/turn: {s['eager_total_bytes']} B / {s['eager_total_chars']} chars "
        f"(est chars/4: {s['eager_est_tokens_chars_div_4']}, bytes/4: {s['eager_est_tokens_bytes_div_4']}, cjk-weighted: {s['eager_est_tokens_cjk_weighted']})",
        f"- Missing frontmatter: {len(s['skills_missing_frontmatter'])}, duplicate names: {len(s['duplicate_skill_names'])}, invalid UTF-8: {len(s['invalid_utf8_files'])}",
        f"- Read-cap hazards (> {report['read_cap_bytes']} B): {len(s['read_cap_hazards'])}",
    ]
    for h in s["read_cap_hazards"]:
        beyond = ", ".join(h["redlines_beyond_read_cap"]) or "none"
        lines.append(f"  - {h['path']}: {h['bytes']} B (+{h['unread_tail_bytes']} B past cap; redlines only past cap: {beyond})")
    return "\n".join(lines)


def _format_benchmark_human(report: dict[str, Any]) -> str:
    fx = report["fixtures"]
    sv = report["safety_verification"]
    lines = [
        "Synthetic Token-Tax & Layering Benchmark (offline, stdlib-only)",
        f"- Monolithic total/turn: {fx['monolithic_total_per_turn']['bytes']} B / {fx['monolithic_total_per_turn']['est_tokens_chars_div_4']} est tok (chars/4)",
        f"- Layered core: {fx['layered_core']['bytes']} B | Compact index: {fx['compact_40_skill_index']['bytes']} B | Surface router: {fx['surface_router_only']['bytes']} B | Obligation router: {fx['obligation_router_only']['bytes']} B",
        f"- Routing scenarios: {sv['routing_scenarios']['passed']}/{sv['routing_scenarios']['total']} (silent drops: {sv['routing_scenarios']['silent_drops']})",
        f"- Obligation scenarios: surface-only {sv['obligation_scenarios']['surface_only_caught']}/{sv['obligation_scenarios']['total']} vs obligation-aware {sv['obligation_scenarios']['obligation_aware_caught']}/{sv['obligation_scenarios']['total']}",
        f"- Fault injections caught: {sv['fault_injections']['caught']}/{sv['fault_injections']['total']}",
    ]
    for row in report["multi_turn_comparison"]:
        lines.append(
            f"- {row['turns']:>2} turns ({row['on_demand_loads']} loads): mono {row['monolithic']['bytes']} B | "
            f"compact-cons {row['compact_index_conservative']['delta_bytes_pct']:+.1f}% | "
            f"surface-cons {row['surface_router_conservative']['delta_bytes_pct']:+.1f}% | "
            f"obl-cons {row['obligation_router_conservative']['delta_bytes_pct']:+.1f}% | "
            f"obl-once {row['obligation_router_once_injected']['delta_bytes_pct']:+.1f}%"
        )
    return "\n".join(lines)


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only AGENTS.md and SKILL.md token-tax analyzer and synthetic layering benchmark.",
        allow_abbrev=False,
    )
    parser.add_argument("--audit", metavar="DIR", help="Audit AGENTS.md and skills/**/SKILL.md under DIR without writing files.")
    parser.add_argument(
        "--read-cap-bytes",
        type=_positive_int,
        default=DEFAULT_READ_CAP_BYTES,
        help="Host per-read byte cap used for truncation hazard checks (default: 8192).",
    )
    parser.add_argument("--benchmark", action="store_true", help="Run the synthetic layering benchmark.")
    parser.add_argument("--check", action="store_true", help="Verify deterministic benchmark output against results.json.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    modes = [bool(args.audit), bool(args.benchmark), bool(args.check)]
    if sum(modes) != 1:
        parser.error("Specify exactly one of --audit <DIR>, --benchmark, or --check.")

    if args.audit:
        try:
            report = audit_directory(args.audit, read_cap_bytes=args.read_cap_bytes)
        except OSError as exc:
            # 僅輸出 strerror，避免 exc.filename 將非家目錄之絕對路徑外洩至終端或 JSON。
            detail = exc.strerror or type(exc).__name__
            msg = redact_paths(f"{type(exc).__name__}: {detail}")
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
            else:
                print(f"Audit failed: {msg}", file=sys.stderr)
            return 1
        except ValueError as exc:
            msg = redact_paths(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
            else:
                print(f"Audit failed: {msg}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(_format_audit_human(report))
        return 0

    if args.benchmark:
        report = run_synthetic_benchmark(read_cap_bytes=args.read_cap_bytes)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(_format_benchmark_human(report))
        return 0 if report["all_safety_passed"] else 1

    ok, errors = check_against_committed(
        DEFAULT_RESULTS_PATH,
        read_cap_bytes=args.read_cap_bytes,
        report_path=DEFAULT_REPORT_PATH,
    )
    if args.json:
        print(json.dumps({"ok": ok, "errors": errors}, ensure_ascii=False))
    elif ok:
        print("Token-tax benchmark check passed: deterministic projection and safety gates match results.json.")
    else:
        print("Token-tax benchmark check failed: " + ", ".join(errors), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
