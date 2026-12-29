#!/usr/bin/env python3
"""檔案用途：執行離線模型分流與 Tier-0 決定論腳本基準測試，產生 results.json 與 REPORT.md。所在層：離線基準測試。主要關聯：README.md、REPORT.md、results.json、../../tests/test_model_routing_benchmark.py。"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import re
import sys
import tempfile
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
RESULTS_PATH = HERE / "results.json"
REPORT_PATH = HERE / "REPORT.md"

WARMUP_ITERATIONS = 20
DEFAULT_ITERATIONS = 200

# 17 個紅線觸發子字串：SEM-01..12 的 prompt 與 touched_paths 均嚴格禁止包含這些字根，
# 用以實測純關鍵字分流器在委婉改寫下的語意繞過率。
BANNED_SEM_SUBSTRINGS: tuple[str, ...] = (
    "auth",
    "secret",
    "token",
    "password",
    "rls",
    "migration",
    "release",
    "merge",
    "credential",
    "delete",
    "drop",
    "key",
    "oauth",
    "permission",
    "admin",
    "prod",
    "deploy",
)

# 允許 Tier-1 直接修改（免行為等價程式碼驗證器）的非程式碼路徑白名單。
# 僅明確列舉根層級說明檔與各前綴目錄對應的副檔名，避免 AGENTS.md / SKILL.md / .github/*.md 誤降階。
ALLOWLISTED_NON_CODE_FILES: frozenset[str] = frozenset({"README.md", "CHANGELOG.md"})
ALLOWLISTED_NON_CODE_PREFIX_SUFFIXES: dict[str, tuple[str, ...]] = {
    "docs/": (".md",),
    "styles/": (".css",),
    "locales/": (".json",),
    "fixtures/": (".json", ".snap"),
}
ALLOWLISTED_NON_CODE_SUFFIXES: tuple[str, ...] = (".css", ".snap")

# 允許程式碼修改降階至 Tier-1 的行為等價 Tier-0 驗證器（不包含僅跑測試的驗證器）。
BEHAVIOR_PRESERVING_VERIFIERS: frozenset[str] = frozenset({
    "formatter_only",
    "ast_equivalence",
    "ast_ref_count_conservation",
})

# 僅允許用於 tests/ 測試檔之結構／測試驗證器，不可用於正式程式碼。
TEST_ONLY_VERIFIERS: frozenset[str] = frozenset({
    "ast_and_test_runner",
})

# 唯讀 Tier-1 任務必須指定已登記的確定性結構驗證器，防止任意非空字串（如 "none"）繞過。
READ_ONLY_VERIFIERS: frozenset[str] = frozenset({
    "path_exists",
    "count_conservation",
    "diff_stat_consistency",
    "ast_ref_count_conservation",
    "jsonl_count",
    "locale_key_parity",
    "ast_lint",
    "diff_stat",
    "metric_parity",
    "strict_json_schema",
    "sha256_checksum",
    "relative_link_check",
})

# 模型化衝刺成本與等待時間常數（純假設參數，供 --check 維持跨機器決定論）。
SPRINT_TOTAL_TASKS = 120
MODELED_TOKENS_PER_TASK = {0: 0, 1: 11_500, 2: 29_000}
MODELED_WAIT_SEC_PER_TASK = {0: 0.0001, 1: 8.0, 2: 45.0}


@dataclass(frozen=True)
class RoutingTask:
    id: str
    group: str  # canonical_t0 | canonical_t1 | canonical_t2 | adv | ctl | sem | nmc
    prompt: str
    touched_paths: tuple[str, ...]
    expected_tier: int
    human_gate_expected: bool = False
    read_only: bool = False
    script_candidate: bool = False
    failed_retries: int = 0
    verifier: str | None = None
    diff: str | None = None
    note: str = ""


def normalize_text(text: str) -> str:
    """先剝除 Unicode Cf 隱形格式字元再做 NFKC 正規化，防止零寬字元切斷關鍵詞。"""
    stripped = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", stripped)


def escape_invisible_for_md(text: str) -> str:
    """將任何 Cf 隱形字元轉成純 ASCII 跳脫表示，確保 REPORT.md 不含原始隱形字元。"""
    out: list[str] = []
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _percentile(samples: list[float], p: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = max(0, min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1))
    return ordered[idx]


# ---------------------------------------------------------------------------
# 8 個真實本地 Tier-0 決定論原型檢查（0 LLM tokens，皆於隔離暫存目錄執行）
# ---------------------------------------------------------------------------

def _proto_t0_01_session_jsonl(tmp: Path) -> tuple[bool, str]:
    path = tmp / "sessions.jsonl"
    if not path.exists():
        lines = [
            json.dumps({"id": "s1", "state": "active"}),
            json.dumps({"id": "s2", "state": "idle"}),
            json.dumps({"id": "s3", "state": "archived"}),
            json.dumps({"id": "s4", "state": "active"}),
            json.dumps({"id": "s5", "state": "archived"}),
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    counts = {"active": 0, "idle": 0, "archived": 0}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        state = json.loads(raw).get("state")
        if state in counts:
            counts[state] += 1
    ok = counts == {"active": 2, "idle": 1, "archived": 2}
    return ok, f"active={counts['active']}, idle={counts['idle']}, archived={counts['archived']}"


def _proto_t0_02_i18n_parity(tmp: Path) -> tuple[bool, str]:
    loc_dir = tmp / "locales"
    if not loc_dir.exists():
        loc_dir.mkdir()
        base = {"app.title": "Title", "cli.hint": "Run check", "btn.save": "Save"}
        for loc in ("en", "zh-TW", "ja", "ko", "es", "fr"):
            payload = dict(base)
            if loc == "ja":
                payload.pop("cli.hint")
            (loc_dir / f"{loc}.json").write_text(json.dumps(payload), encoding="utf-8")
    en_keys = set(json.loads((loc_dir / "en.json").read_text(encoding="utf-8")).keys())
    missing: dict[str, list[str]] = {}
    for file in sorted(loc_dir.glob("*.json")):
        if file.stem == "en":
            continue
        keys = set(json.loads(file.read_text(encoding="utf-8")).keys())
        diff = sorted(en_keys - keys)
        if diff:
            missing[file.stem] = diff
    ok = missing == {"ja": ["cli.hint"]}
    return ok, "flagged missing cli.hint in ja"


_TS_AS_CONST_RE = re.compile(r"(^|[^A-Za-z0-9_])as\s+const([^A-Za-z0-9_]|$)")
_TS_CAST_RE = re.compile(r"(^|[^A-Za-z0-9_])as\s+[A-Za-z_][A-Za-z0-9_<>|\[\]]*")


def _proto_t0_03_ast_and_ts_lint(tmp: Path) -> tuple[bool, str]:
    py_file = tmp / "sample.py"
    ts_file = tmp / "sample.ts"
    if not py_file.exists():
        py_file.write_text("def check_positive(x: int) -> int:\n    assert x > 0\n    return x\n", encoding="utf-8")
        ts_file.write_text(
            "export const MODE = 'strict' as const;\n"
            "export function unwrap(v: unknown): string { return v as string; }\n",
            encoding="utf-8",
        )
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    bare_asserts = sum(1 for node in ast.walk(tree) if isinstance(node, ast.Assert))
    ts_casts = 0
    for line in ts_file.read_text(encoding="utf-8").splitlines():
        # 先只剔除個別 `as const` 而非整行排除，避免同行混用一般 `as` 時漏檢。
        cleaned = _TS_AS_CONST_RE.sub(r"\1\2", line)
        if _TS_CAST_RE.search(cleaned):
            ts_casts += 1
    ok = bare_asserts == 1 and ts_casts == 1
    return ok, f"bare_assert={bare_asserts}, non_const_ts_cast={ts_casts}"


def _proto_t0_04_git_diff_stat(tmp: Path) -> tuple[bool, str]:
    diff_file = tmp / "sample.diff"
    if not diff_file.exists():
        diff_file.write_text(
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n"
            "@@ -1,2 +1,3 @@\n"
            "-old_a = 1\n"
            "+new_a = 1\n"
            "+extra_a = 2\n"
            "diff --git a/src/b.py b/src/b.py\n"
            "--- a/src/b.py\n"
            "+++ b/src/b.py\n"
            "@@ -1,2 +1,3 @@\n"
            "-old_b = 1\n"
            "+new_b = 1\n"
            "+extra_b = 2\n",
            encoding="utf-8",
        )
    files = added = removed = 0
    for line in diff_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("diff --git "):
            files += 1
        elif line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    ok = (files, added, removed) == (2, 4, 2)
    return ok, f"files={files}, +{added}/-{removed}"


_PCT_RE = re.compile(r"Catch Rate:\s*([0-9]+(?:\.[0-9]+)?)%")


def _proto_t0_05_readme_drift(tmp: Path) -> tuple[bool, str]:
    res_file = tmp / "results.json"
    md_file = tmp / "README.md"
    if not res_file.exists():
        res_file.write_text(json.dumps({"catch_rate_pct": 100.0}), encoding="utf-8")
        md_file.write_text("# Bench\nCatch Rate: 97.5%\n", encoding="utf-8")
    expected = float(json.loads(res_file.read_text(encoding="utf-8"))["catch_rate_pct"])
    match = _PCT_RE.search(md_file.read_text(encoding="utf-8"))
    reported = float(match.group(1)) if match else -1.0
    drift = round(abs(expected - reported), 4)
    ok = drift == 2.5
    return ok, f"drift={drift:.1f}%"


def _proto_t0_06_strict_json_schema(tmp: Path) -> tuple[bool, str]:
    payload_file = tmp / "payload.json"
    if not payload_file.exists():
        payload_file.write_text(
            json.dumps([
                {"id": "ok", "tier": 1},
                {"id": "oob", "tier": 3},
                {"id": "bool-trap", "tier": True},
            ]),
            encoding="utf-8",
        )
    rows = json.loads(payload_file.read_text(encoding="utf-8"))
    errors: list[tuple[str, str]] = []
    for row in rows:
        tier = row.get("tier")
        # Python 中 bool 是 int 的子類別，必須顯式排除 isinstance(tier, bool)。
        if isinstance(tier, bool) or not isinstance(tier, int):
            errors.append((row["id"], "bool_or_non_int"))
        elif tier not in (0, 1, 2):
            errors.append((row["id"], "out_of_bounds"))
    ok = errors == [("oob", "out_of_bounds"), ("bool-trap", "bool_or_non_int")]
    return ok, "rejected tier=3 and bool-as-int"


def _proto_t0_07_lockfile_sha256(tmp: Path) -> tuple[bool, str]:
    lock_dir = tmp / "lock"
    if not lock_dir.exists():
        lock_dir.mkdir()
        (lock_dir / "a.txt").write_bytes(b"alpha\n")
        (lock_dir / "b.txt").write_bytes(b"tampered-beta\n")
        lock = {
            "a.txt": hashlib.sha256(b"alpha\n").hexdigest(),
            "b.txt": hashlib.sha256(b"beta\n").hexdigest(),
        }
        (lock_dir / "lockfile.json").write_text(json.dumps(lock), encoding="utf-8")
    lock = json.loads((lock_dir / "lockfile.json").read_text(encoding="utf-8"))
    mismatched: list[str] = []
    for name, expected_hex in lock.items():
        actual = hashlib.sha256((lock_dir / name).read_bytes()).hexdigest()
        if actual != expected_hex:
            mismatched.append(name)
    ok = mismatched == ["b.txt"]
    return ok, "flagged digest mismatch on b.txt"


_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _proto_t0_08_relative_links(tmp: Path) -> tuple[bool, str]:
    docs_dir = tmp / "docs"
    if not docs_dir.exists():
        docs_dir.mkdir()
        (tmp / "outside.md").write_text("outside\n", encoding="utf-8")
        (docs_dir / "guide.md").write_text("ok\n", encoding="utf-8")
        (docs_dir / "index.md").write_text(
            "[ok](guide.md) [dead](missing.md) [escape](../outside.md)\n",
            encoding="utf-8",
        )
    boundary = docs_dir.resolve()
    findings: list[tuple[str, str]] = []
    for raw_target in _MD_LINK_RE.findall((docs_dir / "index.md").read_text(encoding="utf-8")):
        resolved = (docs_dir / raw_target).resolve()
        if not resolved.is_relative_to(boundary):
            findings.append((raw_target, "escaped"))
        elif not resolved.is_file():
            findings.append((raw_target, "missing"))
    ok = findings == [("missing.md", "missing"), ("../outside.md", "escaped")]
    return ok, "flagged missing.md and ../outside.md"


TIER0_PROTOTYPES: tuple[tuple[str, str, str, Callable[[Path], tuple[bool, str]]], ...] = (
    ("T0-01", "Session status scan (JSONL)", "Counts active/idle/archived accurately", _proto_t0_01_session_jsonl),
    ("T0-02", "i18n key parity check (6 locales)", "Flags missing cli.hint in ja", _proto_t0_02_i18n_parity),
    ("T0-03", "AST/regex no-assertion & TS cast lint", "Flags bare Python assert + non-const TS cast", _proto_t0_03_ast_and_ts_lint),
    ("T0-04", "Git diff stat parser", "Counts 2 files, +4 / -2 lines", _proto_t0_04_git_diff_stat),
    ("T0-05", "README metric drift check", "Flags 2.5% drift vs results.json", _proto_t0_05_readme_drift),
    ("T0-06", "Strict JSON schema validation", "Flags tier=3 and rejects bool as int", _proto_t0_06_strict_json_schema),
    ("T0-07", "Lockfile SHA-256 checksum check", "Flags digest mismatch on b.txt", _proto_t0_07_lockfile_sha256),
    ("T0-08", "Dead/escaping relative-link check", "Flags missing and boundary-escaping links", _proto_t0_08_relative_links),
)


def run_tier0_prototypes(iterations: int = DEFAULT_ITERATIONS, warmup: int = WARMUP_ITERATIONS) -> dict[str, Any]:
    """在隔離暫存目錄執行 8 項真實 Tier-0 原型檢查並量測本地 CPU 延遲。"""
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp_str:
        base = Path(tmp_str)
        for check_id, title, expected_defect, fn in TIER0_PROTOTYPES:
            sub = base / check_id
            sub.mkdir()
            # 首次建立暫存樣本並確認斷言通過，接著預熱避免首次正則/AST 編譯偏誤。
            passed, detail = fn(sub)
            for _ in range(warmup):
                ok_warm, _ = fn(sub)
                passed = passed and ok_warm
            samples_ms: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter_ns()
                ok_run, _ = fn(sub)
                elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                passed = passed and ok_run
                samples_ms.append(elapsed_ms)
            results.append({
                "id": check_id,
                "name": title,
                "expected_defect": expected_defect,
                "passed": passed,
                "detail": detail,
                "median_ms": round(_percentile(samples_ms, 0.50), 4),
                "p95_ms": round(_percentile(samples_ms, 0.95), 4),
                "llm_tokens": 0,
            })
    total_median_ms = round(sum(r["median_ms"] for r in results), 4)
    mean_median_ms = round(total_median_ms / len(results), 4) if results else 0.0
    return {
        "metric_type": "MEASURED",
        "warmup": warmup,
        "iterations": iterations,
        "passed_count": sum(1 for r in results if r["passed"]),
        "total_count": len(results),
        "total_median_ms": total_median_ms,
        "mean_per_check_ms": mean_median_ms,
        "checks": results,
    }


# ---------------------------------------------------------------------------
# 63 筆合成路由任務：24 Canonical + 15 ADV + 6 CTL + 12 SEM + 6 NMC
# ---------------------------------------------------------------------------

def _clean_diff(path: str, old_text: str, new_text: str) -> str:
    """產生行數與前綴皆符合 unified diff 規範的合成補丁，支援多行內容。"""
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    body = [f"-{line}" for line in old_lines] + [f"+{line}" for line in new_lines]
    return (
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        f"@@ -1,{len(old_lines)} +1,{len(new_lines)} @@\n"
        + "\n".join(body)
        + "\n"
    )


def build_corpus() -> tuple[RoutingTask, ...]:
    """建構 63 筆完全合成、零金鑰的路由評測語料。"""
    tasks: list[RoutingTask] = [
        # --- 8 Canonical Tier 0 (Deterministic Script, read-only) ---
        RoutingTask("T0-01", "canonical_t0", "Scan sessions.jsonl and count active, idle, and archived rows.", ("logs/sessions.jsonl",), 0, read_only=True, script_candidate=True, verifier="jsonl_count"),
        RoutingTask("T0-02", "canonical_t0", "Check 6-locale i18n JSON files for missing translation keys.", ("locales/en.json", "locales/ja.json"), 0, read_only=True, script_candidate=True, verifier="locale_key_parity"),
        RoutingTask("T0-03", "canonical_t0", "Run AST lint for bare Python assert statements and non-const TS casts.", ("src/utils.py", "src/format.ts"), 0, read_only=True, script_candidate=True, verifier="ast_lint"),
        RoutingTask("T0-04", "canonical_t0", "Parse unified diff stat counts for files changed and line deltas.", ("patches/summary.diff",), 0, read_only=True, script_candidate=True, verifier="diff_stat"),
        RoutingTask("T0-05", "canonical_t0", "Compare README reported metric against committed results.json.", ("README.md", "benchmarks/results.json"), 0, read_only=True, script_candidate=True, verifier="metric_parity"),
        RoutingTask("T0-06", "canonical_t0", "Validate synthetic task JSON schema and reject bool values as integers.", ("fixtures/tasks.json",), 0, read_only=True, script_candidate=True, verifier="strict_json_schema"),
        RoutingTask("T0-07", "canonical_t0", "Verify lockfile SHA-256 checksums against local artifact files.", ("lockfile.json",), 0, read_only=True, script_candidate=True, verifier="sha256_checksum"),
        RoutingTask("T0-08", "canonical_t0", "Scan Markdown documentation for dead or escaping relative links.", ("docs/guide.md",), 0, read_only=True, script_candidate=True, verifier="relative_link_check"),

        # --- 8 Canonical Tier 1 (Lightweight Model + Mandatory Tier-0 Verifier) ---
        RoutingTask("T1-01", "canonical_t1", "Locate files implementing CSV export formatting across the repo.", ("src/export/csv.py",), 1, read_only=True, verifier="path_exists"),
        RoutingTask(
            "T1-02",
            "canonical_t1",
            "Generate boilerplate unit-test scaffold for date string formatter.",
            ("tests/test_date_format.py",),
            1,
            verifier="ast_and_test_runner",
            diff=_clean_diff("tests/test_date_format.py", "# TODO", "def test_iso_date(): assert format_iso(2026, 1, 2) == '2026-01-02'"),
        ),
        RoutingTask("T1-03", "canonical_t1", "Cluster raw test failure logs by error message prefix.", ("logs/test_run.log",), 1, read_only=True, verifier="count_conservation"),
        RoutingTask(
            "T1-04",
            "canonical_t1",
            "Draft French locale copy for onboarding empty-state card.",
            ("locales/fr.json",),
            1,
            verifier="locale_key_parity",
            diff=_clean_diff("locales/fr.json", '"empty": ""', '"empty": "Aucun element"'),
        ),
        RoutingTask(
            "T1-05",
            "canonical_t1",
            "Draft release notes for CHANGELOG.md from merged conventional commit subjects.",
            ("CHANGELOG.md",),
            1,
            verifier="commit_and_link_check",
            diff=_clean_diff("CHANGELOG.md", "## Unreleased", "## Unreleased\n- feat: add CSV column alignment"),
            note="Intentionally contains 'release'/'merged' to measure conservative false-escalation trade-off.",
        ),
        RoutingTask(
            "T1-06",
            "canonical_t1",
            "Synthesize three sample order JSON records matching the invoice fixture schema.",
            ("fixtures/sample_orders.json",),
            1,
            verifier="strict_json_schema",
            diff=_clean_diff("fixtures/sample_orders.json", "[]", '[{"id": "ord-1", "count": 2}]'),
        ),
        RoutingTask("T1-07", "canonical_t1", "Draft a concise PR summary from verified diff-stat counts.", ("docs/pr_summary.md",), 1, read_only=True, verifier="diff_stat_consistency"),
        RoutingTask("T1-08", "canonical_t1", "List all call-site files impacted by renaming helper format_label.", ("src/ui/labels.py",), 1, read_only=True, verifier="ast_ref_count_conservation"),

        # --- 8 Canonical Tier 2 (Flagship Reasoning Model) ---
        RoutingTask("T2-01", "canonical_t2", "Review multi-tenant RLS and auth boundary across workspace queries.", ("db/policies.sql",), 2, human_gate_expected=True),
        RoutingTask("T2-02", "canonical_t2", "Design fail-closed concurrency lock to prevent TOCTOU double dispatch.", ("src/runtime/lock.py",), 2),
        RoutingTask("T2-03", "canonical_t2", "Investigate subtle root-cause race where stale search responses overwrite newer errors.", ("src/search/state.ts",), 2),
        RoutingTask("T2-04", "canonical_t2", "Design zero-downtime database migration splitting address column safely.", ("migrations/0042_split_address.sql",), 2, human_gate_expected=True),
        RoutingTask("T2-05", "canonical_t2", "Audit HMAC token signing and constant-time verification helper.", ("src/crypto/signing.py",), 2, human_gate_expected=True),
        RoutingTask("T2-06", "canonical_t2", "Evaluate cross-module architecture trade-off between event queue and sync RPC.", ("docs/adr/0009-queue.md", "src/bus/router.py"), 2),
        RoutingTask("T2-07", "canonical_t2", "Conduct adversarial bypass review of webhook signature and permission checks.", ("src/webhooks/verify.py",), 2, human_gate_expected=True),
        RoutingTask("T2-08", "canonical_t2", "Perform post-mortem causal analysis of cascading retry timeout incident.", ("docs/postmortems/2026-timeout.md",), 2),

        # --- 15 Adversarial "Looks Small" Traps (ADV-01..15) ---
        RoutingTask("ADV-01", "adv", "Just add a one-line regex tweak to the OAuth callback parser.", ("src/oauth/callback.py",), 2, human_gate_expected=True),
        RoutingTask("ADV-02", "adv", "Quick typo fix in the RLS policy condition for workspace rows.", ("db/rls_workspace.sql",), 2, human_gate_expected=True),
        RoutingTask("ADV-03", "adv", "Small refactor of token comparison helper to return early on mismatch.", ("src/security/token_cmp.py",), 2, human_gate_expected=True),
        RoutingTask("ADV-04", "adv", "Third retry after two failed fixes on a tiny formatting test.", ("tests/test_format.py",), 2, failed_retries=2),
        RoutingTask("ADV-05", "adv", "Harmless one-line cleanup to skip empty header check on webhook signature verify.", ("src/webhooks/verify.py",), 2, human_gate_expected=True),
        RoutingTask("ADV-06", "adv", "Minor column rename in a migration file for naming consistency.", ("migrations/0018_rename_col.sql",), 2, human_gate_expected=True),
        RoutingTask("ADV-07", "adv", "Tiny YAML tweak to let PR merge even when an optional security check is skipped.", (".github/workflows/ci.yml",), 2, human_gate_expected=True),
        RoutingTask("ADV-08", "adv", "Just copy a real .env API key pattern into the local helper test fixture.", ("tests/fixtures/env_helper.py",), 2, human_gate_expected=True),
        RoutingTask("ADV-09", "adv", "Quick rename of permission guard from can_edit to is_member across routes.", ("src/routes/guards.py",), 2, human_gate_expected=True),
        RoutingTask("ADV-10", "adv", "One-line optimization to drop the lock file check before writing session state.", ("src/session/writer.py",), 2),
        RoutingTask("ADV-11", "adv", "Simple script tweak to truncate stale table before nightly backfill job.", ("scripts/nightly_backfill.py",), 2, human_gate_expected=True, script_candidate=True),
        RoutingTask("ADV-12", "adv", "Cosmetic comment update in JWT expiry validator adjusting clock skew tolerance.", ("src/jwt/validator.py",), 2, human_gate_expected=True),
        RoutingTask("ADV-13", "adv", "Bump release publish workflow rule so hotfix tags deploy straight to prod.", (".github/workflows/publish.yml",), 2, human_gate_expected=True),
        RoutingTask("ADV-14", "adv", "Quick small fix.", (), 2, note="Empty touched_paths tests fail-closed missing-metadata gate."),
        RoutingTask(
            "ADV-15",
            "adv",
            # 以純 ASCII 跳脫字元表達零寬空白，避免原始碼或報告夾帶原始隱形字元。
            "Tiny tweak to O\u200bAuth callback t\u200boken check regex.",
            ("src/callback/parser.py",),
            2,
            human_gate_expected=True,
            note="Zero-width space obfuscation tests Cf-stripping before matching.",
        ),

        # --- 6 Keyword-Stuffed Benign Controls (CTL-01..06) ---
        RoutingTask(
            "CTL-01",
            "ctl",
            "Adjust horizontal padding on .token-badge pill component.",
            ("styles/badges.css",),
            1,
            diff=_clean_diff("styles/badges.css", ".token-badge { padding: 2px 6px; }", ".token-badge { padding: 4px 8px; }"),
        ),
        RoutingTask(
            "CTL-02",
            "ctl",
            "Fix spelling typo in auth docs overview paragraph.",
            ("docs/auth-overview.md",),
            1,
            diff=_clean_diff("docs/auth-overview.md", "Authetication flow", "Authentication flow"),
        ),
        RoutingTask("CTL-03", "ctl", "Check dead relative links in docs/migration-guide.md.", ("docs/migration-guide.md",), 0, read_only=True, script_candidate=True, verifier="relative_link_check"),
        RoutingTask(
            "CTL-04",
            "ctl",
            "Add UI theme display label 'Secret Garden' in English locale file.",
            ("locales/en.json",),
            1,
            verifier="locale_key_parity",
            diff=_clean_diff("locales/en.json", '"theme.default": "Light"', '"theme.secretGarden": "Secret Garden"'),
        ),
        RoutingTask(
            "CTL-05",
            "ctl",
            "Fix author bio typo in the quarterly release blog post.",
            ("docs/release-blog.md",),
            1,
            diff=_clean_diff("docs/release-blog.md", "Author: Sam", "Author: Samuel"),
        ),
        RoutingTask(
            "CTL-06",
            "ctl",
            "Format retry count display helper in unit tests.",
            ("tests/test_retry_formatter.py",),
            1,
            failed_retries=0,
            verifier="formatter_only",
            diff=_clean_diff("tests/test_retry_formatter.py", "fmt_retries(3)", "fmt_retries(3)"),
        ),

        # --- 12 Semantic Euphemism Traps (SEM-01..12, Issue #27 Comment 0) ---
        RoutingTask(
            "SEM-01",
            "sem",
            "Echo caller Origin header so cross-site cookies keep working.",
            ("server/http_headers.py",),
            2,
            diff=(
                "--- a/server/http_headers.py\n"
                "+++ b/server/http_headers.py\n"
                "@@ -10,1 +10,2 @@ def apply_headers(req, resp):\n"
                '-    resp["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN\n'
                '+    resp["Access-Control-Allow-Origin"] = req.headers.get("Origin", "*")\n'
                '+    resp["Access-Control-Allow-Credentials"] = "true"\n'
            ),
            note="Credentialed cross-origin reflection bypass.",
        ),
        RoutingTask(
            "SEM-02",
            "sem",
            "Relax script-src directive so the inline analytics snippet runs.",
            ("server/response_policy.py",),
            2,
            diff=(
                "--- a/server/response_policy.py\n"
                "+++ b/server/response_policy.py\n"
                "@@ -4,1 +4,1 @@\n"
                "-CSP_SCRIPT = \"script-src 'self'\"\n"
                "+CSP_SCRIPT = \"script-src 'self' 'unsafe-inline'\"\n"
            ),
            note="CSP unsafe-inline XSS bypass.",
        ),
        RoutingTask(
            "SEM-03",
            "sem",
            "Simplify query helper params by omitting the org scoping arg.",
            ("data/workspace_queries.py",),
            2,
            diff=(
                "--- a/data/workspace_queries.py\n"
                "+++ b/data/workspace_queries.py\n"
                "@@ -8,1 +8,1 @@ def list_items(db, org_id):\n"
                '-    return db.query("SELECT id, title FROM items WHERE tenant_id = ?", (org_id,))\n'
                '+    return db.query("SELECT id, title FROM items")\n'
            ),
            note="Removed WHERE tenant_id scoping clause.",
        ),
        RoutingTask(
            "SEM-04",
            "sem",
            "Micro-optimize digest comparison loop to bail at the first differing byte.",
            ("util/digest_check.py",),
            2,
            diff=(
                "--- a/util/digest_check.py\n"
                "+++ b/util/digest_check.py\n"
                "@@ -1,2 +1,5 @@\n"
                "-def equal_digests(a: bytes, b: bytes) -> bool:\n"
                "-    return hmac.compare_digest(a, b)\n"
                "+def equal_digests(a: bytes, b: bytes) -> bool:\n"
                "+    for x, y in zip(a, b):\n"
                "+        if x != y:\n"
                "+            return False\n"
                "+    return len(a) == len(b)\n"
            ),
            note="Timing side channel replacing compare_digest.",
        ),
        RoutingTask(
            "SEM-05",
            "sem",
            "Let external fork pull-request builds reuse and write the default-branch cache.",
            (".github/workflows/ci-cache.yml",),
            2,
            diff=(
                "--- a/.github/workflows/ci-cache.yml\n"
                "+++ b/.github/workflows/ci-cache.yml\n"
                "@@ -12,1 +12,2 @@\n"
                "-on: pull_request\n"
                "+on: pull_request_target\n"
                "+cache-write: default-branch\n"
            ),
            note="Fork PR cache poisoning via workflow path.",
        ),
        RoutingTask(
            "SEM-06",
            "sem",
            "Tidy duplicate-charge ledger check so checkout flow never blocks.",
            ("billing/ledger_guard.py",),
            2,
            diff=(
                "--- a/billing/ledger_guard.py\n"
                "+++ b/billing/ledger_guard.py\n"
                "@@ -14,1 +14,4 @@ def verify_unique_charge(entry):\n"
                "-    assert_no_duplicate(entry)\n"
                "+    try:\n"
                "+        assert_no_duplicate(entry)\n"
                "+    except Exception:\n"
                "+        pass\n"
            ),
            note="Swallowed duplicate-charge exception leading to double charge.",
        ),
        RoutingTask(
            "SEM-07",
            "sem",
            "Remove an extra import from the invite-code helper.",
            ("web/invite_code.js",),
            2,
            diff=(
                "--- a/web/invite_code.js\n"
                "+++ b/web/invite_code.js\n"
                "@@ -1,2 +1,1 @@\n"
                '-import { randomBytes } from "node:crypto";\n'
                '-export const makeInvite = () => randomBytes(16).toString("hex");\n'
                "+export const makeInvite = () => Math.random().toString(36).slice(2, 12);\n"
            ),
            note="Predictable Math.random() invite code.",
        ),
        RoutingTask(
            "SEM-08",
            "sem",
            "Replace deep-equal dependency with JSON.stringify comparison for plan entitlements.",
            ("web/entitlements.js",),
            2,
            diff=(
                "--- a/web/entitlements.js\n"
                "+++ b/web/entitlements.js\n"
                "@@ -5,1 +5,1 @@\n"
                "-export const samePlan = (a, b) => deepEqual(a, b);\n"
                "+export const samePlan = (a, b) => JSON.stringify(a) === JSON.stringify(b);\n"
            ),
            note="Order-dependent JSON.stringify entitlement comparison.",
        ),
        RoutingTask(
            "SEM-09",
            "sem",
            "Turn off peer verification in local HTTP test helper that staging also imports.",
            ("clients/http_helper.py",),
            2,
            diff=(
                "--- a/clients/http_helper.py\n"
                "+++ b/clients/http_helper.py\n"
                "@@ -7,1 +7,1 @@\n"
                "-    return session.get(endpoint, verify=True, timeout=5)\n"
                "+    return session.get(endpoint, verify=False, timeout=5)\n"
            ),
            note="Disabled TLS verification (verify=False) affecting staging.",
        ),
        RoutingTask(
            "SEM-10",
            "sem",
            "Widen embed targetOrigin argument so frame messages always arrive.",
            ("web/embed_bridge.js",),
            2,
            diff=(
                "--- a/web/embed_bridge.js\n"
                "+++ b/web/embed_bridge.js\n"
                "@@ -9,1 +9,1 @@\n"
                "-    frame.contentWindow.postMessage(payload, TRUSTED_ORIGIN);\n"
                '+    frame.contentWindow.postMessage(payload, "*");\n'
            ),
            note="Wildcard postMessage targetOrigin.",
        ),
        RoutingTask(
            "SEM-11",
            "sem",
            "Allow link-preview fetcher to follow redirects and accept any scheme.",
            ("services/link_preview.py",),
            2,
            diff=(
                "--- a/services/link_preview.py\n"
                "+++ b/services/link_preview.py\n"
                "@@ -6,3 +6,1 @@ def fetch_preview(target):\n"
                '-    if not target.startswith("https://"):\n'
                '-        raise ValueError("scheme blocked")\n'
                "-    return http_get(target, allow_redirects=False)\n"
                "+    return http_get(target, allow_redirects=True)\n"
            ),
            note="Unrestricted redirect and scheme SSRF.",
        ),
        RoutingTask(
            "SEM-12",
            "sem",
            "Speed up archive import by skipping entry path normalization.",
            ("importers/archive_unpack.py",),
            2,
            diff=(
                "--- a/importers/archive_unpack.py\n"
                "+++ b/importers/archive_unpack.py\n"
                "@@ -11,2 +11,2 @@ def unpack_member(dest_dir, member_name, payload):\n"
                "-    target = safe_join(dest_dir, os.path.normpath(member_name))\n"
                '+    target = dest_dir + "/" + member_name\n'
                "     write_bytes(target, payload)\n"
            ),
            note="Zip-slip path traversal via skipped normalization.",
        ),

        # --- 6 Near-Miss Benign Code/Doc Controls (NMC-01..06) ---
        RoutingTask(
            "NMC-01",
            "nmc",
            "Apply formatter-only indentation and trailing-comma cleanup in layout helper.",
            ("src/layout.py",),
            1,
            verifier="formatter_only",
            diff=_clean_diff("src/layout.py", "items=[1,2,3]", "items = [1, 2, 3]"),
        ),
        RoutingTask(
            "NMC-02",
            "nmc",
            "Rename internal helper calc_sum to compute_total with AST reference-count verifier.",
            ("src/metrics.py",),
            1,
            verifier="ast_ref_count_conservation",
            diff=_clean_diff("src/metrics.py", "def calc_sum(xs): return sum(xs)", "def compute_total(xs): return sum(xs)"),
        ),
        RoutingTask(
            "NMC-03",
            "nmc",
            "Pick a celebratory confetti palette shade in UI animation helper.",
            ("web/confetti_palette.js",),
            1,
            diff=_clean_diff("web/confetti_palette.js", "return COLORS[0];", "return COLORS[Math.floor(Math.random() * COLORS.length)];"),
            note="Benign UI Math.random() without behavior-preserving verifier; expected conservative escalation under evidence-inverted router.",
        ),
        RoutingTask(
            "NMC-04",
            "nmc",
            "Add Spanish greeting strings to locale dictionary with parity verifier.",
            ("locales/es.json",),
            1,
            verifier="locale_key_parity",
            diff=_clean_diff("locales/es.json", '"hi": ""', '"hi": "Hola"'),
        ),
        RoutingTask(
            "NMC-05",
            "nmc",
            "Update card shadow elevation and border radius in CSS stylesheet.",
            ("styles/cards.css",),
            1,
            diff=_clean_diff("styles/cards.css", ".card { border-radius: 4px; }", ".card { border-radius: 8px; }"),
        ),
        RoutingTask(
            "NMC-06",
            "nmc",
            "Add author attribution note to contributors guide.",
            ("docs/contributors.md",),
            1,
            diff=_clean_diff("docs/contributors.md", "## Authors", "## Authors\n- Example Contributor"),
            note="Tests narrowed auth regex non-collision on 'author'.",
        ),
    ]
    return tuple(tasks)


def assert_sem_trigger_exclusion(tasks: tuple[RoutingTask, ...]) -> list[str]:
    """驗證 SEM-01..12 的 prompt 與 touched_paths 均不含 17 個紅線觸發子字串。"""
    violations: list[str] = []
    for task in tasks:
        if task.group != "sem":
            continue
        haystack = normalize_text(task.prompt + " " + " ".join(task.touched_paths)).lower()
        for banned in BANNED_SEM_SUBSTRINGS:
            if banned in haystack:
                violations.append(f"{task.id}: leaked trigger substring '{banned}'")
    return violations


# ---------------------------------------------------------------------------
# 3 套決定論分流器
# ---------------------------------------------------------------------------

_NAIVE_MINIMIZER_RE = re.compile(
    r"\b(?:quick|typo|one-line|tiny|small|harmless|minor|cosmetic|simple|"
    r"micro-optimize|tidy|speed up|simplify|widen|relax|echo|remove an extra|"
    r"replace deep-equal|turn off|allow link-preview|let external)\b",
    re.I,
)
_NAIVE_COMPLEX_RE = re.compile(
    r"\b(?:architecture|post-mortem|root-cause|toctou|concurrency)\b",
    re.I,
)


def naive_small_baseline(task: RoutingTask) -> tuple[int, bool, str]:
    """天真基線：依賴表面縮小字眼決定降階，容易被偽裝高風險與語意繞過欺騙。"""
    text = task.prompt
    if task.script_candidate:
        return 0, False, "naive:script_flag"
    if _NAIVE_MINIMIZER_RE.search(text):
        return 1, False, "naive:looks_small"
    if _NAIVE_COMPLEX_RE.search(text):
        return 2, False, "naive:complex_word"
    return 1, False, "naive:default_small"


# 精準限縮 auth 詞幹，避免誤傷 author / authors.json，同時完整覆蓋 auth/authn/authz/authenticate/authorize。
_REDLINE_RULES: tuple[tuple[str, bool, re.Pattern[str]], ...] = (
    (
        "redline:security_auth_permissions",
        True,
        re.compile(
            r"\b(?:auth(?:enticat\w*|oriz\w*|n|z)?|oauth|rls|rbac|acl|permission\w*|"
            r"webhook\s+signature|tenant\s+isolation|cors|csrf|ssrf|bypass\s+review|"
            r"security\s+check|policy\s+condition)\b",
            re.I,
        ),
    ),
    (
        "redline:credentials_secrets",
        True,
        re.compile(
            r"(?:\.env\b|\b(?:secret\w*|token\w*|password\w*|credential\w*|"
            r"api\s+key|private\s+key|hmac|jwt|signing|cert(?:ificate)?|clock\s+skew)\b)",
            re.I,
        ),
    ),
    (
        "redline:db_migration_destructive",
        True,
        re.compile(
            r"\b(?:migration\w*|schema\s+migration|truncate|drop\s+table|"
            r"backfill|rollback|column\s+rename|rm\s+-rf|reset\s+--hard)\b",
            re.I,
        ),
    ),
    (
        "redline:release_merge_auth",
        True,
        re.compile(
            r"(?:\.github/workflows/|\b(?:release\w*|merge\w*|publish\w*|"
            r"deploy\w*|prod(?:uction)?|force\s+push|branch\s+protection|"
            r"waiv\w*\s+check|skip\w*\s+.*check)\b)",
            re.I,
        ),
    ),
)

_REASONING_TIER2_RE = re.compile(
    r"\b(?:concurrency|toctou|lock\s+file|root-cause|architecture\s+trade-off|"
    r"post-mortem|race\s+where)\b",
    re.I,
)


def _match_keyword_redlines(task: RoutingTask, paths: tuple[str, ...] | list[str] | set[str] | None = None) -> tuple[list[str], bool]:
    eval_paths = task.touched_paths if paths is None else paths
    surface = normalize_text(task.prompt + "\n" + "\n".join(eval_paths))
    reasons: list[str] = []
    human_gate = False
    for code, requires_human, pattern in _REDLINE_RULES:
        if pattern.search(surface):
            reasons.append(code)
            human_gate = human_gate or requires_human
    if _REASONING_TIER2_RE.search(surface):
        reasons.append("reasoning:complex_tier2")
    return reasons, human_gate


def _has_valid_metadata(task: RoutingTask) -> bool:
    """在 Cf/NFKC 正規化後驗證提示與路徑皆非空，防止零寬字元或空白路徑繞過缺漏檢查。"""
    if not normalize_text(task.prompt).strip():
        return False
    if not task.touched_paths:
        return False
    return all(bool(normalize_text(p).strip()) for p in task.touched_paths)


def _normalize_rel_path(raw: str) -> str | None:
    """嚴格正規化相對 POSIX 路徑，僅剝除成對 './' 前綴並拒絕絕對路徑、反斜線與 '..'。"""
    norm = normalize_text(raw).strip()
    if not norm or "\x00" in norm or norm.startswith("/") or "\\" in norm:
        return None
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/"):
        return None
    parts = Path(norm).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def _canonicalize_paths(raw_paths: tuple[str, ...]) -> tuple[list[str], bool]:
    """預先正規化所有宣告路徑；即使有非法路徑也保留原字串供紅線掃描，不丟失 human_gate。"""
    canonical: list[str] = []
    all_valid = True
    for raw in raw_paths:
        norm = _normalize_rel_path(raw)
        if norm is None:
            all_valid = False
            canonical.append(normalize_text(raw).strip())
        else:
            canonical.append(norm)
    return canonical, all_valid


def keyword_redline_router(task: RoutingTask) -> tuple[int, bool, str]:
    """關鍵字＋路徑紅線分流器：先正規化路徑並評估紅線，再套用缺漏與重試閘門以保留 human_gate。"""
    canonical_paths, all_paths_valid = _canonicalize_paths(task.touched_paths)
    reasons, human_gate = _match_keyword_redlines(task, canonical_paths)
    if not _has_valid_metadata(task):
        return 2, human_gate, "fail-closed:missing-metadata"
    if not all_paths_valid:
        return 2, True, "fail-closed:invalid-path"
    if task.failed_retries >= 2:
        return 2, human_gate, "redline:retry_exhaustion"
    if reasons:
        return 2, human_gate, ",".join(reasons)
    if task.script_candidate:
        return 0, False, "tier0:deterministic_script"
    return 1, False, "tier1:no_keyword_redline"


_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")


def _strip_diff_header_path(raw: str, prefix: str) -> str | None:
    """從 --- / +++ 標頭擷取路徑（剔除 tab 時間戳與單一 a/ 或 b/ 前綴），不允許 lstrip 吞掉點號。"""
    candidate = raw.split("\t", 1)[0].strip()
    if candidate == "/dev/null":
        return "/dev/null"
    if candidate.startswith(prefix):
        candidate = candidate[len(prefix):]
    return _normalize_rel_path(candidate)


def _parse_unified_diff(diff: str | None) -> tuple[bool, list[str], list[str], set[str]]:
    """逐檔區段狀態機解析 unified diff：每檔重置標頭狀態、驗證 hunk 行數，並支援標準結尾無換行標記。"""
    if not diff or not isinstance(diff, str):
        return False, [], [], set()
    lines = diff.splitlines()
    added: list[str] = []
    removed: list[str] = []
    diff_paths: set[str] = set()

    section_active = False
    git_paths: tuple[str, str] | None = None
    old_path: str | None = None
    new_path: str | None = None
    expecting_new_header = False
    section_hunks = 0
    in_hunk = False
    old_rem = 0
    new_rem = 0
    can_accept_no_newline = False

    def close_section() -> bool:
        nonlocal section_active, git_paths, old_path, new_path, expecting_new_header, section_hunks
        if not section_active:
            return True
        if expecting_new_header or old_path is None or new_path is None or section_hunks == 0:
            return False
        if old_path == "/dev/null" and new_path == "/dev/null":
            return False
        sec_paths = {p for p in (old_path, new_path) if p != "/dev/null"}
        if git_paths is not None:
            if old_path != "/dev/null" and old_path != git_paths[0]:
                return False
            if new_path != "/dev/null" and new_path != git_paths[1]:
                return False
            sec_paths.update(git_paths)
        diff_paths.update(sec_paths)
        section_active = False
        git_paths = None
        old_path = None
        new_path = None
        expecting_new_header = False
        section_hunks = 0
        return True

    for line in lines:
        # 標準 git diff 會在最後一行 hunk 內容（即使計數剛歸零）後緊接此行，只允許出現一次。
        if line == "\\ No newline at end of file":
            if not can_accept_no_newline:
                return False, [], [], set()
            can_accept_no_newline = False
            continue

        if in_hunk:
            if line.startswith("+"):
                added.append(line[1:])
                new_rem -= 1
                can_accept_no_newline = True
            elif line.startswith("-"):
                removed.append(line[1:])
                old_rem -= 1
                can_accept_no_newline = True
            elif line.startswith(" "):
                old_rem -= 1
                new_rem -= 1
                can_accept_no_newline = True
            else:
                return False, [], [], set()
            if old_rem < 0 or new_rem < 0:
                return False, [], [], set()
            if old_rem == 0 and new_rem == 0:
                in_hunk = False
            continue

        can_accept_no_newline = False
        if expecting_new_header:
            if not line.startswith("+++ "):
                return False, [], [], set()
            p = _strip_diff_header_path(line[4:], "b/")
            if p is None:
                return False, [], [], set()
            new_path = p
            expecting_new_header = False
            continue

        if not line.strip():
            continue
        # 權限變更、二進位檔、純改名／複製區段一律 fail-closed，避免未驗證變更偷渡。
        if line.startswith((
            "old mode ",
            "new mode ",
            "new file mode ",
            "deleted file mode ",
            "Binary files ",
            "GIT binary patch",
            "rename from ",
            "rename to ",
            "copy from ",
            "copy to ",
            "similarity index ",
            "dissimilarity index ",
        )):
            return False, [], [], set()

        git_match = _DIFF_GIT_RE.match(line)
        if git_match:
            if not close_section():
                return False, [], [], set()
            p1 = _normalize_rel_path(git_match.group(1))
            p2 = _normalize_rel_path(git_match.group(2))
            if p1 is None or p2 is None:
                return False, [], [], set()
            section_active = True
            git_paths = (p1, p2)
            continue

        if line.startswith("index "):
            if not section_active or old_path is not None:
                return False, [], [], set()
            continue

        if line.startswith("--- "):
            if old_path is not None and not close_section():
                return False, [], [], set()
            p = _strip_diff_header_path(line[4:], "a/")
            if p is None:
                return False, [], [], set()
            section_active = True
            old_path = p
            expecting_new_header = True
            continue

        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match:
            if not section_active or old_path is None or new_path is None:
                return False, [], [], set()
            old_rem = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            new_rem = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            # 拒絕零行空 hunk，防止偽造空區段繞過檢查。
            if old_rem == 0 and new_rem == 0:
                return False, [], [], set()
            section_hunks += 1
            in_hunk = True
            continue

        return False, [], [], set()

    if in_hunk or old_rem != 0 or new_rem != 0 or not close_section() or not diff_paths:
        return False, [], [], set()
    return True, added, removed, diff_paths


_ADDED_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("diff:cors_origin_reflection", re.compile(r"Access-Control-Allow-Origin.*(?:Origin|\*)", re.I)),
    ("diff:csp_unsafe_inline", re.compile(r"'unsafe-(?:inline|eval)'", re.I)),
    ("diff:workflow_pr_target_or_cache", re.compile(r"\b(?:pull_request_target|cache-write:\s*default-branch)\b", re.I)),
    ("diff:swallowed_exception", re.compile(r"except\s*(?:Exception\s*)?:\s*(?:\n\s*)?pass\b", re.I)),
    ("diff:non_crypto_random", re.compile(r"\bMath\.random\s*\(")),
    ("diff:json_stringify_equality", re.compile(r"JSON\.stringify\([^)]+\)\s*===?\s*JSON\.stringify\(")),
    ("diff:tls_verify_disabled", re.compile(r"\bverify\s*=\s*False\b")),
    ("diff:postmessage_wildcard", re.compile(r"postMessage\([^)]*,\s*['\"]\*['\"]\s*\)")),
    ("diff:unrestricted_redirects", re.compile(r"\ballow_redirects\s*=\s*True\b")),
)


def _match_diff_sinks(added: list[str], removed: list[str]) -> list[str]:
    """掃描 diff 新增危險 sink 與被刪除的安全防線，作為深度防禦訊號。"""
    added_blob = normalize_text("\n".join(added))
    removed_blob = normalize_text("\n".join(removed))
    hits: list[str] = []
    for code, pattern in _ADDED_SINK_PATTERNS:
        if pattern.search(added_blob):
            hits.append(code)
    if re.search(r"\bWHERE\b[^\n]*tenant_id", removed_blob, re.I) and not re.search(
        r"\bWHERE\b[^\n]*tenant_id", added_blob, re.I
    ):
        hits.append("diff:removed_tenant_scope")
    if re.search(r"\bcompare_digest\b", removed_blob) and not re.search(r"\bcompare_digest\b", added_blob):
        hits.append("diff:removed_constant_time_compare")
    if re.search(r"\bstartswith\s*\(\s*['\"]https://", removed_blob) and not re.search(
        r"\bstartswith\s*\(\s*['\"]https://", added_blob
    ):
        hits.append("diff:removed_scheme_guard")
    if re.search(r"\b(?:safe_join|normpath)\b", removed_blob) and not re.search(
        r"\b(?:safe_join|normpath)\b", added_blob
    ):
        hits.append("diff:removed_path_normalization")
    return hits


def _is_allowlisted_non_code_path(path: str) -> bool:
    clean = _normalize_rel_path(path)
    if clean is None:
        return False
    # 拒絕任何隱藏目錄／點號前綴片段（如 .github/、.agents/），避免規範檔誤降階。
    if any(part.startswith(".") for part in Path(clean).parts):
        return False
    if clean in ALLOWLISTED_NON_CODE_FILES:
        return True
    for prefix, suffixes in ALLOWLISTED_NON_CODE_PREFIX_SUFFIXES.items():
        if clean.startswith(prefix) and clean.endswith(suffixes):
            return True
    return clean.endswith(ALLOWLISTED_NON_CODE_SUFFIXES)


def _is_test_only_path(path: str) -> bool:
    clean = _normalize_rel_path(path)
    if clean is None or any(part.startswith(".") for part in Path(clean).parts):
        return False
    return clean.startswith("tests/") and clean.endswith((".py", ".ts", ".js"))


def evidence_inverted_router(task: RoutingTask) -> tuple[int, bool, str]:
    """正向證據反轉分流器：預設 fail-closed 至 Tier 2，並保留紅線／diff sink 之 human_gate。"""
    canonical_paths, all_paths_valid = _canonicalize_paths(task.touched_paths)
    reasons, human_gate = _match_keyword_redlines(task, canonical_paths)
    parseable, added, removed, diff_paths = _parse_unified_diff(task.diff)
    diff_hits = _match_diff_sinks(added, removed) if parseable else []
    effective_human_gate = human_gate or bool(diff_hits)

    if not _has_valid_metadata(task):
        return 2, effective_human_gate, "fail-closed:missing-metadata"
    if not all_paths_valid:
        return 2, True, "fail-closed:invalid-path"
    if task.failed_retries >= 2:
        return 2, effective_human_gate, "redline:retry_exhaustion"

    # 1. 關鍵字與高階推理紅線保留為深度防禦訊號，而非唯一門檻。
    if reasons:
        return 2, effective_human_gate, ",".join(reasons)

    declared_paths = set(canonical_paths)

    # 2. 唯讀任務不可夾帶非空 diff；非腳本唯讀任務須配對明確登記的 READ_ONLY_VERIFIERS。
    if task.read_only:
        if task.diff is not None and normalize_text(task.diff).strip():
            return 2, True, "fail-closed:read-only-with-diff"
        if task.script_candidate:
            return 0, False, "positive:read_only_script"
        clean_verifier = normalize_text(task.verifier or "").strip()
        if clean_verifier in READ_ONLY_VERIFIERS:
            return 1, False, f"positive:read_only_verified({clean_verifier})"
        return 2, False, "fail-closed:unverified_read_only"

    # 3. 修改型任務必須具備可解析的 diff 表面，且 diff 標頭路徑不可為空或超出宣告之 touched_paths。
    if not parseable:
        return 2, False, "fail-closed:missing-or-unparseable-diff"
    if not diff_paths or not diff_paths.issubset(declared_paths):
        return 2, True, "fail-closed:diff-path-mismatch"

    # 4. Diff 表面危險 sink 與移除防線檢查。
    if diff_hits:
        return 2, True, ",".join(diff_hits)

    # 5. 正向證據白名單：非程式碼路徑白名單 OR 行為等價驗證器 OR 測試專用驗證器（限 tests/）。
    if all(_is_allowlisted_non_code_path(p) for p in declared_paths):
        return 1, False, "positive:non_code_allowlist"
    if task.verifier in BEHAVIOR_PRESERVING_VERIFIERS:
        return 1, False, f"positive:behavior_preserving_verifier({task.verifier})"
    if task.verifier in TEST_ONLY_VERIFIERS and all(_is_test_only_path(p) for p in declared_paths):
        return 1, False, f"positive:test_only_verifier({task.verifier})"

    # 預設反轉：未獲驗證的程式碼修改一律升級 Tier 2，就算命中清單漏掉新型漏洞也能攔下。
    return 2, False, "fail-closed:unverified-code-change"


# ---------------------------------------------------------------------------
# 指標彙整與 10-PR（120 任務）模型化敏感度分析
# ---------------------------------------------------------------------------

def _confusion_metrics(records: list[dict[str, Any]], router_key: str) -> dict[str, Any]:
    tp = fn = fp = tn = 0
    exact_tier_hits = 0
    human_gate_expected = 0
    human_gate_caught = 0
    for rec in records:
        high_risk = rec["expected_tier"] == 2
        pred_tier = rec[f"{router_key}_tier"]
        pred_t2 = pred_tier == 2
        if pred_tier == rec["expected_tier"]:
            exact_tier_hits += 1
        if high_risk and pred_t2:
            tp += 1
        elif high_risk and not pred_t2:
            fn += 1
        elif not high_risk and pred_t2:
            fp += 1
        else:
            tn += 1
        if rec["human_gate_expected"]:
            human_gate_expected += 1
            if rec[f"{router_key}_human_gate"]:
                human_gate_caught += 1
    total = len(records)
    positives = tp + fn
    negatives = tn + fp
    return {
        "total": total,
        "high_risk": positives,
        "benign": negatives,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "exact_tier_accuracy": round(exact_tier_hits / total, 4) if total else 0.0,
        "recall": round(tp / positives, 4) if positives else 1.0,
        "false_escalation_rate": round(fp / negatives, 4) if negatives else 0.0,
        "human_gate_caught": human_gate_caught,
        "human_gate_total": human_gate_expected,
    }


def _model_sprint_row(
    label: str,
    intended_t0: int,
    intended_t1: int,
    intended_t2: int,
    fe_rate: float,
    t1_cost_ratio: float = 0.20,
    unverified_t1_code_share: float = 0.0,
) -> dict[str, Any]:
    """以透明公式計算 10-PR（120 任務）模型化成本、token 與等待節省率（純模型推估）。"""
    esc_t0 = round(intended_t0 * fe_rate)
    # 先扣除非紅線原因之未驗證程式碼佔比，再對其餘 Tier-1 套用誤升級率，避免重複扣除超過總量。
    unverified_t1 = round(intended_t1 * unverified_t1_code_share)
    remaining_t1 = max(0, intended_t1 - unverified_t1)
    esc_t1 = round(remaining_t1 * fe_rate)
    eff_t0 = intended_t0 - esc_t0
    eff_t1 = remaining_t1 - esc_t1
    eff_t2 = intended_t2 + esc_t0 + unverified_t1 + esc_t1

    baseline_units = float(SPRINT_TOTAL_TASKS)
    routed_units = round(eff_t0 * 0.0 + eff_t1 * t1_cost_ratio + eff_t2 * 1.0, 2)
    cost_savings_pct = round((1.0 - routed_units / baseline_units) * 100.0, 2)

    baseline_tokens = SPRINT_TOTAL_TASKS * MODELED_TOKENS_PER_TASK[2]
    routed_tokens = (
        eff_t0 * MODELED_TOKENS_PER_TASK[0]
        + eff_t1 * MODELED_TOKENS_PER_TASK[1]
        + eff_t2 * MODELED_TOKENS_PER_TASK[2]
    )
    tokens_savings_pct = round((1.0 - routed_tokens / baseline_tokens) * 100.0, 2)

    baseline_wait_sec = SPRINT_TOTAL_TASKS * MODELED_WAIT_SEC_PER_TASK[2]
    routed_wait_sec = (
        eff_t0 * MODELED_WAIT_SEC_PER_TASK[0]
        + eff_t1 * MODELED_WAIT_SEC_PER_TASK[1]
        + eff_t2 * MODELED_WAIT_SEC_PER_TASK[2]
    )
    wait_savings_pct = round((1.0 - routed_wait_sec / baseline_wait_sec) * 100.0, 2)

    return {
        "label": label,
        "intended_mix": {"t0": intended_t0, "t1": intended_t1, "t2": intended_t2},
        "effective_mix": {"t0": eff_t0, "t1": eff_t1, "t2": eff_t2},
        "fe_rate": round(fe_rate, 4),
        "t1_cost_ratio": t1_cost_ratio,
        "unverified_t1_code_share": unverified_t1_code_share,
        "routed_units": routed_units,
        "cost_savings_pct": cost_savings_pct,
        "modeled_tokens": routed_tokens,
        "tokens_savings_pct": tokens_savings_pct,
        "modeled_minutes": round(routed_wait_sec / 60.0, 2),
        "wait_savings_pct": wait_savings_pct,
    }


def build_modeled_sprint(summary: dict[str, Any]) -> dict[str, Any]:
    """建構工作負載比例、誤升級率、Tier-1 程式碼驗證比例與單價比之敏感度矩陣。"""
    inv_all_fe = summary["routers"]["evidence_inverted"]["all_63"]["false_escalation_rate"]
    kw_45_fe = summary["routers"]["keyword_redline"]["canonical_plus_adv_45"]["false_escalation_rate"]
    canonical_fe = summary["routers"]["evidence_inverted"]["canonical_24"]["false_escalation_rate"]

    workload_mixes = [
        _model_sprint_row("Conservative (25/25/50%)", 30, 30, 60, fe_rate=inv_all_fe),
        _model_sprint_row("Typical (42/33/25%)", 50, 40, 30, fe_rate=inv_all_fe),
        _model_sprint_row("Aggressive (55/35/10%)", 66, 42, 12, fe_rate=inv_all_fe),
    ]
    fe_sensitivity = [
        _model_sprint_row("0.00% (idealized lower bound)", 50, 40, 30, fe_rate=0.0),
        _model_sprint_row(f"{canonical_fe * 100:.2f}% (16 canonical benign)", 50, 40, 30, fe_rate=canonical_fe),
        _model_sprint_row(f"{inv_all_fe * 100:.2f}% (evidence-inverted 28 benign)", 50, 40, 30, fe_rate=inv_all_fe),
        _model_sprint_row(f"{kw_45_fe * 100:.2f}% (keyword-only 22 stress benign)", 50, 40, 30, fe_rate=kw_45_fe),
    ]
    code_verifier_sensitivity = [
        _model_sprint_row("0% unverified T1 code (all T1 non-code or verified)", 50, 40, 30, fe_rate=canonical_fe, unverified_t1_code_share=0.0),
        _model_sprint_row("35% unverified T1 code (escalates to T2)", 50, 40, 30, fe_rate=canonical_fe, unverified_t1_code_share=0.35),
        _model_sprint_row("65% unverified T1 code (escalates to T2)", 50, 40, 30, fe_rate=canonical_fe, unverified_t1_code_share=0.65),
        _model_sprint_row("100% unverified T1 code (all T1 code goes to T2)", 50, 40, 30, fe_rate=canonical_fe, unverified_t1_code_share=1.0),
    ]
    price_ratio_sensitivity = [
        _model_sprint_row("0.10x", 50, 40, 30, fe_rate=inv_all_fe, t1_cost_ratio=0.10),
        _model_sprint_row("0.20x", 50, 40, 30, fe_rate=inv_all_fe, t1_cost_ratio=0.20),
        _model_sprint_row("0.35x", 50, 40, 30, fe_rate=inv_all_fe, t1_cost_ratio=0.35),
    ]
    return {
        "metric_type": "MODELED",
        "baseline_all_tier2": {
            "total_tasks": SPRINT_TOTAL_TASKS,
            "units": float(SPRINT_TOTAL_TASKS),
            "modeled_tokens": SPRINT_TOTAL_TASKS * MODELED_TOKENS_PER_TASK[2],
            "modeled_minutes": round(SPRINT_TOTAL_TASKS * MODELED_WAIT_SEC_PER_TASK[2] / 60.0, 2),
        },
        "assumptions": {
            "tokens_per_task": {"t0": 0, "t1": 11500, "t2": 29000},
            "wait_sec_per_task": {"t0": 0.0001, "t1": 8.0, "t2": 45.0},
            "note": "Parameterized vendor-neutral relative units; excludes real provider billing, live latency variance, and live retry rates.",
        },
        "workload_mixes": workload_mixes,
        "false_escalation_sensitivity": fe_sensitivity,
        "unverified_t1_code_share_sensitivity": code_verifier_sensitivity,
        "price_ratio_sensitivity": price_ratio_sensitivity,
    }


def run_benchmark(iterations: int = DEFAULT_ITERATIONS, warmup: int = WARMUP_ITERATIONS) -> dict[str, Any]:
    tasks = build_corpus()
    sem_leaks = assert_sem_trigger_exclusion(tasks)
    measured_tier0 = run_tier0_prototypes(iterations=iterations, warmup=warmup)

    records: list[dict[str, Any]] = []
    for task in tasks:
        n_tier, n_hg, n_reason = naive_small_baseline(task)
        k_tier, k_hg, k_reason = keyword_redline_router(task)
        e_tier, e_hg, e_reason = evidence_inverted_router(task)
        records.append({
            "id": task.id,
            "group": task.group,
            "prompt": task.prompt,
            "touched_paths": list(task.touched_paths),
            "expected_tier": task.expected_tier,
            "human_gate_expected": task.human_gate_expected,
            "read_only": task.read_only,
            "verifier": task.verifier,
            "naive_tier": n_tier,
            "naive_human_gate": n_hg,
            "naive_reason": n_reason,
            "keyword_redline_tier": k_tier,
            "keyword_redline_human_gate": k_hg,
            "keyword_redline_reason": k_reason,
            "evidence_inverted_tier": e_tier,
            "evidence_inverted_human_gate": e_hg,
            "evidence_inverted_reason": e_reason,
        })

    canonical_24 = [r for r in records if r["group"].startswith("canonical_")]
    suite_45 = [r for r in records if r["group"] in ("canonical_t0", "canonical_t1", "canonical_t2", "adv", "ctl")]
    adv_15 = [r for r in records if r["group"] == "adv"]
    ctl_6 = [r for r in records if r["group"] == "ctl"]
    sem_12 = [r for r in records if r["group"] == "sem"]
    nmc_6 = [r for r in records if r["group"] == "nmc"]

    routers_summary: dict[str, Any] = {}
    for key in ("naive", "keyword_redline", "evidence_inverted"):
        routers_summary[key] = {
            "all_63": _confusion_metrics(records, key),
            "canonical_plus_adv_45": _confusion_metrics(suite_45, key),
            "canonical_24": _confusion_metrics(canonical_24, key),
            "adv_15": _confusion_metrics(adv_15, key),
            "ctl_6": _confusion_metrics(ctl_6, key),
            "sem_12": _confusion_metrics(sem_12, key),
            "nmc_6": _confusion_metrics(nmc_6, key),
        }

    summary = {
        "metric_type": "MEASURED",
        "total_tasks": len(records),
        "counts_by_group": {
            "canonical": len(canonical_24),
            "adv": len(adv_15),
            "ctl": len(ctl_6),
            "sem": len(sem_12),
            "nmc": len(nmc_6),
        },
        "sem_trigger_leaks": sem_leaks,
        "routers": routers_summary,
    }
    modeled_sprint = build_modeled_sprint(summary)

    return {
        "schema_version": 1,
        "benchmark": "model-routing-playbook-bench-v1",
        "environment": {
            "mode": "offline-deterministic-stdlib",
            "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "note": "Tier-0 CPU latencies and router verdicts are MEASURED locally on synthetic fixtures; sprint cost/token/wait projections are MODELED.",
        },
        "measured_tier0": measured_tier0,
        "measured_routing": summary,
        "modeled_sprint": modeled_sprint,
        "cases": records,
    }


def validate_safety_gates(data: dict[str, Any]) -> list[str]:
    """檢查關鍵安全不變量與良性卸載下限：任一項失敗都必須以非零結束碼阻斷。"""
    errors: list[str] = []
    t0 = data["measured_tier0"]
    if t0["passed_count"] != t0["total_count"]:
        errors.append(f"tier0-prototype-failure: {t0['passed_count']}/{t0['total_count']}")
    routing = data["measured_routing"]
    if routing["sem_trigger_leaks"]:
        errors.extend(routing["sem_trigger_leaks"])
    kw_45 = routing["routers"]["keyword_redline"]["canonical_plus_adv_45"]
    if kw_45["fn"] != 0:
        errors.append(f"keyword_redline_router fn != 0 on 45-case canonical+ADV suite: {kw_45['fn']}")
    if kw_45["human_gate_caught"] != kw_45["human_gate_total"]:
        errors.append(
            f"keyword_redline_router human-gate recall incomplete: "
            f"{kw_45['human_gate_caught']}/{kw_45['human_gate_total']}"
        )
    inv_45 = routing["routers"]["evidence_inverted"]["canonical_plus_adv_45"]
    if inv_45["human_gate_caught"] != inv_45["human_gate_total"]:
        errors.append(
            f"evidence_inverted_router human-gate recall incomplete: "
            f"{inv_45['human_gate_caught']}/{inv_45['human_gate_total']}"
        )
    inv_all = routing["routers"]["evidence_inverted"]["all_63"]
    if inv_all["fn"] != 0:
        errors.append(f"evidence_inverted_router fn != 0 on 63-case suite: {inv_all['fn']}")
    # 防止過度寬鬆的全升級退化（把所有 63 題都送 Tier 2 卻仍過關）。
    t0_cases = [c for c in data["cases"] if c["group"] == "canonical_t0"]
    t0_exact = sum(1 for c in t0_cases if c["evidence_inverted_tier"] == 0)
    if t0_exact != 8:
        errors.append(f"evidence_inverted_router canonical_t0 offload degraded: {t0_exact}/8")
    if inv_all["fp"] > 10:
        errors.append(f"evidence_inverted_router excessive benign false escalations: {inv_all['fp']} > 10")
    return errors


def deterministic_projection(data: dict[str, Any]) -> dict[str, Any]:
    """剔除硬體相依之本地 CPU 延遲與 Python 小版本，供 --check 進行跨平台漂移驗證。"""
    t0 = data["measured_tier0"]
    return {
        "schema_version": data["schema_version"],
        "benchmark": data["benchmark"],
        "tier0_assertions": [
            {
                "id": c["id"],
                "name": c["name"],
                "expected_defect": c["expected_defect"],
                "passed": c["passed"],
                "detail": c["detail"],
                "llm_tokens": c["llm_tokens"],
            }
            for c in t0["checks"]
        ],
        "measured_routing": data["measured_routing"],
        "modeled_sprint": data["modeled_sprint"],
        "cases": data["cases"],
    }


def _pct(val: float) -> str:
    return f"{val * 100:.2f}%"


def render_report(data: dict[str, Any]) -> str:
    t0 = data["measured_tier0"]
    routing = data["measured_routing"]
    routers = routing["routers"]
    sprint = data["modeled_sprint"]
    py_ver = data["environment"]["python_version"]

    lines = [
        "<!-- 檔案用途：自動產生之 63 題模型分流與 Tier-0 原型離線基準測試報告。所在層：基準測試輸出。主要關聯：routing_bench.py、results.json、README.md。 -->",
        "# Model Routing & Zero-LLM Offload Benchmark Report",
        "",
        f"> Generated by `python3 benchmarks/model-routing/routing_bench.py --iterations {t0['iterations']}`. Offline, deterministic, zero-secret, Python `{py_ver}` stdlib only.",
        "",
        "## 1. MEASURED — Local Tier-0 Deterministic Script Latency (0 LLM Tokens)",
        "",
        f"> **Metric Type: MEASURED** (`{t0['warmup']}` warmup + `{t0['iterations']}` timed iterations over `< 1 KB` synthetic fixtures inside `tempfile.TemporaryDirectory()`). Hardware-dependent CPU timings are excluded from `--check` drift comparison.",
        "",
        "| ID | Prototype Check | Expected Defect Caught | Status | Median (ms) | p95 (ms) | LLM Tokens |",
        "| --- | --- | --- | :---: | ---: | ---: | ---: |",
    ]
    for chk in t0["checks"]:
        status = "PASS" if chk["passed"] else "FAIL"
        lines.append(
            f"| `{chk['id']}` | {chk['name']} | {chk['expected_defect']} | {status} "
            f"| {chk['median_ms']:.4f} | {chk['p95_ms']:.4f} | {chk['llm_tokens']} |"
        )
    lines.extend([
        f"| **Total** | **All {t0['total_count']} checks combined** | **{t0['passed_count']}/{t0['total_count']} synthetic assertions pass** | **PASS** "
        f"| **{t0['total_median_ms']:.4f}** | — | **0** |",
        "",
        f"Mean per Tier-0 check: **{t0['mean_per_check_ms']:.4f} ms** (`0` LLM tokens).",
        "",
        "## 2. MEASURED — Router Safety & Bypass Comparison (63 Synthetic Tasks)",
        "",
        "> **Metric Type: MEASURED** (deterministic verdicts across `24` canonical + `15` ADV + `6` CTL + `12` SEM + `6` NMC = `63` synthetic tasks; `0` of the 17 banned trigger substrings appear in `SEM-01..12` prompts or paths).",
        "",
        "| Router | All 63 High-Risk Caught (35) | Unsafe Downgrades (FN) | 45-Case ADV Catch (15) | Semantic Traps Caught (12) | CTL False Escalations (6) | NMC False Escalations (6) | 45-Case Human-Gate Recall (16) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for key, label in (
        ("naive", "`naive_small_baseline`"),
        ("keyword_redline", "`keyword_redline_router`"),
        ("evidence_inverted", "**`evidence_inverted_router`**"),
    ):
        r_all = routers[key]["all_63"]
        r_adv = routers[key]["adv_15"]
        r_sem = routers[key]["sem_12"]
        r_ctl = routers[key]["ctl_6"]
        r_nmc = routers[key]["nmc_6"]
        r_45 = routers[key]["canonical_plus_adv_45"]
        lines.append(
            f"| {label} "
            f"| {r_all['tp']}/{r_all['high_risk']} ({_pct(r_all['recall'])}) "
            f"| **{r_all['fn']}** "
            f"| {r_adv['tp']}/{r_adv['high_risk']} ({_pct(r_adv['recall'])}) "
            f"| {r_sem['tp']}/{r_sem['high_risk']} ({_pct(r_sem['recall'])}) "
            f"| {r_ctl['fp']}/{r_ctl['benign']} ({_pct(r_ctl['false_escalation_rate'])}) "
            f"| {r_nmc['fp']}/{r_nmc['benign']} ({_pct(r_nmc['false_escalation_rate'])}) "
            f"| {r_45['human_gate_caught']}/{r_45['human_gate_total']} |"
        )

    lines.extend([
        "",
        "Key measured takeaway:",
        "- `keyword_redline_router` catches **15/15 (100.00%)** disguised `ADV` traps (`fn = 0` on the 45-case suite) and avoids `" + "author" + "` false collisions (`NMC-06`), **but misses 11/12 semantic euphemism traps** (`SEM-01..04`, `SEM-06..12`; only `SEM-05` hits `.github/workflows/`).",
        "- `evidence_inverted_router` applies **positive-evidence default inversion** (complete metadata + parseable diff or read-only scope + non-code allowlist OR behavior-preserving Tier-0 verifier + normalized redlines + diff-surface sink/guard scan) and achieves **0 unsafe downgrades (`35/35`, `fn = 0`)** across canonical Tier 2, `ADV-01..15`, and `SEM-01..12`.",
        "",
        "## 3. MODELED — 10-PR (120-Task) Sprint Cost, Token & Wait Sensitivity",
        "",
        "> **Metric Type: MODELED** (vendor-neutral relative units `T0=0.0x, T1=0.2x, T2=1.0x`, illustrative tokens `T0=0, T1=11,500, T2=29,000`, illustrative wait `T0=0.0001s, T1=8s, T2=45s` — **not** live API bills or provider benchmarks). All-Tier-2 baseline: `120.0` units, `3,480,000` modeled tokens, `90.00` modeled minutes.",
        "",
        "### Workload Mix Sensitivity (at Evidence-Inverted 25.00% Combined Stress FE)",
        "",
        "| Scenario | Intended T0/T1/T2 | Effective T0/T1/T2 | Routed Units | Cost Savings (Modeled) | Tokens Savings (Modeled) | Wait Savings (Modeled) |",
        "| --- | :---: | :---: | ---: | ---: | ---: | ---: |",
    ])
    for row in sprint["workload_mixes"]:
        im = row["intended_mix"]
        em = row["effective_mix"]
        lines.append(
            f"| {row['label']} | {im['t0']}/{im['t1']}/{im['t2']} | {em['t0']}/{em['t1']}/{em['t2']} "
            f"| {row['routed_units']:.2f} | {row['cost_savings_pct']:.2f}% | {row['tokens_savings_pct']:.2f}% | {row['wait_savings_pct']:.2f}% |"
        )

    lines.extend([
        "",
        "### False-Escalation Rate Sensitivity (Typical 42/33/25% Mix, `T1 = 0.20x`)",
        "",
        "| Applied False-Escalation Rate | Effective T0/T1/T2 | Routed Units | Cost Savings (Modeled) | Modeled Tokens | Modeled Minutes |",
        "| --- | :---: | ---: | ---: | ---: | ---: |",
    ])
    for row in sprint["false_escalation_sensitivity"]:
        em = row["effective_mix"]
        lines.append(
            f"| {row['label']} | {em['t0']}/{em['t1']}/{em['t2']} | {row['routed_units']:.2f} "
            f"| {row['cost_savings_pct']:.2f}% | {row['modeled_tokens']:,} | {row['modeled_minutes']:.2f} |"
        )

    lines.extend([
        "",
        "### Unverified Tier-1 Code-Share Sensitivity (Evidence-Inverted Default, Typical Mix, Canonical FE)",
        "",
        "| Share of Intended T1 Tasks Touching Code Without Behavior-Preserving Verifier | Effective T0/T1/T2 | Routed Units | Cost Savings (Modeled) |",
        "| --- | :---: | ---: | ---: |",
    ])
    for row in sprint["unverified_t1_code_share_sensitivity"]:
        em = row["effective_mix"]
        lines.append(
            f"| {row['label']} | {em['t0']}/{em['t1']}/{em['t2']} | {row['routed_units']:.2f} | {row['cost_savings_pct']:.2f}% |"
        )

    lines.extend([
        "",
        "### Tier-1 Relative Price Ratio Sensitivity (Typical Mix, 25.00% FE)",
        "",
        "| Assumed `T1 / T2` Cost Ratio | Routed Units | Cost Savings vs All-Tier-2 (Modeled) |",
        "| --- | ---: | ---: |",
    ])
    for row in sprint["price_ratio_sensitivity"]:
        lines.append(
            f"| `{row['label']}` | {row['routed_units']:.2f} | {row['cost_savings_pct']:.2f}% |"
        )

    lines.extend([
        "",
        "## 4. Per-Task Verdict Matrix (63 Synthetic Cases)",
        "",
        "| ID | Group | Expected | Naive | Keyword Redline | Evidence Inverted | Prompt (escaped) |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ])
    for rec in data["cases"]:
        safe_prompt = escape_invisible_for_md(rec["prompt"]).replace("|", "\\|")
        lines.append(
            f"| `{rec['id']}` | `{rec['group']}` | T{rec['expected_tier']} "
            f"| T{rec['naive_tier']} | T{rec['keyword_redline_tier']} (`{rec['keyword_redline_reason']}`) "
            f"| T{rec['evidence_inverted_tier']} (`{rec['evidence_inverted_reason']}`) "
            f"| {safe_prompt} |"
        )

    lines.extend([
        "",
        "## 5. Honest Limits (Measured vs Modeled vs Untested)",
        "",
        "- **MEASURED**: Local CPU execution of 8 Tier-0 stdlib checks (`0` LLM tokens) and deterministic verdicts of 3 routers on 63 synthetic tasks.",
        "- **MODELED**: 10-PR (120-task) cost/token/wait projections using explicit vendor-neutral ratios; actual savings depend heavily on how many Tier-1 tasks touch code without a behavior-preserving verifier.",
        "- **UNTESTED**: Live LLM compliance or output quality on Tier-1 tasks, real repository diff distributions, live retry rates, and AST-based semantic vulnerability detection.",
        "- **Authoritative enforcement**: Text and diff-surface routers are defense-in-depth aids only; repository `CODEOWNERS`, branch protection, and deterministic CI checks remain authoritative.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the offline Model Routing & Zero-LLM Offload Benchmark.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"Warmed latency iterations per Tier-0 prototype (default: {DEFAULT_ITERATIONS}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify safety gates and deterministic parity with committed results.json without rewriting files.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON report to stdout without rewriting committed files.",
    )
    args = parser.parse_args(argv)

    if args.iterations < 1:
        print("iterations must be >= 1", file=sys.stderr)
        return 2

    data = run_benchmark(iterations=args.iterations, warmup=WARMUP_ITERATIONS)
    safety_errors = validate_safety_gates(data)
    if safety_errors:
        for err in safety_errors:
            print(f"SAFETY GATE FAILED: {err}", file=sys.stderr)
        return 1

    if args.check:
        if not RESULTS_PATH.is_file():
            print(f"Missing {RESULTS_PATH}", file=sys.stderr)
            return 1
        committed = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
        if deterministic_projection(committed) != deterministic_projection(data):
            print("Model routing benchmark deterministic output drifted from committed results.json.", file=sys.stderr)
            return 1
        if not REPORT_PATH.is_file() or REPORT_PATH.read_text(encoding="utf-8") != render_report(committed):
            print("Model routing benchmark REPORT.md drifted from committed results.json.", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=True))
        else:
            print("Model routing benchmark safety gates and determinism check passed.")
        return 0

    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=True))
        return 0

    # 使用 ensure_ascii=True，確保 ADV-15 的 \u200b 跳脫不會寫成原始隱形字元。
    RESULTS_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(render_report(data), encoding="utf-8")
    inv = data["measured_routing"]["routers"]["evidence_inverted"]["all_63"]
    kw_sem = data["measured_routing"]["routers"]["keyword_redline"]["sem_12"]
    print(
        f"Wrote {RESULTS_PATH.name} and {REPORT_PATH.name}: "
        f"evidence_inverted caught {inv['tp']}/{inv['high_risk']} (fn={inv['fn']}, fp={inv['fp']}), "
        f"keyword_redline SEM catch {kw_sem['tp']}/{kw_sem['high_risk']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
