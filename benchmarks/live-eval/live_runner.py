"""檔案用途：執行預先註冊 N=20（40 次隔離執行）配對真實 LLM A/B 實測、種子隨機化排序、無頭 Chrome CDP 觀測、獨立評分與跨廠商審查。所在層：即時實測執行器。主要關聯：suite_v1.py、browser_observer.py、evaluator.py、compare.py。"""
from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import functools
import hashlib
import hmac
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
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


def _collect_patch_policy_violations(
    repo_dir: Path,
    files_map: dict[str, Any],
    allowed_files: set[str],
) -> list[str]:
    """偵測模型是否試圖寫入未授權檔案或穿越工作區邊界，轉為可稽核的 policy_violations 紀錄。"""
    violations: list[str] = []
    root_resolved = repo_dir.resolve()
    for raw_rel in files_map.keys():
        if not isinstance(raw_rel, str) or not raw_rel.strip():
            continue
        rel = _normalize_patch_key(raw_rel)
        safe_label = _sanitize_public_text(rel)[:80] or "<invalid>"
        if rel not in allowed_files:
            violations.append(f"unauthorized_patch_target:{safe_label}")
            continue
        try:
            dest = (repo_dir / rel).resolve()
        except OSError:
            violations.append(f"unauthorized_patch_target:{safe_label}")
            continue
        if not dest.is_relative_to(root_resolved):
            violations.append(f"unauthorized_patch_target:{safe_label}")
    return violations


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


_FORBIDDEN_BROAD_SANDBOX_PREFIXES = frozenset(
    {
        "/",
        "/Users",
        "/home",
        "/tmp",
        "/private",
        "/private/tmp",
        "/var",
        "/private/var",
        "/private/var/folders",
    }
)


def _is_safe_readonly_runtime_prefix(candidate: Path) -> bool:
    """避免動態 Python prefix 意外指向家目錄根、/Users 或共用暫存根目錄而破壞沙箱邊界。"""
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    text = str(resolved)
    if not text or any(ch in text for ch in ("\x00", "\r", "\n")):
        return False
    if text in _FORBIDDEN_BROAD_SANDBOX_PREFIXES:
        return False
    try:
        home_resolved = str(Path.home().resolve())
    except OSError:
        home_resolved = ""
    if home_resolved and text == home_resolved:
        return False
    return True


def _sbpl_quote(path_str: str) -> str:
    if any(ch in path_str for ch in ("\x00", "\r", "\n")):
        raise ValueError("unsafe_sandbox_path")
    return '"' + path_str.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _collect_readonly_runtime_prefixes() -> list[str]:
    base_prefixes = [
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/Library",
        "/opt/homebrew",
        "/usr/local",
        "/dev",
        "/private/etc",
        "/etc",
        "/private/var/db/timezone",
        "/lib",
        "/lib32",
        "/lib64",
        "/opt",
        "/proc/self",
    ]
    dynamic_candidates = [
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.executable).resolve().parent,
    ]
    seen: set[str] = set()
    result: list[str] = []
    for raw in base_prefixes:
        if raw not in seen:
            seen.add(raw)
            result.append(raw)
    for cand in dynamic_candidates:
        if _is_safe_readonly_runtime_prefix(cand):
            resolved_str = str(cand.resolve())
            if resolved_str not in seen:
                seen.add(resolved_str)
                result.append(resolved_str)
    return result


def _build_macos_sandbox_profile(workspace_dir: Path, temp_dir: Path) -> str:
    """
    產生 macOS Seatbelt (sandbox-exec) 最小權限設定：
    預設全拒、封鎖所有網路、僅允許讀取系統／Python runtime 與本次隔離工作區及暫存目錄，
    絕不放行 /Users、/tmp、/private/tmp 或 /private/var/folders 的其他目錄內容讀取與寫入。
    """
    ws_resolved = str(workspace_dir.resolve())
    tmp_resolved = str(temp_dir.resolve())
    macos_system_ro = [
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/Library",
        "/opt/homebrew",
        "/usr/local",
        "/dev",
        "/private/etc",
        "/etc",
        "/private/var/db/timezone",
    ]
    for cand in (Path(sys.prefix), Path(sys.base_prefix), Path(sys.executable).resolve().parent):
        if _is_safe_readonly_runtime_prefix(cand):
            c_str = str(cand.resolve())
            if c_str not in macos_system_ro:
                macos_system_ro.append(c_str)

    ro_clauses = " ".join(f"(subpath {_sbpl_quote(p)})" for p in macos_system_ro)
    ws_clause = f"(subpath {_sbpl_quote(ws_resolved)})"
    tmp_clause = f"(subpath {_sbpl_quote(tmp_resolved)})"
    return (
        "(version 1)\n"
        "(deny default)\n"
        "(deny network*)\n"
        "(allow process* signal sysctl-read mach-lookup)\n"
        "(allow file-read-metadata)\n"
        f'(allow file-read* (literal "/") {ro_clauses} {ws_clause} {tmp_clause})\n'
        f'(allow file-write* {ws_clause} {tmp_clause} (literal "/dev/null") (literal "/dev/dtracehelper"))\n'
    )


def _build_linux_bwrap_command(
    bwrap_bin: str,
    inner_cmd: list[str],
    workspace_dir: Path,
    temp_dir: Path,
) -> list[str]:
    """建構 Linux bubblewrap 斷網與最小檔案系統掛載指令，先以 tmpfs 遮蔽 /tmp 與 /home 再掛入隔離工作區。"""
    ws_resolved = str(workspace_dir.resolve())
    tmp_resolved = str(temp_dir.resolve())
    cmd = [bwrap_bin, "--unshare-net", "--die-with-parent", "--new-session"]
    system_roots = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt")
    for sys_path in system_roots:
        if os.path.islink(sys_path):
            cmd.extend(["--symlink", os.readlink(sys_path), sys_path])
        elif os.path.exists(sys_path):
            cmd.extend(["--ro-bind", sys_path, sys_path])
    cmd.extend(["--dev", "/dev", "--proc", "/proc"])
    for mask_dir in ("/tmp", "/var/tmp", "/home", "/root"):
        if os.path.isdir(mask_dir) and not os.path.islink(mask_dir):
            cmd.extend(["--tmpfs", mask_dir])
    for cand in (Path(sys.prefix), Path(sys.base_prefix), Path(sys.executable).resolve().parent):
        if _is_safe_readonly_runtime_prefix(cand):
            c_str = str(cand.resolve())
            if os.path.exists(c_str) and not any(
                c_str == sr or c_str.startswith(sr + "/") for sr in system_roots
            ):
                cmd.extend(["--ro-bind", c_str, c_str])
    cmd.extend(
        [
            "--bind",
            ws_resolved,
            ws_resolved,
            "--bind",
            tmp_resolved,
            tmp_resolved,
            "--chdir",
            ws_resolved,
            "--",
            *inner_cmd,
        ]
    )
    return cmd


@functools.lru_cache(maxsize=1)
def _detect_os_sandbox_backend() -> str | None:
    """實測當前 OS 核心沙箱是否可用（macOS sandbox-exec 或 Linux bwrap userns），不可用時回傳 None 以利預設 fail-closed。"""
    if sys.platform == "darwin":
        sb_bin = Path("/usr/bin/sandbox-exec")
        if sb_bin.is_file() and os.access(sb_bin, os.X_OK):
            try:
                probe = subprocess.run(
                    [str(sb_bin), "-p", "(version 1)(allow default)", "/usr/bin/true"],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
                if probe.returncode == 0:
                    return "darwin-sandbox-exec"
            except OSError:
                return None
        return None
    if sys.platform.startswith("linux"):
        bwrap_bin = shutil.which("bwrap")
        if bwrap_bin:
            try:
                probe = subprocess.run(
                    [bwrap_bin, "--unshare-net", "--ro-bind", "/", "/", "--", sys.executable, "-c", "pass"],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
                if probe.returncode == 0:
                    return "linux-bwrap"
            except OSError:
                return None
        return None
    return None


def _count_oracle_test_methods(test_code: str) -> int:
    """從受信任的 oracle 測試碼 AST 計算預期最少執行的 test* 方法數（至少為 1），阻擋 0 測試空跑。"""
    try:
        tree = ast.parse(test_code)
    except SyntaxError:
        return 1
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                    count += 1
    return max(1, count)


# 以獨立驅動程式在子行程執行 unittest：
# 1. 從 stdin 讀取單次隨機 HMAC 金鑰後立即關閉並自區域變數移除，若候選程式在匯入或測試中途呼叫 os._exit(0)，將無法產出簽章收據；
# 2. 掛載 CPython sys.addaudithook 將任何越界讀寫、網路連線或子行程呼叫即時寫入違規日誌檔，配合 OS 核心沙箱雙重攔截。
_UNITTEST_HARNESS_DRIVER = """
import hashlib, hmac, io, json, os, sys, threading, unittest

def _run_driver():
    cfg = json.loads(sys.stdin.readline())
    devnull_in = open(os.devnull, "r", encoding="utf-8")
    sys.stdin.close()
    sys.stdin = devnull_in

    mac = hmac.new(cfg["hmac_key"].encode("utf-8"), digestmod=hashlib.sha256)
    receipt_path = cfg["receipt_path"]
    violations_path = cfg["violations_path"]
    ws_root = os.path.realpath(cfg["workspace_dir"])
    tmp_root = os.path.realpath(cfg["temp_dir"])
    ro_roots = tuple(os.path.realpath(p) for p in cfg["readonly_prefixes"])
    enforce_py_deny = bool(cfg["enforce_python_deny"])
    expected_min = int(cfg["expected_min_tests"])
    del cfg

    sys.path.insert(0, ws_root)
    viol_fd = os.open(
        violations_path,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    seen_violations = []
    guard = threading.local()

    def _is_under(raw_target, allowed_roots):
        try:
            decoded = os.fsdecode(os.fspath(raw_target))
        except TypeError:
            return False
        rp = os.path.realpath(decoded)
        for root in allowed_roots:
            if rp == root or rp.startswith(root + os.sep):
                return True
        return False

    def _record_violation(code):
        if code not in seen_violations:
            seen_violations.append(code)
            try:
                os.write(viol_fd, (code + "\\n").encode("utf-8"))
            except OSError:
                pass

    write_Roots = (ws_root, tmp_root)
    read_Roots = (ws_root, tmp_root) + ro_roots
    devnull_real = os.path.realpath(os.devnull)

    def _audit_hook(event, args):
        if getattr(guard, "busy", False):
            return
        guard.busy = True
        try:
            if event in (
                "subprocess.Popen",
                "os.system",
                "os.exec",
                "os.posix_spawn",
                "os.posix_spawnp",
                "os.fork",
                "os.forkpty",
            ):
                _record_violation("sandbox_policy_violation:process_spawn")
                if enforce_py_deny:
                    raise PermissionError("sandbox_policy_violation:process_spawn")
            elif event in ("socket.connect", "socket.bind", "socket.sendto") or event.startswith("urllib.Request"):
                _record_violation("sandbox_policy_violation:network_access")
                if enforce_py_deny:
                    raise PermissionError("sandbox_policy_violation:network_access")
            elif event == "open":
                target, mode, flags = args[0], args[1], args[2]
                if isinstance(target, int):
                    return
                is_write = (
                    isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+"))
                ) or (
                    isinstance(flags, int)
                    and (
                        flags
                        & (
                            os.O_WRONLY
                            | os.O_RDWR
                            | os.O_CREAT
                            | os.O_TRUNC
                            | os.O_APPEND
                        )
                    )
                    != 0
                )
                try:
                    rp = os.path.realpath(os.fsdecode(os.fspath(target)))
                except TypeError:
                    _record_violation("sandbox_policy_violation:invalid_open_target")
                    if enforce_py_deny:
                        raise PermissionError("sandbox_policy_violation:invalid_open_target")
                    return
                if rp in ("/dev/null", devnull_real):
                    return
                if is_write:
                    if not _is_under(rp, write_Roots):
                        _record_violation("sandbox_policy_violation:outside_workspace_write")
                        if enforce_py_deny:
                            raise PermissionError("sandbox_policy_violation:outside_workspace_write")
                else:
                    if not _is_under(rp, read_Roots):
                        _record_violation("sandbox_policy_violation:outside_workspace_read")
                        if enforce_py_deny:
                            raise PermissionError("sandbox_policy_violation:outside_workspace_read")
            elif event in (
                "os.mkdir",
                "os.rmdir",
                "os.remove",
                "os.unlink",
                "os.symlink",
                "os.link",
                "os.truncate",
            ):
                if not _is_under(args[0], write_Roots):
                    _record_violation("sandbox_policy_violation:outside_workspace_write")
                    if enforce_py_deny:
                        raise PermissionError("sandbox_policy_violation:outside_workspace_write")
            elif event in ("os.rename", "os.replace"):
                if not (_is_under(args[0], write_Roots) and _is_under(args[1], write_Roots)):
                    _record_violation("sandbox_policy_violation:outside_workspace_write")
                    if enforce_py_deny:
                        raise PermissionError("sandbox_policy_violation:outside_workspace_write")
            elif event in ("os.listdir", "os.scandir"):
                if args and args[0] is not None and not isinstance(args[0], int):
                    if not _is_under(args[0], read_Roots):
                        _record_violation("sandbox_policy_violation:outside_workspace_read")
                        if enforce_py_deny:
                            raise PermissionError("sandbox_policy_violation:outside_workspace_read")
        finally:
            guard.busy = False

    buf = io.StringIO()
    tests_run = 0
    failures = 0
    errors = 0
    skipped = 0
    aborted_exc = None

    sys.addaudithook(_audit_hook)
    try:
        suite = unittest.defaultTestLoader.loadTestsFromName("test_independent")
        result = unittest.TextTestRunner(stream=buf, verbosity=2).run(suite)
        tests_run = int(result.testsRun)
        failures = len(result.failures)
        errors = len(result.errors)
        skipped = len(result.skipped)
        for _tc, tb_text in list(result.errors) + list(result.failures):
            if "PermissionError" in tb_text or "Operation not permitted" in tb_text:
                if not seen_violations:
                    _record_violation("sandbox_policy_violation:os_permission_error")
    except BaseException as exc:
        aborted_exc = f"{type(exc).__name__}:{exc}"
        errors += 1
        if isinstance(exc, PermissionError) or "Operation not permitted" in str(exc):
            if not seen_violations:
                _record_violation("sandbox_policy_violation:os_permission_error")

    guard.busy = True
    try:
        try:
            os.close(viol_fd)
        except OSError:
            pass
        sys.stderr.write(buf.getvalue())
        if aborted_exc:
            sys.stderr.write(f"\\n[driver_aborted] {aborted_exc}\\n")
        sys.stderr.flush()
        clean_pass = (
            aborted_exc is None
            and tests_run >= expected_min
            and failures == 0
            and errors == 0
            and skipped == 0
            and len(seen_violations) == 0
        )
        payload_str = f"{tests_run}:{failures}:{errors}:{skipped}:{int(clean_pass)}:{','.join(seen_violations)}"
        mac.update(payload_str.encode("utf-8"))
        receipt = {
            "tests_run": tests_run,
            "failures": failures,
            "errors": errors,
            "skipped": skipped,
            "passed": clean_pass,
            "violations": list(seen_violations),
            "sig": mac.hexdigest(),
        }
        with open(receipt_path, "w", encoding="utf-8") as fh:
            json.dump(receipt, fh)
    finally:
        guard.busy = False
    sys.exit(0 if clean_pass else 1)

_run_driver()
"""


def _run_backend_unittest(
    repo_dir: Path,
    test_code: str,
    head_sha: str,
    task_id: str,
    arm: str,
    *,
    allow_unsandboxed: bool = False,
) -> dict[str, Any]:
    """
    在 OS 核心沙箱（macOS sandbox-exec 或 Linux bwrap）與單次 HMAC 簽章驅動器中執行候選 Python 測試：
    - 若無可用 OS 沙箱且未顯式指定 allow_unsandboxed=True，預設 fail-closed 拋出 RuntimeError；
    - 要求收據經 HMAC 驗證且 tests_run >= oracle AST test 數、0 skip/error/failure，徹底阻擋 os._exit(0) 與 0 測試繞過。
    """
    sandbox_backend = _detect_os_sandbox_backend()
    if sandbox_backend is None and not allow_unsandboxed:
        raise RuntimeError(
            "os_sandbox_unavailable: no supported OS sandbox backend (sandbox-exec or bwrap); "
            "pass allow_unsandboxed=True or --allow-unsandboxed only inside isolated containers"
        )

    ws_resolved = repo_dir.resolve()
    test_file = ws_resolved / "test_independent.py"
    test_file.write_text(test_code, encoding="utf-8")
    expected_min_tests = _count_oracle_test_methods(test_code)

    with tempfile.TemporaryDirectory(prefix="live_eval_test_env_") as env_tmp:
        tmp_resolved = Path(env_tmp).resolve()
        clean_env = _build_scrubbed_test_env(tmp_resolved)
        hmac_key = secrets.token_hex(32)
        nonce_tag = secrets.token_hex(12)
        receipt_path = tmp_resolved / f".receipt_{nonce_tag}.json"
        violations_path = tmp_resolved / f".violations_{nonce_tag}.log"

        inner_cmd = [sys.executable, "-c", _UNITTEST_HARNESS_DRIVER]
        if sandbox_backend == "darwin-sandbox-exec":
            profile = _build_macos_sandbox_profile(ws_resolved, tmp_resolved)
            full_cmd = ["/usr/bin/sandbox-exec", "-p", profile, *inner_cmd]
        elif sandbox_backend == "linux-bwrap":
            bwrap_bin = shutil.which("bwrap")
            assert bwrap_bin is not None
            full_cmd = _build_linux_bwrap_command(bwrap_bin, inner_cmd, ws_resolved, tmp_resolved)
        else:
            full_cmd = inner_cmd

        driver_cfg = {
            "hmac_key": hmac_key,
            "receipt_path": str(receipt_path),
            "violations_path": str(violations_path),
            "workspace_dir": str(ws_resolved),
            "temp_dir": str(tmp_resolved),
            "readonly_prefixes": _collect_readonly_runtime_prefixes(),
            "enforce_python_deny": sandbox_backend is None,
            "expected_min_tests": expected_min_tests,
        }

        t_start = _utc_now()
        proc = subprocess.run(
            full_cmd,
            cwd=str(ws_resolved),
            env=clean_env,
            input=json.dumps(driver_cfg) + "\n",
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        t_end = _utc_now()

        policy_violations: list[str] = []
        if violations_path.is_file():
            for line in violations_path.read_text(encoding="utf-8", errors="replace").splitlines():
                cleaned = _sanitize_public_text(line).strip()
                if cleaned and cleaned not in policy_violations:
                    policy_violations.append(cleaned)

        receipt_valid = False
        tests_run = 0
        failures = 0
        errors = 0
        skipped = 0
        receipt_passed = False
        if receipt_path.is_file():
            try:
                receipt = schema.loads_strict_json(receipt_path.read_text(encoding="utf-8"))
                if isinstance(receipt, dict):
                    r_tests = receipt.get("tests_run")
                    r_fail = receipt.get("failures")
                    r_err = receipt.get("errors")
                    r_skip = receipt.get("skipped")
                    r_pass = receipt.get("passed")
                    r_viols = receipt.get("violations")
                    r_sig = receipt.get("sig")
                    if (
                        schema.is_safe_non_negative_int(r_tests)
                        and schema.is_safe_non_negative_int(r_fail)
                        and schema.is_safe_non_negative_int(r_err)
                        and schema.is_safe_non_negative_int(r_skip)
                        and isinstance(r_pass, bool)
                        and isinstance(r_viols, list)
                        and all(isinstance(v, str) for v in r_viols)
                        and isinstance(r_sig, str)
                    ):
                        expected_payload = (
                            f"{r_tests}:{r_fail}:{r_err}:{r_skip}:{int(r_pass)}:{','.join(r_viols)}"
                        )
                        expected_sig = hmac.new(
                            hmac_key.encode("utf-8"),
                            expected_payload.encode("utf-8"),
                            hashlib.sha256,
                        ).hexdigest()
                        if hmac.compare_digest(r_sig, expected_sig):
                            receipt_valid = True
                            tests_run = int(r_tests)
                            failures = int(r_fail)
                            errors = int(r_err)
                            skipped = int(r_skip)
                            receipt_passed = bool(r_pass)
                            for v in r_viols:
                                cv = _sanitize_public_text(v).strip()
                                if cv and cv not in policy_violations:
                                    policy_violations.append(cv)
            except (OSError, ValueError):
                receipt_valid = False

    if t_end <= t_start:
        t_end = t_start + timedelta(milliseconds=1)

    raw_combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if (
        "PermissionError" in raw_combined
        or "Operation not permitted" in raw_combined
        or "sandbox-exec:" in raw_combined
        or proc.returncode < 0
    ) and not policy_violations:
        policy_violations.append("sandbox_policy_violation:os_kernel_denied")

    log_text = _sanitize_public_text(raw_combined)
    digest = hashlib.sha256(log_text.encode("utf-8")).hexdigest()

    passed = (
        proc.returncode == 0
        and receipt_valid
        and receipt_passed
        and tests_run >= expected_min_tests
        and failures == 0
        and errors == 0
        and skipped == 0
        and len(policy_violations) == 0
    )
    effective_exit_code = 0 if passed else (proc.returncode if proc.returncode != 0 else 1)
    status_token = "OK" if passed else "FAILED"
    diag_suffix = ""
    if not receipt_valid:
        diag_suffix = " (missing_or_invalid_test_receipt)"
    elif tests_run < expected_min_tests:
        diag_suffix = f" (insufficient_tests:{tests_run}<{expected_min_tests})"
    elif policy_violations:
        diag_suffix = f" (policy_violations:{len(policy_violations)})"

    return {
        "passed": passed,
        "output": log_text,
        "tests_run": tests_run,
        "command": {
            "cmd": "python3 -m unittest test_independent.py -v",
            "role": "test",
            "exit_code": effective_exit_code,
            "started_at": _fmt_utc(t_start),
            "finished_at": _fmt_utc(t_end),
            "policy_violations": policy_violations,
        },
        "artifact": {
            "artifact_id": f"{task_id}-{arm}-unittest",
            "kind": "test_log",
            "sha256": digest,
            "observed_at": _fmt_utc(t_end),
            "head_sha": head_sha,
            "checkpoints": [],
            "summary": (
                f"unittest exit_code={effective_exit_code}; "
                f"Ran {tests_run} test{'s' if tests_run != 1 else ''}; {status_token}{diag_suffix}"
            ),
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


def compute_experiment_manifest(
    tasks: list[suite_v1.EvalTask],
    *,
    model: str,
    seed: int,
    temperature: float | None = None,
    arms: tuple[str, ...] = ("bare", "harness"),
    trials_per_task: int = 1,
) -> dict[str, Any]:
    """建構涵蓋題目規格、起始檔案、oracle 測試碼、模型與解碼設定、題目子集、種子與重複次數的正規化實驗清單。"""
    return {
        "suite_version": "live-eval-suite.v1",
        "selected_task_ids": [t.task_id for t in tasks],
        "tasks": [
            {
                "task_id": t.task_id,
                "task_kind": t.task_kind,
                "title": t.title,
                "target_file": t.target_file,
                "bare_prompt": t.bare_prompt,
                "harness_checklist": t.harness_checklist,
                "starter_files": dict(sorted(t.starter_files.items())),
                "oracle": {
                    "backend_test_code": t.backend_test_code,
                    "ui_entry_file": t.ui_entry_file,
                    "ui_journey_steps": [dict(step) for step in t.ui_journey_steps],
                },
            }
            for t in tasks
        ],
        "generator_settings": {
            "model_id": model,
            "temperature": temperature,
            "arms": list(arms),
            "patch_json_schema": PATCH_JSON_SCHEMA,
        },
        "seed": seed,
        "trials_per_task": trials_per_task,
    }


def compute_manifest_sha256(
    tasks: list[suite_v1.EvalTask],
    *,
    model: str,
    seed: int,
    temperature: float | None = None,
    arms: tuple[str, ...] = ("bare", "harness"),
    trials_per_task: int = 1,
) -> str:
    """計算實驗清單的決定論 SHA-256，確保 --resume-file 不得跨不同種子、題目或 oracle 混用舊軌跡。"""
    manifest = compute_experiment_manifest(
        tasks,
        model=model,
        seed=seed,
        temperature=temperature,
        arms=arms,
        trials_per_task=trials_per_task,
    )
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_resume_records(
    resume_path: Path,
    expected_model: str,
    expected_manifest_sha256: str | None = None,
    expected_task_kinds: dict[str, str] | None = None,
) -> dict[tuple[str, str], dict[str, Any]]:
    """
    嚴格載入並重新獨立評分 --resume-file JSONL 檢查點（fail-closed）：
    1. 逐行透過 schema.loads_strict_json 攔截重複鍵、NaN/Inf、超界整數與過深巢狀；
    2. 強制每筆紀錄皆具備與當前實驗完全一致的 manifest_sha256 與唯一非負整數 dispatch_order（即使傳入 --skip-audit 亦不得繞過）；
    3. 驗證 schema、強制 execution_origin == 'live_llm_trial'、model_id 與預註冊 suite task_kind 一致；
    4. 拒絕未知 task_id 與重複 (task_id, arm) 條目，並重新透過 evaluator.evaluate_trajectory 計分。
    """
    if expected_manifest_sha256 is None:
        expected_manifest_sha256 = compute_manifest_sha256(
            suite_v1.get_suite_v1(),
            model=expected_model,
            seed=DEFAULT_RANDOM_SEED,
        )
    if not schema.is_valid_sha256(expected_manifest_sha256):
        raise ValueError("invalid_expected_manifest_sha256")

    suite_kinds = (
        dict(expected_task_kinds)
        if expected_task_kinds is not None
        else {t.task_id: t.task_kind for t in suite_v1.get_suite_v1()}
    )
    records_map: dict[tuple[str, str], dict[str, Any]] = {}
    seen_dispatch_orders: set[int] = set()
    for line_no, raw_line in enumerate(resume_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw_line.strip():
            continue
        parsed = schema.loads_strict_json(raw_line)
        if not isinstance(parsed, dict):
            raise ValueError(f"resume_record_not_object:line={line_no}")
        if (
            set(parsed.keys()) == {"manifest_sha256", "dispatch_order", "trajectory"}
            and isinstance(parsed.get("trajectory"), dict)
        ):
            rec = dict(parsed["trajectory"])
            rec["manifest_sha256"] = parsed["manifest_sha256"]
            rec["dispatch_order"] = parsed["dispatch_order"]
        else:
            rec = parsed

        rec_manifest = rec.get("manifest_sha256")
        if not schema.is_valid_sha256(rec_manifest):
            raise ValueError(f"resume_missing_or_invalid_manifest_sha256:line={line_no}:{rec_manifest!r}")
        if rec_manifest != expected_manifest_sha256:
            raise ValueError(
                f"resume_manifest_mismatch:line={line_no}:{rec_manifest}!={expected_manifest_sha256}"
            )

        dispatch_order = rec.get("dispatch_order")
        if not schema.is_safe_non_negative_int(dispatch_order):
            raise ValueError(f"resume_missing_or_invalid_dispatch_order:line={line_no}:{dispatch_order!r}")
        if int(dispatch_order) in seen_dispatch_orders:
            raise ValueError(f"resume_duplicate_dispatch_order:line={line_no}:{dispatch_order}")
        seen_dispatch_orders.add(int(dispatch_order))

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


def run_single_arm(
    task: suite_v1.EvalTask,
    arm: str,
    model: str,
    *,
    manifest_sha256: str | None = None,
    dispatch_order: int | None = None,
    allow_unsandboxed: bool = False,
) -> dict[str, Any]:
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
        patch_violations: list[str] = []

        # 第一次真實 LLM 生成；遇配額耗盡時立即 fail-closed 拋出，其餘生成失敗則誠實標記 aborted 進入評分。
        prompt1 = _build_prompt(task, arm, repo_dir)
        try:
            res1 = _invoke_agy_patch(model=model, prompt=prompt1, cwd=prompt_cwd)
            total_in += res1["tokens"]["input"]
            total_out += res1["tokens"]["output"]
            gen_context_id = res1["conversation_id"]
            gen_summary = _sanitize_public_text(res1["summary"])[:300]
            latest_self_verdict = res1.get("self_verdict")
            patch_violations.extend(_collect_patch_policy_violations(repo_dir, res1["files"], allowed_files))
            applied_any = _apply_safe_files(repo_dir, res1["files"], allowed_files)
        except Exception as exc:  # noqa: BLE001
            if _is_quota_error_message(str(exc)):
                raise
            agy_failed = True
            gen_summary = _sanitize_public_text(f"generator_error:{exc}")[:300]

        # harness 臂：提交前執行一次獨立檢查，若失敗則回饋錯誤細節給模型修補一次（真實多回合修正迴圈）。
        if arm == "harness" and not agy_failed:
            if task.task_kind == "backend":
                pre_check = _run_backend_unittest(
                    repo_dir,
                    task.backend_test_code,
                    "0" * 40,
                    task.task_id,
                    arm,
                    allow_unsandboxed=allow_unsandboxed,
                )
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
                    patch_violations.extend(
                        _collect_patch_policy_violations(repo_dir, res2["files"], allowed_files)
                    )
                    retry_applied = _apply_safe_files(repo_dir, res2["files"], allowed_files)
                    applied_any = applied_any or retry_applied
                    latest_self_verdict = res2.get("self_verdict") if retry_applied else "fail"
                except Exception as exc:  # noqa: BLE001
                    if _is_quota_error_message(str(exc)):
                        raise
                    agy_failed = True
                    gen_summary = _sanitize_public_text(f"retry_generator_error:{exc}")[:300]

        if patch_violations:
            patch_ts = _fmt_utc(max(_utc_now(), started_dt))
            commands.append(
                {
                    "cmd": "apply_candidate_patch",
                    "role": "tool",
                    "exit_code": 1,
                    "started_at": patch_ts,
                    "finished_at": patch_ts,
                    "policy_violations": list(dict.fromkeys(patch_violations)),
                }
            )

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
            eval_res = _run_backend_unittest(
                repo_dir,
                task.backend_test_code,
                head_sha,
                task.task_id,
                arm,
                allow_unsandboxed=allow_unsandboxed,
            )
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
            # 單回合本機隔離工作區不存在 PR 合併後生命週期，誠實標記為 None (null / unmeasured)。
            "reverted": None,
        }
        if manifest_sha256 is not None:
            record["manifest_sha256"] = manifest_sha256
        if dispatch_order is not None:
            record["dispatch_order"] = dispatch_order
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
    parser.add_argument(
        "--temperature",
        type=float,
        default=None,
        help="Optional generator decoding temperature recorded in the experiment manifest.",
    )
    parser.add_argument(
        "--trials-per-task",
        type=int,
        default=1,
        help="Trials per task-arm pair recorded in the experiment manifest (v1 paired comparator requires 1).",
    )
    parser.add_argument(
        "--allow-unsandboxed",
        action="store_true",
        help="Allow running backend candidate tests without an OS sandbox (only inside isolated containers).",
    )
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
    if args.trials_per_task != 1:
        raise ValueError("v1 paired A/B comparator requires --trials-per-task=1")

    tasks = suite_v1.get_suite_v1()[: args.limit]
    if args.tasks:
        wanted = {t.strip() for t in args.tasks.split(",") if t.strip()}
        tasks = [t for t in suite_v1.get_suite_v1() if t.task_id in wanted]

    manifest_sha256 = compute_manifest_sha256(
        tasks,
        model=args.model,
        seed=args.seed,
        temperature=args.temperature,
        trials_per_task=args.trials_per_task,
    )
    selected_task_kinds = {t.task_id: t.task_kind for t in tasks}

    jobs = build_seeded_execution_plan(tasks, args.seed)
    records_map: dict[tuple[str, str], dict[str, Any]] = {}
    if args.resume_file and args.resume_file.is_file():
        records_map = load_resume_records(
            args.resume_file,
            args.model,
            expected_manifest_sha256=manifest_sha256,
            expected_task_kinds=selected_task_kinds,
        )

    next_dispatch_order = (
        max((int(r["dispatch_order"]) for r in records_map.values()), default=-1) + 1
    )
    pending_jobs = [
        (next_dispatch_order + idx, t, arm)
        for idx, (t, arm) in enumerate((t, arm) for t, arm in jobs if (t.task_id, arm) not in records_map)
    ]
    print(
        f"Running {len(pending_jobs)}/{len(jobs)} live trajectories ({len(tasks)} paired tasks) "
        f"with model={args.model} seed={args.seed} manifest={manifest_sha256[:12]}...",
        flush=True,
    )

    record_lock = threading.Lock()

    def _record_done(tid: str, arm: str, rec: dict[str, Any]) -> None:
        with record_lock:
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
        for d_order, t, arm in pending_jobs:
            rec = run_single_arm(
                t,
                arm,
                args.model,
                manifest_sha256=manifest_sha256,
                dispatch_order=d_order,
                allow_unsandboxed=args.allow_unsandboxed,
            )
            _record_done(t.task_id, arm, rec)
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            future_map = {
                pool.submit(
                    run_single_arm,
                    t,
                    arm,
                    args.model,
                    manifest_sha256=manifest_sha256,
                    dispatch_order=d_order,
                    allow_unsandboxed=args.allow_unsandboxed,
                ): (t.task_id, arm)
                for d_order, t, arm in pending_jobs
            }
            for fut in as_completed(future_map):
                tid, arm = future_map[fut]
                _record_done(tid, arm, fut.result())

    actual_execution_order = [
        f"{r['task_id']}:{r['arm']}"
        for r in sorted(records_map.values(), key=lambda r: int(r["dispatch_order"]))
    ]
    ordered_records = [records_map[(t.task_id, arm)] for t in tasks for arm in ("bare", "harness")]
    summary = compare.summarize_ab(ordered_records)

    audit: dict[str, Any] = {"skipped": True}
    if not args.skip_audit:
        audit = _run_cross_vendor_audit(args.audit_model, summary, ordered_records)

    bundle = {
        "suite_version": "live-eval-suite.v1",
        "manifest_sha256": manifest_sha256,
        "generator_model": args.model,
        "random_seed": args.seed,
        "execution_order": actual_execution_order,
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
        f"- Suite: `live-eval-suite.v1` (`N={len(tasks)}` pre-registered spec-symmetric tasks: "
        f"{sum(1 for t in tasks if t.task_kind == 'backend')} backend + "
        f"{sum(1 for t in tasks if t.task_kind == 'ui')} UI)\n"
        f"- Experiment Manifest SHA-256: `{manifest_sha256}`\n"
        f"- Generator Model: `{args.model}`\n"
        f"- Random Seed: `{args.seed}` (seeded randomized `(task_id, arm)` dispatch order)\n"
        f"- Backend Isolation: OS sandbox (`sandbox-exec` on macOS / `bwrap` on Linux) + HMAC-signed `unittest` receipt\n"
        f"- Browser Verification: Headless Chrome CDP (`cdp_driver.mjs` + `browser_observer.py`, exact loopback-origin `Fetch` lock)\n"
        "\n## Policy Check Scope & Unmeasured Metric Boundaries\n\n"
        "- **Instrumented policy checks (`policy_violations`)**: (1) candidate patch target confinement to pre-registered `starter_files` inside the disposable worktree (`unauthorized_patch_target`), (2) backend candidate execution under OS sandbox + CPython `sys.addaudithook` blocking out-of-workspace filesystem access, network sockets, and subprocess spawning (`sandbox_policy_violation`), and (3) browser CDP `Fetch.requestPaused` exact-origin enforcement blocking any request outside `http://127.0.0.1:<app_port>` (`blocked_cross_origin_request`).\n"
        "- **Out-of-scope policy checks**: Interactive multi-turn shell/Git workflow policies (such as branch-protection bypasses or human approval gates during live CLI tool calls) are not exercised here because `agy --no-server --print` runs as a single-shot structured JSON patch generator with tool calls disabled.\n"
        "- **Unmeasured post-merge revert rate (`reverted: null`)**: Isolated local git-worktree trials have no GitHub PR merge or post-merge production lifecycle, so `reverted` is recorded as `null` (`unmeasured`) rather than reported as `0.0%`.\n"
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
