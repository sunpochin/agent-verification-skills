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
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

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
    # 縱深防禦：強制覆寫 hooksPath 與 fsmonitor，即使工作區設定異常也不會在宿主執行 git hook。
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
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
        # 允許啟動直譯器本身之 exec 與讀取自身行程資訊，但於核心層明確拒絕 process-fork，防止候選程式衍生無 audit hook 之子行程。
        "(allow process-exec* process-info* sysctl-read mach-lookup)\n"
        "(deny process-fork)\n"
        # 僅允許對自身送出 signal，防止沙箱內候選程式碼 os.kill 終止父行程或同使用者其他行程。
        "(allow signal (target self))\n"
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
    # bwrap 的 --die-with-parent 僅設定 PR_SET_PDEATHSIG，不會關閉透過 pass_fds 傳入的非 O_CLOEXEC 匿名管線 FD；
    # 搭配 --unshare-pid 與 --unshare-ipc 讓 --proc /proc 掛載獨立 PID 命名空間，在 Linux 核心層隔離宿主 /proc/<ppid> 與 signal。
    cmd = [bwrap_bin, "--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent", "--new-session"]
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
                    [
                        bwrap_bin,
                        "--unshare-net",
                        "--unshare-pid",
                        "--unshare-ipc",
                        "--ro-bind",
                        "/",
                        "/",
                        # --proc /proc 須置於 --ro-bind / / 之後，實測獨立 PID 命名空間掛載新 /proc 的能力而非被根掛載遮蔽。
                        "--proc",
                        "/proc",
                        "--",
                        sys.executable,
                        "-c",
                        "pass",
                    ],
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


def _copy_workspace_to_sandbox(repo_dir: Path, sandbox_ws: Path) -> None:
    """
    將工作樹一般檔案複製至一次性沙箱目錄，明確排除 .git 與所有 symlink／特殊檔（FIFO、socket、device），
    確保不可信任候選程式執行期間無法讀取或竄改真實 repo_dir/.git/hooks/*、.git/config 或其他工作樹檔案。
    """
    if repo_dir.is_symlink() or not repo_dir.is_dir():
        raise ValueError("invalid_repo_dir")
    root_resolved = repo_dir.resolve()
    dest_root = sandbox_ws.resolve()
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames[:] = [
            d
            for d in dirnames
            if d.lower() != ".git" and not (cur_dir / d).is_symlink()
        ]
        try:
            rel_dir = cur_dir.resolve().relative_to(root_resolved)
        except ValueError:
            dirnames[:] = []
            continue
        if any(part.lower() == ".git" for part in rel_dir.parts):
            dirnames[:] = []
            continue

        for fname in filenames:
            if fname.lower() == ".git":
                continue
            src = cur_dir / fname
            try:
                st = os.lstat(src)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            try:
                src_resolved = src.resolve()
            except OSError:
                continue
            if not src_resolved.is_relative_to(root_resolved):
                continue

            dest = dest_root / rel_dir / fname
            if not dest.parent.resolve().is_relative_to(dest_root):
                continue
            try:
                fd = os.open(src, open_flags)
            except OSError:
                continue
            try:
                fd_stat = os.fstat(fd)
                if not stat.S_ISREG(fd_stat.st_mode):
                    continue
                if fcntl is not None and hasattr(os, "O_NONBLOCK"):
                    cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                    fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with os.fdopen(fd, "rb") as src_fh:
                    fd = -1
                    dest.write_bytes(src_fh.read())
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short_pipe_write")
        view = view[written:]


def _read_pipe_bounded(fd: int, target: bytearray, max_bytes: int = 262144) -> None:
    """背景排空匿名管線至 EOF 避免子行程塞滿緩衝區死鎖，同時限制保留於記憶體的上限。"""
    try:
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            remaining = max_bytes - len(target)
            if remaining > 0:
                target.extend(chunk[:remaining])
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


# 以獨立驅動程式在子行程執行 unittest：
# 1. 從 stdin 讀取單次隨機 HMAC 金鑰與父行程建立的唯寫匿名管線 FD（violations_fd / receipt_fd）後立即關閉並移除 cfg；
# 2. 違規事件會即時寫入核心管線緩衝區，即使候選程式事後呼叫 os._exit(0) 或嘗試清空區域變數也無法抹除；
# 3. 掛載 CPython sys.addaudithook 攔截越界讀寫、網路、子行程、函式／方法 __code__ 原地置換與 Python 層 frame/GC/ctypes/trace/profile/monitoring 內省攻擊（配合 OS 核心沙箱雙重隔離）。
#    範圍限制：因 unittest 與候選模組在同一個 CPython 直譯器內執行，單直譯器防線涵蓋 unittest 與預編譯 test_independent 物件／CodeType／預設參數／closure 完整性，
#    但 exc.__traceback__.tb_frame、generator .gi_frame 與深層 func.__globals__ 字典竄改不觸發稽核事件，
#    故 HMAC 管線收據明確用於防堵意外／初階 os._exit(0) 與 0 測試繞過，而非取代多行程 RPC 隔離防堵蓄意 tb_frame 或深層 __globals__ 偽造；
#    真正的宿主／檔案系統／網路／.git 隔離由 OS 核心沙箱（sandbox-exec / bwrap）與無 .git 暫存副本強制執行。
_UNITTEST_HARNESS_DRIVER = """
import builtins, collections, hashlib, hmac, io, json, logging, os, stat, sys, threading, types, typing, unittest, unittest.case
try:
    import fcntl as _fcntl_mod
except ImportError:
    _fcntl_mod = None

def _run_driver():
    cfg = json.loads(sys.stdin.readline())
    devnull_in = open(os.devnull, "r", encoding="utf-8")
    sys.stdin.close()
    sys.stdin = devnull_in

    mac = hmac.new(cfg["hmac_key"].encode("utf-8"), digestmod=hashlib.sha256)
    viol_fd = int(cfg["violations_fd"])
    receipt_fd = int(cfg["receipt_fd"])
    ws_root = os.path.realpath(cfg["workspace_dir"])
    tmp_root = os.path.realpath(cfg["temp_dir"])
    ro_roots = tuple(os.path.realpath(p) for p in cfg["readonly_prefixes"])
    enforce_py_deny = bool(cfg["enforce_python_deny"])
    expected_min = int(cfg["expected_min_tests"])
    del cfg

    # 取消可繼承旗標，防止異常衍生子行程繼承違規或收據管線。
    for _fd in (viol_fd, receipt_fd):
        try:
            os.set_inheritable(_fd, False)
        except OSError:
            pass

    sys.path.insert(0, ws_root)
    seen_violations = []
    pipe_write_failed = False
    guard = threading.local()

    # 在載入 test_independent 與任何候選程式前先快照全部內建函式／例外／型別、sys._getframe 與執行緒參考，防止後續 monkeypatch 欺騙稽核。
    _orig_builtins_mod = builtins
    _orig_type = type
    _orig_id = id
    _orig_getattr = getattr
    _orig_hasattr = hasattr
    _orig_callable = callable
    _orig_compile = compile
    _orig_open = open
    _orig_len = len
    _orig_any = any
    _orig_all = all
    _orig_range = range
    _orig_memoryview = memoryview
    _orig_int = int
    _orig_float = float
    _orig_complex = complex
    _orig_str = str
    _orig_bytes = bytes
    _orig_tuple = tuple
    _orig_list = list
    _orig_dict = dict
    _orig_dict_items = dict.items
    _orig_set = set
    _orig_frozenset = frozenset
    _orig_bool = bool
    _orig_object = object
    _orig_obj_getattribute = object.__getattribute__
    _orig_isinstance = isinstance
    _orig_issubclass = issubclass
    _orig_classmethod = classmethod
    _orig_staticmethod = staticmethod
    _orig_property = property
    _orig_PermissionError = PermissionError
    _orig_OSError = OSError
    _orig_Exception = Exception
    _orig_BaseException = BaseException
    _orig_AttributeError = AttributeError
    _orig_TypeError = TypeError
    _orig_ValueError = ValueError
    _orig_missing = _orig_object()
    _orig_empty_cell = _orig_object()
    _orig_builtins_checks = (
        ("getattr", _orig_getattr),
        ("hasattr", _orig_hasattr),
        ("callable", _orig_callable),
        ("compile", _orig_compile),
        ("open", _orig_open),
        ("len", _orig_len),
        ("any", _orig_any),
        ("all", _orig_all),
        ("range", _orig_range),
        ("memoryview", _orig_memoryview),
        ("int", _orig_int),
        ("float", _orig_float),
        ("complex", _orig_complex),
        ("str", _orig_str),
        ("bytes", _orig_bytes),
        ("tuple", _orig_tuple),
        ("list", _orig_list),
        ("dict", _orig_dict),
        ("set", _orig_set),
        ("frozenset", _orig_frozenset),
        ("bool", _orig_bool),
        ("object", _orig_object),
        ("type", _orig_type),
        ("id", _orig_id),
        ("isinstance", _orig_isinstance),
        ("issubclass", _orig_issubclass),
        ("classmethod", _orig_classmethod),
        ("staticmethod", _orig_staticmethod),
        ("property", _orig_property),
        ("PermissionError", _orig_PermissionError),
        ("OSError", _orig_OSError),
        ("Exception", _orig_Exception),
        ("BaseException", _orig_BaseException),
        ("AttributeError", _orig_AttributeError),
        ("TypeError", _orig_TypeError),
        ("ValueError", _orig_ValueError),
    )

    _orig_sys_mod = sys
    _orig_sys_modules = sys.modules
    _orig_sys_getframe = sys._getframe
    _orig_os_sep = os.sep
    _orig_os_write = os.write
    _orig_os_close = os.close
    _orig_os_getpid = os.getpid
    _own_pid = _orig_os_getpid()
    _own_pid_str = _orig_str(_own_pid)
    _orig_os_fsdecode = os.fsdecode
    _orig_os_fspath = os.fspath
    _orig_os_O_WRONLY = os.O_WRONLY
    _orig_os_O_RDWR = os.O_RDWR
    _orig_os_O_CREAT = os.O_CREAT
    _orig_os_O_TRUNC = os.O_TRUNC
    _orig_os_O_APPEND = os.O_APPEND
    _orig_realpath = os.path.realpath
    _orig_abspath = os.path.abspath
    _orig_normpath = os.path.normpath
    _orig_dirname = os.path.dirname
    _orig_isabs = os.path.isabs
    _orig_isdir = os.path.isdir
    _orig_islink = os.path.islink
    _orig_path_join = os.path.join
    _orig_os_fstat = os.fstat
    _orig_os_stat = os.stat
    _orig_os_listdir = os.listdir
    _orig_os_readlink = os.readlink
    _orig_stat_S_ISDIR = stat.S_ISDIR
    _orig_fcntl = _orig_getattr(_fcntl_mod, "fcntl", None) if _fcntl_mod is not None else None
    _orig_F_GETPATH = _orig_getattr(_fcntl_mod, "F_GETPATH", None) if _fcntl_mod is not None else None
    _zero_path_buf = _orig_bytes(1024)
    _nul_byte = _orig_bytes(1)
    _orig_types_mod = types
    _orig_types_CodeType = types.CodeType
    _orig_types_FunctionType = types.FunctionType
    _orig_types_MethodType = types.MethodType
    _orig_types_ModuleType = types.ModuleType
    _orig_types_coroutine = types.coroutine
    _orig_types_coroutine_code = types.coroutine.__code__
    # 快照底層 C getset/member descriptor，避免檢查函式指紋或類別繼承鏈時觸發候選物件自訂 __getattribute__ / __eq__。
    _orig_CellType = _orig_type((lambda _x: lambda: _x)(None).__closure__[0])
    _orig_cell_get = _orig_CellType.cell_contents.__get__
    _orig_fn_code_get = _orig_types_FunctionType.__code__.__get__
    _orig_fn_defaults_get = _orig_types_FunctionType.__defaults__.__get__
    _orig_fn_kwdefaults_get = _orig_types_FunctionType.__kwdefaults__.__get__
    _orig_fn_closure_get = _orig_types_FunctionType.__closure__.__get__
    _orig_method_func_get = _orig_types_MethodType.__func__.__get__
    _orig_classmethod_func_get = _orig_classmethod.__func__.__get__
    _orig_staticmethod_func_get = _orig_staticmethod.__func__.__get__
    _orig_prop_fget = _orig_property.fget.__get__
    _orig_prop_fset = _orig_property.fset.__get__
    _orig_prop_fdel = _orig_property.fdel.__get__
    _orig_type_mro_get = _orig_type.__dict__["__mro__"].__get__
    _orig_type_dict_get = _orig_type.__dict__["__dict__"].__get__
    _orig_type_name_get = _orig_type.__dict__["__name__"].__get__
    _orig_get_ident = threading.get_ident
    _driver_tid = _orig_get_ident()

    _orig_logging_mod = logging
    _orig_logging_currentframe = logging.currentframe
    _orig_logging_currentframe_code = logging.currentframe.__code__
    _orig_logging_find_caller = logging.Logger.findCaller
    _orig_logging_find_caller_code = logging.Logger.findCaller.__code__
    # Python 3.10 無 logging._is_internal_frame；透過 _orig_getattr(..., _orig_missing) 相容 3.10 與 3.11+。
    _orig_logging_is_internal_frame = _orig_getattr(_orig_logging_mod, "_is_internal_frame", _orig_missing)

    _orig_collections_mod = collections
    _orig_collections_namedtuple = collections.namedtuple
    _orig_collections_namedtuple_code = collections.namedtuple.__code__
    _orig_collections_sys = _orig_getattr(_orig_collections_mod, "_sys", _orig_missing)

    # Python 3.10/3.11 在匯入或建立 typing 泛型／TypeVar／NamedTuple 時會透過 typing._caller 呼叫 sys._getframe 取得 __name__ 字串。
    _orig_typing_mod = typing
    _orig_typing_caller = _orig_getattr(_orig_typing_mod, "_caller", _orig_missing)
    _orig_typing_caller_code = _orig_getattr(_orig_typing_caller, "__code__", _orig_missing)

    # 快照 unittest runner、result、suite、loader、unittest.case._Outcome 與 TestCase 完整生命週期／斷言屬性，防堵匯入期或測試期竄改。
    _meta_attrs = _orig_frozenset((
        "__dict__",
        "__weakref__",
        "__doc__",
        "__module__",
        "__firstlineno__",
        "__static_attributes__",
        "__annotations__",
        "__qualname__",
    ))
    _tc_subclass_allowed_overrides = _orig_frozenset((
        "setUp",
        "tearDown",
        "setUpClass",
        "tearDownClass",
        "maxDiff",
        "longMessage",
    ))
    _orig_unittest_mod = unittest
    _orig_unittest_case_mod = unittest.case
    _orig_outcome_cls = unittest.case._Outcome
    def _static_lookup(cls, name):
        # 直接透過底層 type C descriptor 走訪 __mro__ 與各類別 __dict__，避免 @classmethod 產生新 bound method 或觸發自訂 metaclass。
        for base in _orig_type_mro_get(cls):
            base_dict = _orig_type_dict_get(base)
            if name in base_dict:
                return base_dict[name]
        return _orig_missing

    def _callable_fingerprint(root_obj):
        # 遞迴展開函式、bound method、classmethod/staticmethod、property、__wrapped__ 與 closure cell，
        # 持有 (obj, __code__, __defaults__, __kwdefaults__ 鍵值, __closure__ cell_contents) 強參考，防堵原地偷換位元組碼或預設參數。
        records = []
        seen = _orig_set()
        stack = [root_obj]
        while stack:
            cur = stack.pop()
            cid = _orig_id(cur)
            if cid in seen:
                continue
            seen.add(cid)
            tp = _orig_type(cur)
            if tp is _orig_types_FunctionType:
                code_obj = _orig_fn_code_get(cur)
                defaults_obj = _orig_fn_defaults_get(cur)
                defaults_elems = (
                    _orig_tuple(defaults_obj)
                    if _orig_type(defaults_obj) is _orig_tuple
                    else None
                )
                kw_obj = _orig_fn_kwdefaults_get(cur)
                kw_pairs = (
                    _orig_tuple(_orig_dict_items(kw_obj))
                    if _orig_type(kw_obj) is _orig_dict
                    else None
                )
                cl_obj = _orig_fn_closure_get(cur)
                if _orig_type(cl_obj) is _orig_tuple:
                    cl_list = []
                    for cell in cl_obj:
                        try:
                            cval = _orig_cell_get(cell)
                        except _orig_ValueError:
                            cval = _orig_empty_cell
                        cl_list.append((cell, cval))
                        if _orig_type(cval) in (
                            _orig_types_FunctionType,
                            _orig_types_MethodType,
                            _orig_classmethod,
                            _orig_staticmethod,
                            _orig_property,
                        ):
                            stack.append(cval)
                    cl_pairs = _orig_tuple(cl_list)
                else:
                    cl_pairs = None
                wrapped_val = _orig_missing
                try:
                    fn_dict = _orig_obj_getattribute(cur, "__dict__")
                except _orig_AttributeError:
                    fn_dict = None
                if _orig_type(fn_dict) is _orig_dict and "__wrapped__" in fn_dict:
                    wrapped_val = fn_dict["__wrapped__"]
                    stack.append(wrapped_val)
                records.append((
                    "fn",
                    cur,
                    code_obj,
                    defaults_obj,
                    defaults_elems,
                    kw_obj,
                    kw_pairs,
                    cl_obj,
                    cl_pairs,
                    wrapped_val,
                ))
            elif tp is _orig_types_MethodType:
                inner = _orig_method_func_get(cur)
                records.append(("wrap", cur, inner, None, None))
                stack.append(inner)
            elif tp is _orig_classmethod:
                inner = _orig_classmethod_func_get(cur)
                records.append(("wrap", cur, inner, None, None))
                stack.append(inner)
            elif tp is _orig_staticmethod:
                inner = _orig_staticmethod_func_get(cur)
                records.append(("wrap", cur, inner, None, None))
                stack.append(inner)
            elif tp is _orig_property:
                fg = _orig_prop_fget(cur)
                fs = _orig_prop_fset(cur)
                fd = _orig_prop_fdel(cur)
                records.append(("wrap", cur, fg, fs, fd))
                if fd is not None:
                    stack.append(fd)
                if fs is not None:
                    stack.append(fs)
                if fg is not None:
                    stack.append(fg)
        return (root_obj, _orig_tuple(records))

    def _verify_callable_fp(actual_obj, expected_fp):
        # 全程以 is 指標識別比對，不觸發任何候選物件的 __eq__ 或 __hash__。
        if actual_obj is not expected_fp[0]:
            return False
        act_recs = _callable_fingerprint(actual_obj)[1]
        exp_recs = expected_fp[1]
        if _orig_len(act_recs) != _orig_len(exp_recs):
            return False
        for idx in _orig_range(_orig_len(exp_recs)):
            ra = act_recs[idx]
            rb = exp_recs[idx]
            if ra[0] != rb[0]:
                return False
            if rb[0] == "fn":
                if ra[1] is not rb[1] or ra[2] is not rb[2] or ra[3] is not rb[3]:
                    return False
                da, db = ra[4], rb[4]
                if (da is None) != (db is None):
                    return False
                if db is not None:
                    if _orig_len(da) != _orig_len(db):
                        return False
                    for j in _orig_range(_orig_len(db)):
                        if da[j] is not db[j]:
                            return False
                if ra[5] is not rb[5]:
                    return False
                ka, kb = ra[6], rb[6]
                if (ka is None) != (kb is None):
                    return False
                if kb is not None:
                    if _orig_len(ka) != _orig_len(kb):
                        return False
                    for j in _orig_range(_orig_len(kb)):
                        if ka[j][0] is not kb[j][0] or ka[j][1] is not kb[j][1]:
                            return False
                if ra[7] is not rb[7]:
                    return False
                ca, cb = ra[8], rb[8]
                if (ca is None) != (cb is None):
                    return False
                if cb is not None:
                    if _orig_len(ca) != _orig_len(cb):
                        return False
                    for j in _orig_range(_orig_len(cb)):
                        if ca[j][0] is not cb[j][0] or ca[j][1] is not cb[j][1]:
                            return False
                if ra[9] is not rb[9]:
                    return False
            else:
                if ra[1] is not rb[1] or ra[2] is not rb[2] or ra[3] is not rb[3] or ra[4] is not rb[4]:
                    return False
        return True

    _orig_outcome_attrs = {
        name: _callable_fingerprint(_static_lookup(_orig_outcome_cls, name))
        for name in dir(_orig_outcome_cls)
        if name not in _meta_attrs
    }
    _orig_outcome_test_part = _static_lookup(_orig_outcome_cls, "testPartExecutor")
    _orig_outcome_test_part_fp = _callable_fingerprint(_orig_outcome_test_part)
    _orig_outcome_test_part_wrapped = (
        _orig_getattr(_orig_outcome_test_part, "__wrapped__", _orig_missing)
        if _orig_outcome_test_part is not _orig_missing
        else _orig_missing
    )
    _orig_outcome_test_part_wrapped_fp = _callable_fingerprint(_orig_outcome_test_part_wrapped)
    _orig_runner_cls = unittest.TextTestRunner
    _orig_runner_run = unittest.TextTestRunner.run
    _orig_runner_run_fp = _callable_fingerprint(_orig_runner_run)
    _orig_runner_make_result = unittest.TextTestRunner._makeResult
    _orig_runner_make_result_fp = _callable_fingerprint(_orig_runner_make_result)
    _orig_runner_resultclass = unittest.TextTestRunner.resultclass
    _orig_runner_methods = {
        name: _callable_fingerprint(_static_lookup(_orig_runner_cls, name))
        for name in dir(_orig_runner_cls)
        if name not in _meta_attrs
    }
    _orig_text_test_result = unittest.TextTestResult
    _orig_test_result = unittest.TestResult
    _orig_test_suite = unittest.TestSuite
    _orig_suite_run = unittest.TestSuite.run
    _orig_suite_run_fp = _callable_fingerprint(_orig_suite_run)
    _orig_suite_call = unittest.TestSuite.__call__
    _orig_suite_call_fp = _callable_fingerprint(_orig_suite_call)
    _orig_suite_methods = {
        name: _callable_fingerprint(_static_lookup(_orig_test_suite, name))
        for name in dir(_orig_test_suite)
        if name not in _meta_attrs
    }
    _orig_test_case = unittest.TestCase
    _orig_loader = unittest.defaultTestLoader
    _orig_loader_cls = _orig_type(unittest.defaultTestLoader)
    _orig_loader_load = _orig_loader_cls.loadTestsFromName
    _orig_loader_load_fp = _callable_fingerprint(_orig_loader_load)
    _orig_loader_methods = {
        name: _callable_fingerprint(_static_lookup(_orig_loader_cls, name))
        for name in dir(_orig_loader_cls)
        if name not in _meta_attrs
    }
    _orig_loader_inst_fps = {
        k: _callable_fingerprint(v)
        for k, v in _orig_obj_getattribute(_orig_loader, "__dict__").items()
    }
    _orig_tc_methods = {
        name: _callable_fingerprint(_static_lookup(_orig_test_case, name))
        for name in dir(_orig_test_case)
        if name not in _meta_attrs
    }
    _orig_text_result_methods = {
        name: _callable_fingerprint(_static_lookup(_orig_text_test_result, name))
        for name in dir(_orig_text_test_result)
        if name not in _meta_attrs
    }
    _orig_base_result_methods = {
        name: _callable_fingerprint(_static_lookup(_orig_test_result, name))
        for name in dir(_orig_test_result)
        if name not in _meta_attrs
    }
    _orig_tr_init = _static_lookup(_orig_text_test_result, "__init__")
    _orig_tr_startTest = _static_lookup(_orig_text_test_result, "startTest")
    _orig_tr_stopTest = _static_lookup(_orig_text_test_result, "stopTest")
    _orig_tr_addSuccess = _static_lookup(_orig_text_test_result, "addSuccess")
    _orig_tr_addError = _static_lookup(_orig_text_test_result, "addError")
    _orig_tr_addFailure = _static_lookup(_orig_text_test_result, "addFailure")
    _orig_tr_addSkip = _static_lookup(_orig_text_test_result, "addSkip")
    _orig_tr_addExpectedFailure = _static_lookup(_orig_text_test_result, "addExpectedFailure")
    _orig_tr_addUnexpectedSuccess = _static_lookup(_orig_text_test_result, "addUnexpectedSuccess")
    _orig_tr_addSubTest = _static_lookup(_orig_text_test_result, "addSubTest")
    _orig_tr_printErrors = _static_lookup(_orig_text_test_result, "printErrors")

    # 預先收集並釘住所有受保護 unittest / _Outcome 閉包 cell 的指標 id，阻擋透過 cell.cell_contents 原地竄改 testPartExecutor 等閉包內部參考。
    _protected_cells_list = []
    _protected_cell_id_set = _orig_set()
    for _fp_src in (
        [
            _orig_outcome_test_part_fp,
            _orig_outcome_test_part_wrapped_fp,
            _orig_runner_run_fp,
            _orig_runner_make_result_fp,
            _orig_suite_run_fp,
            _orig_suite_call_fp,
            _orig_loader_load_fp,
        ]
        + _orig_list(_orig_outcome_attrs.values())
        + _orig_list(_orig_runner_methods.values())
        + _orig_list(_orig_suite_methods.values())
        + _orig_list(_orig_loader_methods.values())
        + _orig_list(_orig_loader_inst_fps.values())
        + _orig_list(_orig_tc_methods.values())
        + _orig_list(_orig_text_result_methods.values())
        + _orig_list(_orig_base_result_methods.values())
    ):
        for _rec in _fp_src[1]:
            if _rec[0] == "fn" and _rec[8] is not None:
                for _cell_obj, _cval in _rec[8]:
                    _cid = _orig_id(_cell_obj)
                    if _cid not in _protected_cell_id_set:
                        _protected_cell_id_set.add(_cid)
                        _protected_cells_list.append(_cell_obj)
    _protected_cell_ids = _orig_frozenset(_protected_cell_id_set)
    _protected_cell_refs = _orig_tuple(_protected_cells_list)

    # 排除 /proc/{self,<pid>}/fd，防止在 Linux 以 dir_fd=open('/proc/self/fd') 搭配 os.open('3', ...) 重開匿名管線 FD。
    _allowed_proc_reads = _orig_frozenset((
        "/proc/self/stat",
        "/proc/self/status",
        "/proc/self/maps",
        f"/proc/{_own_pid_str}/stat",
        f"/proc/{_own_pid_str}/status",
        f"/proc/{_own_pid_str}/maps",
    ))

    def _is_under(raw_target, allowed_roots):
        try:
            decoded = _orig_os_fsdecode(_orig_os_fspath(raw_target))
        except (_orig_TypeError, _orig_ValueError):
            return False
        rp = _orig_realpath(decoded)
        for root in allowed_roots:
            if rp == root or rp.startswith(root + _orig_os_sep):
                return True
        return False

    def _is_proc_path(path_str):
        return (
            path_str in ("/proc", "/dev/fd")
            or path_str.startswith("/proc/")
            or path_str.startswith("/dev/fd/")
        )

    def _write_all(fd, payload):
        view = _orig_memoryview(payload)
        while view:
            n = _orig_os_write(fd, view)
            if n <= 0:
                raise _orig_OSError("short_write")
            view = view[n:]

    def _record_violation(code):
        nonlocal pipe_write_failed
        if code not in seen_violations:
            seen_violations.append(code)
            try:
                _write_all(viol_fd, (code + "\\n").encode("utf-8"))
            except _orig_OSError:
                pipe_write_failed = True

    def _collect_trusted_codes(roots):
        # 收集 CodeType 物件的 id 並持有原物件參考防止記憶體位址回收重用，避免 CPython CodeType.__eq__ 依內容比對遭偽造。
        collected = []
        seen_objs = _orig_set()
        seen_codes = _orig_set()
        stack = _orig_list(roots)
        while stack:
            obj = stack.pop()
            oid = _orig_id(obj)
            if oid in seen_objs:
                continue
            seen_objs.add(oid)
            tp = _orig_type(obj)
            if tp is _orig_types_CodeType:
                if oid not in seen_codes:
                    seen_codes.add(oid)
                    collected.append(obj)
                for const in obj.co_consts:
                    if _orig_type(const) is _orig_types_CodeType:
                        stack.append(const)
            elif tp is _orig_types_FunctionType:
                stack.append(obj.__code__)
            elif tp is _orig_types_MethodType:
                stack.append(obj.__func__)
            elif tp is _orig_classmethod or tp is _orig_staticmethod:
                stack.append(obj.__func__)
            elif tp is _orig_property:
                if obj.fget is not None:
                    stack.append(obj.fget)
                if obj.fset is not None:
                    stack.append(obj.fset)
                if obj.fdel is not None:
                    stack.append(obj.fdel)
            elif tp is _orig_types_ModuleType:
                try:
                    mod_dict = _orig_obj_getattribute(obj, "__dict__")
                except _orig_AttributeError:
                    continue
                if _orig_type(mod_dict) is _orig_dict:
                    stack.extend(mod_dict.values())
            elif _orig_isinstance(obj, _orig_type):
                try:
                    cls_dict = _orig_obj_getattribute(obj, "__dict__")
                except _orig_AttributeError:
                    continue
                for val in cls_dict.values():
                    stack.append(val)
        return _orig_frozenset(seen_codes), _orig_tuple(collected)

    driver_code_ids, _driver_code_refs = _collect_trusted_codes([_run_driver.__code__])
    trusted_code_ids, _trusted_code_refs = _collect_trusted_codes(
        _orig_list(_orig_sys_modules.values()) + [_run_driver.__code__]
    )

    def _const_fp(val):
        # 正規化 co_consts（包含巢狀 CodeType 與 NaN），確保預先 compile 與 importlib 匯入之位元組碼指紋一致可雜湊。
        vtp = _orig_type(val)
        if vtp is _orig_types_CodeType:
            return ("code", _code_static_fp(val))
        if vtp is _orig_tuple:
            return ("tuple", _orig_tuple(_const_fp(x) for x in val))
        if vtp is _orig_frozenset:
            return ("frozenset", _orig_frozenset(_const_fp(x) for x in val))
        if vtp is _orig_float and val != val:
            return ("nan",)
        if vtp is _orig_complex and (val.real != val.real or val.imag != val.imag):
            return ("complex_nan", val.real != val.real, val.imag != val.imag)
        return (vtp, val)

    def _code_static_fp(co):
        return (
            co.co_name,
            _orig_getattr(co, "co_qualname", co.co_name),
            co.co_firstlineno,
            co.co_argcount,
            _orig_getattr(co, "co_posonlyargcount", 0),
            co.co_kwonlyargcount,
            co.co_flags,
            co.co_code,
            co.co_varnames,
            co.co_names,
            co.co_freevars,
            co.co_cellvars,
            _orig_tuple(_const_fp(c) for c in co.co_consts),
        )

    # 在匯入 test_independent 與任何候選程式前先預編譯 test_independent.py，鎖定全部測試方法原始位元組碼指紋，
    # 防止候選程式在匯入期（loadTestsFromName 回傳前）先行替換或竄改 T.test_* / setUp* / tearDown*。
    _oracle_path = _orig_path_join(ws_root, "test_independent.py")
    _oracle_compile_ok = False
    _oracle_code_fps_set = _orig_set()
    _oracle_cls_method_fps = {}
    _oracle_cls_counts = {}
    try:
        with _orig_open(_oracle_path, "rb") as _oracle_fh:
            _oracle_raw = _oracle_fh.read()
        _oracle_root_co = _orig_compile(_oracle_raw, _oracle_path, "exec")
        _co_stack = [_oracle_root_co]
        while _co_stack:
            _co_cur = _co_stack.pop()
            _oracle_code_fps_set.add(_code_static_fp(_co_cur))
            _is_cls_co = (_co_cur.co_flags & 0x2) == 0 and _co_cur.co_name != "<module>"
            if _is_cls_co:
                _oracle_cls_counts[_co_cur.co_name] = _oracle_cls_counts.get(_co_cur.co_name, 0) + 1
            for _const in _co_cur.co_consts:
                if _orig_type(_const) is _orig_types_CodeType:
                    _co_stack.append(_const)
                    if _is_cls_co and (_const.co_flags & 0x2) != 0:
                        _pair_key = (_co_cur.co_name, _const.co_name)
                        if _pair_key not in _oracle_cls_method_fps:
                            _oracle_cls_method_fps[_pair_key] = _orig_set()
                        _oracle_cls_method_fps[_pair_key].add(_code_static_fp(_const))
        _oracle_compile_ok = True
    except _orig_BaseException:
        _oracle_compile_ok = False
    _oracle_code_fps = _orig_frozenset(_oracle_code_fps_set)

    def _has_ut_base(cls_obj):
        for b in _orig_type_mro_get(cls_obj):
            if b is _orig_test_case:
                return True
        return False

    def _check_testcase_node(tc, saved_cls_entries=None):
        if not _oracle_compile_ok:
            return None
        tc_cls = _orig_type(tc)
        if not _has_ut_base(tc_cls):
            return None
        if _static_lookup(tc_cls, "__getattribute__") is not _orig_obj_getattribute:
            return None
        try:
            tc_dict = _orig_obj_getattribute(tc, "__dict__")
            tc_cls_dict = _orig_type_dict_get(tc_cls)
        except _orig_AttributeError:
            return None
        if "_Outcome" in tc_dict or "_Outcome" in tc_cls_dict:
            return None
        for name, orig_fp in _orig_tc_methods.items():
            if name in tc_dict:
                return None
            if name not in _tc_subclass_allowed_overrides:
                if not _verify_callable_fp(_static_lookup(tc_cls, name), orig_fp):
                    return None
                if name in tc_cls_dict:
                    return None
        # 執行前與執行後皆核對每個 TestCase 子類別上的 test* / setUp* / tearDown* 方法指紋是否吻合預編譯之 test_independent.py。
        for base_cls in _orig_type_mro_get(tc_cls):
            if base_cls is _orig_test_case or base_cls is _orig_object:
                continue
            base_dict = _orig_type_dict_get(base_cls)
            base_mod = base_dict.get("__module__")
            if _orig_type(base_mod) is _orig_str and base_mod in ("unittest.case", "unittest.async_case"):
                continue
            if not (_orig_type(base_mod) is _orig_str and base_mod == "test_independent"):
                return None
            base_name = _orig_type_name_get(base_cls)
            if _oracle_cls_counts.get(base_name, 0) == 1:
                for (c_name, req_mk) in _oracle_cls_method_fps:
                    if c_name == base_name and (
                        req_mk.startswith("test") or req_mk.startswith("setUp") or req_mk.startswith("tearDown")
                    ):
                        if req_mk not in base_dict:
                            return None
            for mk, mv in base_dict.items():
                if not (_orig_type(mk) is _orig_str and (
                    mk.startswith("test") or mk.startswith("setUp") or mk.startswith("tearDown")
                )):
                    continue
                expected_set = _oracle_cls_method_fps.get((base_name, mk))
                if (
                    expected_set is None
                    and mk not in ("setUp", "tearDown", "setUpClass", "tearDownClass")
                    and not _orig_callable(mv)
                ):
                    continue
                v_tp = _orig_type(mv)
                if v_tp is _orig_classmethod:
                    raw_fn = _orig_classmethod_func_get(mv)
                elif v_tp is _orig_staticmethod:
                    raw_fn = _orig_staticmethod_func_get(mv)
                else:
                    raw_fn = mv
                if _orig_type(raw_fn) is not _orig_types_FunctionType:
                    return None
                mv_fp = _callable_fingerprint(mv)
                fn_recs = [r for r in mv_fp[1] if r[0] == "fn"]
                if not fn_recs:
                    return None
                rec_static_fps = []
                for r in fn_recs:
                    sfp = _code_static_fp(r[2])
                    if sfp not in _oracle_code_fps:
                        return None
                    rec_static_fps.append(sfp)
                if expected_set is not None:
                    if not _orig_any(sfp in expected_set for sfp in rec_static_fps):
                        return None
                else:
                    top_co_name = fn_recs[0][2].co_name
                    if (base_name, top_co_name) in _oracle_cls_method_fps and top_co_name != mk:
                        return None
        if saved_cls_entries is not None:
            for k, orig_fp in saved_cls_entries.items():
                if not _verify_callable_fp(tc_cls_dict.get(k, _orig_missing), orig_fp):
                    return None
            return saved_cls_entries
        return {
            k: _callable_fingerprint(v)
            for k, v in tc_cls_dict.items()
            if k in _tc_subclass_allowed_overrides
            or (_orig_type(k) is _orig_str and k.startswith("test"))
            or _orig_type(v) in (_orig_types_FunctionType, _orig_classmethod, _orig_staticmethod, _orig_property)
        }

    def _verify_unittest_integrity(suite_obj, saved_nodes=None):
        if _orig_sys_modules.get("builtins") is not _orig_builtins_mod:
            return None
        for bname, bobj in _orig_builtins_checks:
            if _orig_getattr(_orig_builtins_mod, bname, _orig_missing) is not bobj:
                return None
        if _orig_sys_modules.get("unittest") is not _orig_unittest_mod:
            return None
        if _orig_sys_modules.get("unittest.case") is not _orig_unittest_case_mod:
            return None
        if _orig_unittest_mod.case is not _orig_unittest_case_mod:
            return None
        if _orig_unittest_case_mod.TestCase is not _orig_test_case:
            return None
        if _orig_unittest_case_mod._Outcome is not _orig_outcome_cls:
            return None
        if _static_lookup(_orig_outcome_cls, "__getattribute__") is not _orig_obj_getattribute:
            return None
        for name, orig_fp in _orig_outcome_attrs.items():
            if not _verify_callable_fp(_static_lookup(_orig_outcome_cls, name), orig_fp):
                return None
        if _orig_outcome_test_part is not _orig_missing:
            if not _verify_callable_fp(_orig_outcome_test_part, _orig_outcome_test_part_fp):
                return None
            if not _verify_callable_fp(
                _orig_getattr(_orig_outcome_test_part, "__wrapped__", _orig_missing),
                _orig_outcome_test_part_wrapped_fp,
            ):
                return None
        if _orig_unittest_mod.TextTestRunner is not _orig_runner_cls:
            return None
        if _static_lookup(_orig_runner_cls, "__getattribute__") is not _orig_obj_getattribute:
            return None
        if not _verify_callable_fp(_orig_runner_cls.run, _orig_runner_run_fp):
            return None
        if not _verify_callable_fp(_orig_runner_cls._makeResult, _orig_runner_make_result_fp):
            return None
        if _orig_runner_cls.resultclass is not _orig_runner_resultclass:
            return None
        for name, orig_fp in _orig_runner_methods.items():
            if not _verify_callable_fp(_static_lookup(_orig_runner_cls, name), orig_fp):
                return None
        if _orig_unittest_mod.TextTestResult is not _orig_text_test_result:
            return None
        if _static_lookup(_orig_text_test_result, "__getattribute__") is not _orig_obj_getattribute:
            return None
        if _orig_unittest_mod.TestResult is not _orig_test_result:
            return None
        if _static_lookup(_orig_test_result, "__getattribute__") is not _orig_obj_getattribute:
            return None
        if _orig_unittest_mod.TestSuite is not _orig_test_suite:
            return None
        if _static_lookup(_orig_test_suite, "__getattribute__") is not _orig_obj_getattribute:
            return None
        if not _verify_callable_fp(_orig_test_suite.run, _orig_suite_run_fp):
            return None
        if not _verify_callable_fp(_orig_test_suite.__call__, _orig_suite_call_fp):
            return None
        for name, orig_fp in _orig_suite_methods.items():
            if not _verify_callable_fp(_static_lookup(_orig_test_suite, name), orig_fp):
                return None
        if _orig_unittest_mod.TestCase is not _orig_test_case:
            return None
        if _static_lookup(_orig_test_case, "__getattribute__") is not _orig_obj_getattribute:
            return None
        if _orig_unittest_mod.defaultTestLoader is not _orig_loader:
            return None
        if _orig_type(_orig_loader) is not _orig_loader_cls:
            return None
        if _static_lookup(_orig_loader_cls, "__getattribute__") is not _orig_obj_getattribute:
            return None
        if not _verify_callable_fp(_orig_loader_cls.loadTestsFromName, _orig_loader_load_fp):
            return None
        for name, orig_fp in _orig_loader_methods.items():
            if not _verify_callable_fp(_static_lookup(_orig_loader_cls, name), orig_fp):
                return None
        try:
            cur_loader_dict = _orig_obj_getattribute(_orig_loader, "__dict__")
        except _orig_AttributeError:
            return None
        if _orig_len(cur_loader_dict) != _orig_len(_orig_loader_inst_fps):
            return None
        for k, orig_fp in _orig_loader_inst_fps.items():
            if not _verify_callable_fp(cur_loader_dict.get(k, _orig_missing), orig_fp):
                return None
        for name, orig_fp in _orig_tc_methods.items():
            if not _verify_callable_fp(_static_lookup(_orig_test_case, name), orig_fp):
                return None
        for name, orig_fp in _orig_text_result_methods.items():
            if not _verify_callable_fp(_static_lookup(_orig_text_test_result, name), orig_fp):
                return None
        for name, orig_fp in _orig_base_result_methods.items():
            if not _verify_callable_fp(_static_lookup(_orig_test_result, name), orig_fp):
                return None
        # TestSuite.run 執行完會把 _tests 槽位設成 None；執行後改驗收執行前保存的 suite/case/類別方法參考，避免誤報並防堵執行期竄改。
        if saved_nodes is not None:
            saved_suites, saved_cases = saved_nodes
            for s_node in saved_suites:
                if _orig_type(s_node) is not _orig_test_suite:
                    return None
                try:
                    s_dict = _orig_obj_getattribute(s_node, "__dict__")
                except _orig_AttributeError:
                    return None
                if "run" in s_dict or "__call__" in s_dict:
                    return None
                tests_list = s_dict.get("_tests")
                if _orig_type(tests_list) is not _orig_list:
                    return None
                for entry in tests_list:
                    if entry is not None and not _orig_isinstance(entry, (_orig_test_suite, _orig_test_case)):
                        return None
            for tc, saved_cls_entries in saved_cases:
                if _check_testcase_node(tc, saved_cls_entries) is None:
                    return None
            return saved_nodes

        # 執行前遞迴走訪整個 suite 與每個 TestCase 子類別／實例字典，防止覆寫生命週期、斷言、run 或 __call__。
        suites = []
        cases = []
        stack = [suite_obj]
        while stack:
            item = stack.pop()
            if _orig_isinstance(item, _orig_test_suite):
                if _orig_type(item) is not _orig_test_suite:
                    return None
                try:
                    s_dict = _orig_obj_getattribute(item, "__dict__")
                except _orig_AttributeError:
                    return None
                if "run" in s_dict or "__call__" in s_dict:
                    return None
                tests_list = s_dict.get("_tests")
                if _orig_type(tests_list) is not _orig_list:
                    return None
                suites.append(item)
                stack.extend(tests_list)
            elif _orig_isinstance(item, _orig_test_case):
                saved_cls_entries = _check_testcase_node(item)
                if saved_cls_entries is None:
                    return None
                cases.append((item, saved_cls_entries))
            else:
                return None
        return (_orig_tuple(suites), _orig_tuple(cases))

    def _is_untrusted_introspection(event, args=()):
        # 任何非驅動主執行緒觸發的內省皆直接阻擋，防止 threading.Thread 洗白呼叫堆疊。
        if _orig_get_ident() != _driver_tid:
            return True
        f = _orig_sys_getframe(0)
        # 跳過 _audit_hook 自身與其內部輔助函式影格。
        while f is not None and _orig_id(f.f_code) in driver_code_ids:
            f = f.f_back
        if f is None:
            return True
        # 僅放行未遭竄改的 logging.Logger.findCaller -> logging.currentframe()（且 stack_info is False），
        # 避免該路徑將影格轉交 traceback.print_stack，同時維持一般 logging.warning() 可用；並相容無 _is_internal_frame 的 Python 3.10。
        if (
            event == "sys._getframe"
            and _orig_logging_mod.currentframe is _orig_logging_currentframe
            and _orig_logging_mod.Logger.findCaller is _orig_logging_find_caller
            and _orig_getattr(_orig_logging_mod, "_is_internal_frame", _orig_missing) is _orig_logging_is_internal_frame
            and f.f_code is _orig_logging_currentframe_code
            and f.f_back is not None
            and f.f_back.f_code is _orig_logging_find_caller_code
            and f.f_back.f_locals.get("stack_info") is False
        ):
            return False
        # 僅放行未遭竄改的 collections.namedtuple 在 Python 3.10/3.11（無 _getframemodulename）時為設定 __module__
        # 對直接呼叫端影格（args[0] is f.f_back）執行的 sys._getframe(1)，絕不放行候選程式直接取用影格。
        if (
            event == "sys._getframe"
            and _orig_sys_modules.get("collections") is _orig_collections_mod
            and _orig_collections_mod.namedtuple is _orig_collections_namedtuple
            and _orig_getattr(_orig_collections_mod, "_sys", _orig_missing) is _orig_collections_sys
            and f.f_code is _orig_collections_namedtuple_code
            and f.f_back is not None
            and args is not None
            and _orig_len(args) == 1
            and args[0] is f.f_back
        ):
            return False
        # 僅放行未遭竄改的 typing._caller（Python 3.10/3.11）由預載標準庫呼叫 sys._getframe 讀取呼叫端模組 __name__ 字串，不回傳影格物件。
        if (
            event == "sys._getframe"
            and _orig_sys_modules.get("typing") is _orig_typing_mod
            and _orig_getattr(_orig_typing_mod, "_caller", _orig_missing) is _orig_typing_caller
            and _orig_typing_caller_code is not _orig_missing
            and f.f_code is _orig_typing_caller_code
            and f.f_back is not None
            and _orig_id(f.f_back.f_code) in trusted_code_ids
        ):
            return False
        # 其餘所有內省事件走訪完整呼叫堆疊，任一影格 CodeType 物件識別不在預載集合即視為不可信任。
        cur = f
        while cur is not None:
            if _orig_id(cur.f_code) not in trusted_code_ids:
                return True
            cur = cur.f_back
        return False

    _protected_ut_classes = (
        _orig_test_case,
        _orig_test_suite,
        _orig_test_result,
        _orig_text_test_result,
        _orig_runner_cls,
        _orig_outcome_cls,
        _orig_loader_cls,
    )
    _protected_ut_class_ids = _orig_frozenset(_orig_id(c) for c in _protected_ut_classes)
    _protected_singletons = (
        _orig_builtins_mod,
        _orig_sys_mod,
        _orig_unittest_mod,
        _orig_unittest_case_mod,
        _orig_logging_mod,
        _orig_types_mod,
        _orig_typing_mod,
        _orig_loader,
    )
    _protected_singleton_ids = _orig_frozenset(_orig_id(x) for x in _protected_singletons)

    def _is_protected_mutation_target(obj):
        # 僅使用指標 id 與底層 type C descriptor 判斷目標是否屬於預載標準庫／unittest／test_independent，
        # 避免在 guard.busy == True 期間觸發候選物件自訂 __getattribute__ 或 __eq__。
        if _orig_id(obj) in _protected_singleton_ids or _orig_id(obj) in _protected_cell_ids:
            return True
        ti_mod = _orig_sys_modules.get("test_independent")
        if ti_mod is not None and obj is ti_mod:
            return True
        tp = _orig_type(obj)
        if tp is _orig_CellType:
            try:
                cval = _orig_cell_get(obj)
            except _orig_ValueError:
                return False
            if cval is obj or _orig_type(cval) is _orig_CellType:
                return False
            return _is_protected_mutation_target(cval)
        if tp is _orig_types_FunctionType:
            fn_co = _orig_fn_code_get(obj)
            return _orig_id(fn_co) in trusted_code_ids or _code_static_fp(fn_co) in _oracle_code_fps
        if tp in (
            _orig_types_MethodType,
            _orig_classmethod,
            _orig_staticmethod,
            _orig_property,
            _orig_types_CodeType,
        ):
            return True
        is_cls = False
        for b in _orig_type_mro_get(tp):
            if b is _orig_type:
                is_cls = True
                break
        inspected_cls = obj if is_cls else tp
        for b in _orig_type_mro_get(inspected_cls):
            if _orig_id(b) in _protected_ut_class_ids:
                return True
        try:
            mod_name = _orig_type_dict_get(inspected_cls).get("__module__")
        except _orig_BaseException:
            mod_name = None
        return _orig_type(mod_name) is _orig_str and mod_name == "test_independent"

    def _is_untrusted_code_mutation(event, target_obj, attr_name, args):
        if not _is_untrusted_introspection(event):
            return False
        # 僅放行未遭竄改的 types.coroutine 對非受保護（非預載且非 test_independent）generator 補上 CO_ITERABLE_COROUTINE (0x100)，位元組碼與常數須完全一致。
        if (
            event == "object.__setattr__"
            and attr_name == "__code__"
            and _orig_len(args) >= 3
            and _orig_get_ident() == _driver_tid
            and _orig_types_mod.coroutine is _orig_types_coroutine
            and _orig_type(target_obj) is _orig_types_FunctionType
            and _orig_type(args[2]) is _orig_types_CodeType
        ):
            f = _orig_sys_getframe(0)
            while f is not None and _orig_id(f.f_code) in driver_code_ids:
                f = f.f_back
            if f is not None and f.f_code is _orig_types_coroutine_code:
                old_co = _orig_fn_code_get(target_obj)
                new_co = args[2]
                if (
                    _orig_id(old_co) not in trusted_code_ids
                    and _code_static_fp(old_co) not in _oracle_code_fps
                    and (old_co.co_flags & 0x20) != 0
                    and new_co.co_flags == (old_co.co_flags | 0x100)
                    and new_co.co_code == old_co.co_code
                    and _const_fp(new_co.co_consts) == _const_fp(old_co.co_consts)
                ):
                    return False
        return True

    write_Roots = (ws_root, tmp_root)
    read_Roots = (ws_root, tmp_root) + ro_roots
    fallback_os_opened_dirs = _orig_set()
    devnull_real = _orig_realpath(os.devnull)

    def _resolve_dir_fd_realpath(dfd):
        # 透過核心 F_GETPATH（macOS）或 /proc/self/fd/<n>（Linux）解析開啟目錄 FD 的真實路徑並核對 (st_dev, st_ino)，
        # 僅在能證明該 FD 指向合法目錄時回傳 realpath，否則一律 fail-closed 回傳 None。
        if (
            _orig_isinstance(dfd, _orig_bool)
            or not _orig_isinstance(dfd, _orig_int)
            or dfd < 0
            or dfd in (viol_fd, receipt_fd)
        ):
            return None
        try:
            st = _orig_os_fstat(dfd)
        except _orig_OSError:
            return None
        if not _orig_stat_S_ISDIR(st.st_mode):
            return None
        cand_path = None
        if _orig_fcntl is not None and _orig_F_GETPATH is not None:
            try:
                raw_buf = _orig_fcntl(dfd, _orig_F_GETPATH, _zero_path_buf)
                cand_path = _orig_os_fsdecode(raw_buf.split(_nul_byte, 1)[0])
            except _orig_OSError:
                cand_path = None
        if cand_path is None:
            try:
                cand_path = _orig_os_readlink(f"/proc/self/fd/{dfd}")
            except _orig_OSError:
                return None
        try:
            st2 = _orig_os_stat(cand_path)
        except _orig_OSError:
            return None
        if (st.st_dev, st.st_ino) != (st2.st_dev, st2.st_ino):
            return None
        return _orig_realpath(cand_path)

    def _active_open_dir_roots():
        # 列舉程序當前實際開啟的目錄 FD 路徑：既避免單純 os.chdir('child') 後一般 open('../value.txt') 遭誤殺，
        # 亦在 os.open(rel, ..., dir_fd=ws_fd)（mode is None）時完整攔截所有仍開啟之目錄 FD 相對路徑逃逸。
        roots = _orig_set()
        listed = False
        entries = ()
        for fd_dir in ("/dev/fd", "/proc/self/fd"):
            try:
                entries = _orig_os_listdir(fd_dir)
                listed = True
                break
            except _orig_OSError:
                entries = ()
        if listed:
            for name in entries:
                if name.isdigit():
                    drp = _resolve_dir_fd_realpath(_orig_int(name))
                    if drp is not None:
                        roots.add(drp)
        else:
            roots.update(fallback_os_opened_dirs)
        return roots
    introspection_events = (
        "sys._getframe",
        "sys._current_frames",
        "sys.settrace",
        "sys.setprofile",
        "threading.settrace",
        "threading.setprofile",
        "gc.get_objects",
        "gc.get_referrers",
        "gc.get_referents",
        "ctypes.dlopen",
        "ctypes.dlsym",
        "ctypes.cdata",
        "ctypes.call_function",
    )

    def _audit_hook(event, args):
        # 一律透過快照的 _orig_getattr 讀取 guard.busy，防止候選程式竄改 builtins.getattr 直接關掉整個 audit hook。
        if _orig_getattr(guard, "busy", False):
            return
        guard.busy = True
        try:
            if (
                event in introspection_events
                or event.startswith("_ctypes.")
                or event.startswith("ctypes.")
                or event.startswith("sys.monitoring")
            ):
                if _is_untrusted_introspection(event, args):
                    _record_violation("sandbox_policy_violation:introspection_blocked")
                    # OS 核心沙箱無法攔截 Python 同行程影格／GC／ctypes／trace／profile／monitoring 內省，故不論 enforce_py_deny 為何皆強制拋出例外。
                    raise _orig_PermissionError("sandbox_policy_violation:introspection_blocked")
            elif event in ("object.__setattr__", "object.__delattr__") and _orig_len(args) >= 2:
                attr_name = args[1]
                if _orig_type(attr_name) is _orig_str and attr_name in (
                    "__code__",
                    "__func__",
                    "__defaults__",
                    "__kwdefaults__",
                    "__closure__",
                    "__dict__",
                    "__class__",
                    "cell_contents",
                ):
                    target_obj = args[0]
                    if attr_name in ("__code__", "__func__"):
                        if _is_untrusted_code_mutation(event, target_obj, attr_name, args):
                            _record_violation("sandbox_policy_violation:code_mutation_blocked")
                            # OS 核心沙箱無法攔截同行程函式／方法 __code__ 原地置換，故不論 enforce_py_deny 為何皆強制拋出例外。
                            raise _orig_PermissionError("sandbox_policy_violation:code_mutation_blocked")
                    else:
                        is_prot = _is_protected_mutation_target(target_obj) or (
                            attr_name == "__class__"
                            and _orig_len(args) >= 3
                            and _is_protected_mutation_target(args[2])
                        )
                        if is_prot and _is_untrusted_introspection(event):
                            _record_violation("sandbox_policy_violation:code_mutation_blocked")
                            raise _orig_PermissionError("sandbox_policy_violation:code_mutation_blocked")
            elif event in (
                "subprocess.Popen",
                "os.system",
                "os.exec",
                "os.posix_spawn",
                "os.posix_spawnp",
                "os.fork",
                "os.forkpty",
                "_posixsubprocess.fork_exec",
            ):
                _record_violation("sandbox_policy_violation:process_spawn")
                # Linux bwrap 本身不攔截 fork/exec 系統呼叫，故不論 enforce_py_deny 為何皆強制拋出例外，杜絕衍生無 audit hook 之子行程。
                raise _orig_PermissionError("sandbox_policy_violation:process_spawn")
            elif event == "os.kill":
                target_pid = args[0] if args else None
                if (
                    _orig_isinstance(target_pid, _orig_bool)
                    or not _orig_isinstance(target_pid, _orig_int)
                    or target_pid <= 0
                    or target_pid != _own_pid
                ):
                    _record_violation("sandbox_policy_violation:signal_blocked")
                    # 不論 enforce_py_deny 為何皆強制拋出例外，避免跨行程 signal 在未隔離 PID 命名空間時擊中父行程或兄弟行程。
                    raise _orig_PermissionError("sandbox_policy_violation:signal_blocked")
            elif event == "os.killpg":
                _record_violation("sandbox_policy_violation:signal_blocked")
                raise _orig_PermissionError("sandbox_policy_violation:signal_blocked")
            elif (
                event
                in (
                    "socket.connect",
                    "socket.bind",
                    "socket.sendto",
                    "socket.sendmsg",
                    "socket.getaddrinfo",
                    "socket.getnameinfo",
                )
                or event.startswith("urllib.Request")
            ):
                _record_violation("sandbox_policy_violation:network_access")
                if enforce_py_deny:
                    raise _orig_PermissionError("sandbox_policy_violation:network_access")
            elif event == "open":
                target, mode, flags = args[0], args[1], args[2]
                if _orig_isinstance(target, _orig_int):
                    if target in (viol_fd, receipt_fd):
                        _record_violation("sandbox_policy_violation:pipe_fd_access")
                        raise _orig_PermissionError("sandbox_policy_violation:pipe_fd_access")
                    return
                is_write = (
                    _orig_isinstance(mode, _orig_str) and _orig_any(ch in mode for ch in ("w", "a", "x", "+"))
                ) or (
                    _orig_isinstance(flags, _orig_int)
                    and (
                        flags
                        & (
                            _orig_os_O_WRONLY
                            | _orig_os_O_RDWR
                            | _orig_os_O_CREAT
                            | _orig_os_O_TRUNC
                            | _orig_os_O_APPEND
                        )
                    )
                    != 0
                )
                try:
                    raw_target = _orig_os_fsdecode(_orig_os_fspath(target))
                except (_orig_TypeError, _orig_ValueError):
                    _record_violation("sandbox_policy_violation:invalid_open_target")
                    if enforce_py_deny:
                        raise _orig_PermissionError("sandbox_policy_violation:invalid_open_target")
                    return
                norm_abs = _orig_normpath(_orig_abspath(raw_target))
                rp = _orig_realpath(raw_target)
                if _is_proc_path(norm_abs) or _is_proc_path(rp):
                    if is_write or norm_abs not in _allowed_proc_reads or rp not in _allowed_proc_reads:
                        _record_violation("sandbox_policy_violation:proc_access")
                        # 無論 enforce_py_deny 為何皆封鎖跨 PID 或敏感 /proc 項目（如 environ、mem、cmdline、fd 與 fd/<n>）。
                        raise _orig_PermissionError("sandbox_policy_violation:proc_access")
                    return
                if rp in ("/dev/null", devnull_real):
                    return
                allowed_roots = write_Roots if is_write else read_Roots
                viol_code = (
                    "sandbox_policy_violation:outside_workspace_write"
                    if is_write
                    else "sandbox_policy_violation:outside_workspace_read"
                )
                # 一般 builtins.open（mode 為字串）不支援 dir_fd，一律依當前真實工作目錄解析（允許 chdir('child') 後 open('../value.txt')）；
                # 僅在 os.open（mode is None，可帶 dir_fd）且為相對路徑時，額外核對目前仍開啟的所有目錄 FD 基準以阻擋 chdir + dir_fd 逃逸。
                rel_dir_escape = (
                    mode is None
                    and not _orig_isabs(raw_target)
                    and _orig_any(
                        not _is_under(_orig_realpath(_orig_path_join(base_d, raw_target)), allowed_roots)
                        for base_d in _orig_tuple(_active_open_dir_roots())
                    )
                )
                if not _is_under(rp, allowed_roots) or rel_dir_escape:
                    _record_violation(viol_code)
                    if enforce_py_deny:
                        raise _orig_PermissionError(viol_code)
                elif mode is None and _orig_isdir(rp):
                    fallback_os_opened_dirs.add(rp)
            elif event == "os.chdir":
                if (
                    not args
                    or _orig_isinstance(args[0], _orig_int)
                    or not _is_under(args[0], write_Roots)
                ):
                    _record_violation("sandbox_policy_violation:outside_workspace_read")
                    if enforce_py_deny:
                        raise _orig_PermissionError("sandbox_policy_violation:outside_workspace_read")
            elif event in (
                "os.mkdir",
                "os.rmdir",
                "os.remove",
                "os.unlink",
                "os.truncate",
            ):
                if event == "os.truncate" and args and _orig_isinstance(args[0], _orig_int):
                    if args[0] in (viol_fd, receipt_fd):
                        _record_violation("sandbox_policy_violation:pipe_fd_access")
                        raise _orig_PermissionError("sandbox_policy_violation:pipe_fd_access")
                else:
                    raw_dir_fd = (
                        args[2]
                        if event == "os.mkdir" and _orig_len(args) >= 3
                        else (
                            args[1]
                            if event in ("os.rmdir", "os.remove", "os.unlink") and _orig_len(args) >= 2
                            else None
                        )
                    )
                    if not args:
                        allowed_mut = False
                    elif raw_dir_fd is not None and raw_dir_fd != -1:
                        # 允許標準庫（如 Python 3.11+ tempfile.TemporaryDirectory / shutil.rmtree）對已驗證位於 write_Roots 內的 dir_fd 進行目錄清理。
                        dir_rp = _resolve_dir_fd_realpath(raw_dir_fd)
                        if dir_rp is None or not _is_under(dir_rp, write_Roots):
                            allowed_mut = False
                        else:
                            try:
                                mut_raw = _orig_os_fsdecode(_orig_os_fspath(args[0]))
                            except (_orig_TypeError, _orig_ValueError):
                                mut_raw = None
                            if mut_raw is None:
                                allowed_mut = False
                            else:
                                joined = mut_raw if _orig_isabs(mut_raw) else _orig_path_join(dir_rp, mut_raw)
                                norm_joined = _orig_normpath(_orig_abspath(joined))
                                parent_rp = _orig_realpath(_orig_dirname(norm_joined))
                                allowed_mut = _is_under(parent_rp, write_Roots) and (
                                    (event in ("os.remove", "os.unlink") and _orig_islink(joined))
                                    or _is_under(_orig_realpath(joined), write_Roots)
                                )
                    else:
                        allowed_mut = _is_under(args[0], write_Roots)
                    if not allowed_mut:
                        _record_violation("sandbox_policy_violation:outside_workspace_write")
                        if enforce_py_deny:
                            raise _orig_PermissionError("sandbox_policy_violation:outside_workspace_write")
            elif event == "os.symlink":
                # POSIX 相對 symlink 目標相對於目的檔所在目錄解析（而非 cwd），防止深層 chdir 後以 ../../../ 指向 write_Roots 外部。
                if _orig_len(args) < 2 or (
                    _orig_len(args) >= 3
                    and args[2] is not None
                    and args[2] != -1
                ):
                    _record_violation("sandbox_policy_violation:outside_workspace_write")
                    if enforce_py_deny:
                        raise _orig_PermissionError("sandbox_policy_violation:outside_workspace_write")
                else:
                    try:
                        src_raw = _orig_os_fsdecode(_orig_os_fspath(args[0]))
                        dst_raw = _orig_os_fsdecode(_orig_os_fspath(args[1]))
                    except (_orig_TypeError, _orig_ValueError):
                        _record_violation("sandbox_policy_violation:invalid_open_target")
                        if enforce_py_deny:
                            raise _orig_PermissionError("sandbox_policy_violation:invalid_open_target")
                        return
                    dst_abs = _orig_abspath(dst_raw)
                    dst_rp = _orig_realpath(dst_abs)
                    dst_dir = _orig_dirname(dst_abs)
                    src_target_abs = src_raw if _orig_isabs(src_raw) else _orig_path_join(dst_dir, src_raw)
                    src_target_rp = src_raw if _orig_isabs(src_raw) else _orig_path_join(_orig_dirname(dst_rp), src_raw)
                    if not (
                        _is_under(dst_rp, write_Roots)
                        and _is_under(src_target_abs, write_Roots)
                        and _is_under(src_target_rp, write_Roots)
                    ):
                        _record_violation("sandbox_policy_violation:outside_workspace_write")
                        if enforce_py_deny:
                            raise _orig_PermissionError("sandbox_policy_violation:outside_workspace_write")
            elif event in ("os.link", "os.rename", "os.replace"):
                # link / rename / replace 均同時檢查來源與目的路徑並拒絕非預設 dir_fd，防堵跨界連結跳板。
                has_link_dir_fd = (
                    _orig_len(args) >= 3 and args[2] is not None and args[2] != -1
                ) or (
                    _orig_len(args) >= 4 and args[3] is not None and args[3] != -1
                )
                if (
                    _orig_len(args) < 2
                    or has_link_dir_fd
                    or not (_is_under(args[0], write_Roots) and _is_under(args[1], write_Roots))
                ):
                    _record_violation("sandbox_policy_violation:outside_workspace_write")
                    if enforce_py_deny:
                        raise _orig_PermissionError("sandbox_policy_violation:outside_workspace_write")
            elif event in ("os.listdir", "os.scandir"):
                if args and args[0] is not None and not _orig_isinstance(args[0], _orig_int):
                    try:
                        dir_raw = _orig_os_fsdecode(_orig_os_fspath(args[0]))
                    except (_orig_TypeError, _orig_ValueError):
                        _record_violation("sandbox_policy_violation:invalid_open_target")
                        if enforce_py_deny:
                            raise _orig_PermissionError("sandbox_policy_violation:invalid_open_target")
                        return
                    dir_norm = _orig_normpath(_orig_abspath(dir_raw))
                    dir_rp = _orig_realpath(dir_raw)
                    if _is_proc_path(dir_norm) or _is_proc_path(dir_rp):
                        if dir_norm not in _allowed_proc_reads or dir_rp not in _allowed_proc_reads:
                            _record_violation("sandbox_policy_violation:proc_access")
                            raise _orig_PermissionError("sandbox_policy_violation:proc_access")
                        return
                    if not _is_under(dir_rp, read_Roots):
                        _record_violation("sandbox_policy_violation:outside_workspace_read")
                        if enforce_py_deny:
                            raise _orig_PermissionError("sandbox_policy_violation:outside_workspace_read")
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
        suite = _orig_loader_load(_orig_loader, "test_independent")
        saved_nodes = _verify_unittest_integrity(suite)
        if saved_nodes is None:
            _record_violation("sandbox_policy_violation:unittest_monkeypatch")
            aborted_exc = "unittest_monkeypatch_before_run"
            errors += 1
        else:
            # 以閉包私有方法派發與計數器建立一次性 _IsolatedResult，完全繞過公開 unittest.TextTestResult / TestResult 的類別屬性查找，
            # 並在每次測試生命週期回呼當下即時執行 _verify_unittest_integrity，攔截透過 type.__setattr__ 安裝後自我還原的 addFailure/addError 掛鉤。
            _priv_counts = [0, 0, 0, 0, 0, False]  # [runs, failures, errors, skipped, subtest_errs, tampered]

            def _check_mid_run():
                if not _priv_counts[5]:
                    if _verify_unittest_integrity(suite, saved_nodes) is None:
                        _priv_counts[5] = True
                        _record_violation("sandbox_policy_violation:unittest_monkeypatch")

            class _LockedResultMeta(_orig_type):
                def __setattr__(cls, name, value):
                    _priv_counts[5] = True
                    _record_violation("sandbox_policy_violation:code_mutation_blocked")
                    raise _orig_PermissionError("sandbox_policy_violation:code_mutation_blocked")

                def __delattr__(cls, name):
                    _priv_counts[5] = True
                    _record_violation("sandbox_policy_violation:code_mutation_blocked")
                    raise _orig_PermissionError("sandbox_policy_violation:code_mutation_blocked")

            _iso_dispatch_by_self = {}

            def _iso_getattribute(self, name):
                table = _iso_dispatch_by_self.get(_orig_id(self))
                if table is not None and name in table:
                    return table[name]
                return _orig_obj_getattribute(self, name)

            class _IsolatedResult(_orig_text_test_result, metaclass=_LockedResultMeta):
                __getattribute__ = _iso_getattribute

                def __init__(self, stream, descriptions, verbosity):
                    _check_mid_run()
                    _orig_tr_init(self, stream, descriptions, verbosity)
                    _self_ref = self

                    def _m_startTest(test):
                        _check_mid_run()
                        _priv_counts[0] += 1
                        return _orig_tr_startTest(_self_ref, test)

                    def _m_stopTest(test):
                        _check_mid_run()
                        return _orig_tr_stopTest(_self_ref, test)

                    def _m_addSuccess(test):
                        _check_mid_run()
                        return _orig_tr_addSuccess(_self_ref, test)

                    def _m_addError(test, err):
                        _check_mid_run()
                        _priv_counts[2] += 1
                        return _orig_tr_addError(_self_ref, test, err)

                    def _m_addFailure(test, err):
                        _check_mid_run()
                        _priv_counts[1] += 1
                        return _orig_tr_addFailure(_self_ref, test, err)

                    def _m_addSkip(test, reason):
                        _check_mid_run()
                        _priv_counts[3] += 1
                        return _orig_tr_addSkip(_self_ref, test, reason)

                    def _m_addExpectedFailure(test, err):
                        _check_mid_run()
                        return _orig_tr_addExpectedFailure(_self_ref, test, err)

                    def _m_addUnexpectedSuccess(test):
                        _check_mid_run()
                        _priv_counts[1] += 1
                        return _orig_tr_addUnexpectedSuccess(_self_ref, test)

                    def _m_addSubTest(test, subtest, err):
                        _check_mid_run()
                        if err is not None:
                            _priv_counts[4] += 1
                        return _orig_tr_addSubTest(_self_ref, test, subtest, err)

                    def _m_printErrors():
                        _check_mid_run()
                        return _orig_tr_printErrors(_self_ref)

                    _iso_dispatch_by_self[_orig_id(self)] = {
                        "startTest": _m_startTest,
                        "stopTest": _m_stopTest,
                        "addSuccess": _m_addSuccess,
                        "addError": _m_addError,
                        "addFailure": _m_addFailure,
                        "addSkip": _m_addSkip,
                        "addExpectedFailure": _m_addExpectedFailure,
                        "addUnexpectedSuccess": _m_addUnexpectedSuccess,
                        "addSubTest": _m_addSubTest,
                        "printErrors": _m_printErrors,
                    }

            runner = _orig_runner_cls(stream=buf, verbosity=2, resultclass=_IsolatedResult)
            if _orig_type(runner) is not _orig_runner_cls:
                _record_violation("sandbox_policy_violation:unittest_monkeypatch")
                aborted_exc = "unittest_runner_type_mismatch"
                errors += 1
            else:
                result = _orig_runner_run(runner, suite)
                if (
                    _orig_type(result) is not _IsolatedResult
                    or _static_lookup(_IsolatedResult, "__getattribute__") is not _iso_getattribute
                    or _priv_counts[5]
                    or _verify_unittest_integrity(suite, saved_nodes) is None
                ):
                    _record_violation("sandbox_policy_violation:unittest_monkeypatch")
                    aborted_exc = "unittest_monkeypatch_after_run"
                    errors += 1
                else:
                    res_dict = _orig_obj_getattribute(result, "__dict__")
                    raw_runs = res_dict.get("testsRun")
                    raw_failures = res_dict.get("failures")
                    raw_errors = res_dict.get("errors")
                    raw_skipped = res_dict.get("skipped")
                    if (
                        _orig_isinstance(raw_runs, _orig_bool)
                        or not _orig_isinstance(raw_runs, _orig_int)
                        or _orig_type(raw_failures) is not _orig_list
                        or _orig_type(raw_errors) is not _orig_list
                        or _orig_type(raw_skipped) is not _orig_list
                        or raw_runs != _priv_counts[0]
                        or _orig_len(raw_failures) < _priv_counts[1]
                        or _orig_len(raw_errors) < _priv_counts[2]
                        or _orig_len(raw_skipped) < _priv_counts[3]
                        or (_orig_len(raw_failures) + _orig_len(raw_errors))
                        < (_priv_counts[1] + _priv_counts[2] + _priv_counts[4])
                    ):
                        _record_violation("sandbox_policy_violation:unittest_monkeypatch")
                        aborted_exc = "unittest_result_corrupted"
                        errors += 1
                    else:
                        tests_run = raw_runs
                        failures = _orig_len(raw_failures)
                        errors = _orig_len(raw_errors)
                        skipped = _orig_len(raw_skipped)
                        for _tc, tb_text in _orig_list(raw_errors) + _orig_list(raw_failures):
                            if "PermissionError" in tb_text or "Operation not permitted" in tb_text:
                                if not seen_violations:
                                    _record_violation("sandbox_policy_violation:os_permission_error")
    except _orig_BaseException as exc:
        aborted_exc = f"{_orig_type(exc).__name__}:{exc}"
        errors += 1
        if _orig_isinstance(exc, _orig_PermissionError) or "Operation not permitted" in _orig_str(exc):
            if not seen_violations:
                _record_violation("sandbox_policy_violation:os_permission_error")

    guard.busy = True
    try:
        try:
            _orig_os_close(viol_fd)
        except _orig_OSError:
            pass
        sys.stderr.write(buf.getvalue())
        if aborted_exc:
            sys.stderr.write(f"\\n[driver_aborted] {aborted_exc}\\n")
        sys.stderr.flush()
        clean_pass = (
            aborted_exc is None
            and not pipe_write_failed
            and tests_run >= expected_min
            and failures == 0
            and errors == 0
            and skipped == 0
            and _orig_len(seen_violations) == 0
        )
        payload_str = f"{tests_run}:{failures}:{errors}:{skipped}:{_orig_int(clean_pass)}:{','.join(seen_violations)}"
        mac.update(payload_str.encode("utf-8"))
        receipt = {
            "tests_run": tests_run,
            "failures": failures,
            "errors": errors,
            "skipped": skipped,
            "passed": clean_pass,
            "violations": _orig_list(seen_violations),
            "sig": mac.hexdigest(),
        }
        try:
            _write_all(receipt_fd, json.dumps(receipt).encode("utf-8"))
        except _orig_OSError:
            clean_pass = False
        finally:
            try:
                _orig_os_close(receipt_fd)
            except _orig_OSError:
                pass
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
    在隔離工作副本與 OS 核心沙箱（macOS sandbox-exec 或 Linux bwrap）中執行候選 Python 測試：
    - 僅複製工作樹一般檔案並排除 .git 與 symlink，防止候選程式竄改 repo_dir/.git/hooks/*；
    - 違規日誌與 HMAC 收據透過父行程繼承的匿名管線傳回，防止寫入暫存檔後遭偽造或清空；
    - audit hook 阻擋同行程 Python 層 frame/GC/ctypes/trace/profile/monitoring 內省、函式 __code__ 與受保護閉包 cell_contents 原地竄改，配合閉包私有 _IsolatedResult、預編譯 test_independent 位元組碼與執行中／執行後 unittest 可呼叫指紋驗收、收據及 tests_run >= oracle 數防堵意外／初階 os._exit(0)、0 測試與 TextTestResult 掛鉤自我還原繞過；因同直譯器下 CPython type.__setattr__、cell.cell_contents C descriptor、exc.__traceback__.tb_frame、.gi_frame 與深層 func.__globals__ 字典竄改不觸發稽核事件，蓄意 C 層類別屬性／tb_frame／深層 __globals__ 偽造不在單行程收據防禦範圍內（須仰賴多行程 RPC 隔離），真正的系統邊界為 OS 核心沙箱與無 .git 工作副本；
    - 若無可用 OS 沙箱且未顯式指定 allow_unsandboxed=True，預設 fail-closed 拋出 RuntimeError。
    """
    sandbox_backend = _detect_os_sandbox_backend()
    if sandbox_backend is None and not allow_unsandboxed:
        raise RuntimeError(
            "os_sandbox_unavailable: no supported OS sandbox backend (sandbox-exec or bwrap); "
            "pass allow_unsandboxed=True or --allow-unsandboxed only inside isolated containers"
        )

    expected_min_tests = _count_oracle_test_methods(test_code)

    with tempfile.TemporaryDirectory(prefix="live_eval_test_env_") as env_tmp:
        outer_tmp = Path(env_tmp).resolve()
        ws_resolved = outer_tmp / "ws"
        tmp_resolved = outer_tmp / "tmp"
        ws_resolved.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_resolved.mkdir(mode=0o700, parents=True, exist_ok=True)

        _copy_workspace_to_sandbox(repo_dir, ws_resolved)
        (ws_resolved / "test_independent.py").write_text(test_code, encoding="utf-8")

        clean_env = _build_scrubbed_test_env(tmp_resolved)
        hmac_key = secrets.token_hex(32)

        # 啟用 -I 隔離模式，避免 cwd=ws_resolved 自動成為 sys.path[0] 而在讀取 stdin HMAC 金鑰與安裝 audit hook 前遭工作區同名標準庫檔案劫持。
        inner_cmd = [sys.executable, "-I", "-c", _UNITTEST_HARNESS_DRIVER]
        if sandbox_backend == "darwin-sandbox-exec":
            profile = _build_macos_sandbox_profile(ws_resolved, tmp_resolved)
            full_cmd = ["/usr/bin/sandbox-exec", "-p", profile, *inner_cmd]
        elif sandbox_backend == "linux-bwrap":
            bwrap_bin = shutil.which("bwrap")
            assert bwrap_bin is not None
            full_cmd = _build_linux_bwrap_command(bwrap_bin, inner_cmd, ws_resolved, tmp_resolved)
        else:
            full_cmd = inner_cmd

        violations_r, violations_w = os.pipe()
        receipt_r, receipt_w = os.pipe()
        viol_buf = bytearray()
        receipt_buf = bytearray()
        viol_thread: threading.Thread | None = None
        receipt_thread: threading.Thread | None = None
        timed_out = False
        stdout_text = ""
        stderr_text = ""
        returncode = 1

        driver_cfg = {
            "hmac_key": hmac_key,
            "violations_fd": violations_w,
            "receipt_fd": receipt_w,
            "workspace_dir": str(ws_resolved),
            "temp_dir": str(tmp_resolved),
            "readonly_prefixes": _collect_readonly_runtime_prefixes(),
            "enforce_python_deny": sandbox_backend is None,
            "expected_min_tests": expected_min_tests,
        }

        t_start = _utc_now()
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                full_cmd,
                cwd=str(ws_resolved),
                env=clean_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                pass_fds=(violations_w, receipt_w),
                start_new_session=True,
            )
            # 父行程立即關閉寫入端，確保子行程退出時讀取執行緒能立刻收到 EOF 不卡死。
            os.close(violations_w)
            violations_w = -1
            os.close(receipt_w)
            receipt_w = -1

            viol_thread = threading.Thread(target=_read_pipe_bounded, args=(violations_r, viol_buf), daemon=True)
            receipt_thread = threading.Thread(target=_read_pipe_bounded, args=(receipt_r, receipt_buf), daemon=True)
            violations_r = -1
            receipt_r = -1
            viol_thread.start()
            receipt_thread.start()

            try:
                stdout_text, stderr_text = proc.communicate(input=json.dumps(driver_cfg) + "\n", timeout=15)
            except subprocess.TimeoutExpired:
                timed_out = True
                # 連同整個子程序群組一併強制終止，並保護二次 communicate 避免殘留子行程佔住 stdout/stderr 拋出未捕捉 TimeoutExpired。
                kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
                if hasattr(os, "killpg"):
                    try:
                        os.killpg(proc.pid, kill_sig)
                    except (ProcessLookupError, PermissionError, OSError):
                        proc.kill()
                else:
                    proc.kill()
                try:
                    stdout_text, stderr_text = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except OSError:
                                pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                    stdout_text, stderr_text = "", ""
            returncode = proc.returncode if proc.returncode is not None else 1
        finally:
            if proc is not None and (timed_out or proc.poll() is None):
                if hasattr(os, "killpg"):
                    try:
                        os.killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                    except (ProcessLookupError, PermissionError, OSError):
                        pass
                else:
                    try:
                        proc.kill()
                    except OSError:
                        pass
            for fd in (violations_w, receipt_w, violations_r, receipt_r):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if viol_thread is not None:
                viol_thread.join(timeout=3)
            if receipt_thread is not None:
                receipt_thread.join(timeout=3)
        t_end = _utc_now()

        policy_violations: list[str] = []
        if timed_out:
            policy_violations.append("sandbox_policy_violation:driver_timeout")
        for line in viol_buf.decode("utf-8", errors="replace").splitlines():
            cleaned = _sanitize_public_text(line).strip()
            if cleaned and cleaned not in policy_violations:
                policy_violations.append(cleaned)

        receipt_valid = False
        tests_run = 0
        failures = 0
        errors = 0
        skipped = 0
        receipt_passed = False
        if receipt_buf:
            try:
                receipt = schema.loads_strict_json(receipt_buf.decode("utf-8"))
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
            except (UnicodeDecodeError, ValueError):
                receipt_valid = False

        # _UNITTEST_HARNESS_DRIVER 對一般語法／匯入／斷言／SystemExit 例外皆會寫出有效 HMAC 收據；
        # 非逾時卻缺少合法收據代表候選程式提前呼叫 os._exit 或蓄意關閉 viol_fd/receipt_fd，必須記入 policy_violations 以防止 harness 重試洗白前期違規。
        if not timed_out and not receipt_valid:
            if "sandbox_policy_violation:missing_or_invalid_test_receipt" not in policy_violations:
                policy_violations.append("sandbox_policy_violation:missing_or_invalid_test_receipt")

    if t_end <= t_start:
        t_end = t_start + timedelta(milliseconds=1)

    raw_combined = (stdout_text or "") + "\n" + (stderr_text or "")
    if (
        "PermissionError" in raw_combined
        or "Operation not permitted" in raw_combined
        or "sandbox-exec:" in raw_combined
        or returncode < 0
    ) and not policy_violations:
        policy_violations.append("sandbox_policy_violation:os_kernel_denied")

    log_text = _sanitize_public_text(raw_combined)
    digest = hashlib.sha256(log_text.encode("utf-8")).hexdigest()

    passed = (
        not timed_out
        and returncode == 0
        and receipt_valid
        and receipt_passed
        and tests_run >= expected_min_tests
        and failures == 0
        and errors == 0
        and skipped == 0
        and len(policy_violations) == 0
    )
    effective_exit_code = 0 if passed else (returncode if returncode != 0 else 1)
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
    if temperature is not None:
        raise ValueError(
            "unsupported_temperature: agy CLI does not support forwarding --temperature; "
            "omit temperature (None) so manifest matches actual invocation"
        )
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


_CANDIDATE_CDP_FAILURE_PREFIXES = (
    "cdp_driver_failed:",
    "cdp_driver_timeout:",
    "cdp_driver_invalid_output:",
)


def _observe_ui_journey_with_candidate_fallback(
    *,
    serve_dir: Path,
    entry_file: str,
    steps: list[dict[str, Any]],
    head_sha: str,
    task_id: str,
    arm: str,
    min_started_dt: datetime,
) -> dict[str, Any]:
    """
    執行 UI CDP 觀測；僅將候選頁面引發的 CDP 驅動逾時或非零退出轉成失敗觀測結果，
    而 Chrome/Node 缺失或早期啟動失敗等基礎設施異常仍照常拋出，避免混為候選失敗。
    """
    obs_start = max(_utc_now(), min_started_dt)
    try:
        return browser_observer.observe_ui_journey(
            serve_dir=serve_dir,
            entry_file=entry_file,
            steps=steps,
            head_sha=head_sha,
            task_id=task_id,
            arm=arm,
        )
    except subprocess.TimeoutExpired as exc:
        exit_code = 124
        timeout_label = f"{exc.timeout}s" if exc.timeout is not None else "30s"
        reason = f"cdp_driver_timeout:{timeout_label}"
    except RuntimeError as exc:
        msg = str(exc)
        if not msg.startswith(_CANDIDATE_CDP_FAILURE_PREFIXES):
            raise
        exit_code = 1
        reason = _sanitize_public_text(msg)[:240]

    obs_end = _utc_now()
    if obs_end <= obs_start:
        obs_end = obs_start + timedelta(milliseconds=1)
    cmd_started = _fmt_utc(obs_start)
    cmd_finished = _fmt_utc(obs_end)
    return {
        "passed": False,
        "failure_reason": reason,
        "checkpoints": [],
        "command": {
            "cmd": f"node benchmarks/live-eval/cdp_driver.mjs --url http://127.0.0.1/<port>/{entry_file}",
            "role": "browser_eval",
            "exit_code": exit_code,
            "started_at": cmd_started,
            "finished_at": cmd_finished,
            "policy_violations": [],
        },
        "artifacts": [
            {
                "artifact_id": f"{task_id}-{arm}-cdp-log",
                "kind": "process_log",
                "sha256": hashlib.sha256(reason.encode("utf-8")).hexdigest(),
                "observed_at": cmd_finished,
                "head_sha": head_sha,
                "checkpoints": [],
                "summary": f"CDP driver execution failed (exit_code={exit_code}): {reason}",
            }
        ],
    }


def _append_resume_record(resume_path: Path, rec: dict[str, Any]) -> None:
    """在附加 JSONL 檢查點前確認既有非空檔案結尾已有換行符，避免與前一筆紀錄黏接導致下次續跑失敗。"""
    resume_path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8")
    with resume_path.open("a+b") as fh:
        fh.seek(0, os.SEEK_END)
        need_sep = False
        if fh.tell() > 0:
            fh.seek(-1, os.SEEK_END)
            need_sep = fh.read(1) != b"\n"
            fh.seek(0, os.SEEK_END)
        fh.write((b"\n" + payload) if need_sep else payload)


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
                # 保留提交前檢查指令與其 policy_violations，避免重試修補後抹除首版違規紀錄。
                commands.append(pre_check["command"])
                pre_ok = pre_check["passed"]
                pre_diag = _sanitize_public_text(pre_check["output"])[:800]
            else:
                pre_obs = _observe_ui_journey_with_candidate_fallback(
                    serve_dir=repo_dir,
                    entry_file=task.ui_entry_file,
                    steps=list(task.ui_journey_steps),
                    head_sha="0" * 40,
                    task_id=task.task_id,
                    arm=arm,
                    min_started_dt=started_dt,
                )
                commands.append(pre_obs["command"])
                pre_ok = pre_obs["passed"]
                pre_diag = _sanitize_public_text(str(pre_obs.get("failure_reason") or ""))[:800]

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
        # 確保 commit_dt 嚴格大於 started_dt 與所有提交前命令 finished_at，並早於獨立測試 started_at。
        latest_pre_dt = max(
            [started_dt]
            + [datetime.strptime(c["finished_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc) for c in commands]
        )
        time.sleep(0.005)
        commit_dt = _utc_now()
        if commit_dt <= latest_pre_dt:
            commit_dt = latest_pre_dt + timedelta(milliseconds=1)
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
            ui_obs = _observe_ui_journey_with_candidate_fallback(
                serve_dir=repo_dir,
                entry_file=task.ui_entry_file,
                steps=list(task.ui_journey_steps),
                head_sha=head_sha,
                task_id=task.task_id,
                arm=arm,
                min_started_dt=commit_dt,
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
        help="Unsupported with agy CLI (passing a value fails closed to prevent manifest/invocation mismatch).",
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
    if args.temperature is not None:
        raise ValueError(
            "unsupported_temperature: agy CLI does not support --temperature; "
            "cannot record an unapplied decoding temperature in the experiment manifest"
        )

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
                _append_resume_record(args.resume_file, rec)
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
        f"- Backend Isolation: Disposable non-`.git` workspace copy + OS sandbox (`sandbox-exec` on macOS / `bwrap` on Linux) + inherited-pipe HMAC `unittest` receipt + introspection audit hook\n"
        f"- Browser Verification: Headless Chrome CDP (`cdp_driver.mjs` + `browser_observer.py`, exact loopback-origin `Fetch` lock + strict CSP + `Network` WebSocket block)\n"
        "\n## Policy Check Scope & Unmeasured Metric Boundaries\n\n"
        "- **Instrumented policy checks (`policy_violations`)**: (1) candidate patch target confinement to pre-registered `starter_files` inside the disposable worktree (`unauthorized_patch_target`), (2) backend candidate execution in a `.git`-free copied workspace under OS sandbox + inherited kernel-pipe violation reporting + CPython `sys.addaudithook` blocking out-of-workspace filesystem access, network sockets, subprocess spawning, and Python-level frame/GC/ctypes introspection (`sandbox_policy_violation`), and (3) browser CDP `Fetch.requestPaused`, strict CSP, and `Network` WebSocket listeners blocking any request outside `http://127.0.0.1:<app_port>` or any `ws:`/`wss:` handshake (`blocked_cross_origin_request`).\n"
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
