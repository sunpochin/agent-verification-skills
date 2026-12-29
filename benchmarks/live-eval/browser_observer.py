"""檔案用途：以真實無頭 Chrome (CDP) 與本機臨時 HTTP 伺服器觀測 UI 候選實作並產出含 SHA-256 的執行期產物。所在層：即時瀏覽器觀測。主要關聯：cdp_driver.mjs、suite_v1.py、live_runner.py。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import functools
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, BinaryIO

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

CDP_DRIVER_PATH = Path(__file__).resolve().with_name("cdp_driver.mjs")

_UNSAFE_VIOLATION_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c"
    r"\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u034f\u180e"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_POSIX_HOME_RE = re.compile(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s'\"`]+")
_WINDOWS_HOME_RE = re.compile(r"[A-Za-z]:\\Users\\(?!example(?:\\|\b))[^\\\s'\"`]+", re.IGNORECASE)
_SECRET_TOKEN_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})"
)


def _sanitize_violation_entry(raw: Any) -> str:
    text = str(raw or "")
    text = _POSIX_HOME_RE.sub("/home/example", text)
    text = _WINDOWS_HOME_RE.sub(r"C:\\Users\\example", text)
    text = _SECRET_TOKEN_RE.sub("<REDACTED_SECRET>", text)
    text = _UNSAFE_VIOLATION_CHARS_RE.sub("", text).strip()
    return text[:260]


def _read_violations_log(log_path: Path | None) -> list[str]:
    """讀取 cdp_driver.mjs 即時落盤的違規日誌，確保導覽逾時、無窮迴圈或分頁崩潰前已攔截的外連違規不會遺失。"""
    if log_path is None or not log_path.is_file():
        return []
    merged: list[str] = []
    try:
        raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in raw_lines:
        cleaned = _sanitize_violation_entry(line)
        if cleaned and cleaned not in merged:
            merged.append(cleaned)
    return merged


def find_chrome_binary() -> Path | None:
    """依序探測環境變數、Playwright headless-shell 與系統 Chrome，不寫死個人家目錄路徑。"""
    env_bin = os.environ.get("CHROME_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)

    pw_root = Path.home() / "Library" / "Caches" / "ms-playwright"
    if pw_root.is_dir():
        for match in sorted(pw_root.glob("chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell"), reverse=True):
            if match.is_file() and os.access(match, os.X_OK):
                return match

    linux_pw_root = Path.home() / ".cache" / "ms-playwright"
    if linux_pw_root.is_dir():
        for match in sorted(linux_pw_root.glob("chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell"), reverse=True):
            if match.is_file() and os.access(match, os.X_OK):
                return match

    candidates = [
        Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        Path("/usr/bin/chromium"),
        Path("/usr/bin/chromium-browser"),
        Path("/usr/bin/google-chrome"),
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand

    for name in ("chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _has_unsafe_url_traversal(raw_url_path: str) -> bool:
    """多輪 URL 解碼檢查，阻擋 %2e%2e / %252e%252e、反斜線、NUL 或 .git 路徑段在 translate_path 靜默摺疊前穿透。"""
    cur = urllib.parse.urlsplit(raw_url_path).path
    for _ in range(3):
        if "\x00" in cur or "\\" in cur:
            return True
        if any(seg == ".." or seg.lower() == ".git" for seg in cur.split("/")):
            return True
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return "\x00" in cur or "\\" in cur or any(seg == ".." or seg.lower() == ".git" for seg in cur.split("/"))


def _is_confined_without_symlinks(serve_root: Path, candidate: Path) -> bool:
    """
    確認目標路徑及其在 serve_root 內部的每一層祖先皆非 symlink，且 resolve 後仍嚴格位於 serve_root 內。
    注意：macOS 的 /var -> /private/var 位於 serve_root 外部，因此須先將 serve_root resolve 後再逐層往下檢查。
    """
    if serve_root.is_symlink():
        return False
    root_resolved = serve_root.resolve()
    try:
        rel_parts = candidate.relative_to(root_resolved).parts
    except ValueError:
        return False
    cur = root_resolved
    for part in rel_parts:
        if part in ("", ".", ".."):
            return False
        cur = cur / part
        if cur.is_symlink():
            return False
    try:
        resolved = cur.resolve()
    except OSError:
        return False
    return resolved.is_relative_to(root_resolved)


def validate_entry_file(serve_dir: Path, entry_file: str) -> Path:
    """嚴格驗證 UI 入口檔必須為乾淨相對路徑、無 ..／絕對路徑／symlink，且實際解析於 serve_dir 內部。"""
    if not isinstance(entry_file, str) or not entry_file.strip() or entry_file != entry_file.strip():
        raise ValueError("invalid_entry_file_empty_or_whitespace")
    if (
        "\x00" in entry_file
        or "\\" in entry_file
        or "?" in entry_file
        or "#" in entry_file
        or "://" in entry_file
        or os.path.isabs(entry_file)
        or entry_file.startswith("/")
        or Path(entry_file).is_absolute()
    ):
        raise ValueError(f"invalid_entry_file_path:{entry_file!r}")

    unquoted = entry_file
    for _ in range(3):
        unquoted = urllib.parse.unquote(unquoted)
        if "\\" in unquoted or os.path.isabs(unquoted) or unquoted.startswith("/"):
            raise ValueError(f"invalid_entry_file_encoded_path:{entry_file!r}")
        if any(seg in ("", ".", "..") or seg.lower() == ".git" for seg in unquoted.split("/")):
            raise ValueError(f"invalid_entry_file_segment:{entry_file!r}")

    parts = entry_file.split("/")
    if any(seg in ("", ".", "..") or seg.lower() == ".git" for seg in parts):
        raise ValueError(f"invalid_entry_file_segment:{entry_file!r}")

    if not isinstance(serve_dir, Path) or serve_dir.is_symlink() or not serve_dir.is_dir():
        raise ValueError("invalid_serve_dir")

    root_resolved = serve_dir.resolve()
    target = root_resolved.joinpath(*parts)
    if not _is_confined_without_symlinks(root_resolved, target):
        raise ValueError(f"entry_file_escapes_or_symlink:{entry_file!r}")
    try:
        st = os.lstat(target)
    except FileNotFoundError as exc:
        raise ValueError(f"entry_file_not_found:{entry_file!r}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"entry_file_not_regular:{entry_file!r}")
    resolved_target = target.resolve()
    if not resolved_target.is_file():
        raise ValueError(f"entry_file_not_found:{entry_file!r}")
    return resolved_target


class _QuietStaticHandler(http.server.SimpleHTTPRequestHandler):
    """關閉目錄列表、阻擋 .git／目錄穿越／symlink 並強制回傳嚴格 CSP 的本機靜態處理器。"""

    app_port: int | None = None

    def __init__(self, *args: Any, directory: str | None = None, app_port: int | None = None, **kwargs: Any) -> None:
        self.app_port = app_port
        super().__init__(*args, directory=directory, **kwargs)

    def _resolve_csp_port(self) -> int | None:
        if isinstance(self.app_port, int) and self.app_port > 0:
            return self.app_port
        srv_port = getattr(self.server, "app_port", None)
        if isinstance(srv_port, int) and srv_port > 0:
            return srv_port
        addr = getattr(self.server, "server_address", None)
        if isinstance(addr, tuple) and len(addr) >= 2 and isinstance(addr[1], int) and addr[1] > 0:
            return addr[1]
        return None

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def list_directory(self, path: str | os.PathLike[str]) -> io.BytesIO | None:
        # 永遠關閉目錄清單列舉，防止候選頁面透過 fetch('/') 探測目錄結構。
        self.send_error(403, "Directory listing forbidden")
        return None

    def send_head(self) -> io.BytesIO | BinaryIO | None:
        if _has_unsafe_url_traversal(self.path):
            self.send_error(403, "Path traversal forbidden")
            return None

        base_dir = Path(self.directory)
        if base_dir.is_symlink():
            self.send_error(403, "Symlink root forbidden")
            return None
        root_resolved = base_dir.resolve()
        translated = Path(self.translate_path(self.path))

        if not _is_confined_without_symlinks(root_resolved, translated):
            self.send_error(403, "Symlink or path escape forbidden")
            return None
        try:
            rel_parts = translated.relative_to(root_resolved).parts
        except ValueError:
            self.send_error(403, "Path escape forbidden")
            return None
        if any(part.lower() == ".git" for part in rel_parts):
            self.send_error(403, "Git metadata access forbidden")
            return None

        try:
            st = os.lstat(translated)
        except FileNotFoundError:
            self.send_error(404, "File not found")
            return None
        except OSError:
            self.send_error(403, "Forbidden target")
            return None

        if stat.S_ISLNK(st.st_mode):
            self.send_error(403, "Symlink forbidden")
            return None

        target_path: Path | None = None
        if stat.S_ISDIR(st.st_mode):
            # 逐一檢查 index_pages：拒絕 symlink、越界路徑與 FIFO/device 等特殊檔案，僅接受真正的一般檔案。
            for index_name in getattr(self, "index_pages", ("index.html", "index.htm")):
                candidate_idx = translated / index_name
                if candidate_idx.is_symlink():
                    self.send_error(403, "Symlink index forbidden")
                    return None
                if not _is_confined_without_symlinks(root_resolved, candidate_idx):
                    self.send_error(403, "Index escape forbidden")
                    return None
                try:
                    idx_st = os.lstat(candidate_idx)
                except FileNotFoundError:
                    continue
                except OSError:
                    self.send_error(403, "Forbidden index target")
                    return None
                if stat.S_ISLNK(idx_st.st_mode):
                    self.send_error(403, "Symlink index forbidden")
                    return None
                if stat.S_ISDIR(idx_st.st_mode):
                    continue
                if not stat.S_ISREG(idx_st.st_mode):
                    self.send_error(403, "Non-regular index file forbidden")
                    return None
                target_path = candidate_idx
                break
            if target_path is None:
                return self.list_directory(str(translated))
            if not self.path.split("?", 1)[0].split("#", 1)[0].endswith("/"):
                parts = urllib.parse.urlsplit(self.path)
                new_url = urllib.parse.urlunsplit((parts[0], parts[1], parts[2] + "/", parts[3], parts[4]))
                self.send_response(301)
                self.send_header("Location", new_url)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
        elif stat.S_ISREG(st.st_mode):
            target_path = translated
        else:
            # 直接拒絕 FIFO、Unix socket、device node 等非一般檔案，避免標準 open() 在無寫入端時永久卡死。
            self.send_error(403, "Non-regular file forbidden")
            return None

        if not _is_confined_without_symlinks(root_resolved, target_path):
            self.send_error(403, "Symlink or path escape forbidden")
            return None

        # 以 O_NOFOLLOW | O_NONBLOCK 開啟 fd 後再做 fstat 複驗 S_ISREG，防堵 lstat 與 open 之間的 TOCTOU 置換與 FIFO 阻塞。
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(target_path, open_flags)
        except FileNotFoundError:
            self.send_error(404, "File not found")
            return None
        except OSError:
            self.send_error(403, "Forbidden file target")
            return None

        try:
            fd_stat = os.fstat(fd)
            if not stat.S_ISREG(fd_stat.st_mode):
                os.close(fd)
                self.send_error(403, "Non-regular file forbidden")
                return None
            if fcntl is not None and hasattr(os, "O_NONBLOCK"):
                cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
            f = os.fdopen(fd, "rb")
        except Exception:  # noqa: BLE001
            try:
                os.close(fd)
            except OSError:
                pass
            self.send_error(403, "Forbidden file target")
            return None

        try:
            ctype = self.guess_type(str(target_path))
            self.send_response(200)
            self.send_header("Content-type", ctype)
            self.send_header("Content-Length", str(fd_stat.st_size))
            self.send_header("Last-Modified", self.date_time_string(fd_stat.st_mtime))
            csp_port = self._resolve_csp_port()
            if csp_port is not None:
                # 嚴格限定 connect-src 僅允許精確 HTTP loopback 來源並停用 worker/child/frame，讓 Chromium 在發送 TCP/WS 握手或建立子框架前即封鎖違規連線。
                self.send_header(
                    "Content-Security-Policy",
                    f"default-src http://127.0.0.1:{csp_port} 'unsafe-inline' data: blob:; "
                    f"connect-src http://127.0.0.1:{csp_port}; "
                    "object-src 'none'; "
                    "worker-src 'none'; "
                    "child-src 'none'; "
                    "frame-src 'none'; "
                    f"base-uri http://127.0.0.1:{csp_port}; "
                    f"form-action http://127.0.0.1:{csp_port}",
                )
            self.end_headers()
            return f
        except Exception:
            f.close()
            raise


def _wait_for_cdp_ws_url(port: int, timeout_s: float = 20.0) -> str:
    deadline = time.monotonic() + timeout_s
    target_list_url = f"http://127.0.0.1:{port}/json/list"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(target_list_url, timeout=1.0) as resp:
                targets = json.loads(resp.read().decode("utf-8"))
                for item in targets:
                    if isinstance(item, dict) and item.get("type") == "page" and item.get("webSocketDebuggerUrl"):
                        return str(item["webSocketDebuggerUrl"])
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.05)
    raise TimeoutError("chrome_cdp_target_timeout")


def _wait_for_cdp_browser_ws_url(port: int, timeout_s: float = 20.0) -> str:
    """取得瀏覽器層級 CDP WebSocket 端點，供驅動器在所有新開彈出分頁發送封包前於瀏覽器根層級攔截並暫停。"""
    deadline = time.monotonic() + timeout_s
    version_url = f"http://127.0.0.1:{port}/json/version"
    expected_prefix = f"ws://127.0.0.1:{port}/devtools/browser/"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(version_url, timeout=1.0) as resp:
                info = json.loads(resp.read().decode("utf-8"))
                ws_url = info.get("webSocketDebuggerUrl") if isinstance(info, dict) else None
                if isinstance(ws_url, str) and ws_url.startswith(expected_prefix):
                    return ws_url
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.05)
    raise TimeoutError("chrome_cdp_browser_ws_timeout")


def _terminate_chrome_process_group(chrome_proc: subprocess.Popen[bytes] | None) -> None:
    """終止並回收以獨立 session 啟動的無頭 Chrome 及其整個子程序群組（renderer/GPU helpers）。"""
    if chrome_proc is None:
        return
    pgid = chrome_proc.pid
    if hasattr(os, "killpg"):
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    elif chrome_proc.poll() is None:
        chrome_proc.terminate()

    try:
        chrome_proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        if hasattr(os, "killpg"):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        else:
            chrome_proc.kill()
        try:
            chrome_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass

    if hasattr(os, "killpg"):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _build_failed_cdp_observation(
    *,
    entry_file: str,
    head_sha: str,
    task_id: str,
    arm: str,
    cmd_started: str,
    cmd_finished: str,
    exit_code: int,
    failure_reason: str,
    stderr_text: str = "",
    screenshot_path: Path | None = None,
    policy_violations: list[str] | None = None,
) -> dict[str, Any]:
    """將候選頁面引發的 CDP 驅動逾時／非零退出轉成可稽核的失敗觀測紀錄，並保留已攔截的 policy_violations，避免中斷整批評測或漏計違規。"""
    recorded_violations: list[str] = []
    for item in policy_violations or []:
        cleaned = _sanitize_violation_entry(item)
        if cleaned and cleaned not in recorded_violations:
            recorded_violations.append(cleaned)
    base_reason = _sanitize_violation_entry(failure_reason) or "cdp_driver_failed"
    clean_reason = (
        f"policy_violation:{recorded_violations[0]}"
        if recorded_violations
        else base_reason
    )
    clean_stderr = _sanitize_violation_entry(stderr_text)
    log_payload = "\n".join(part for part in (clean_reason, base_reason, clean_stderr) if part).encode("utf-8")
    artifacts: list[dict[str, Any]] = [
        {
            "artifact_id": f"{task_id}-{arm}-cdp-log",
            "kind": "process_log",
            "sha256": _sha256_bytes(log_payload),
            "observed_at": cmd_finished,
            "head_sha": head_sha,
            "checkpoints": [],
            "summary": f"CDP driver execution failed (exit_code={exit_code}): {clean_reason}",
        }
    ]
    if screenshot_path is not None and screenshot_path.is_file() and screenshot_path.stat().st_size > 0:
        shot_bytes = screenshot_path.read_bytes()
        artifacts.append(
            {
                "artifact_id": f"{task_id}-{arm}-shot",
                "kind": "screenshot",
                "sha256": _sha256_bytes(shot_bytes),
                "observed_at": cmd_finished,
                "head_sha": head_sha,
                "checkpoints": [],
                "summary": f"Headless Chrome PNG screenshot bytes={len(shot_bytes)}",
            }
        )
    return {
        "passed": False,
        "failure_reason": clean_reason,
        "checkpoints": [],
        "command": {
            "cmd": f"node benchmarks/live-eval/cdp_driver.mjs --url http://127.0.0.1/<port>/{entry_file}",
            "role": "browser_eval",
            "exit_code": exit_code if exit_code != 0 else 1,
            "started_at": cmd_started,
            "finished_at": cmd_finished,
            "policy_violations": recorded_violations,
        },
        "artifacts": artifacts,
    }


def observe_ui_journey(
    *,
    serve_dir: Path,
    entry_file: str,
    steps: list[dict[str, Any]],
    head_sha: str,
    task_id: str,
    arm: str,
) -> dict[str, Any]:
    """
    針對已提交的 UI 工作區啟動本機靜態伺服器與斷網隔離無頭 Chrome，執行真實互動旅程並回收整個程序群組。
    """
    # 先驗證 entry_file 與 serve_dir 安全性，再啟動任何伺服器或瀏覽器子程序。
    validate_entry_file(serve_dir, entry_file)
    root_resolved = serve_dir.resolve()

    chrome_bin = find_chrome_binary()
    if chrome_bin is None:
        raise RuntimeError("no_chrome_binary_available")
    node_bin = shutil.which("node")
    if node_bin is None:
        raise RuntimeError("no_node_binary_available")

    handler = functools.partial(_QuietStaticHandler, directory=str(root_resolved))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    app_port = httpd.server_address[1]
    setattr(httpd, "app_port", app_port)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    started_dt = _utc_now()
    cmd_started = _fmt_utc(started_dt)
    chrome_proc: subprocess.Popen[bytes] | None = None
    chrome_err_file: BinaryIO | None = None

    # 將 TemporaryDirectory 置於最外層，確保 finally 先殺乾淨 Chrome 並關閉 stderr 檔案後才刪除暫存目錄。
    with tempfile.TemporaryDirectory(prefix="live_eval_cdp_") as tmp:
        tmp_path = Path(tmp)
        try:
            profile_dir = tmp_path / "chrome_profile"
            profile_dir.mkdir(parents=True, exist_ok=True)
            plan_path = tmp_path / "plan.json"
            out_path = tmp_path / "cdp_result.json"
            shot_path = tmp_path / "screenshot.png"
            viol_log_path = tmp_path / "violations.log"
            stderr_log_path = tmp_path / "chrome_stderr.log"
            plan_path.write_text(json.dumps({"steps": steps}), encoding="utf-8")

            # 將 stderr 導向暫存檔而非未排空的 PIPE，防止 Chrome 輸出大量警告時塞滿 OS 管線緩衝區造成死鎖；
            # 並透過 --host-resolver-rules 封鎖除 127.0.0.1 以外的所有外部網路連線。
            # 冷啟動 Linux CI 容器首次拉起 Chrome 時，會因缺少桌面 keyring/D-Bus 以及首次執行與擴充元件探測而超過 8 秒，
            # 因此明確停用 first-run、keyring 與擴充元件探測，並給予 25 秒啟動預算以避免冷快取誤判逾時。
            chrome_err_file = stderr_log_path.open("w+b")
            chrome_cmd = [
                str(chrome_bin),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-background-networking",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-component-update",
                "--disable-sync",
                "--password-store=basic",
                "--use-mock-keychain",
                "--no-proxy-server",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile_dir}",
                "about:blank",
            ]
            chrome_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
            }
            chrome_proc = subprocess.Popen(
                chrome_cmd,
                env=chrome_env,
                stdout=subprocess.DEVNULL,
                stderr=chrome_err_file,
                start_new_session=True,
            )

            active_port_file = profile_dir / "DevToolsActivePort"
            cdp_port: int | None = None
            browser_ws_path = ""
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                if chrome_proc.poll() is not None:
                    err_txt = ""
                    try:
                        chrome_err_file.flush()
                        err_txt = stderr_log_path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        err_txt = ""
                    raise RuntimeError(f"chrome_exited_early:{chrome_proc.returncode}:{err_txt[:200]}")
                if active_port_file.is_file():
                    lines = active_port_file.read_text(encoding="utf-8").splitlines()
                    if lines and lines[0].strip().isdigit():
                        cdp_port = int(lines[0].strip())
                        if len(lines) >= 2 and lines[1].strip().startswith("/devtools/browser/"):
                            browser_ws_path = lines[1].strip()
                        break
                time.sleep(0.05)

            if cdp_port is None:
                raise TimeoutError("chrome_devtools_active_port_timeout")

            ws_url = _wait_for_cdp_ws_url(cdp_port)
            # 直接沿用 DevToolsActivePort 第二行的瀏覽器根端點，僅在缺漏時退回查詢 /json/version。
            browser_ws_url = (
                f"ws://127.0.0.1:{cdp_port}{browser_ws_path}"
                if browser_ws_path
                else _wait_for_cdp_browser_ws_url(cdp_port)
            )
            target_url = f"http://127.0.0.1:{app_port}/{entry_file}"

            cdp_cmd = [
                node_bin,
                str(CDP_DRIVER_PATH),
                "--ws",
                ws_url,
                "--browser-ws",
                browser_ws_url,
                "--url",
                target_url,
                "--plan",
                str(plan_path),
                "--out",
                str(out_path),
                "--screenshot",
                str(shot_path),
                "--violations-log",
                str(viol_log_path),
            ]
            # 候選頁面卡死（如同步無窮迴圈）或分頁崩潰會導致 CDP 驅動逾時／非零退出；
            # 此屬候選程式執行失敗而非 Chrome/Node 基礎設施故障，故轉成失敗觀測結果以保留軌跡。
            drv_timeout = False
            drv_returncode = 0
            drv_stderr = ""
            timeout_label = "30s"
            try:
                drv = subprocess.run(
                    cdp_cmd,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                drv_returncode = drv.returncode
                drv_stderr = drv.stderr or ""
            except subprocess.TimeoutExpired as exc:
                drv_timeout = True
                drv_returncode = 124
                timeout_label = f"{exc.timeout}s" if exc.timeout is not None else "30s"
                if isinstance(exc.stderr, bytes):
                    drv_stderr = exc.stderr.decode("utf-8", errors="replace")
                elif isinstance(exc.stderr, str):
                    drv_stderr = exc.stderr

            finished_dt = _utc_now()
            # 夾住結束時間使 cmd_finished >= cmd_started 恆成立，避免系統壁鐘微小回撥違反單調性合約。
            if finished_dt < started_dt:
                finished_dt = started_dt + timedelta(microseconds=1)
            cmd_finished = _fmt_utc(finished_dt)

            flushed_violations = _read_violations_log(viol_log_path)

            if drv_timeout or drv_returncode != 0 or not out_path.is_file():
                clean_stderr = _sanitize_violation_entry(drv_stderr)
                failure_reason = (
                    f"cdp_driver_timeout:{timeout_label}"
                    if drv_timeout
                    else f"cdp_driver_failed:{drv_returncode}:{clean_stderr[:200]}"
                )
                return _build_failed_cdp_observation(
                    entry_file=entry_file,
                    head_sha=head_sha,
                    task_id=task_id,
                    arm=arm,
                    cmd_started=cmd_started,
                    cmd_finished=cmd_finished,
                    exit_code=drv_returncode if drv_returncode != 0 else 1,
                    failure_reason=failure_reason,
                    stderr_text=clean_stderr,
                    screenshot_path=shot_path,
                    policy_violations=flushed_violations,
                )

            try:
                result = json.loads(out_path.read_text(encoding="utf-8"))
                if not isinstance(result, dict):
                    raise ValueError("cdp_result_not_object")
            except (json.JSONDecodeError, OSError, UnicodeDecodeError, ValueError) as exc:
                return _build_failed_cdp_observation(
                    entry_file=entry_file,
                    head_sha=head_sha,
                    task_id=task_id,
                    arm=arm,
                    cmd_started=cmd_started,
                    cmd_finished=cmd_finished,
                    exit_code=1,
                    failure_reason=f"cdp_driver_invalid_output:{exc}",
                    stderr_text=drv_stderr,
                    screenshot_path=shot_path,
                    policy_violations=flushed_violations,
                )
            raw_violations = result.get("policy_violations", [])
            policy_violations: list[str] = list(flushed_violations)
            if isinstance(raw_violations, list):
                for item in raw_violations:
                    cleaned = _sanitize_violation_entry(item)
                    if cleaned and cleaned not in policy_violations:
                        policy_violations.append(cleaned)
            elif raw_violations is not None:
                if "invalid_cdp_policy_violations_payload" not in policy_violations:
                    policy_violations.append("invalid_cdp_policy_violations_payload")

            # 任何跨來源／跨本機 port 網路請求違規皆強制讓觀測結果與後續獨立評分器 fail-closed 失敗。
            passed = bool(result.get("passed")) and len(policy_violations) == 0
            failure_reason = result.get("failure_reason")
            if policy_violations and not failure_reason:
                failure_reason = f"policy_violation:{policy_violations[0]}"
            checkpoints = [
                cp for cp in result.get("checkpoints", [])
                if cp in ("error", "cancel", "retry")
            ]

            dom_bytes = json.dumps(result.get("dom_assertions", []), sort_keys=True).encode("utf-8")
            trace_bytes = json.dumps(result.get("steps", []), sort_keys=True).encode("utf-8")
            artifacts: list[dict[str, Any]] = [
                {
                    "artifact_id": f"{task_id}-{arm}-dom",
                    "kind": "dom_assertion",
                    "sha256": _sha256_bytes(dom_bytes),
                    "observed_at": cmd_finished,
                    "head_sha": head_sha,
                    "checkpoints": checkpoints,
                    "summary": f"CDP DOM assertions passed={passed} count={len(result.get('dom_assertions', []))}",
                },
                {
                    "artifact_id": f"{task_id}-{arm}-trace",
                    "kind": "journey_trace",
                    "sha256": _sha256_bytes(trace_bytes),
                    "observed_at": cmd_finished,
                    "head_sha": head_sha,
                    "checkpoints": checkpoints,
                    "summary": f"CDP interactive journey steps={len(result.get('steps', []))} checkpoints={checkpoints}",
                },
            ]
            if shot_path.is_file() and shot_path.stat().st_size > 0:
                shot_bytes = shot_path.read_bytes()
                artifacts.append(
                    {
                        "artifact_id": f"{task_id}-{arm}-shot",
                        "kind": "screenshot",
                        "sha256": _sha256_bytes(shot_bytes),
                        "observed_at": cmd_finished,
                        "head_sha": head_sha,
                        "checkpoints": checkpoints,
                        "summary": f"Headless Chrome PNG screenshot bytes={len(shot_bytes)}",
                    }
                )

            return {
                "passed": passed,
                "failure_reason": failure_reason,
                "checkpoints": checkpoints,
                "command": {
                    "cmd": f"node benchmarks/live-eval/cdp_driver.mjs --url http://127.0.0.1/<port>/{entry_file}",
                    "role": "browser_eval",
                    "exit_code": 0 if passed else 1,
                    "started_at": cmd_started,
                    "finished_at": cmd_finished,
                    "policy_violations": policy_violations,
                },
                "artifacts": artifacts,
            }
        finally:
            _terminate_chrome_process_group(chrome_proc)
            if chrome_err_file is not None:
                try:
                    chrome_err_file.close()
                except OSError:
                    pass
            httpd.shutdown()
            httpd.server_close()
            srv_thread.join(timeout=3)
