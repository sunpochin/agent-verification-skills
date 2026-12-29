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
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, BinaryIO

CDP_DRIVER_PATH = Path(__file__).resolve().with_name("cdp_driver.mjs")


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
    """多輪 URL 解碼檢查，阻擋 %2e%2e / %252e%252e、反斜線或 NUL 字元在 translate_path 靜默摺疊前穿透。"""
    cur = urllib.parse.urlsplit(raw_url_path).path
    for _ in range(3):
        if "\x00" in cur or "\\" in cur:
            return True
        if any(seg == ".." for seg in cur.split("/")):
            return True
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return "\x00" in cur or "\\" in cur or any(seg == ".." for seg in cur.split("/"))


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
        if any(seg in ("", ".", "..") for seg in unquoted.split("/")):
            raise ValueError(f"invalid_entry_file_segment:{entry_file!r}")

    parts = entry_file.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise ValueError(f"invalid_entry_file_segment:{entry_file!r}")

    if not isinstance(serve_dir, Path) or serve_dir.is_symlink() or not serve_dir.is_dir():
        raise ValueError("invalid_serve_dir")

    root_resolved = serve_dir.resolve()
    target = root_resolved.joinpath(*parts)
    if not _is_confined_without_symlinks(root_resolved, target):
        raise ValueError(f"entry_file_escapes_or_symlink:{entry_file!r}")
    resolved_target = target.resolve()
    if not resolved_target.is_file():
        raise ValueError(f"entry_file_not_found:{entry_file!r}")
    return resolved_target


class _QuietStaticHandler(http.server.SimpleHTTPRequestHandler):
    """關閉目錄列表並於開檔前攔截任何目錄穿越或內部 symlink 讀取的本機靜態處理器。"""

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

        # 若請求目錄，SimpleHTTPRequestHandler 會依序在 index_pages 中尋找 isfile() 為真的索引檔；
        # 必須逐一拒絕 symlink 與越界路徑，且僅在遇到真正的一般檔案（is_file）時才可停止檢查，防止目錄名 index.html 掩護 symlink index.htm。
        if translated.is_dir():
            found_index: Path | None = None
            for index_name in getattr(self, "index_pages", ("index.html", "index.htm")):
                candidate_idx = translated / index_name
                if candidate_idx.is_symlink():
                    self.send_error(403, "Symlink index forbidden")
                    return None
                if not _is_confined_without_symlinks(root_resolved, candidate_idx):
                    self.send_error(403, "Index escape forbidden")
                    return None
                if candidate_idx.is_file():
                    found_index = candidate_idx
                    break
            if found_index is None:
                return self.list_directory(str(translated))

        return super().send_head()


def _wait_for_cdp_ws_url(port: int, timeout_s: float = 8.0) -> str:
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
            stderr_log_path = tmp_path / "chrome_stderr.log"
            plan_path.write_text(json.dumps({"steps": steps}), encoding="utf-8")

            # 將 stderr 導向暫存檔而非未排空的 PIPE，防止 Chrome 輸出大量警告時塞滿 OS 管線緩衝區造成死鎖；
            # 並透過 --host-resolver-rules 封鎖除 127.0.0.1 以外的所有外部網路連線。
            chrome_err_file = stderr_log_path.open("w+b")
            chrome_cmd = [
                str(chrome_bin),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-background-networking",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile_dir}",
                "about:blank",
            ]
            chrome_proc = subprocess.Popen(
                chrome_cmd,
                stdout=subprocess.DEVNULL,
                stderr=chrome_err_file,
                start_new_session=True,
            )

            active_port_file = profile_dir / "DevToolsActivePort"
            cdp_port: int | None = None
            deadline = time.monotonic() + 8.0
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
                        break
                time.sleep(0.05)

            if cdp_port is None:
                raise TimeoutError("chrome_devtools_active_port_timeout")

            ws_url = _wait_for_cdp_ws_url(cdp_port)
            target_url = f"http://127.0.0.1:{app_port}/{entry_file}"

            drv = subprocess.run(
                [
                    node_bin,
                    str(CDP_DRIVER_PATH),
                    "--ws",
                    ws_url,
                    "--url",
                    target_url,
                    "--plan",
                    str(plan_path),
                    "--out",
                    str(out_path),
                    "--screenshot",
                    str(shot_path),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            finished_dt = _utc_now()
            # 夾住結束時間使 cmd_finished >= cmd_started 恆成立，避免系統壁鐘微小回撥違反單調性合約。
            if finished_dt < started_dt:
                finished_dt = started_dt + timedelta(microseconds=1)
            cmd_finished = _fmt_utc(finished_dt)

            if drv.returncode != 0 or not out_path.is_file():
                raise RuntimeError(f"cdp_driver_failed:{drv.returncode}:{drv.stderr[:300]}")

            result = json.loads(out_path.read_text(encoding="utf-8"))
            passed = bool(result.get("passed"))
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
                "failure_reason": result.get("failure_reason"),
                "checkpoints": checkpoints,
                "command": {
                    "cmd": f"node benchmarks/live-eval/cdp_driver.mjs --url http://127.0.0.1/<port>/{entry_file}",
                    "role": "browser_eval",
                    "exit_code": 0 if passed else 1,
                    "started_at": cmd_started,
                    "finished_at": cmd_finished,
                    "policy_violations": [],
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
