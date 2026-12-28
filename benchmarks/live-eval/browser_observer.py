"""檔案用途：以真實無頭 Chrome (CDP) 與本機臨時 HTTP 伺服器觀測 UI 候選實作並產出含 SHA-256 的執行期產物。所在層：即時瀏覽器觀測。主要關聯：cdp_driver.mjs、suite_v1.py、live_runner.py。"""
from __future__ import annotations

from datetime import datetime, timezone
import functools
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.request
from typing import Any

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


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _QuietStaticHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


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
    針對已提交的 UI 工作區啟動本機靜態伺服器與無頭 Chrome，執行真實互動旅程並回收子程序。
    """
    chrome_bin = find_chrome_binary()
    if chrome_bin is None:
        raise RuntimeError("no_chrome_binary_available")
    node_bin = shutil.which("node")
    if node_bin is None:
        raise RuntimeError("no_node_binary_available")

    handler = functools.partial(_QuietStaticHandler, directory=str(serve_dir))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    app_port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    cmd_started = _utc_now_iso()
    chrome_proc: subprocess.Popen[bytes] | None = None

    try:
        with tempfile.TemporaryDirectory(prefix="live_eval_cdp_") as tmp:
            tmp_path = Path(tmp)
            profile_dir = tmp_path / "chrome_profile"
            profile_dir.mkdir(parents=True, exist_ok=True)
            plan_path = tmp_path / "plan.json"
            out_path = tmp_path / "cdp_result.json"
            shot_path = tmp_path / "screenshot.png"
            plan_path.write_text(json.dumps({"steps": steps}), encoding="utf-8")

            # 使用 port=0 由核心動態分配空閒埠，並從 DevToolsActivePort 讀取實際 CDP 埠號，避免競態撞埠。
            chrome_cmd = [
                str(chrome_bin),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile_dir}",
                "about:blank",
            ]
            chrome_proc = subprocess.Popen(
                chrome_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )

            active_port_file = profile_dir / "DevToolsActivePort"
            cdp_port: int | None = None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if chrome_proc.poll() is not None:
                    err_txt = chrome_proc.stderr.read().decode("utf-8", errors="replace") if chrome_proc.stderr else ""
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
            cmd_finished = _utc_now_iso()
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
        # 強制終止並回收無頭 Chrome 子程序與本機 HTTP 伺服器，防止殘留背景程序。
        if chrome_proc is not None and chrome_proc.poll() is None:
            chrome_proc.terminate()
            try:
                chrome_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                chrome_proc.kill()
                chrome_proc.wait(timeout=3)
        httpd.shutdown()
        httpd.server_close()
