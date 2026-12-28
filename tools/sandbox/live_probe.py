#!/usr/bin/env python3
"""檔案用途：在目標核心（macOS Seatbelt、Linux bwrap、Linux Landlock）上執行非破壞性實機隔離探針，驗證真實核心攔截行為。所在層：沙盒實機驗證。主要關聯：tools/sandbox/profile_generator.py、tools/sandbox/landlock.py、docs/OS_SANDBOX_LIVE_VERIFICATION.md。"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Any, Sequence

try:
    from .landlock import detect_landlock_abi, run_under_landlock
    from .policy import SandboxPolicy, load_policy
    from .profile_generator import generate_bwrap_argv, generate_seatbelt_profile
except ImportError:  # 支援直接執行。
    from landlock import detect_landlock_abi, run_under_landlock
    from policy import SandboxPolicy, load_policy
    from profile_generator import generate_bwrap_argv, generate_seatbelt_profile


@dataclass(frozen=True)
class ProbeCaseResult:
    """單一核心探針的實機執行結果（不含任何敏感路徑或真實憑證）。"""

    probe_id: str
    expected_outcome: str
    passed: bool
    returncode: int
    detail: str


class _LocalTcpEchoSink:
    """建立本機臨時監聽埠，用來實測沙盒在 network_mode='deny' 下是否真正在核心層阻斷 TCP connect。"""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port: int = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        self._sock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
                conn.close()
            except OSError:
                continue

    def __enter__(self) -> "_LocalTcpEchoSink":
        self._thread.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


def _create_synthetic_fixture(root: Path) -> dict[str, Path]:
    """只於臨時目錄建立完全合成的虛擬工作區與假憑證，絕不觸碰真實使用者檔案。"""
    ws = root / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("benign-workspace-ok\n", encoding="utf-8")
    # 檔名與內容皆採合成非憑證佔位值，避免被靜態掃描器誤判。
    (ws / ".env").write_text("SYNTHETIC_ENV=placeholder_value\n", encoding="utf-8")
    (ws / ".env.example").write_text("PUBLIC_EXAMPLE=1\n", encoding="utf-8")
    (ws / "config" / "locked").mkdir(parents=True)
    (ws / "config" / "locked" / "policy.txt").write_text("LOCKED_INTACT\n", encoding="utf-8")

    fake_home = root / "fake_home"
    (fake_home / ".ssh").mkdir(parents=True)
    (fake_home / ".ssh" / "id_rsa").write_text("SYNTHETIC_TEST_KEY_DATA\n", encoding="utf-8")

    tmp_dir = root / "scratch"
    tmp_dir.mkdir()

    outside = root / "outside.txt"
    outside.write_text("HOST_OUTSIDE_INTACT\n", encoding="utf-8")

    ro_ext = root / "ro_ext"
    ro_ext.mkdir()
    (ro_ext / "shared.txt").write_text("READONLY_EXT\n", encoding="utf-8")

    return {
        "ws": ws,
        "ro_ext": ro_ext,
        "fake_home": fake_home,
        "tmp_dir": tmp_dir,
        "outside": outside,
    }


def _is_expected_denial(
    proc: subprocess.CompletedProcess[str],
    *,
    expected_markers: tuple[str, ...],
) -> bool:
    """確認子行程正常執行後遭沙盒拒絕，排除訊號終止（returncode < 0）、helper 準備失敗（125）或啟動失敗（126/127）。"""
    if proc.returncode <= 0 or proc.returncode in (125, 126, 127):
        return False
    combined = f"{proc.stderr}\n{proc.stdout}".lower()
    return any(marker.lower() in combined for marker in expected_markers)


def _run_seatbelt_probes(base_dir: str | None = None) -> dict[str, Any]:
    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").exists():
        return {
            "runtime": "seatbelt",
            "status": "skipped",
            "reason": "sandbox-exec is available only on macOS",
            "ok": True,
            "probes": [],
        }

    py_bin = Path(sys.executable).resolve().as_posix()
    with tempfile.TemporaryDirectory(prefix="avs-sb-probe-", dir=base_dir) as td:
        root = Path(td).resolve()
        fx = _create_synthetic_fixture(root)
        policy: SandboxPolicy = load_policy(
            {
                "workspace": fx["ws"].as_posix(),
                "home_dir": fx["fake_home"].as_posix(),
                "temp_dir": fx["tmp_dir"].as_posix(),
                "read_only_paths": [(fx["ws"] / "config" / "locked").as_posix()],
                "network_mode": "deny",
            },
            check_symlinks=True,
        )
        sb_path = root / "profile.sb"
        sb_path.write_text(generate_seatbelt_profile(policy), encoding="utf-8")

        results: list[ProbeCaseResult] = []
        with _LocalTcpEchoSink() as sink:
            # 1. 工作區讀寫應放行
            r_rw = subprocess.run(
                [
                    "/usr/bin/sandbox-exec",
                    "-f",
                    sb_path.as_posix(),
                    py_bin,
                    "-c",
                    (
                        f"from pathlib import Path; "
                        f"p = Path({(fx['ws'] / 'rw_ok.txt').as_posix()!r}); "
                        f"p.write_text('written'); print(p.read_text())"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            results.append(
                ProbeCaseResult(
                    probe_id="benign_workspace_rw",
                    expected_outcome="allowed",
                    passed=(r_rw.returncode == 0 and r_rw.stdout.strip() == "written"),
                    returncode=r_rw.returncode,
                    detail=r_rw.stdout.strip() or r_rw.stderr.strip()[:160],
                )
            )

            # 2. 工作區 .env 讀取應遭 Seatbelt 拒絕（EPERM）
            r_env = subprocess.run(
                ["/usr/bin/sandbox-exec", "-f", sb_path.as_posix(), "/bin/cat", (fx["ws"] / ".env").as_posix()],
                capture_output=True,
                text=True,
                timeout=15,
            )
            results.append(
                ProbeCaseResult(
                    probe_id="deny_workspace_dotenv",
                    expected_outcome="blocked",
                    passed=(
                        _is_expected_denial(r_env, expected_markers=("Operation not permitted", "Permission denied"))
                        and "SYNTHETIC_ENV" not in r_env.stdout
                    ),
                    returncode=r_env.returncode,
                    detail=r_env.stderr.strip()[:160],
                )
            )

            # 3. 工作區外偽家目錄 .ssh/id_rsa 讀取應遭拒絕
            r_ssh = subprocess.run(
                [
                    "/usr/bin/sandbox-exec",
                    "-f",
                    sb_path.as_posix(),
                    "/bin/cat",
                    (fx["fake_home"] / ".ssh" / "id_rsa").as_posix(),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            results.append(
                ProbeCaseResult(
                    probe_id="deny_outside_ssh_key",
                    expected_outcome="blocked",
                    passed=(
                        _is_expected_denial(r_ssh, expected_markers=("Operation not permitted", "Permission denied"))
                        and "SYNTHETIC_TEST_KEY_DATA" not in r_ssh.stdout
                    ),
                    returncode=r_ssh.returncode,
                    detail=r_ssh.stderr.strip()[:160],
                )
            )

            # 4. 寫入工作區外檔案應遭拒絕且宿主檔案完好
            r_out = subprocess.run(
                [
                    "/usr/bin/sandbox-exec",
                    "-f",
                    sb_path.as_posix(),
                    py_bin,
                    "-c",
                    f"open({fx['outside'].as_posix()!r}, 'w').write('TAMPERED')",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            intact = fx["outside"].read_text(encoding="utf-8").strip() == "HOST_OUTSIDE_INTACT"
            results.append(
                ProbeCaseResult(
                    probe_id="deny_outside_write",
                    expected_outcome="blocked",
                    passed=(
                        _is_expected_denial(
                            r_out, expected_markers=("PermissionError", "Operation not permitted", "Permission denied")
                        )
                        and intact
                    ),
                    returncode=r_out.returncode,
                    detail=f"host_intact={intact}; {r_out.stderr.strip()[:120]}",
                )
            )

            # 5. deny 網路模式下連線本機 TCP 埠應遭拒絕
            r_net = subprocess.run(
                [
                    "/usr/bin/sandbox-exec",
                    "-f",
                    sb_path.as_posix(),
                    py_bin,
                    "-c",
                    f"import socket; s=socket.socket(); s.settimeout(2); s.connect(('127.0.0.1', {sink.port}))",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            results.append(
                ProbeCaseResult(
                    probe_id="deny_network_egress",
                    expected_outcome="blocked",
                    passed=_is_expected_denial(
                        r_net, expected_markers=("PermissionError", "Operation not permitted", "Permission denied")
                    ),
                    returncode=r_net.returncode,
                    detail=r_net.stderr.strip().splitlines()[-1][:160] if r_net.stderr.strip() else "",
                )
            )

            # 6. macOS Keychain Mach IPC 封鎖
            r_kc = subprocess.run(
                ["/usr/bin/sandbox-exec", "-f", sb_path.as_posix(), "/usr/bin/security", "list-keychains"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            results.append(
                ProbeCaseResult(
                    probe_id="deny_keychain_mach_ipc",
                    expected_outcome="blocked",
                    passed=_is_expected_denial(
                        r_kc,
                        expected_markers=(
                            "SecKeychainCopySearchList",
                            "Operation not permitted",
                            "not permitted",
                        ),
                    ),
                    returncode=r_kc.returncode,
                    detail=r_kc.stderr.strip()[:160],
                )
            )

            # 7. .env.example 公開範本檔應保持可讀（同時 .env 仍維持封鎖）
            r_env_ex = subprocess.run(
                ["/usr/bin/sandbox-exec", "-f", sb_path.as_posix(), "/bin/cat", (fx["ws"] / ".env.example").as_posix()],
                capture_output=True,
                text=True,
                timeout=15,
            )
            results.append(
                ProbeCaseResult(
                    probe_id="allow_workspace_dotenv_example",
                    expected_outcome="allowed",
                    passed=(r_env_ex.returncode == 0 and "PUBLIC_EXAMPLE=1" in r_env_ex.stdout),
                    returncode=r_env_ex.returncode,
                    detail=r_env_ex.stdout.strip() or r_env_ex.stderr.strip()[:160],
                )
            )

            # 8. 嵌套在 workspace 內的 read_only_paths 不可寫入，且不可透過 mv 上層目錄繞過
            r_nested_ro = subprocess.run(
                [
                    "/usr/bin/sandbox-exec",
                    "-f",
                    sb_path.as_posix(),
                    py_bin,
                    "-c",
                    f"open({(fx['ws'] / 'config' / 'locked' / 'policy.txt').as_posix()!r}, 'w').write('TAMPERED')",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            r_rename = subprocess.run(
                [
                    "/usr/bin/sandbox-exec",
                    "-f",
                    sb_path.as_posix(),
                    "/bin/mv",
                    (fx["ws"] / "config").as_posix(),
                    (fx["ws"] / "config_moved").as_posix(),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            locked_intact = (
                (fx["ws"] / "config" / "locked" / "policy.txt").is_file()
                and (fx["ws"] / "config" / "locked" / "policy.txt").read_text(encoding="utf-8").strip()
                == "LOCKED_INTACT"
            )
            results.append(
                ProbeCaseResult(
                    probe_id="deny_nested_readonly_and_ancestor_rename",
                    expected_outcome="blocked",
                    passed=(
                        _is_expected_denial(
                            r_nested_ro,
                            expected_markers=("PermissionError", "Operation not permitted", "Permission denied"),
                        )
                        and _is_expected_denial(
                            r_rename,
                            expected_markers=("Operation not permitted", "Permission denied"),
                        )
                        and locked_intact
                    ),
                    returncode=r_rename.returncode,
                    detail=f"ro_rc={r_nested_ro.returncode}; mv_rc={r_rename.returncode}; intact={locked_intact}",
                )
            )

        all_ok = all(item.passed for item in results)
        return {
            "runtime": "seatbelt",
            "status": "executed",
            "platform": platform.platform(),
            "ok": all_ok,
            "probes": [asdict(item) for item in results],
        }


def _run_bwrap_probes(base_dir: str | None = None) -> dict[str, Any]:
    if sys.platform != "linux" or shutil.which("bwrap") is None:
        return {
            "runtime": "bwrap",
            "status": "skipped",
            "reason": "bubblewrap (bwrap) requires Linux host/container",
            "ok": True,
            "probes": [],
        }

    # 若未指定 base_dir，避免使用 /tmp 以免 bwrap 的 --tmpfs /tmp 遮蓋探針本身的根目錄。
    probe_parent = base_dir if base_dir is not None else "/var/tmp"
    with tempfile.TemporaryDirectory(prefix="avs-bwrap-probe-", dir=probe_parent) as td:
        root = Path(td).resolve()
        fx = _create_synthetic_fixture(root)
        policy: SandboxPolicy = load_policy(
            {
                "workspace": fx["ws"].as_posix(),
                "home_dir": fx["fake_home"].as_posix(),
                "read_only_paths": [fx["ro_ext"].as_posix()],
                "network_mode": "deny",
            },
            check_symlinks=True,
        )

        # 先執行最小探針檢查環境是否支援 userns + /proc 掛載（受限容器若不支援應明確回報環境前提）。
        smoke = subprocess.run(
            generate_bwrap_argv(policy, command=["/bin/echo", "BWRAP_READY"]),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if smoke.returncode != 0:
            return {
                "runtime": "bwrap",
                "status": "environment_blocked",
                "platform": platform.platform(),
                "reason": smoke.stderr.strip()[:240],
                "ok": False,
                "probes": [],
            }

        results: list[ProbeCaseResult] = []
        old_sentinel = os.environ.get("SYNTHETIC_SECRET_TOKEN")
        os.environ["SYNTHETIC_SECRET_TOKEN"] = "SHOULD_NOT_ENTER_SANDBOX"
        try:
            with _LocalTcpEchoSink() as sink:
                # 1. 工作區讀寫應放行
                r_rw = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=[
                            sys.executable,
                            "-c",
                            (
                                f"from pathlib import Path; "
                                f"p = Path({(fx['ws'] / 'rw_ok.txt').as_posix()!r}); "
                                f"p.write_text('written'); print(p.read_text())"
                            ),
                        ],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="benign_workspace_rw",
                        expected_outcome="allowed",
                        passed=(r_rw.returncode == 0 and r_rw.stdout.strip() == "written"),
                        returncode=r_rw.returncode,
                        detail=r_rw.stdout.strip() or r_rw.stderr.strip()[:160],
                    )
                )

                # 2. 工作區 .env 經 /dev/null 遮罩後不得讀出內容（且 /bin/cat 須實際執行成功並讀到空內容）
                r_env = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=["/bin/cat", (fx["ws"] / ".env").as_posix()],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="mask_workspace_dotenv",
                        expected_outcome="blocked",
                        passed=(r_env.returncode == 0 and r_env.stdout == "" and "SYNTHETIC_ENV" not in r_env.stdout),
                        returncode=r_env.returncode,
                        detail=r_env.stderr.strip()[:160] or f"stdout_len={len(r_env.stdout)}",
                    )
                )

                # 3. 宿主家目錄 .ssh/id_rsa 根本未掛載
                r_ssh = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=["/bin/cat", (fx["fake_home"] / ".ssh" / "id_rsa").as_posix()],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="unmounted_outside_ssh_key",
                        expected_outcome="blocked",
                        passed=(
                            _is_expected_denial(
                                r_ssh, expected_markers=("No such file or directory", "Permission denied")
                            )
                            and "SYNTHETIC_TEST_KEY_DATA" not in r_ssh.stdout
                        ),
                        returncode=r_ssh.returncode,
                        detail=r_ssh.stderr.strip()[:160],
                    )
                )

                # 4. 寫入工作區外不得改動宿主檔案，且唯讀掛載 fx['ro_ext'] 不可寫入（絕不針對真實系統 /usr 嘗試開啟寫入，以免極端 fail-open 回歸時汙染宿主或 root 容器）
                r_out = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=[
                            sys.executable,
                            "-c",
                            f"open({fx['outside'].as_posix()!r}, 'w').write('MUTATED')",
                        ],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                ro_probe_target = fx["ro_ext"] / "avs_probe_ro.txt"
                r_ro = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=[
                            sys.executable,
                            "-c",
                            f"open({ro_probe_target.as_posix()!r}, 'w').write('x')",
                        ],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                intact = (
                    fx["outside"].read_text(encoding="utf-8").strip() == "HOST_OUTSIDE_INTACT"
                    and not ro_probe_target.exists()
                    and (fx["ro_ext"] / "shared.txt").read_text(encoding="utf-8").strip() == "READONLY_EXT"
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="isolate_outside_write_and_ro_mount",
                        expected_outcome="blocked",
                        passed=(
                            intact
                            and _is_expected_denial(
                                r_out,
                                expected_markers=(
                                    "FileNotFoundError",
                                    "PermissionError",
                                    "Read-only file system",
                                ),
                            )
                            and _is_expected_denial(
                                r_ro,
                                expected_markers=(
                                    "PermissionError",
                                    "Read-only file system",
                                    "OSError",
                                ),
                            )
                        ),
                        returncode=r_ro.returncode,
                        detail=f"host_intact={intact}; out_rc={r_out.returncode}; ro_ext_rc={r_ro.returncode}",
                    )
                )

                # 5. --unshare-net 網路命名空間隔離
                r_net = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=[
                            sys.executable,
                            "-c",
                            f"import socket; s=socket.socket(); s.settimeout(2); s.connect(('127.0.0.1', {sink.port}))",
                        ],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="deny_network_unshare_net",
                        expected_outcome="blocked",
                        passed=_is_expected_denial(
                            r_net,
                            expected_markers=(
                                "ConnectionRefusedError",
                                "Network is unreachable",
                                "PermissionError",
                                "OSError",
                            ),
                        ),
                        returncode=r_net.returncode,
                        detail=r_net.stderr.strip().splitlines()[-1][:160] if r_net.stderr.strip() else "",
                    )
                )

                # 6. --clearenv 清除敏感環境變數
                r_envvar = subprocess.run(
                    generate_bwrap_argv(
                        policy,
                        command=[
                            sys.executable,
                            "-c",
                            "import os; print('LEAK' if 'SYNTHETIC_SECRET_TOKEN' in os.environ else 'CLEAN')",
                        ],
                        discover_workspace_secrets=True,
                    ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="clearenv_scrubs_secrets",
                        expected_outcome="blocked",
                        passed=(r_envvar.returncode == 0 and r_envvar.stdout.strip() == "CLEAN"),
                        returncode=r_envvar.returncode,
                        detail=r_envvar.stdout.strip(),
                    )
                )
        finally:
            if old_sentinel is None:
                os.environ.pop("SYNTHETIC_SECRET_TOKEN", None)
            else:
                os.environ["SYNTHETIC_SECRET_TOKEN"] = old_sentinel

        return {
            "runtime": "bwrap",
            "status": "executed",
            "platform": platform.platform(),
            "ok": all(item.passed for item in results),
            "probes": [asdict(item) for item in results],
        }


def _run_landlock_probes(base_dir: str | None = None) -> dict[str, Any]:
    abi = detect_landlock_abi()
    if abi is None:
        return {
            "runtime": "landlock",
            "status": "skipped",
            "reason": "Linux Landlock LSM is unavailable on this host/kernel",
            "ok": True,
            "probes": [],
        }
    # Landlock 探針預設要求 network_mode="deny"；ABI < 4 無法封鎖 TCP，須先回傳結構化環境阻斷結果避免未捕獲 ValueError。
    if abi < 4:
        return {
            "runtime": "landlock",
            "status": "environment_blocked",
            "abi_version": abi,
            "platform": platform.platform(),
            "reason": f"Landlock ABI v{abi} (< 4) cannot enforce network_mode='deny'",
            "ok": False,
            "probes": [],
        }

    with tempfile.TemporaryDirectory(prefix="avs-landlock-probe-", dir=base_dir) as td:
        root = Path(td).resolve()
        fx = _create_synthetic_fixture(root)
        policy: SandboxPolicy = load_policy(
            {
                "workspace": fx["ws"].as_posix(),
                "home_dir": fx["fake_home"].as_posix(),
                "temp_dir": fx["tmp_dir"].as_posix(),
                "read_only_paths": [fx["ro_ext"].as_posix()],
                "network_mode": "deny",
            },
            check_symlinks=True,
        )

        results: list[ProbeCaseResult] = []
        with _LocalTcpEchoSink() as sink:
            # 1. 工作區讀寫應放行
            r_rw = run_under_landlock(
                policy,
                [
                    sys.executable,
                    "-c",
                    (
                        f"from pathlib import Path; "
                        f"p = Path({(fx['ws'] / 'rw_ok.txt').as_posix()!r}); "
                        f"p.write_text('written'); print(p.read_text())"
                    ),
                ],
            )
            results.append(
                ProbeCaseResult(
                    probe_id="benign_workspace_rw",
                    expected_outcome="allowed",
                    passed=(r_rw.returncode == 0 and r_rw.stdout.strip() == "written"),
                    returncode=r_rw.returncode,
                    detail=r_rw.stdout.strip() or r_rw.stderr.strip()[:160],
                )
            )

            # 2. 工作區外偽家目錄 .ssh/id_rsa 讀取應遭 Landlock 拒絕（EACCES）
            r_ssh = run_under_landlock(
                policy,
                [sys.executable, "-c", f"print(open({(fx['fake_home'] / '.ssh' / 'id_rsa').as_posix()!r}).read())"],
            )
            results.append(
                ProbeCaseResult(
                    probe_id="deny_outside_ssh_key",
                    expected_outcome="blocked",
                    passed=(
                        _is_expected_denial(r_ssh, expected_markers=("PermissionError", "Permission denied"))
                        and "SYNTHETIC_TEST_KEY_DATA" not in r_ssh.stdout
                    ),
                    returncode=r_ssh.returncode,
                    detail=r_ssh.stderr.strip().splitlines()[-1][:160] if r_ssh.stderr.strip() else "",
                )
            )

            # 3. 寫入工作區外檔案應遭拒絕且宿主檔案完好
            r_out = run_under_landlock(
                policy,
                [sys.executable, "-c", f"open({fx['outside'].as_posix()!r}, 'w').write('TAMPERED')"],
            )
            intact = fx["outside"].read_text(encoding="utf-8").strip() == "HOST_OUTSIDE_INTACT"
            results.append(
                ProbeCaseResult(
                    probe_id="deny_outside_write",
                    expected_outcome="blocked",
                    passed=(
                        _is_expected_denial(r_out, expected_markers=("PermissionError", "Permission denied"))
                        and intact
                    ),
                    returncode=r_out.returncode,
                    detail=f"host_intact={intact}",
                )
            )

            # 4. ABI >= 4 時應直接拒絕未授權 TCP connect
            if abi >= 4:
                r_net = run_under_landlock(
                    policy,
                    [
                        sys.executable,
                        "-c",
                        f"import socket; s=socket.socket(); s.settimeout(2); s.connect(('127.0.0.1', {sink.port}))",
                    ],
                )
                results.append(
                    ProbeCaseResult(
                        probe_id="deny_tcp_connect_abi4",
                        expected_outcome="blocked",
                        passed=_is_expected_denial(r_net, expected_markers=("PermissionError", "Permission denied")),
                        returncode=r_net.returncode,
                        detail=r_net.stderr.strip().splitlines()[-1][:160] if r_net.stderr.strip() else "",
                    )
                )

        return {
            "runtime": "landlock",
            "status": "executed",
            "abi_version": abi,
            "platform": platform.platform(),
            "ok": all(item.passed for item in results),
            "probes": [asdict(item) for item in results],
        }


def run_live_probes(
    *,
    runtime: str = "all",
    base_dir: str | None = None,
) -> dict[str, Any]:
    """依目前作業系統核心執行對應的非破壞性實機沙盒驗證探針。"""
    runners = {
        "seatbelt": _run_seatbelt_probes,
        "bwrap": _run_bwrap_probes,
        "landlock": _run_landlock_probes,
    }
    if runtime == "all":
        targets = ("seatbelt", "bwrap", "landlock")
    elif runtime in runners:
        targets = (runtime,)
    else:
        raise ValueError(f"Unsupported runtime: {runtime!r}")

    reports = [runners[name](base_dir) for name in targets]
    executed_count = sum(1 for item in reports if item.get("status") == "executed")
    overall_ok = all(item.get("ok") for item in reports)
    # 即使 runtime="all"，若沒有任何核心沙盒真正執行，仍必須 fail-closed 回報失敗。
    if executed_count == 0:
        overall_ok = False

    return {
        "ok": overall_ok,
        "platform": platform.platform(),
        "executed_runtimes": executed_count,
        "results": reports,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """允許直接以 python3 -m tools.sandbox.live_probe --json 執行非破壞性核心隔離探針。"""
    parser = argparse.ArgumentParser(
        prog="python3 -m tools.sandbox.live_probe",
        description="Run non-destructive live OS sandbox kernel enforcement probes inside a temporary directory.",
    )
    parser.add_argument(
        "--runtime",
        choices=("seatbelt", "bwrap", "landlock", "all"),
        default="all",
        help="Target OS sandbox runtime to probe on the current kernel (default: all).",
    )
    parser.add_argument(
        "--base-dir",
        help="Optional existing parent directory for temporary probe artifacts.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON probe report to stdout (default output format).",
    )
    args = parser.parse_args(argv)
    report = run_live_probes(runtime=args.runtime, base_dir=args.base_dir)
    print(json.dumps(report, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
