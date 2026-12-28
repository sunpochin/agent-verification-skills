#!/usr/bin/env python3
"""檔案用途：以純標準函式庫 ctypes 封裝 Linux Landlock LSM 系統呼叫，實作路徑與 TCP 連接埠白名單強制隔離。所在層：沙盒執行核心。主要關聯：tools/sandbox/policy.py、tools/sandbox/live_probe.py、docs/OS_SANDBOX_SPEC.md。"""
from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
import os
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any, Sequence

try:
    from .policy import SandboxPolicy
except ImportError:  # 支援直接腳本載入。
    from policy import SandboxPolicy

# Landlock 系統呼叫編號在現代 Linux 架構（x86_64 / aarch64 / riscv64 / arm）皆為 444~446；其餘未知架構採 fail-closed 拒絕。
_SUPPORTED_ARCH_SYSCALLS: dict[str, tuple[int, int, int]] = {
    "x86_64": (444, 445, 446),
    "amd64": (444, 445, 446),
    "aarch64": (444, 445, 446),
    "arm64": (444, 445, 446),
    "riscv64": (444, 445, 446),
}

PR_SET_NO_NEW_PRIVS = 38
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

# 檔案系統存取位元遮罩（依 ABI 版本遞增擴充）。
LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13  # ABI >= 2
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14  # ABI >= 3
LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15  # ABI >= 5

# 網路 TCP 存取位元遮罩（ABI >= 4）。
LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1

_FS_RO_FILE_BASE = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
_FS_RO_DIR_EXTRA = LANDLOCK_ACCESS_FS_READ_DIR
_FS_RW_FILE_BASE = _FS_RO_FILE_BASE | LANDLOCK_ACCESS_FS_WRITE_FILE
_FS_RW_DIR_EXTRA = (
    _FS_RO_DIR_EXTRA
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
)

LANDLOCK_SYSTEM_RO_PATHS: tuple[str, ...] = (
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/sbin",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/proc/self",
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
)


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class _LandlockPathBeneathAttr(ctypes.Structure):
    # 核心 ABI 規定該 struct 為 packed（__u64 + __s32，共 12 bytes），否則 64 位元對齊補位會造成 EFAULT/EINVAL。
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class _LandlockNetPortAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


@dataclass(frozen=True)
class LandlockPlan:
    """純確定性 Linux Landlock 規則計畫（可在非 Linux 主機離線檢視與單元測試）。"""

    abi_version: int | None
    handled_access_fs: int
    handled_access_net: int
    read_only_paths: tuple[str, ...]
    read_write_paths: tuple[str, ...]
    allowed_tcp_ports: tuple[int, ...]
    allowlist_only_caveat: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _landlock_syscalls() -> tuple[int, int, int] | None:
    if sys.platform != "linux":
        return None
    return _SUPPORTED_ARCH_SYSCALLS.get(platform.machine().lower())


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def detect_landlock_abi() -> int | None:
    """查詢目前 Linux 核心支援的 Landlock ABI 版本；非 Linux 或核心停用時回傳 None。"""
    syscalls = _landlock_syscalls()
    if syscalls is None:
        return None
    sys_create, _, _ = syscalls
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    ver = int(libc.syscall(sys_create, None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION)))
    if ver < 1:
        return None
    return ver


def handled_fs_mask_for_abi(abi_version: int | None) -> int:
    """依核心 ABI 版本計算支援的檔案系統防護遮罩；無法偵測時以 ABI v1 保守建模。"""
    abi = 1 if abi_version is None or abi_version < 1 else abi_version
    mask = _FS_RW_FILE_BASE | _FS_RW_DIR_EXTRA
    if abi >= 2:
        mask |= LANDLOCK_ACCESS_FS_REFER
    if abi >= 3:
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE
    if abi >= 5:
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV
    return mask


def handled_net_mask_for_abi(abi_version: int | None, network_mode: str) -> int:
    """ABI >= 4 時可在核心層直接封鎖未授權 TCP connect/bind。"""
    if abi_version is None or abi_version < 4:
        return 0
    if network_mode in {"deny", "proxy_only", "allowlist"}:
        return LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    return 0


def build_landlock_plan(
    policy: SandboxPolicy,
    *,
    abi_version: int | None = None,
) -> LandlockPlan:
    """將驗證後的 SandboxPolicy 轉為 Landlock 白名單規則計畫（不碰觸系統呼叫）。"""
    if not isinstance(policy, SandboxPolicy):
        raise TypeError("policy must be a validated SandboxPolicy")

    effective_abi = 4 if abi_version is None else abi_version
    handled_fs = handled_fs_mask_for_abi(effective_abi)
    handled_net = handled_net_mask_for_abi(effective_abi, policy.network_mode)

    ro_paths: list[str] = []
    for p in LANDLOCK_SYSTEM_RO_PATHS + policy.read_only_paths:
        if p not in ro_paths:
            ro_paths.append(p)

    rw_paths: list[str] = []
    for p in (policy.workspace, policy.temp_dir) + policy.writable_paths + ("/dev/null", "/dev/zero", "/dev/tty"):
        if p not in rw_paths:
            rw_paths.append(p)

    allowed_ports: tuple[int, ...] = ()
    if handled_net and policy.network_mode in {"proxy_only", "allowlist"} and policy.proxy_socket is None:
        allowed_ports = (policy.proxy_port,)

    return LandlockPlan(
        abi_version=abi_version,
        handled_access_fs=handled_fs,
        handled_access_net=handled_net,
        read_only_paths=tuple(ro_paths),
        read_write_paths=tuple(rw_paths),
        allowed_tcp_ports=allowed_ports,
        allowlist_only_caveat=(
            "Landlock is strictly allowlist-only and cannot carve out a deny-child under an allowed "
            "workspace directory; mask workspace .env* files via bwrap or keep secrets outside workspace."
        ),
    )


def _access_for_path(path: Path, *, writable: bool, handled_fs: int) -> int:
    # Landlock 嚴格區分目錄與一般檔案的存取旗標：對一般檔案傳入 READ_DIR 或 MAKE_* 會觸發 EINVAL。
    is_dir = path.is_dir()
    if writable:
        access = _FS_RW_FILE_BASE | (LANDLOCK_ACCESS_FS_TRUNCATE & handled_fs)
        if is_dir:
            access |= _FS_RW_DIR_EXTRA | (LANDLOCK_ACCESS_FS_REFER & handled_fs)
        elif path.as_posix().startswith("/dev/"):
            access |= LANDLOCK_ACCESS_FS_IOCTL_DEV & handled_fs
    else:
        access = _FS_RO_FILE_BASE
        if is_dir:
            access |= _FS_RO_DIR_EXTRA
    return access & handled_fs


def apply_landlock_rules(policy: SandboxPolicy) -> LandlockPlan:
    """在當前行程（或子行程 preexec）套用 Landlock 強制隔離；不可回復，失敗一律拋錯中止。"""
    syscalls = _landlock_syscalls()
    if syscalls is None:
        raise RuntimeError("Landlock is only supported on Linux (x86_64/aarch64/riscv64)")
    abi = detect_landlock_abi()
    if abi is None or abi < 1:
        raise RuntimeError("Linux kernel Landlock LSM is unavailable or disabled")

    sys_create, sys_add_rule, sys_restrict = syscalls
    plan = build_landlock_plan(policy, abi_version=abi)
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int

    attr = _LandlockRulesetAttr(
        handled_access_fs=plan.handled_access_fs,
        handled_access_net=plan.handled_access_net,
    )
    # ABI v1 的 struct 僅 8 bytes；ABI >= 4 支援 16 bytes（含 handled_access_net）。
    attr_size = 8 if abi < 4 else ctypes.sizeof(attr)
    ruleset_fd = int(libc.syscall(sys_create, ctypes.byref(attr), ctypes.c_size_t(attr_size), ctypes.c_uint32(0)))
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset failed: {os.strerror(err)}")

    o_path = getattr(os, "O_PATH", 0x200000) | os.O_CLOEXEC
    try:
        for writable, path_list in ((False, plan.read_only_paths), (True, plan.read_write_paths)):
            for raw_p in path_list:
                p = Path(raw_p)
                if not p.exists():
                    continue
                fd = os.open(p.as_posix(), o_path)
                try:
                    access = _access_for_path(p, writable=writable, handled_fs=plan.handled_access_fs)
                    rule = _LandlockPathBeneathAttr(allowed_access=access, parent_fd=fd)
                    rc = int(
                        libc.syscall(
                            sys_add_rule,
                            ctypes.c_int(ruleset_fd),
                            ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                            ctypes.byref(rule),
                            ctypes.c_uint32(0),
                        )
                    )
                    if rc != 0:
                        err = ctypes.get_errno()
                        raise OSError(err, f"landlock_add_rule({raw_p}) failed: {os.strerror(err)}")
                finally:
                    os.close(fd)

        if plan.handled_access_net and plan.allowed_tcp_ports:
            for port in plan.allowed_tcp_ports:
                net_rule = _LandlockNetPortAttr(
                    allowed_access=LANDLOCK_ACCESS_NET_CONNECT_TCP,
                    port=port,
                )
                rc = int(
                    libc.syscall(
                        sys_add_rule,
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                        ctypes.byref(net_rule),
                        ctypes.c_uint32(0),
                    )
                )
                if rc != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, f"landlock_add_rule(net:{port}) failed: {os.strerror(err)}")

        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")

        rc = int(libc.syscall(sys_restrict, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)))
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_restrict_self failed: {os.strerror(err)}")
    finally:
        os.close(ruleset_fd)

    return plan


def run_under_landlock(
    policy: SandboxPolicy,
    command: Sequence[str],
    *,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """在獨立子行程套用 Landlock 隔離並執行指定 argv 命令（絕不使用 shell=True）。"""
    if not command or not all(isinstance(tok, str) and tok for tok in command):
        raise ValueError("command must be a non-empty sequence of non-empty strings")

    env: dict[str, str] | None = None
    if policy.block_secret_env_vars:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": policy.temp_dir,
            "TMPDIR": policy.temp_dir,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }

    # 直接以 preexec_fn 在子行程 execve 前落鎖，避免影響父行程測試執行器。
    return subprocess.run(
        list(command),
        cwd=policy.workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        preexec_fn=lambda: apply_landlock_rules(policy),
    )
