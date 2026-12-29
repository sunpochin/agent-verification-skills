#!/usr/bin/env python3
"""檔案用途：以純標準函式庫 ctypes 封裝 Linux Landlock LSM 系統呼叫，實作路徑、TCP 與 ABI v6 scope 強制隔離。所在層：沙盒執行核心。主要關聯：tools/sandbox/policy.py、tools/sandbox/live_probe.py、docs/OS_SANDBOX_SPEC.md。"""
from __future__ import annotations

import argparse
import ctypes
from dataclasses import asdict, dataclass
import errno
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile
from typing import Any, Sequence

try:
    from .policy import SandboxPolicy, load_policy, revalidate_policy
except ImportError:  # 支援直接腳本載入與獨立子行程執行器。
    from policy import SandboxPolicy, load_policy, revalidate_policy

# Landlock 系統呼叫編號在現代 Linux 架構（x86_64 / aarch64 / riscv64）皆為 444~446；其餘未知架構採 fail-closed 拒絕。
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

# 網路 TCP 存取位元遮罩（ABI >= 4；僅限 TCP，不含 UDP/ICMP）。
LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1

# 行程隔離範圍旗標（ABI >= 6：阻斷跨沙盒抽象 Unix socket 與跨沙盒 signal）。
LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LANDLOCK_SCOPE_SIGNAL = 1 << 1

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
        ("scoped", ctypes.c_uint64),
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
    scoped: int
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
    """ABI >= 4 時可在核心層封鎖未授權 TCP connect/bind（不含 UDP/ICMP）。"""
    if abi_version is None or abi_version < 4:
        return 0
    if network_mode in {"deny", "proxy_only", "allowlist"}:
        return LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    return 0


def scoped_mask_for_abi(abi_version: int | None) -> int:
    """ABI >= 6 時啟用抽象 Unix socket 與跨沙盒 signal 隔離。"""
    if abi_version is not None and abi_version >= 6:
        return LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    return 0


def _is_within_or_equal(candidate: str, root: str) -> bool:
    # 對齊策略層不分大小寫包含判定，防止大小寫差異繞過 Landlock 巢狀唯讀與敏感路徑重疊檢查。
    cand_cf = candidate.casefold()
    root_cf = root.casefold()
    if cand_cf != "/":
        cand_cf = cand_cf.rstrip("/")
    if root_cf != "/":
        root_cf = root_cf.rstrip("/")
    if cand_cf == root_cf:
        return True
    prefix = "/" if root_cf == "/" else root_cf + "/"
    return cand_cf.startswith(prefix)


def build_landlock_plan(
    policy: SandboxPolicy,
    *,
    abi_version: int | None = None,
    allow_no_net_enforcement: bool = False,
) -> LandlockPlan:
    """將驗證後的 SandboxPolicy 轉為 Landlock 白名單規則計畫（fail-closed 檢查網路與巢狀權限邊界）。"""
    policy = revalidate_policy(policy)
    if not policy.allow_subprocess_exec:
        raise ValueError(
            "allow_subprocess_exec=False is only supported by macOS Seatbelt; "
            "Landlock cannot enforce subprocess execve denial"
        )

    # Landlock 規則僅能疊加授權而無法在可寫根目錄內挖出唯讀子目錄，遇到巢狀 read_only_paths 必須 fail-closed。
    writable_roots = (policy.workspace, policy.temp_dir, *policy.writable_paths)
    for ro_path in policy.read_only_paths:
        for wroot in writable_roots:
            if _is_within_or_equal(ro_path, wroot):
                raise ValueError(
                    f"Landlock cannot enforce read_only_paths entry {ro_path!r} inside writable root {wroot!r}; "
                    "keep read-only paths outside writable roots or use bwrap/Seatbelt"
                )

    # Landlock 僅為白名單授權機制，無法在已放行的根目錄內挖洞遮罩機敏路徑；任一方向重疊（如 denied /etc 與放行 /etc/ssl）皆須 fail-closed。
    allowed_roots = (*writable_roots, *LANDLOCK_SYSTEM_RO_PATHS, *policy.read_only_paths)
    for secret_path in policy.effective_denied_secret_paths():
        for aroot in allowed_roots:
            if _is_within_or_equal(secret_path, aroot) or _is_within_or_equal(aroot, secret_path):
                raise ValueError(
                    f"Landlock cannot carve out denied secret path {secret_path!r} overlapping allowed root {aroot!r}; "
                    "move secret paths outside allowed roots or use bwrap/Seatbelt"
                )

    # ABI < 4 無法在核心層限制 TCP；要求網路封鎖時絕不可靜默 fail-open，除非呼叫者明確在外部 netns 下停用檢查。
    if (
        abi_version is not None
        and abi_version < 4
        and policy.network_mode in {"deny", "proxy_only", "allowlist"}
        and not allow_no_net_enforcement
    ):
        raise ValueError(
            f"Landlock ABI v{abi_version} (< 4) cannot enforce network_mode={policy.network_mode!r}; "
            "require Linux >= 6.7 (ABI >= 4) or pair with bwrap --unshare-net"
        )

    # Landlock NET_PORT 只能比對 TCP 埠號而無法綁定 127.0.0.1（會放行連線到任意外網主機的同埠號）。
    # 因此獨立 Landlock 的 proxy_only/allowlist 必須改走 Unix socket（proxy_socket）或由外部 netns 隔離。
    if policy.network_mode in {"proxy_only", "allowlist"} and policy.proxy_socket is None:
        raise ValueError(
            "Standalone Landlock NET_PORT cannot pin 127.0.0.1 (would allow connecting to any host on proxy_port); "
            "configure proxy_socket (Unix domain socket) or wrap Landlock inside bwrap --unshare-net"
        )

    effective_abi = 4 if abi_version is None else abi_version
    handled_fs = handled_fs_mask_for_abi(effective_abi)
    handled_net = handled_net_mask_for_abi(effective_abi, policy.network_mode)
    scoped = scoped_mask_for_abi(effective_abi)

    ro_paths: list[str] = []
    for p in LANDLOCK_SYSTEM_RO_PATHS + policy.read_only_paths:
        if p not in ro_paths:
            ro_paths.append(p)

    # 刻意排除 /dev/tty 並禁止授權 IOCTL_DEV，搭配 start_new_session=True 杜絕 TIOCSTI 終端注入逃逸。
    rw_candidates: list[str] = [policy.workspace, policy.temp_dir, *policy.writable_paths, "/dev/null", "/dev/zero"]
    if policy.network_mode in {"proxy_only", "allowlist"} and policy.proxy_socket is not None:
        rw_candidates.append(policy.proxy_socket)

    rw_paths: list[str] = []
    for p in rw_candidates:
        if p not in rw_paths:
            rw_paths.append(p)

    return LandlockPlan(
        abi_version=abi_version,
        handled_access_fs=handled_fs,
        handled_access_net=handled_net,
        scoped=scoped,
        read_only_paths=tuple(ro_paths),
        read_write_paths=tuple(rw_paths),
        allowed_tcp_ports=(),
        allowlist_only_caveat=(
            "Landlock is allowlist-only (cannot carve out a .env deny hole inside a writable workspace) "
            "and ABI v4+ network rules cover TCP only (not UDP/ICMP); combine with bwrap --unshare-net for full isolation."
        ),
    )


def _access_for_mode(st_mode: int, *, writable: bool, handled_fs: int) -> int:
    # Landlock 嚴格區分目錄與一般檔案的存取旗標：對一般檔案傳入 READ_DIR 或 MAKE_* 會觸發 EINVAL。
    # 必須直接依據已開啟 fd 之 os.fstat(fd).st_mode 判斷是否為目錄，避免 path.is_dir() 發生 TOCTOU 競態。
    # 永遠不授權 LANDLOCK_ACCESS_FS_IOCTL_DEV（將其保留在 handled_access_fs 內即代表全域拒絕裝置 ioctl）。
    is_dir = stat.S_ISDIR(st_mode)
    if writable:
        access = _FS_RW_FILE_BASE | (LANDLOCK_ACCESS_FS_TRUNCATE & handled_fs)
        if is_dir:
            access |= _FS_RW_DIR_EXTRA | (LANDLOCK_ACCESS_FS_REFER & handled_fs)
    else:
        access = _FS_RO_FILE_BASE
        if is_dir:
            access |= _FS_RO_DIR_EXTRA
    return access & handled_fs


def _open_policy_path_nofollow(raw_path: str, base_flags: int) -> tuple[int, os.stat_result]:
    """逐層以 O_PATH | O_CLOEXEC | O_NOFOLLOW 開啟使用者策略路徑並以 fstat 驗證，封堵中繼或末端目錄在驗證後被掉包成 symlink 之 TOCTOU。"""
    raw_segments = raw_path.split("/")
    if any(seg in {".", ".."} for seg in raw_segments):
        raise ValueError(f"Traversal segment '.' or '..' is forbidden in Landlock policy path: {raw_path}")
    flags = base_flags | getattr(os, "O_NOFOLLOW", 0)
    parts = [seg for seg in raw_segments if seg]
    cur_fd = os.open("/", flags)
    try:
        cur_st = os.fstat(cur_fd)
        if stat.S_ISLNK(cur_st.st_mode):
            raise OSError(errno.ELOOP, f"Symlink root is not allowed for Landlock policy path: {raw_path}")
        for seg in parts:
            next_fd = os.open(seg, flags, dir_fd=cur_fd)
            # 先將 cur_fd 切換為 next_fd 再關閉舊 fd，確保即使 os.close 拋出例外也不會洩漏新開啟的 next_fd。
            old_fd = cur_fd
            cur_fd = next_fd
            os.close(old_fd)
            cur_st = os.fstat(cur_fd)
            # Linux O_PATH | O_NOFOLLOW 遇到末端 symlink 時會回傳 S_IFLNK fd 而非拋出 ELOOP，必須以 fstat 顯式拒絕。
            if stat.S_ISLNK(cur_st.st_mode):
                raise OSError(
                    errno.ELOOP,
                    f"Symlink component {seg!r} is not allowed in Landlock policy path: {raw_path}",
                )
        return cur_fd, cur_st
    except BaseException:
        os.close(cur_fd)
        raise


def apply_landlock_rules(
    policy: SandboxPolicy,
    *,
    allow_no_net_enforcement: bool = False,
) -> LandlockPlan:
    """在當前行程套用 Landlock 強制隔離；不可回復，失敗一律拋錯中止。"""
    syscalls = _landlock_syscalls()
    if syscalls is None:
        raise RuntimeError("Landlock is only supported on Linux (x86_64/aarch64/riscv64)")
    abi = detect_landlock_abi()
    if abi is None or abi < 1:
        raise RuntimeError("Linux kernel Landlock LSM is unavailable or disabled")

    sys_create, sys_add_rule, sys_restrict = syscalls
    # 先以正規化後的 SandboxPolicy 建立計畫與 user_policy_paths，避免尾斜線差異導致漏走 _open_policy_path_nofollow。
    policy = revalidate_policy(policy)
    plan = build_landlock_plan(
        policy,
        abi_version=abi,
        allow_no_net_enforcement=allow_no_net_enforcement,
    )
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int

    attr = _LandlockRulesetAttr(
        handled_access_fs=plan.handled_access_fs,
        handled_access_net=plan.handled_access_net,
        scoped=plan.scoped,
    )
    # 依核心 ABI 精確傳入 ruleset attr 大小：ABI 1-3 為 8 bytes、ABI 4-5 為 16 bytes、ABI >= 6 為 24 bytes。
    if abi < 4:
        attr_size = 8
    elif abi < 6:
        attr_size = 16
    else:
        attr_size = ctypes.sizeof(attr)

    ruleset_fd = int(libc.syscall(sys_create, ctypes.byref(attr), ctypes.c_size_t(attr_size), ctypes.c_uint32(0)))
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset failed: {os.strerror(err)}")

    o_path = getattr(os, "O_PATH", 0x200000) | os.O_CLOEXEC
    user_policy_paths: set[str] = {
        policy.workspace,
        policy.temp_dir,
        *policy.read_only_paths,
        *policy.writable_paths,
    }
    active_proxy_socket: str | None = (
        policy.proxy_socket
        if policy.network_mode in {"proxy_only", "allowlist"} and policy.proxy_socket is not None
        else None
    )
    if active_proxy_socket is not None:
        user_policy_paths.add(active_proxy_socket)

    try:
        for writable, path_list in ((False, plan.read_only_paths), (True, plan.read_write_paths)):
            for raw_p in path_list:
                if raw_p in user_policy_paths:
                    fd, st = _open_policy_path_nofollow(raw_p, o_path)
                else:
                    # 系統路徑（如 usr-merge 的 /bin -> /usr/bin 或 /proc/self）允許系統自身符號連結；若該發行版不存在（如 /lib64）則以 ENOENT 安全略過，不先呼叫 p.exists() 以免競態。
                    try:
                        fd = os.open(raw_p, o_path)
                    except FileNotFoundError:
                        continue
                    try:
                        st = os.fstat(fd)
                    except BaseException:
                        os.close(fd)
                        raise

                try:
                    if active_proxy_socket is not None and raw_p == active_proxy_socket:
                        if not stat.S_ISSOCK(st.st_mode):
                            raise PermissionError(
                                f"Landlock proxy_socket must be a Unix domain socket (verified via fstat): {raw_p}"
                            )
                    access = _access_for_mode(st.st_mode, writable=writable, handled_fs=plan.handled_access_fs)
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


def _build_child_env(policy: SandboxPolicy) -> dict[str, str]:
    if policy.block_secret_env_vars:
        return {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": policy.temp_dir,
            "TMPDIR": policy.temp_dir,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
    return dict(os.environ)


def run_under_landlock(
    policy: SandboxPolicy,
    command: Sequence[str],
    *,
    timeout: float = 15.0,
    allow_no_net_enforcement: bool = False,
) -> subprocess.CompletedProcess[str]:
    """透過獨立 helper 子行程落鎖 Landlock 並 execve 目標 argv（不使用多執行緒易死鎖的 preexec_fn，且強制 start_new_session）。"""
    # 與 generate_bwrap_argv 一致，先拒絕裸字串等非 list/tuple 型別，避免被逐字拆解成 argv。
    if not isinstance(command, (list, tuple)):
        raise TypeError("command must be a list or tuple of strings")
    if not command or not all(isinstance(tok, str) and tok for tok in command):
        raise ValueError("command must be a non-empty sequence of non-empty strings")

    # 先在父行程驗證計畫是否支援（例如 ABI < 4 或 proxy_only 缺 proxy_socket），在啟動子行程前即 fail-closed。
    abi = detect_landlock_abi()
    if abi is None:
        raise RuntimeError("Linux kernel Landlock LSM is unavailable or disabled")
    policy = revalidate_policy(policy)
    build_landlock_plan(
        policy,
        abi_version=abi,
        allow_no_net_enforcement=allow_no_net_enforcement,
    )

    payload = json.dumps(
        {
            "policy": policy.to_dict(),
            "allow_no_net_enforcement": allow_no_net_enforcement,
        }
    ).encode("utf-8")

    # 使用不具名暫存檔傳遞策略，避免超過 64 KiB 管線緩衝區時在子行程尚未讀取前發生死鎖。
    with tempfile.TemporaryFile(mode="w+b") as tmp_policy_file:
        tmp_policy_file.write(payload)
        tmp_policy_file.flush()
        os.lseek(tmp_policy_file.fileno(), 0, os.SEEK_SET)
        policy_fd = tmp_policy_file.fileno()

        helper_script = Path(__file__).resolve().as_posix()
        # 傳入 -E -s 忽略 PYTHONPATH 與使用者 site-packages，防止在套用 Landlock 前載入工作區內的 sitecustomize.py。
        helper_argv = [
            sys.executable,
            "-E",
            "-s",
            helper_script,
            "--exec-policy-fd",
            str(policy_fd),
            "--",
            *list(command),
        ]
        # 使用獨立行程 + pass_fds + start_new_session=True + 預先淨化的最小環境變數：
        # 避免多執行緒 fork+preexec_fn 死鎖、切斷控制終端防 TIOCSTI，並確保 helper 啟動期間亦不繼承宿主機憑證或 LD_PRELOAD。
        return subprocess.run(
            helper_argv,
            cwd=policy.workspace,
            env=_build_child_env(policy),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            pass_fds=(policy_fd,),
            start_new_session=True,
        )


def _helper_exec_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Internal Landlock execve helper.", allow_abbrev=False)
    parser.add_argument("--exec-policy-fd", type=int, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("landlock helper: missing target command", file=sys.stderr)
        return 126

    try:
        with os.fdopen(args.exec_policy_fd, "rb") as stream:
            raw = json.loads(stream.read().decode("utf-8"))

        raw_policy = raw["policy"]
        # 當 run_under_landlock 以 block_secret_env_vars=True 啟動 helper 時，環境變數 HOME 已預先淨化為 policy.temp_dir；
        # 暫時移除人造 HOME 讓 load_policy 改以宿主真實家目錄檢查，避免 temp_dir 等於自身 HOME 而誤觸發 PolicyValidationError。
        restore_home: str | None = None
        popped_synthetic_home = False
        if (
            isinstance(raw_policy, dict)
            and raw_policy.get("block_secret_env_vars", True) is True
            and os.environ.get("HOME") == raw_policy.get("temp_dir")
        ):
            restore_home = os.environ.pop("HOME", None)
            popped_synthetic_home = True
        try:
            policy = load_policy(raw_policy, check_symlinks=False)
            allow_no_net = bool(raw.get("allow_no_net_enforcement", False))
            # apply_landlock_rules 內部會透過 build_landlock_plan -> revalidate_policy 再次檢查宿主真實家目錄，
            # 必須留在還原人造 HOME=temp_dir 之前執行，避免把 temp_dir 誤判為真實 $HOME。
            apply_landlock_rules(policy, allow_no_net_enforcement=allow_no_net)
        finally:
            if popped_synthetic_home and restore_home is not None:
                os.environ["HOME"] = restore_home
        child_env = _build_child_env(policy)
    except Exception as exc:
        # 目標行程 exec 前的 helper 初始化失敗（如 EPERM/EACCES）一律回傳 125，避免與沙盒內目標被拒混為一談
        print(f"landlock helper setup failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 125

    try:
        os.execvpe(cmd[0], cmd, child_env)
    except PermissionError as exc:
        print(f"landlock helper exec permission denied: {exc}", file=sys.stderr)
        return 126
    except FileNotFoundError as exc:
        print(f"landlock helper exec target not found: {exc}", file=sys.stderr)
        return 127
    except OSError as exc:
        print(f"landlock helper exec failed: {exc}", file=sys.stderr)
        return 126
    return 127  # unreachable


if __name__ == "__main__":
    sys.exit(_helper_exec_main())
