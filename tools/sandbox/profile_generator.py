#!/usr/bin/env python3
"""檔案用途：產生 fail-closed 的 macOS Seatbelt (.sb) 設定檔與 Linux bubblewrap (bwrap) argv 陣列，並提供唯讀 CLI。所在層：沙盒工具。主要關聯：tools/sandbox/policy.py、tools/sandbox/classifier.py、docs/OS_SANDBOX_SPEC.md、tests/test_sandbox.py。"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, NoReturn, Sequence

try:
    from .classifier import classify_command
    from .landlock import build_landlock_plan, detect_landlock_abi
    from .policy import (
        DEFAULT_SECRET_DIRECTORY_PATTERNS,
        DEFAULT_SECRET_FILENAME_PATTERNS,
        SANDBOX_HOME_DIR,
        PolicyValidationError,
        SandboxPolicy,
        _has_disallowed_symlink_component,
        _is_benign_dotenv_or_ca_path,
        find_unsafe_text_issues,
        load_policy,
        revalidate_policy,
        validate_policy_dict,
    )
except ImportError:  # 支援直接執行 tools/sandbox/profile_generator.py。
    from classifier import classify_command
    from landlock import build_landlock_plan, detect_landlock_abi
    from policy import (
        DEFAULT_SECRET_DIRECTORY_PATTERNS,
        DEFAULT_SECRET_FILENAME_PATTERNS,
        SANDBOX_HOME_DIR,
        PolicyValidationError,
        SandboxPolicy,
        _has_disallowed_symlink_component,
        _is_benign_dotenv_or_ca_path,
        find_unsafe_text_issues,
        load_policy,
        revalidate_policy,
        validate_policy_dict,
    )


# 即使呼叫者繞過 policy 驗證直接呼叫跳脫函式，仍須在此拒絕控制字元與換行，防止 S-expression 注入。
SEATBELT_SYSTEM_READ_SUBPATHS: tuple[str, ...] = (
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Apple",
    "/Library/Frameworks",
    "/opt/homebrew",
    "/usr/local",
)

SEATBELT_DENIED_KEYCHAIN_MACH_NAMES: tuple[str, ...] = (
    "com.apple.SecurityServer",
    "com.apple.securityd",
    "com.apple.secd",
    "com.apple.security.agent",
)

BWRAP_SYSTEM_RO_BINDS: tuple[tuple[str, bool], ...] = (
    ("/usr", False),
    ("/bin", True),
    ("/lib", True),
    ("/lib64", True),
    ("/sbin", True),
    ("/etc/alternatives", True),
    ("/etc/ssl", True),
    ("/etc/ca-certificates", True),
)


def escape_seatbelt_string(value: str) -> str:
    """安全跳脫 Seatbelt Scheme 字串常值；遇控制字元或雙向偽裝字元直接失敗關閉。"""
    if not isinstance(value, str):
        raise ValueError("seatbelt string value must be a str")
    issues = find_unsafe_text_issues(value)
    if issues:
        raise ValueError(f"unsafe characters in seatbelt string: {', '.join(issues)}")
    # 先跳脫反斜線再跳脫雙引號，確保輸出字串無法閉合外層引號並注入額外 Scheme 表達式。
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def escape_seatbelt_regex_literal(pattern: str) -> str:
    """將已驗證的正規表示式包成 Seatbelt #"..." 常值；拒絕未跳脫雙引號、尾部孤立反斜線與控制字元以防跳脫注入。"""
    if not isinstance(pattern, str):
        raise ValueError("seatbelt regex pattern must be a str")
    issues = find_unsafe_text_issues(pattern)
    if issues:
        raise ValueError(f"unsafe characters in seatbelt regex: {', '.join(issues)}")
    # Seatbelt #"..." 常值內若含原始雙引號或奇數個結尾反斜線，容易被 x\") (allow default) 手法突破引號邊界。
    if '"' in pattern:
        raise ValueError("raw double-quote is forbidden in seatbelt regex pattern")
    trailing_slashes = len(pattern) - len(pattern.rstrip("\\"))
    if trailing_slashes % 2 == 1:
        raise ValueError("dangling trailing backslash in seatbelt regex pattern")
    return f'#"{pattern}"'


def escape_seatbelt_path_as_regex(path: str) -> str:
    """把字面路徑轉成完全精確比對的 Seatbelt regex，連帶跳脫括號等正規表示式元字元。"""
    issues = find_unsafe_text_issues(path)
    if issues:
        raise ValueError(f"unsafe characters in seatbelt path regex: {', '.join(issues)}")
    escaped_regex = re.escape(path)
    return escape_seatbelt_regex_literal(f"^{escaped_regex}(/.*)?$")


def _darwin_path_aliases(path: str) -> tuple[str, ...]:
    """回傳 macOS 系統根相容符號連結（/tmp、/var、/etc 與 /private/*，不分大小寫）的雙向正規路徑，避免 Seatbelt 規則因核心解析 realpath 而漏配。"""
    aliases: list[str] = [path]
    p_cf = path.casefold()
    for short_root, priv_root in (("/tmp", "/private/tmp"), ("/var", "/private/var"), ("/etc", "/private/etc")):
        if p_cf == short_root or p_cf.startswith(short_root + "/"):
            mapped = priv_root + path[len(short_root) :]
            if mapped not in aliases:
                aliases.append(mapped)
        elif p_cf == priv_root or p_cf.startswith(priv_root + "/"):
            mapped = short_root + path[len(priv_root) :]
            if mapped not in aliases:
                aliases.append(mapped)
    return tuple(aliases)


def _canonical_darwin_path(path: str) -> str:
    """不分大小寫正規化 Darwin /private/tmp、/private/var、/private/etc 別名，確保巢狀包含檢查不因別名或大小寫拼法漏判。"""
    p_cf = path.casefold()
    for short_root, priv_root in (("/tmp", "/private/tmp"), ("/var", "/private/var"), ("/etc", "/private/etc")):
        if p_cf == priv_root:
            return short_root
        if p_cf.startswith(priv_root + "/"):
            return short_root + path[len(priv_root) :]
    return path


def _protected_ancestors_within(
    protected_path: str,
    writable_root: str,
    *,
    canonicalize_darwin: bool = False,
) -> list[str]:
    """回傳位於可寫根目錄與受保護子路徑之間的所有中繼祖先目錄（同時覆蓋大小寫相異之根前綴），避免透過 mv 上層目錄繞過精確路徑拒絕規則。"""
    prot = _canonical_darwin_path(protected_path) if canonicalize_darwin else protected_path
    wroot = _canonical_darwin_path(writable_root) if canonicalize_darwin else writable_root
    if prot.casefold() == wroot.casefold() or not _path_is_inside(prot, wroot):
        return []
    root_norm = wroot.rstrip("/")
    rel = prot[len(root_norm) + 1 :]
    parts = [seg for seg in rel.split("/") if seg]
    ancestors: list[str] = []
    for base_prefix in (root_norm, prot[: len(root_norm)]):
        current = base_prefix
        for seg in parts[:-1]:
            current = f"{current}/{seg}"
            if current not in ancestors:
                ancestors.append(current)
    return ancestors


def _looks_like_secret_file(path: str) -> bool:
    """當離線產生 bwrap 設定（目標工作區尚未在磁碟建立）時，依檔名推斷應遮罩成 /dev/null 檔案或 tmpfs 目錄。"""
    name = Path(path).name.lower()
    secret_file_names = {
        ".env",
        ".envrc",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "credentials.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
    }
    secret_file_suffixes = (
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".p8",
        ".jks",
        ".keystore",
        ".kdbx",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".txt",
    )
    return name in secret_file_names or name.startswith(".env.") or name.endswith(secret_file_suffixes)


def _posix_ere_case_insensitive(pattern: str) -> str:
    """Darwin Seatbelt 使用 POSIX ERE 且不支援 (?i)；將跳脫與字元集外的 ASCII 字母轉為 [aA] 以封堵大小寫繞過。"""
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if in_class:
            out.append(ch)
            if ch == "[" and i + 1 < n and pattern[i + 1] == ":":
                # 保留 POSIX 字元集如 [:alpha:] 直到對應 :]，避免提前把內層 ']' 當成字元集結尾。
                end_col = pattern.find(":]", i + 2)
                if end_col != -1:
                    out.append(pattern[i + 1 : end_col + 2])
                    i = end_col + 2
                    continue
            elif ch == "]":
                in_class = False
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n:
                out.append(ch)
                out.append(pattern[i + 1])
                i += 2
                continue
            out.append(ch)
            i += 1
            continue

        if ch == "[":
            in_class = True
            out.append(ch)
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < n and pattern[i] == "]":
                out.append("]")
                i += 1
            continue

        if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            out.append(f"[{ch.lower()}{ch.upper()}]")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def generate_seatbelt_profile(policy: SandboxPolicy) -> str:
    """產生純確定性、fail-closed 的 macOS Seatbelt (.sb) 設定檔文字。"""
    # 一律採用再驗證後的正規化 SandboxPolicy（剝除直接實例化可能殘留的尾斜線），確保深度計算與路徑比對一致。
    policy = revalidate_policy(policy)

    lines: list[str] = [
        ";; Generated by tools/sandbox/profile_generator.py (schema " + policy.schema_version + ")",
        ";; Fail-closed macOS Seatbelt (.sb) defense-in-depth profile.",
        ";; Caveat: Apple marks sandbox-exec/Seatbelt deprecated; pair with scoped proxies or VM/container isolation.",
        f";; Workspace: {policy.workspace}",
        f";; Network mode: {policy.network_mode}",
        "(version 1)",
        "(deny default)",
        "",
        ";; Darwin dyld 與 libSystem 最小啟動基礎規則；後續仍會維持 deny default 與顯式憑證拒絕。",
        '(import "bsd.sb")',
        "(allow process-fork)",
    ]

    if policy.allow_subprocess_exec:
        lines.append("(allow process-exec)")
    else:
        lines.append("(deny process-exec)")

    lines.extend(
        [
            "(allow signal (target self))",
            "(allow sysctl-read)",
            "(allow mach-lookup",
            '    (global-name "com.apple.system.logger")',
            '    (global-name "com.apple.cfprefsd.daemon")',
            '    (global-name "com.apple.cfprefsd.agent"))',
            "",
            ";; Explicitly deny macOS Keychain / securityd Mach services.",
            "(deny mach-lookup",
        ]
    )
    for mach_name in SEATBELT_DENIED_KEYCHAIN_MACH_NAMES:
        lines.append(f"    (global-name {escape_seatbelt_string(mach_name)})")
    lines.append('    (global-name-regex #"^com\\.apple\\.security\\."))')

    lines.extend(
        [
            "",
            ";; Filesystem read-only runtime libraries, executable mappings, and device nodes.",
            "(allow file-read-metadata)",
            "(allow file-map-executable",
        ]
    )
    for sys_path in SEATBELT_SYSTEM_READ_SUBPATHS:
        lines.append(f"    (subpath {escape_seatbelt_string(sys_path)})")
    lines[-1] += ")"
    lines.append("(allow file-read*")
    for sys_path in SEATBELT_SYSTEM_READ_SUBPATHS:
        lines.append(f"    (subpath {escape_seatbelt_string(sys_path)})")
    for dev_node in ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty"):
        lines.append(f"    (literal {escape_seatbelt_string(dev_node)})")
    for ro_path in policy.read_only_paths:
        for alias in _darwin_path_aliases(ro_path):
            lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
    lines[-1] += ")"

    lines.extend(
        [
            "",
            ";; Scoped read/write strictly inside workspace and temp directory.",
            "(allow file-read* file-write*",
        ]
    )
    for alias in _darwin_path_aliases(policy.workspace):
        lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
    for alias in _darwin_path_aliases(policy.temp_dir):
        lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
    for dev_write in ("/dev/null", "/dev/zero", "/dev/tty"):
        lines.append(f"    (literal {escape_seatbelt_string(dev_write)})")
    for rw_path in policy.writable_paths:
        for alias in _darwin_path_aliases(rw_path):
            lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
    lines[-1] += ")"

    # 位於 workspace／temp／writable_paths 之內的 read_only_paths（如 /ws/.git）須在可寫規則之後補上 deny file-write*；
    # 若 read_only_paths 底層又顯式配置更深的 writable_paths／temp_dir，則依正規化路徑深度依序覆疊，避免上層唯讀遮蔽下層可寫子目錄。
    writable_roots = (policy.workspace, policy.temp_dir) + policy.writable_paths
    canonical_writable_roots = tuple(_canonical_darwin_path(wroot) for wroot in writable_roots)
    nested_ro_paths = [
        ro_path
        for ro_path in policy.read_only_paths
        if any(_path_is_inside(_canonical_darwin_path(ro_path), cwroot) for cwroot in canonical_writable_roots)
    ]
    if nested_ro_paths:
        canonical_nested_ro = tuple(_canonical_darwin_path(ro_p) for ro_p in nested_ro_paths)
        deeper_rw_paths = [
            wroot
            for wroot in writable_roots
            if any(
                _path_is_inside(_canonical_darwin_path(wroot), cro)
                and _canonical_darwin_path(wroot).casefold() != cro.casefold()
                for cro in canonical_nested_ro
            )
        ]
        if not deeper_rw_paths:
            lines.extend(
                [
                    "",
                    ";; Re-enforce read-only subpaths nested inside writable roots (Seatbelt last-match precedence).",
                    "(deny file-write*",
                ]
            )
            for ro_path in nested_ro_paths:
                for alias in _darwin_path_aliases(ro_path):
                    lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
                    lines.append(f"    (literal {escape_seatbelt_string(alias)})")
            lines[-1] += ")"
        else:
            lines.append("")
            lines.append(";; Re-enforce nested read-only and deeper writable subpaths in depth order (Seatbelt last-match precedence).")
            layered_rules: list[tuple[int, str, str]] = [
                (_canonical_darwin_path(ro_p).count("/"), "ro", ro_p) for ro_p in nested_ro_paths
            ] + [
                (_canonical_darwin_path(rw_p).count("/"), "rw", rw_p) for rw_p in deeper_rw_paths
            ]
            # 同深度平手時強制讓唯讀 ('ro', 優先序 1) 排在可寫 ('rw', 優先序 0) 之後，使 Seatbelt last-match 縱深防禦維持唯讀優先。
            for _, kind, target_p in sorted(
                layered_rules,
                key=lambda item: (item[0], 0 if item[1] == "rw" else 1, item[2]),
            ):
                if kind == "ro":
                    lines.append("(deny file-write*")
                    for alias in _darwin_path_aliases(target_p):
                        lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
                        lines.append(f"    (literal {escape_seatbelt_string(alias)})")
                    lines[-1] += ")"
                else:
                    lines.append("(allow file-read* file-write*")
                    for alias in _darwin_path_aliases(target_p):
                        lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
                    lines[-1] += ")"

    # Seatbelt 採「最後相符規則優先」語意：先拒絕一般敏感檔名模式，再放行公開範本／CA 例外，
    # 最後才套用明確列舉的 effective_denied_secret_paths()，確保顯式拒絕（如 /ws/vault/.env.example）不被公開例外覆寫。
    lines.extend(
        [
            "",
            ";; Secret filename pattern denials (MUST stay after allow rules due to Seatbelt last-match precedence).",
            "(deny file-read* file-write*",
        ]
    )
    for pattern in DEFAULT_SECRET_FILENAME_PATTERNS:
        ci_pattern = _posix_ere_case_insensitive(pattern)
        lines.append(f"    (regex {escape_seatbelt_regex_literal(ci_pattern)})")
    lines[-1] += ")"

    # 唯讀放行系統／Python TLS 根憑證束與「已授權讀取根目錄內」的公開 .env.example/.sample/.template，
    # 嚴格錨定至授權根目錄前綴（而非全域 ^.*/），避免開啟沙盒外任意資料夾的 .env.example 或 certifi/cacert.pem。
    authorized_user_read_roots: list[str] = []
    for rpath in (policy.workspace, policy.temp_dir, *policy.read_only_paths, *policy.writable_paths):
        for alias in _darwin_path_aliases(rpath):
            if not any(existing.casefold() == alias.casefold() for existing in authorized_user_read_roots):
                authorized_user_read_roots.append(alias)

    certifi_roots: list[str] = []
    for rpath in (*SEATBELT_SYSTEM_READ_SUBPATHS, *authorized_user_read_roots):
        for alias in _darwin_path_aliases(rpath):
            if not any(existing.casefold() == alias.casefold() for existing in certifi_roots):
                certifi_roots.append(alias)

    lines.extend(
        [
            "",
            ";; Read-only exceptions for system/Python TLS root CA bundles and scoped public dotenv template examples.",
            "(allow file-read*",
            '    (literal "/etc/ssl/cert.pem")',
            '    (literal "/private/etc/ssl/cert.pem")',
            '    (subpath "/etc/ssl/certs")',
            '    (subpath "/private/etc/ssl/certs")',
            r'    (regex #"^/usr/.*cacert\.pem$")',
            r'    (regex #"^/opt/homebrew/.*cacert\.pem$")',
            r'    (regex #"^/Library/Frameworks/.*cacert\.pem$")',
            r'    (regex #"^/System/Library/.*\.pem$")',
        ]
    )
    certifi_tail = _posix_ere_case_insensitive(r"site-packages/certifi/cacert\.pem")
    for croot in certifi_roots:
        escaped_croot = _posix_ere_case_insensitive(re.escape(croot.rstrip("/")))
        lines.append(f"    (regex {escape_seatbelt_regex_literal(f'^{escaped_croot}(/.*)?/{certifi_tail}$')})")
    dotenv_tail = _posix_ere_case_insensitive(r"\.env\.(example|sample|template)")
    for uroot in authorized_user_read_roots:
        escaped_uroot = _posix_ere_case_insensitive(re.escape(uroot.rstrip("/")))
        lines.append(f"    (regex {escape_seatbelt_regex_literal(f'^{escaped_uroot}(/.*)?/{dotenv_tail}$')})")
    lines[-1] += ")"

    # 在公開例外之後重新封鎖所有敏感目錄模式（如 .ssh/.env.example、.aws/cacert.pem、.env.d/.env.example）與顯式敏感路徑，
    # 確保 Seatbelt last-match 優先序下任何落入敏感目錄的檔案絕不會被公開檔名重新打開。
    effective_secrets = policy.effective_denied_secret_paths()
    lines.extend(
        [
            "",
            ";; Explicit secret directory and secret path denials (MUST stay after public exceptions so secret dirs always win).",
            "(deny file-read* file-write*",
        ]
    )
    for dir_pattern in DEFAULT_SECRET_DIRECTORY_PATTERNS:
        ci_dir_pattern = _posix_ere_case_insensitive(dir_pattern)
        lines.append(f"    (regex {escape_seatbelt_regex_literal(ci_dir_pattern)})")
    for secret_path in effective_secrets:
        for alias in _darwin_path_aliases(secret_path):
            lines.append(f"    (subpath {escape_seatbelt_string(alias)})")
            lines.append(f"    (literal {escape_seatbelt_string(alias)})")
    lines[-1] += ")"

    # 防止攻擊者透過 mv /ws/config /ws/c2 重新命名受保護路徑的上層目錄，藉此逃離精確 subpath 拒絕規則。
    protected_ancestors: list[str] = []
    seen_ancestors: set[str] = set()
    for protected in tuple(nested_ro_paths) + effective_secrets:
        for wroot in writable_roots:
            for ancestor in _protected_ancestors_within(protected, wroot, canonicalize_darwin=True):
                for alias in _darwin_path_aliases(ancestor):
                    if alias not in seen_ancestors:
                        seen_ancestors.add(alias)
                        protected_ancestors.append(alias)
    if protected_ancestors:
        lines.extend(
            [
                "",
                ";; Block renaming/unlinking ancestor directories of protected paths inside writable roots.",
                "(deny file-write-unlink",
            ]
        )
        for ancestor in protected_ancestors:
            lines.append(f"    (literal {escape_seatbelt_string(ancestor)})")
        lines[-1] += ")"

    lines.extend(["", ";; Network egress controls."])
    if policy.network_mode == "deny":
        lines.append("(deny network*)")
    else:
        # Seatbelt 無法在 syscall 層可靠過濾 HTTPS SNI 網域；直接封鎖外部連線，只開放本機代理端點由代理器執行白名單。
        lines.append("(deny network*)")
        if policy.network_mode == "allowlist":
            lines.append(
                ";; Allowed domains enforced by host egress proxy (not raw Seatbelt DNS/SNI): "
                + ", ".join(policy.allowed_domains)
            )
        # 當已指定 Unix proxy_socket 時，除非呼叫者顯式要求 TCP proxy_port，否則不開放 localhost:3128 以免連上無關本機服務。
        if policy.proxy_socket is None or policy.proxy_port_explicit:
            lines.append(
                f'(allow network-outbound (remote ip "localhost:{policy.proxy_port}"))'
            )
        if policy.proxy_socket is not None:
            for sock_alias in _darwin_path_aliases(policy.proxy_socket):
                lines.append(
                    f"(allow network-outbound (remote unix-socket (path-literal {escape_seatbelt_string(sock_alias)})))"
                )

    lines.append("")
    return "\n".join(lines)


def _darwin_overlap_inside(candidate: str, root: str) -> bool:
    """同時以原始路徑與 Darwin /private/{tmp,var,etc} 別名比對包含關係（不分大小寫），確保與 policy.py 語意一致。"""
    return any(
        _path_is_inside(cand_alias, root_alias)
        for cand_alias in _darwin_path_aliases(candidate)
        for root_alias in _darwin_path_aliases(root)
    )


def _project_darwin_secret_onto_mount(secret_path: str, mount_root: str) -> str:
    """離線產生 bwrap 遮罩時，將 /private/{tmp,var,etc} 別名投影回實際掛載的容器路徑前綴。"""
    if _path_is_inside(secret_path, mount_root):
        return secret_path
    canon_sec = _canonical_darwin_path(secret_path)
    canon_root = _canonical_darwin_path(mount_root).rstrip("/")
    rel_tail = canon_sec[len(canon_root) :]
    return mount_root.rstrip("/") + rel_tail


def _path_is_inside(candidate: str, root: str) -> bool:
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


def _resolve_mounted_secret_targets(candidate: Path, mounted_roots: Sequence[str]) -> tuple[tuple[str, ...], bool]:
    """解析敏感路徑／符號連結真實目標，拒絕跳出掛載根或指向掛載根本身，並投影回所有對應之容器掛載路徑（涵蓋 Linux usr-merge 雙重 bind mount 與 macOS /etc -> /private/etc）。"""
    candidate_posix = candidate.as_posix()
    try:
        resolved = candidate.resolve(strict=True)
        # 直接使用 stat() 而非 Path.is_dir()，避免權限錯誤 (EACCES) 被靜默吞掉而誤判成一般檔案。
        resolved_st = resolved.stat()
    except OSError as exc:
        raise ValueError(
            f"Secret path or symlink {candidate_posix!r} inside sandbox roots cannot be resolved safely"
        ) from exc

    resolved_posix = resolved.as_posix()
    active_root_pairs: list[tuple[str, str]] = []
    resolved_roots: list[str] = []
    for root in mounted_roots:
        root_path = Path(root)
        try:
            root_path.stat()
            root_exists = True
            norm_root = root_path.resolve(strict=True).as_posix()
        except FileNotFoundError:
            root_exists = False
            norm_root = root
        except OSError as exc:
            raise ValueError(f"Mounted sandbox root {root!r} cannot be resolved safely") from exc
        if norm_root not in resolved_roots:
            resolved_roots.append(norm_root)
        if root_exists and (root, norm_root) not in active_root_pairs:
            active_root_pairs.append((root, norm_root))

    if not any(_path_is_inside(resolved_posix, root) for root in resolved_roots):
        raise ValueError(
            f"Secret path or symlink {candidate_posix!r} resolves outside mounted sandbox roots ({resolved_posix!r})"
        )
    if any(_path_is_inside(root, resolved_posix) for root in resolved_roots):
        raise ValueError(
            f"Secret symlink {candidate_posix!r} resolves to mounted sandbox root ({resolved_posix!r})"
        )

    # Linux usr-merge 下 /bin 與 /usr/bin 在 bwrap 內是兩顆獨立的 vfsmount；必須對每個涵蓋同一宿主真實路徑的掛載根同步產生遮罩路徑。
    target_parts = [part for part in resolved_posix.split("/") if part]
    container_targets: list[str] = []
    for mount_root, norm_root in active_root_pairs:
        root_parts = [part for part in norm_root.split("/") if part]
        if len(target_parts) > len(root_parts) and all(
            tp.casefold() == rp.casefold() for tp, rp in zip(target_parts, root_parts)
        ):
            rel_tail = "/".join(target_parts[len(root_parts) :])
            mount_base = "" if mount_root == "/" else mount_root.rstrip("/")
            mapped_target = f"{mount_base}/{rel_tail}"
            if mapped_target not in container_targets:
                container_targets.append(mapped_target)

    if not container_targets:
        raise ValueError(
            f"Secret path or symlink {candidate_posix!r} does not map into any active mounted sandbox root"
        )
    return tuple(container_targets), stat.S_ISDIR(resolved_st.st_mode)


def _resolve_mounted_secret_target(candidate: Path, mounted_roots: Sequence[str]) -> tuple[str, bool]:
    """回傳單一主要遮罩目標路徑與是否為目錄，供相容呼叫端使用。"""
    targets, is_dir = _resolve_mounted_secret_targets(candidate, mounted_roots)
    return targets[0], is_dir


def _discover_workspace_secret_masks(
    workspace: str,
    mounted_roots: Sequence[str],
) -> tuple[list[str], list[str]]:
    """在不讀取檔案內容的前提下，依共用敏感檔名規則掃描工作區內既有的敏感檔案／目錄與敏感符號連結目標以供 bwrap 遮罩。"""
    ws_path = Path(workspace)
    if not ws_path.is_dir() or ws_path.is_symlink():
        return [], []
    secret_files: list[str] = []
    secret_dirs: list[str] = []

    # 只檢查頂層位置，並與 policy.DEFAULT_SECRET_FILENAME_PATTERNS 維持完全一致的敏感檔名清單。
    # 僅在確定不是目錄（含指向目錄之 symlink）時才豁免 .env.example 等公開範本檔，防止 .env.example/ 目錄偷藏憑證。
    for entry in sorted(ws_path.iterdir(), key=lambda p: p.name):
        entry_posix = entry.as_posix()
        if not entry.is_dir() and _is_benign_dotenv_or_ca_path(entry_posix):
            continue
        if not any(re.match(pattern, entry_posix, re.IGNORECASE) for pattern in DEFAULT_SECRET_FILENAME_PATTERNS):
            continue
        if entry.is_symlink():
            target_paths, is_dir = _resolve_mounted_secret_targets(entry, mounted_roots)
            if is_dir:
                secret_dirs.extend(target_paths)
            else:
                secret_files.extend(target_paths)
            continue
        if entry.is_dir():
            secret_dirs.append(entry_posix)
        else:
            secret_files.append(entry_posix)
    return secret_dirs, secret_files


def generate_bwrap_argv(
    policy: SandboxPolicy,
    command: Sequence[str] | None = None,
    *,
    discover_workspace_secrets: bool = False,
) -> list[str]:
    """產生 Linux bubblewrap (bwrap) 的純 argv 陣列（絕不組裝 shell 字串），預設採最大隔離。"""
    # 強制使用正規化後的 SandboxPolicy，防止 temp_dir='/tmp/' 等尾斜線繞過 != '/tmp' 判斷而覆蓋 /tmp/sandbox-home。
    policy = revalidate_policy(policy)
    if not policy.allow_subprocess_exec:
        raise ValueError(
            "allow_subprocess_exec=False is only supported by macOS Seatbelt; "
            "bwrap cannot enforce subprocess execve denial"
        )

    if command is not None:
        if not isinstance(command, (list, tuple)) or not command or not all(isinstance(c, str) and c for c in command):
            raise ValueError("command must be a non-empty sequence of non-empty strings")
        for idx, token in enumerate(command):
            # 命令引數允許合法多行換行 (\n) 與 Tab (\t)，但仍封鎖 \x00、\r、ESC 與 Bidi/隱形控制碼。
            issues = find_unsafe_text_issues(token, allow_multiline_whitespace=True)
            if issues:
                raise ValueError(f"command[{idx}] contains unsafe characters: {', '.join(issues)}")

    argv: list[str] = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
    ]

    # 唯讀掛載系統執行環境，絕不掛載宿主機根目錄或 $HOME。
    for sys_path, optional in BWRAP_SYSTEM_RO_BINDS:
        flag = "--ro-bind-try" if optional else "--ro-bind"
        argv.extend([flag, sys_path, sys_path])

    argv.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"])

    # 在 /tmp tmpfs 之後立刻建立空沙盒家目錄；policy.py 已保證後續掛載點不與其重疊。
    sandbox_home = SANDBOX_HOME_DIR
    argv.extend(["--dir", sandbox_home])

    # 將所有使用者掛載（workspace、read_only_paths、writable_paths 與非 /tmp 之 temp_dir）統一依路徑深度排序疊加：
    # 父層掛載必先於子層掛載，且同深度平手時讓 --ro-bind（優先序 1）排在可寫掛載（優先序 0）之後作為縱深防禦。
    user_mounts: list[tuple[str, int, list[str]]] = [
        (policy.workspace, 0, ["--bind", policy.workspace, policy.workspace]),
    ]
    for ro_path in policy.read_only_paths:
        user_mounts.append((ro_path, 1, ["--ro-bind", ro_path, ro_path]))
    for rw_path in policy.writable_paths:
        user_mounts.append((rw_path, 0, ["--bind", rw_path, rw_path]))
    if policy.temp_dir != "/tmp":
        user_mounts.append((policy.temp_dir, 0, ["--tmpfs", policy.temp_dir]))

    for _, _, mount_args in sorted(
        user_mounts,
        key=lambda item: (_canonical_darwin_path(item[0]).count("/"), item[0].count("/"), item[1], item[0]),
    ):
        argv.extend(mount_args)

    # 在所有掛載點之後套用敏感路徑遮罩：對既有目錄用 --tmpfs、對既有一般檔案用 --ro-bind /dev/null，
    # 避免對一般檔案套 --tmpfs 觸發 ENOTDIR，也避免在宿主機為不存在路徑建立殘留目錄。
    # 將使用者掛載根與 BWRAP_SYSTEM_RO_BINDS 分離追蹤，並套用 Darwin /private/{tmp,var,etc} 別名正規化以對齊 policy.py 與 TECHNICAL.md。
    user_mounted_roots = (policy.workspace,) + policy.read_only_paths + policy.writable_paths
    system_ro_roots = tuple(sys_path for sys_path, _ in BWRAP_SYSTEM_RO_BINDS)
    workspace_exists_on_host = any(Path(alias).exists() for alias in _darwin_path_aliases(policy.workspace))
    masked_dirs: set[str] = set()
    masked_files: set[str] = set()

    explicit_denied_set = set(policy.denied_secret_paths)
    for secret_path in policy.effective_denied_secret_paths():
        # 若敏感路徑等於或涵蓋任何系統唯讀綁定根（如 /etc、/private/etc、/usr、/bin、/etc/ssl），bwrap 無法整座移除系統執行環境，須與 Landlock 一致 fail-closed 拒絕。
        overlapping_sys_ro = next(
            (sys_ro for sys_ro in system_ro_roots if _darwin_overlap_inside(sys_ro, secret_path)),
            None,
        )
        if overlapping_sys_ro is not None:
            raise ValueError(
                f"bwrap cannot deny broad system path {secret_path!r} overlapping required read-only system bind "
                f"{overlapping_sys_ro!r}; deny a specific subpath inside {overlapping_sys_ro!r} instead"
            )

        in_user_mount = any(_darwin_overlap_inside(secret_path, root) for root in user_mounted_roots)
        in_system_ro = any(_darwin_overlap_inside(secret_path, root) for root in system_ro_roots)
        if not in_user_mount and not in_system_ro:
            continue

        if in_user_mount and in_system_ro:
            allowed_target_roots: Sequence[str] = user_mounted_roots + system_ro_roots
        elif in_user_mount:
            allowed_target_roots = user_mounted_roots
        else:
            allowed_target_roots = system_ro_roots

        candidate = Path(secret_path)
        try:
            st = candidate.lstat()
        except FileNotFoundError as exc:
            matching_uroots = [uroot for uroot in user_mounted_roots if _darwin_overlap_inside(secret_path, uroot)]
            if (
                not workspace_exists_on_host
                and not in_system_ro
                and in_user_mount
                and not any(
                    Path(alias).exists()
                    for uroot in matching_uroots
                    for alias in _darwin_path_aliases(uroot)
                )
            ):
                projected_targets = [_project_darwin_secret_onto_mount(secret_path, uroot) for uroot in matching_uroots]
                if _looks_like_secret_file(secret_path):
                    masked_files.update(projected_targets)
                else:
                    masked_dirs.update(projected_targets)
                continue
            if secret_path in explicit_denied_set:
                # 顯式拒絕路徑位於已掛載的可寫根或唯讀根（含 BWRAP_SYSTEM_RO_BINDS）內卻不存在時必須 fail-closed：
                # 可寫根內若略過會讓沙盒自行建立敏感檔落到宿主磁碟；唯讀根（如 --ro-bind /usr /usr）內 bwrap 無法動態建立新掛載點，且靜默略過會遮蔽拼字錯誤或啟動競態。
                raise ValueError(
                    f"Explicitly denied secret path {secret_path!r} does not exist under mounted sandbox root; "
                    "verify the path exists on the host or remove it from denied_secret_paths"
                ) from exc
            continue
        except OSError as exc:
            # 父目錄無權限探查 (EACCES)、符號連結迴圈 (ELOOP) 或非目錄元件 (ENOTDIR) 時不可靜默略過遮罩。
            raise ValueError(
                f"Secret path {secret_path!r} inside mounted sandbox root cannot be inspected safely"
            ) from exc

        # 同時防範末端或中繼父目錄含符號連結跳出所屬掛載分區、斷裂連結或指向掛載根本身之 DoS。
        target_paths, target_is_dir = _resolve_mounted_secret_targets(candidate, allowed_target_roots)
        if target_is_dir or (not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode)):
            masked_dirs.update(target_paths)
        else:
            masked_files.update(target_paths)

    if discover_workspace_secrets:
        found_dirs, found_files = _discover_workspace_secret_masks(policy.workspace, user_mounted_roots)
        masked_dirs.update(found_dirs)
        masked_files.update(found_files)

    for sdir in sorted(masked_dirs):
        argv.extend(["--tmpfs", sdir])
    for sfile in sorted(masked_files):
        argv.extend(["--ro-bind", "/dev/null", sfile])

    # proxy_only / allowlist 模式下不開放 --share-net，僅在顯式指定 proxy_socket 時掛載單一 Unix socket 橋接代理。
    # 掛載前再次以 symlink 元件與 lstat() 確認宿主端非符號連結且若存在必為 Unix socket，防止驗證後被掉包。
    if policy.network_mode in {"proxy_only", "allowlist"} and policy.proxy_socket is not None:
        if _has_disallowed_symlink_component(policy.proxy_socket):
            raise ValueError("proxy_socket: symlink-not-allowed")
        try:
            sock_st = Path(policy.proxy_socket).lstat()
        except FileNotFoundError:
            sock_st = None
        except OSError as exc:
            raise ValueError(f"proxy_socket: cannot inspect host socket safely ({type(exc).__name__})") from exc
        if sock_st is not None and (stat.S_ISLNK(sock_st.st_mode) or not stat.S_ISSOCK(sock_st.st_mode)):
            raise ValueError("proxy_socket: existing path must be a Unix domain socket")
        argv.extend(["--bind", policy.proxy_socket, policy.proxy_socket])

    if policy.block_secret_env_vars:
        argv.extend(
            [
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/local/bin:/usr/bin:/bin",
                "--setenv",
                "HOME",
                sandbox_home,
                "--setenv",
                "TMPDIR",
                policy.temp_dir,
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--setenv",
                "LC_ALL",
                "C.UTF-8",
            ]
        )

    argv.extend(["--chdir", policy.workspace])

    if command is not None:
        argv.append("--")
        argv.extend(command)

    return argv


def build_proxy_manifest(policy: SandboxPolicy) -> dict[str, Any]:
    """輸出提供給外連代理器的確定性設定摘要，說明允許網域與本機橋接端點。"""
    policy = revalidate_policy(policy)
    tcp_enabled = policy.network_mode != "deny" and (policy.proxy_socket is None or policy.proxy_port_explicit)
    return {
        "schema_version": policy.schema_version,
        "network_mode": policy.network_mode,
        "allowed_domains": list(policy.allowed_domains),
        "proxy_port": policy.proxy_port if tcp_enabled else None,
        "proxy_socket": policy.proxy_socket,
        "note": (
            "OS sandboxes (Seatbelt/bwrap) enforce default-deny network egress; "
            "domain allowlists must be enforced by a host-side HTTP/CONNECT proxy."
        ),
    }


def _policy_dict_from_args(args: argparse.Namespace) -> dict[str, Any]:
    if getattr(args, "policy_json", None):
        raw_text = Path(args.policy_json).read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise PolicyValidationError(["policy_json: root value must be a JSON object"])
        return data

    payload: dict[str, Any] = {
        "workspace": args.workspace,
        "temp_dir": args.temp_dir,
        "read_only_paths": list(args.read_only or []),
        "writable_paths": list(args.writable or []),
        "denied_secret_paths": list(args.deny_secret or []),
        "network_mode": args.network_mode,
        "allowed_domains": list(args.allow_domain or []),
        "allow_subprocess_exec": not args.deny_exec,
        "block_secret_env_vars": not args.keep_env,
    }
    if args.proxy_port is not None:
        payload["proxy_port"] = args.proxy_port
    if args.home is not None:
        payload["home_dir"] = args.home
    if args.proxy_socket is not None:
        payload["proxy_socket"] = args.proxy_socket
    return payload


def _add_policy_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy-json", help="Path to a JSON policy file.")
    parser.add_argument("--workspace", help="Absolute POSIX workspace path.")
    parser.add_argument("--home", help="Optional absolute POSIX home path for secret denials.")
    parser.add_argument("--temp-dir", default="/tmp", help="Scratch temp dir (default: /tmp).")
    parser.add_argument("--read-only", action="append", default=[], help="Extra read-only path (repeatable).")
    parser.add_argument("--writable", action="append", default=[], help="Extra writable path (repeatable).")
    parser.add_argument("--deny-secret", action="append", default=[], help="Extra denied secret path (repeatable).")
    parser.add_argument(
        "--network-mode",
        choices=("deny", "proxy_only", "allowlist"),
        default="deny",
        help="Network policy mode (default: deny).",
    )
    parser.add_argument("--allow-domain", action="append", default=[], help="Allowed egress domain (repeatable).")
    parser.add_argument(
        "--proxy-port",
        type=int,
        default=None,
        help="Local egress proxy TCP port (default: 3128 when --proxy-socket is unset).",
    )
    parser.add_argument("--proxy-socket", help="Optional Unix socket path for bwrap proxy bridge.")
    parser.add_argument("--deny-exec", action="store_true", help="Deny subprocess execution in Seatbelt.")
    parser.add_argument("--keep-env", action="store_true", help="Skip --clearenv in bwrap argv.")
    parser.add_argument(
        "--skip-symlink-check",
        action="store_true",
        help="Disable filesystem symlink probing when generating profiles offline for another host.",
    )


class _CliArgumentParser(argparse.ArgumentParser):
    """將 CLI 參數解析錯誤統一導向結束碼 1，避免與 classify 阻擋結果的結束碼 2 混淆。"""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        self.exit(1)


def build_parser() -> argparse.ArgumentParser:
    parser = _CliArgumentParser(
        prog="python3 -m tools.sandbox",
        description="Read-only OS sandbox profile generator (Seatbelt/bwrap) and command risk classifier.",
        allow_abbrev=False,
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True, parser_class=_CliArgumentParser)

    sb_parser = subparsers.add_parser("seatbelt", help="Emit a fail-closed macOS Seatbelt (.sb) profile to stdout.")
    _add_policy_flags(sb_parser)
    sb_parser.add_argument("--json", action="store_true", help="Wrap output and proxy manifest in JSON.")

    bw_parser = subparsers.add_parser("bwrap", help="Emit a Linux bubblewrap argv JSON array to stdout.")
    _add_policy_flags(bw_parser)
    bw_parser.add_argument(
        "--discover-workspace-secrets",
        action="store_true",
        help="Mask existing top-level .env*/secret files inside workspace without reading their contents.",
    )
    bw_parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Optional target command after '--' (e.g. -- python3 -m unittest).",
    )

    val_parser = subparsers.add_parser("validate-policy", help="Validate a sandbox policy and emit JSON report.")
    _add_policy_flags(val_parser)

    ll_parser = subparsers.add_parser("landlock", help="Emit a Linux Landlock LSM rule plan JSON to stdout.")
    _add_policy_flags(ll_parser)

    probe_parser = subparsers.add_parser(
        "probe",
        help="Run non-destructive live kernel enforcement probes inside a temporary directory.",
    )
    probe_parser.add_argument(
        "--runtime",
        choices=("seatbelt", "bwrap", "landlock", "all"),
        default="all",
        help="Target OS sandbox runtime to probe on the current kernel (default: all).",
    )
    probe_parser.add_argument(
        "--base-dir",
        help="Optional existing parent directory for temporary probe artifacts (useful under Linux bwrap).",
    )

    cls_parser = subparsers.add_parser("classify", help="Classify a shell command or argv array for sandbox risks.")
    cls_parser.add_argument("--command", help="Shell command string to classify (never executed).")
    cls_parser.add_argument(
        "argv",
        nargs=argparse.REMAINDER,
        help="Alternative structured argv after '--' (e.g. -- find . -delete).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "probe":
        # 延遲載入 live_probe，避免 profile_generator <-> live_probe 循環匯入。
        try:
            from .live_probe import run_live_probes
        except ImportError:
            from live_probe import run_live_probes
        report = run_live_probes(runtime=args.runtime, base_dir=args.base_dir)
        print(json.dumps(report, indent=2))
        return 0 if report.get("ok") else 1

    if args.subcommand == "classify":
        target_argv = list(args.argv)
        if target_argv and target_argv[0] == "--":
            target_argv = target_argv[1:]
        if args.command is not None and target_argv:
            print(json.dumps({"ok": False, "error": "Specify either --command or -- <argv>, not both."}))
            return 1
        if args.command is None and not target_argv:
            print(json.dumps({"ok": False, "error": "Provide --command or -- <argv>."}))
            return 1
        result = classify_command(args.command if args.command is not None else target_argv)
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.allowed else 2

    check_symlinks = not getattr(args, "skip_symlink_check", False)
    try:
        raw_policy = _policy_dict_from_args(args)
    except (OSError, json.JSONDecodeError, PolicyValidationError) as exc:
        err_list = list(exc.errors) if isinstance(exc, PolicyValidationError) else [f"policy_json: {type(exc).__name__}"]
        print(json.dumps({"ok": False, "errors": err_list}, indent=2))
        return 1

    if args.subcommand == "validate-policy":
        policy, errors = validate_policy_dict(raw_policy, check_symlinks=check_symlinks)
        if errors or policy is None:
            print(json.dumps({"ok": False, "errors": errors}, indent=2))
            return 1
        print(json.dumps({"ok": True, "errors": [], "policy": policy.to_dict()}, indent=2))
        return 0

    try:
        policy = load_policy(raw_policy, check_symlinks=check_symlinks)
    except PolicyValidationError as exc:
        print(json.dumps({"ok": False, "errors": list(exc.errors)}, indent=2), file=sys.stderr)
        return 1

    if args.subcommand == "seatbelt":
        profile_text = generate_seatbelt_profile(policy)
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "format": "macos-seatbelt-v1",
                        "profile": profile_text,
                        "proxy_manifest": build_proxy_manifest(policy),
                    },
                    indent=2,
                )
            )
        else:
            print(profile_text, end="")
        return 0

    if args.subcommand == "landlock":
        try:
            plan = build_landlock_plan(policy, abi_version=detect_landlock_abi())
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2), file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "ok": True,
                    "format": "linux-landlock-plan-v1",
                    "plan": plan.to_dict(),
                    "proxy_manifest": build_proxy_manifest(policy),
                },
                indent=2,
            )
        )
        return 0

    if args.subcommand == "bwrap":
        target_cmd = list(args.command)
        if target_cmd and target_cmd[0] == "--":
            target_cmd = target_cmd[1:]
        try:
            bwrap_argv = generate_bwrap_argv(
                policy,
                command=target_cmd if target_cmd else None,
                discover_workspace_secrets=args.discover_workspace_secrets,
            )
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2), file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "ok": True,
                    "format": "linux-bwrap-argv",
                    "argv": bwrap_argv,
                    "proxy_manifest": build_proxy_manifest(policy),
                },
                indent=2,
            )
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
