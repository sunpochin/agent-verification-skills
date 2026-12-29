"""檔案用途：定義沙盒策略結構、路徑與網域嚴格驗證（拒絕控制字元、遍歷與符號連結）。所在層：沙盒工具。主要關聯：tools/sandbox/profile_generator.py、tools/sandbox/classifier.py、tests/test_sandbox.py。"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import stat
import sys
from typing import Any, Mapping, Sequence

POLICY_SCHEMA_VERSION = "1.0"

ALLOWED_NETWORK_MODES = frozenset({"deny", "proxy_only", "allowlist"})

# 禁止將系統根目錄或整台機器的家目錄根層級設為可寫工作區，防止策略設定失誤造成大範圍破壞。
FORBIDDEN_WORKSPACE_ROOTS = frozenset(
    {
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/Library",
        "/opt",
        "/private",
        "/private/etc",
        "/private/var",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/System",
        "/Users",
        "/usr",
        "/var",
    }
)

# read_only_paths 仍禁止直接掛載整顆根目錄、敏感系統設定、Darwin /private 與 /var 容器或整層使用者家目錄，避免將憑證與系統狀態間接暴露給沙盒。
FORBIDDEN_READ_ONLY_ROOTS = frozenset(
    {
        "/",
        "/etc",
        "/private",
        "/private/etc",
        "/private/var",
        "/private/var/run",
        "/home",
        "/Users",
        "/root",
        "/run",
        "/var",
        "/var/run",
    }
)

_FORBIDDEN_WORKSPACE_ROOTS_CF = frozenset(p.casefold() for p in FORBIDDEN_WORKSPACE_ROOTS)
_FORBIDDEN_READ_ONLY_ROOTS_CF = frozenset(p.casefold() for p in FORBIDDEN_READ_ONLY_ROOTS)
_SHARED_TMP_ROOTS_CF = frozenset({"/tmp", "/private/tmp"})
# Linux bwrap 在 /tmp tmpfs 內建立的隔離家目錄；所有掛載點不可與其重疊以免覆寫或外洩。
SANDBOX_HOME_DIR = "/tmp/sandbox-home"

# 預設必須阻擋讀取與寫入的敏感目錄與檔案（相對於家目錄或工作區）。
DEFAULT_HOME_SECRET_SUBPATHS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".config/gh",
    ".config/gcloud",
    ".local/share/keyrings",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "Library/Keychains",
)

DEFAULT_SYSTEM_SECRET_PATHS: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/gshadow",
    "/var/run/docker.sock",
    "/private/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
)

# 禁止將系統二進位／設定／核心執行態目錄（含子樹）設為可寫工作區、writable_paths 或 temp_dir；
# 保留 /tmp、/private/tmp、/var/folders、/var/tmp 與 /opt/* 等合法暫存與專案子路徑。
NON_SCRATCH_SYSTEM_SUBTREES: tuple[str, ...] = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/run",
    "/sbin",
    "/sys",
    "/System",
    "/usr",
    "/Library",
    "/private/etc",
    "/private/var/run",
    "/var/run",
)

# 禁止透過 proxy_socket 掛載的宿主機特權背景服務 socket（防止容器逃逸、DBus 提權、桌面通訊或 SSH/GPG 代理竊用）。
PRIVILEGED_SOCKET_RE = re.compile(
    r"(?:^|/)(?:"
    r"docker\.sock"
    r"|containerd\.sock"
    r"|podman\.sock"
    r"|crio\.sock"
    r"|libvirt-sock"
    r"|system_bus_socket"
    r"|s\.gpg-agent(?:\.[a-z0-9_-]+)?"
    r"|gpg-agent(?:\.[a-z0-9_-]+)?"
    r"|ssh-agent(?:\.[a-z0-9_-]+)?"
    r"|agent\.\d+"
    r"|listeners"
    r"|com\.apple\.security[^/]*"
    r"|wayland-[a-z0-9._-]+"
    r"|X\d+"
    r")$",
    re.IGNORECASE,
)

# 依完整路徑比對使用者 DBus/keyring、systemd 與 X11 socket 目錄，封堵任意檔名變體。
_PRIVILEGED_SOCKET_PATH_RE = re.compile(
    r"(?:^/(?:private/)?(?:var/)?run/user/\d+/(?:bus|keyring)(?:/|$)"
    r"|^/(?:private/)?(?:var/)?run/systemd(?:/|$)"
    r"|/\.X11-unix(?:/|$)"
    r")",
    re.IGNORECASE,
)

# 合法公開範本與系統根憑證束（非私鑰），比對敏感路徑與 Seatbelt 例外放行時維持一致口徑。
BENIGN_DOTENV_BASENAME_RE = re.compile(r"^\.env\.(?:example|sample|template)$", re.IGNORECASE)
SYSTEM_CA_BUNDLE_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/etc/ssl/cert.pem",
        "/private/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    }
)
_SYSTEM_CA_BUNDLE_EXACT_PATHS_CF = frozenset(p.casefold() for p in SYSTEM_CA_BUNDLE_EXACT_PATHS)

# 任何層級一旦落入這些敏感目錄（含 .env* 目錄），內部即使命名為 cacert.pem 或 .env.example 也必須拒絕，
# 防止攻擊者將私鑰偽裝成公開範本檔繞過例外規則。必須維持純 POSIX ERE 語法以供 Seatbelt 共用。
DEFAULT_SECRET_DIRECTORY_PATTERNS: tuple[str, ...] = (
    r"^.*/\.(ssh|aws|gnupg|kube|azure|docker)(/.*)?$",
    r"^.*/\.config/(gh|gcloud)(/.*)?$",
    r"^.*/Library/Keychains(/.*)?$",
    r"^.*/\.local/share/keyrings(/.*)?$",
    r"^.*/\.env(\.[^/]+)?/.*$",
)

# 任何路徑中皆須拒絕的敏感檔名特徵（用於 Seatbelt regex 與 bwrap 遮罩；維持純 POSIX ERE 語法，不放 (?i) 或 (?:...)）。
DEFAULT_SECRET_FILENAME_PATTERNS: tuple[str, ...] = (
    r"^.*/\.env(\.[^/]+)?(/.*)?$",
    r"^.*/\.envrc$",
    r"^.*/\.(npmrc|pypirc|netrc|git-credentials)$",
    r"^.*/(id_rsa|id_ed25519|id_ecdsa|id_dsa)$",
    r"^.*/credentials\.json$",
    r"^.*/service-account[^/]*\.json$",
    r"^.*/[^/]+\.(pem|key|p12|pfx|p8|jks|keystore|kdbx)$",
    r"^.*/\.(ssh|aws|gnupg|kube|azure|docker)(/.*)?$",
    r"^.*/\.config/(gh|gcloud)(/.*)?$",
    r"^.*/Library/Keychains(/.*)?$",
    r"^.*/\.local/share/keyrings(/.*)?$",
)

# macOS APFS 預設不分大小寫，Python 端一律以 IGNORECASE 預先編譯，避免 .ENV / SECRET.KEY / .SSH 繞過。
_COMPILED_SECRET_DIRECTORY_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE) for pattern in DEFAULT_SECRET_DIRECTORY_PATTERNS
)
_COMPILED_SECRET_FILENAME_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE) for pattern in DEFAULT_SECRET_FILENAME_PATTERNS
)

# 以純 ASCII 跳脫表示控制字元、雙向排版與隱形字元，防止策略路徑或網域藏匿注入字元。
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u034f\u180e\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\u0080-\u009f]")
# 命令與 argv 參數可包含合法換行 (\n) 與 Tab (\t)，但仍必須封鎖 \x00、\r (\x0d)、ESC 與其餘 C0/C1 控制碼。
COMMAND_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u0080-\u009f]")

# 拒絕反斜線、引號、分號與 shell/Scheme 注入字元；保留一般資料夾可能出現的空白與括號，並由輸出層額外跳脫。
FORBIDDEN_PATH_CHAR_RE = re.compile(r'["\'\\;`$<>|*?\r\n]')

# RFC 1035/1123 風格網域驗證（不接受空白、控制字元、通配符或帶 scheme 的 URL）。
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

ALLOWED_POLICY_KEYS = frozenset(
    {
        "schema_version",
        "workspace",
        "home_dir",
        "temp_dir",
        "read_only_paths",
        "writable_paths",
        "denied_secret_paths",
        "network_mode",
        "allowed_domains",
        "proxy_port",
        "proxy_socket",
        "allow_subprocess_exec",
        "block_secret_env_vars",
    }
)

MAX_PATH_LIST_ITEMS = 64
MAX_ALLOWED_DOMAINS = 128

# macOS 系統根目錄保留 /tmp、/var、/etc 指向 /private/* 的相容符號連結；只放行這三個系統連結，其餘符號連結一律拒絕。
DARWIN_SYSTEM_COMPAT_SYMLINKS = frozenset({"/tmp", "/var", "/etc"})


class PolicyValidationError(ValueError):
    """沙盒策略驗證失敗時拋出，保留完整錯誤清單以便機器與人工判讀。"""

    def __init__(self, errors: Sequence[str]):
        self.errors = tuple(errors)
        super().__init__("; ".join(self.errors))


@dataclass(frozen=True)
class SandboxPolicy:
    """經嚴格驗證且正規化後的不可變沙盒策略。"""

    workspace: str
    home_dir: str | None = None
    temp_dir: str = "/tmp"
    read_only_paths: tuple[str, ...] = ()
    writable_paths: tuple[str, ...] = ()
    denied_secret_paths: tuple[str, ...] = ()
    network_mode: str = "deny"
    allowed_domains: tuple[str, ...] = ()
    proxy_port: int = 3128
    proxy_socket: str | None = None
    allow_subprocess_exec: bool = True
    block_secret_env_vars: bool = True
    schema_version: str = POLICY_SCHEMA_VERSION
    # 記錄呼叫者是否顯式要求開啟本機 TCP proxy_port；當已設定 Unix proxy_socket 且未顯式要求 TCP 時，Seatbelt 不得額外打開 localhost:3128。
    proxy_port_explicit: bool = False

    def __post_init__(self) -> None:
        if (
            not self.proxy_port_explicit
            and not isinstance(self.proxy_port, bool)
            and isinstance(self.proxy_port, int)
            and self.proxy_port != 3128
        ):
            object.__setattr__(self, "proxy_port_explicit", True)

    def effective_denied_secret_paths(self) -> tuple[str, ...]:
        """彙整系統敏感路徑、家目錄敏感子路徑與使用者自訂敏感路徑（去重且保序）。"""
        combined: list[str] = list(DEFAULT_SYSTEM_SECRET_PATHS)
        if self.home_dir is not None:
            base = self.home_dir.rstrip("/")
            for rel in DEFAULT_HOME_SECRET_SUBPATHS:
                combined.append(f"{base}/{rel}")
        combined.extend(self.denied_secret_paths)
        seen: set[str] = set()
        ordered: list[str] = []
        for item in combined:
            if item not in seen:
                seen.add(item)
                ordered.append(item)
        return tuple(ordered)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "workspace": self.workspace,
            "home_dir": self.home_dir,
            "temp_dir": self.temp_dir,
            "read_only_paths": list(self.read_only_paths),
            "writable_paths": list(self.writable_paths),
            "denied_secret_paths": list(self.denied_secret_paths),
            "network_mode": self.network_mode,
            "allowed_domains": list(self.allowed_domains),
            "proxy_socket": self.proxy_socket,
            "allow_subprocess_exec": self.allow_subprocess_exec,
            "block_secret_env_vars": self.block_secret_env_vars,
        }
        # 僅在未設 proxy_socket 或呼叫者顯式指定 proxy_port 時輸出 proxy_port，確保 load_policy(p.to_dict()) 往返不會把純 Unix socket 模式誤開 localhost:3128。
        if self.proxy_socket is None or self.proxy_port_explicit:
            payload["proxy_port"] = self.proxy_port
        return payload


def find_unsafe_text_issues(value: str, *, allow_multiline_whitespace: bool = False) -> list[str]:
    """檢查字串是否含有空位元組、控制字元、雙向偽裝或隱形 Unicode。"""
    issues: list[str] = []
    if "\x00" in value:
        issues.append("null-byte")
    ctrl_re = COMMAND_CONTROL_CHAR_RE if allow_multiline_whitespace else CONTROL_CHAR_RE
    if ctrl_re.search(value):
        issues.append("control-character")
    if BIDI_CONTROL_RE.search(value):
        issues.append("bidi-control")
    if INVISIBLE_UNICODE_RE.search(value):
        issues.append("invisible-unicode")
    return issues


def _has_disallowed_symlink_component(normalized_path: str) -> bool:
    """逐層檢查已存在的路徑元件是否為符號連結，防止透過中繼目錄 symlink 逃逸邊界。"""
    parts = [part for part in normalized_path.split("/") if part]
    current = Path("/")
    for part in parts:
        current = current / part
        try:
            is_link = current.is_symlink()
        except OSError:
            # 無法安全判斷時採取 fail-closed。
            return True
        if is_link:
            if sys.platform == "darwin" and current.as_posix().casefold() in {p.casefold() for p in DARWIN_SYSTEM_COMPAT_SYMLINKS}:
                continue
            return True
    return False


def validate_posix_path(
    raw_value: Any,
    field_name: str,
    *,
    forbid_system_roots: bool = False,
    check_symlinks: bool = True,
) -> tuple[str | None, list[str]]:
    """驗證並正規化 POSIX 絕對路徑；拒絕遍歷、注入字元、控制字元與符號連結。"""
    errors: list[str] = []
    if not isinstance(raw_value, str) or not raw_value:
        return None, [f"{field_name}: must be a non-empty string"]

    for issue in find_unsafe_text_issues(raw_value):
        errors.append(f"{field_name}: {issue}")
    if FORBIDDEN_PATH_CHAR_RE.search(raw_value):
        errors.append(f"{field_name}: forbidden-path-character")
    if not raw_value.startswith("/"):
        errors.append(f"{field_name}: must be an absolute POSIX path")

    # 在任何正規化前直接檢查原始片段，防止 /workspace/../etc 被靜默摺疊成合法路徑。
    raw_segments = raw_value.split("/")
    if any(seg in {".", ".."} for seg in raw_segments):
        errors.append(f"{field_name}: path-traversal-segment")
    if "//" in raw_value:
        errors.append(f"{field_name}: duplicate-slash")

    if errors:
        return None, errors

    normalized = "/" if raw_value == "/" else raw_value.rstrip("/")
    if forbid_system_roots and normalized.casefold() in _FORBIDDEN_WORKSPACE_ROOTS_CF:
        return None, [f"{field_name}: forbidden-root-path"]

    if check_symlinks and _has_disallowed_symlink_component(normalized):
        return None, [f"{field_name}: symlink-not-allowed"]

    return normalized, []


def _canonical_darwin_path_cf(path: str) -> str:
    """將路徑轉為 casefold 並將 Darwin /private/{tmp,var,etc} 別名正規化為 /{tmp,var,etc}。"""
    p_cf = path.casefold()
    if p_cf != "/":
        p_cf = p_cf.rstrip("/")
    for short_root, priv_root in (("/tmp", "/private/tmp"), ("/var", "/private/var"), ("/etc", "/private/etc")):
        if p_cf == priv_root:
            return short_root
        if p_cf.startswith(priv_root + "/"):
            return short_root + p_cf[len(priv_root) :]
    return p_cf


def _raw_casefold_within_or_equal(p_cf: str, par_cf: str) -> bool:
    if p_cf == par_cf:
        return True
    prefix = "/" if par_cf == "/" else par_cf.rstrip("/") + "/"
    return p_cf.startswith(prefix)


def _same_canonical_path(path_a: str, path_b: str) -> bool:
    """比較兩條路徑在大小寫摺疊與 Darwin /private 別名正規化後是否指向同一位置。"""
    return _canonical_darwin_path_cf(path_a.casefold()) == _canonical_darwin_path_cf(path_b.casefold())


def _is_path_within_or_equal(path: str, parent: str) -> bool:
    # 同時以原始 casefold 與 Darwin /private/{tmp,var,etc} 正規化後之 casefold 檢查包含關係：
    # 既保留 /private 對 /private/var/... 的原始父子判定，也封堵 /private/etc/shadow、/private/var/run/containerd/... 與 /var/root <-> /private/var/root 別名盲區。
    p_cf = path.casefold()
    if p_cf != "/":
        p_cf = p_cf.rstrip("/")
    par_cf = parent.casefold()
    if par_cf != "/":
        par_cf = par_cf.rstrip("/")
    if _raw_casefold_within_or_equal(p_cf, par_cf):
        return True
    p_canon = _canonical_darwin_path_cf(p_cf)
    par_canon = _canonical_darwin_path_cf(par_cf)
    if _raw_casefold_within_or_equal(p_canon, par_canon):
        return True
    if par_cf == "/private" and (
        p_canon in {"/tmp", "/var", "/etc"} or p_canon.startswith(("/tmp/", "/var/", "/etc/"))
    ):
        return True
    return False


def _is_in_secret_directory(path: str) -> bool:
    """不分大小寫檢查路徑是否位於任何預設敏感目錄（如 .ssh、.aws、.config/gcloud、.env.d）之內。"""
    return any(pattern.match(path) for pattern in _COMPILED_SECRET_DIRECTORY_PATTERNS)


def _is_benign_dotenv_or_ca_path(path: str) -> bool:
    # 必須先排除敏感目錄容器，避免 /opt/other/.ssh/cacert.pem 或 /ws/.ssh/.env.example 藉公開檔名獲放行。
    if _is_in_secret_directory(path):
        return False
    basename = path.rsplit("/", 1)[-1]
    if BENIGN_DOTENV_BASENAME_RE.fullmatch(basename):
        return True
    p_cf = path.casefold()
    if p_cf in _SYSTEM_CA_BUNDLE_EXACT_PATHS_CF or p_cf.endswith("/cacert.pem"):
        return True
    return False


def _in_non_scratch_system_subtree(path: str) -> bool:
    """檢查路徑是否落入非暫存之 OS 系統目錄或其子樹（避免將 /etc/*、/usr/*、/var/run/* 等掛載為可寫根）。"""
    return any(_is_path_within_or_equal(path, sys_root) for sys_root in NON_SCRATCH_SYSTEM_SUBTREES)


def _is_privileged_socket_path(path: str) -> bool:
    """檢查路徑是否為 docker/containerd/dbus/systemd/keyring/wayland/X11/ssh-agent/gpg-agent 等宿主機特權 socket。"""
    if PRIVILEGED_SOCKET_RE.search(path) or _PRIVILEGED_SOCKET_PATH_RE.search(path):
        return True
    lower = path.lower()
    return "/dbus/" in lower or "/ssh-" in lower or "/gnupg/" in lower or "/keychain" in lower


def _host_home_dirs() -> tuple[str, ...]:
    """取得目前宿主機家目錄（含解析後路徑），避免未填 home_dir 時意外掛載真實 $HOME。"""
    homes: list[str] = []
    try:
        raw_home = Path.home().as_posix().rstrip("/")
        if raw_home and raw_home != "/":
            homes.append(raw_home)
        resolved_home = Path.home().resolve().as_posix().rstrip("/")
        if resolved_home and resolved_home != "/" and resolved_home not in homes:
            homes.append(resolved_home)
    except (OSError, RuntimeError):
        pass
    return tuple(homes)


def _path_overlaps_secret(
    path: str,
    secret_paths: Sequence[str],
    *,
    bidirectional: bool = False,
) -> bool:
    """檢查路徑是否指向敏感目錄／檔案；必須先比對顯式與預設敏感目錄，再判斷公開檔名例外（避免 .ssh/cacert.pem 或 .env.d/my.env.example 繞過）。"""
    for secret in secret_paths:
        if _is_path_within_or_equal(path, secret):
            return True
        if bidirectional and _is_path_within_or_equal(secret, path):
            return True
    if _is_in_secret_directory(path):
        return True
    if _is_benign_dotenv_or_ca_path(path):
        return False
    for pattern in _COMPILED_SECRET_FILENAME_PATTERNS:
        if pattern.match(path):
            return True
    return False


def validate_domain(raw_domain: Any, field_name: str) -> tuple[str | None, list[str]]:
    """驗證外連白名單網域，要求小寫標準主機名稱並拒絕控制字元與通配符。"""
    if not isinstance(raw_domain, str) or not raw_domain:
        return None, [f"{field_name}: must be a non-empty string"]
    issues = find_unsafe_text_issues(raw_domain)
    if issues:
        return None, [f"{field_name}: {issue}" for issue in issues]
    candidate = raw_domain.strip().lower()
    if candidate != raw_domain or not DOMAIN_RE.fullmatch(candidate):
        return None, [f"{field_name}: invalid-domain"]
    return candidate, []


def _validate_path_sequence(
    raw_items: Any,
    field_name: str,
    *,
    forbid_system_roots: bool = False,
    check_symlinks: bool = True,
) -> tuple[tuple[str, ...], list[str]]:
    if not isinstance(raw_items, (list, tuple)):
        return (), [f"{field_name}: must be a list of paths"]
    if len(raw_items) > MAX_PATH_LIST_ITEMS:
        return (), [f"{field_name}: exceeds max length {MAX_PATH_LIST_ITEMS}"]
    errors: list[str] = []
    normalized_items: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw_items):
        norm, item_errors = validate_posix_path(
            item,
            f"{field_name}[{idx}]",
            forbid_system_roots=forbid_system_roots,
            check_symlinks=check_symlinks,
        )
        if item_errors:
            errors.extend(item_errors)
        elif norm is not None and norm not in seen:
            seen.add(norm)
            normalized_items.append(norm)
    return tuple(normalized_items), errors


def validate_policy_dict(
    data: Any,
    *,
    check_symlinks: bool = True,
) -> tuple[SandboxPolicy | None, list[str]]:
    """驗證並解析策略字典；採取 fail-closed，任何未知鍵、型別錯誤或危險路徑皆回傳錯誤清單。"""
    if not isinstance(data, Mapping):
        return None, ["policy: must be a plain JSON object"]

    errors: list[str] = []
    unknown_keys = sorted(str(k) for k in data.keys() if k not in ALLOWED_POLICY_KEYS)
    if unknown_keys:
        errors.append(f"policy: unknown keys: {', '.join(unknown_keys)}")

    schema_version = data.get("schema_version", POLICY_SCHEMA_VERSION)
    if not isinstance(schema_version, str) or schema_version != POLICY_SCHEMA_VERSION:
        errors.append(f"schema_version: must equal {POLICY_SCHEMA_VERSION!r}")

    workspace, ws_errors = validate_posix_path(
        data.get("workspace"),
        "workspace",
        forbid_system_roots=True,
        check_symlinks=check_symlinks,
    )
    errors.extend(ws_errors)

    home_dir: str | None = None
    if data.get("home_dir") is not None:
        home_dir, home_errors = validate_posix_path(
            data.get("home_dir"),
            "home_dir",
            forbid_system_roots=True,
            check_symlinks=check_symlinks,
        )
        errors.extend(home_errors)

    temp_dir_raw = data.get("temp_dir", "/tmp")
    temp_dir, temp_errors = validate_posix_path(
        temp_dir_raw,
        "temp_dir",
        forbid_system_roots=True,
        check_symlinks=check_symlinks,
    )
    errors.extend(temp_errors)

    read_only_paths, ro_errors = _validate_path_sequence(
        data.get("read_only_paths", []),
        "read_only_paths",
        forbid_system_roots=False,
        check_symlinks=check_symlinks,
    )
    errors.extend(ro_errors)

    writable_paths, rw_errors = _validate_path_sequence(
        data.get("writable_paths", []),
        "writable_paths",
        forbid_system_roots=True,
        check_symlinks=check_symlinks,
    )
    errors.extend(rw_errors)

    denied_secret_paths, secret_errors = _validate_path_sequence(
        data.get("denied_secret_paths", []),
        "denied_secret_paths",
        forbid_system_roots=False,
        check_symlinks=False,
    )
    errors.extend(secret_errors)

    network_mode = data.get("network_mode", "deny")
    if not isinstance(network_mode, str) or network_mode not in ALLOWED_NETWORK_MODES:
        errors.append(
            f"network_mode: must be one of {sorted(ALLOWED_NETWORK_MODES)}"
        )

    raw_domains = data.get("allowed_domains", [])
    allowed_domains: list[str] = []
    if not isinstance(raw_domains, (list, tuple)):
        errors.append("allowed_domains: must be a list of domain names")
    elif len(raw_domains) > MAX_ALLOWED_DOMAINS:
        errors.append(f"allowed_domains: exceeds max length {MAX_ALLOWED_DOMAINS}")
    else:
        seen_domains: set[str] = set()
        for idx, raw_dom in enumerate(raw_domains):
            dom, dom_errors = validate_domain(raw_dom, f"allowed_domains[{idx}]")
            if dom_errors:
                errors.extend(dom_errors)
            elif dom is not None and dom not in seen_domains:
                seen_domains.add(dom)
                allowed_domains.append(dom)

    if network_mode == "allowlist" and not allowed_domains:
        errors.append("allowed_domains: must be non-empty when network_mode is 'allowlist'")
    if network_mode == "deny" and allowed_domains:
        errors.append("allowed_domains: must be empty when network_mode is 'deny'")

    proxy_port_explicit = "proxy_port" in data
    proxy_port = data["proxy_port"] if proxy_port_explicit else 3128
    # Python 中 bool 是 int 子類別，必須先排除 bool 以避免 True/False 被當成埠號 1/0。
    if isinstance(proxy_port, bool) or not isinstance(proxy_port, int) or not (1024 <= proxy_port <= 65535):
        errors.append("proxy_port: must be an integer between 1024 and 65535")

    proxy_socket: str | None = None
    if data.get("proxy_socket") is not None:
        proxy_socket, sock_errors = validate_posix_path(
            data.get("proxy_socket"),
            "proxy_socket",
            forbid_system_roots=True,
            check_symlinks=check_symlinks,
        )
        errors.extend(sock_errors)
        if network_mode == "deny":
            errors.append("proxy_socket: must not be set when network_mode is 'deny'")

    allow_subprocess_exec = data.get("allow_subprocess_exec", True)
    if not isinstance(allow_subprocess_exec, bool):
        errors.append("allow_subprocess_exec: must be a boolean")

    block_secret_env_vars = data.get("block_secret_env_vars", True)
    if not isinstance(block_secret_env_vars, bool):
        errors.append("block_secret_env_vars: must be a boolean")

    if errors or workspace is None or temp_dir is None:
        return None, errors

    candidate = SandboxPolicy(
        workspace=workspace,
        home_dir=home_dir,
        temp_dir=temp_dir,
        read_only_paths=read_only_paths,
        writable_paths=writable_paths,
        denied_secret_paths=denied_secret_paths,
        network_mode=network_mode,
        allowed_domains=tuple(allowed_domains),
        proxy_port=proxy_port,
        proxy_socket=proxy_socket,
        allow_subprocess_exec=allow_subprocess_exec,
        block_secret_env_vars=block_secret_env_vars,
        schema_version=schema_version,
        proxy_port_explicit=proxy_port_explicit,
    )

    # 拒絕將敏感憑證目錄、宿主機特權 socket 或整層 $HOME 掛載成工作區或附加掛載路徑（不分大小寫）。
    if candidate.workspace.casefold() in _SHARED_TMP_ROOTS_CF:
        errors.append("workspace: must be a dedicated subdirectory, not shared /tmp")

    # 系統與家目錄預設敏感路徑採雙向檢查（不可位於其內，也不可包住它們）；
    # 使用者自訂 denied_secret_paths 允許落在 workspace 內部以便由 Seatbelt/bwrap 挖洞遮罩，因此僅做正向檢查。
    # 以 Darwin 正規化後之 casefold 去重 home_targets，確保 /var/root 與 /private/var/root 被視為同一家目錄。
    home_targets: list[str] = []
    for host_h in _host_home_dirs():
        if all(_canonical_darwin_path_cf(existing) != _canonical_darwin_path_cf(host_h) for existing in home_targets):
            home_targets.append(host_h)
    if candidate.home_dir is not None and all(
        _canonical_darwin_path_cf(h) != _canonical_darwin_path_cf(candidate.home_dir) for h in home_targets
    ):
        home_targets.append(candidate.home_dir)

    system_and_home_secrets: list[str] = list(DEFAULT_SYSTEM_SECRET_PATHS)
    for hdir in home_targets:
        base = hdir.rstrip("/")
        for rel in DEFAULT_HOME_SECRET_SUBPATHS:
            system_and_home_secrets.append(f"{base}/{rel}")

    def _is_home_or_ancestor(path: str) -> bool:
        return any(_is_path_within_or_equal(hdir, path) for hdir in home_targets)

    def _overlaps_sandbox_home(path: str) -> bool:
        # 雙向比對 /tmp/sandbox-home（含 /private/tmp 別名），避免子路徑被覆蓋或上層掛載遮蔽隔離家目錄。
        return _is_path_within_or_equal(path, SANDBOX_HOME_DIR) or _is_path_within_or_equal(
            SANDBOX_HOME_DIR, path
        )

    if _is_home_or_ancestor(candidate.workspace):
        errors.append("workspace: must not equal or contain home_dir")
    elif _in_non_scratch_system_subtree(candidate.workspace):
        errors.append("workspace: must not reside inside OS system subtree")
    elif _overlaps_sandbox_home(candidate.workspace):
        errors.append("workspace: must not collide with or contain /tmp/sandbox-home")
    if _path_overlaps_secret(candidate.workspace, system_and_home_secrets, bidirectional=True) or _path_overlaps_secret(
        candidate.workspace, candidate.denied_secret_paths, bidirectional=False
    ):
        errors.append("workspace: overlaps protected secret path")

    if _is_home_or_ancestor(candidate.temp_dir):
        errors.append("temp_dir: must not equal or contain home_dir")
    elif _in_non_scratch_system_subtree(candidate.temp_dir):
        errors.append("temp_dir: must not reside inside OS system subtree")
    elif _is_path_within_or_equal(candidate.temp_dir, SANDBOX_HOME_DIR):
        errors.append("temp_dir: must not collide with /tmp/sandbox-home")
    elif _same_canonical_path(candidate.temp_dir, candidate.workspace):
        errors.append("temp_dir: must not equal workspace")
    elif _path_overlaps_secret(candidate.temp_dir, system_and_home_secrets, bidirectional=True) or _path_overlaps_secret(
        candidate.temp_dir, candidate.denied_secret_paths, bidirectional=False
    ):
        errors.append("temp_dir: overlaps protected secret path")

    for idx, p in enumerate(candidate.read_only_paths):
        if p.casefold() in _FORBIDDEN_READ_ONLY_ROOTS_CF or _is_home_or_ancestor(p):
            errors.append(f"read_only_paths[{idx}]: forbidden broad root or home_dir")
        elif _overlaps_sandbox_home(p):
            errors.append(f"read_only_paths[{idx}]: must not collide with or contain /tmp/sandbox-home")
        elif _same_canonical_path(p, candidate.workspace):
            # 禁止 read_only_paths 與可寫 workspace 指向同一正規化路徑，防止掛載或規則順序消解為可寫。
            errors.append(f"read_only_paths[{idx}]: must not equal workspace")
        elif _same_canonical_path(p, candidate.temp_dir):
            errors.append(f"read_only_paths[{idx}]: must not equal temp_dir")
        elif any(_same_canonical_path(p, w) for w in candidate.writable_paths):
            # 同一路徑同時出現在 read_only_paths 與 writable_paths 時語意矛盾，必須 fail-closed 拒絕而非靜默降級為可寫。
            errors.append(f"read_only_paths[{idx}]: must not equal writable_paths entry")
        elif _path_overlaps_secret(p, system_and_home_secrets, bidirectional=True) or _path_overlaps_secret(
            p, candidate.denied_secret_paths, bidirectional=False
        ):
            errors.append(f"read_only_paths[{idx}]: overlaps protected secret path")

    for idx, p in enumerate(candidate.writable_paths):
        if p.casefold() in _SHARED_TMP_ROOTS_CF:
            errors.append(f"writable_paths[{idx}]: must be a dedicated subdirectory, not shared /tmp")
        elif _is_home_or_ancestor(p):
            errors.append(f"writable_paths[{idx}]: must not equal or contain home_dir")
        elif _in_non_scratch_system_subtree(p):
            errors.append(f"writable_paths[{idx}]: must not reside inside OS system subtree")
        elif _overlaps_sandbox_home(p):
            errors.append(f"writable_paths[{idx}]: must not collide with or contain /tmp/sandbox-home")
        elif _same_canonical_path(p, candidate.temp_dir):
            errors.append(f"writable_paths[{idx}]: must not equal temp_dir")
        elif _path_overlaps_secret(p, system_and_home_secrets, bidirectional=True) or _path_overlaps_secret(
            p, candidate.denied_secret_paths, bidirectional=False
        ):
            errors.append(f"writable_paths[{idx}]: overlaps protected secret path")

    if candidate.proxy_socket is not None:
        if candidate.proxy_socket.casefold() in _SHARED_TMP_ROOTS_CF:
            errors.append("proxy_socket: must be a dedicated socket file path, not shared /tmp")
        elif _is_home_or_ancestor(candidate.proxy_socket):
            errors.append("proxy_socket: must not equal or contain home_dir")
        elif _is_path_within_or_equal(candidate.proxy_socket, SANDBOX_HOME_DIR):
            errors.append("proxy_socket: must not collide with /tmp/sandbox-home")
        elif any(
            _is_path_within_or_equal(candidate.proxy_socket, wroot)
            for wroot in (candidate.workspace, candidate.temp_dir, *candidate.writable_paths)
        ):
            errors.append("proxy_socket: must not reside inside workspace, writable_paths, or temp_dir")
        elif (
            _is_privileged_socket_path(candidate.proxy_socket)
            or _path_overlaps_secret(candidate.proxy_socket, system_and_home_secrets, bidirectional=True)
            or _path_overlaps_secret(candidate.proxy_socket, candidate.denied_secret_paths, bidirectional=False)
        ):
            errors.append("proxy_socket: overlaps protected secret or privileged daemon socket")
        elif check_symlinks:
            try:
                st = Path(candidate.proxy_socket).lstat()
            except OSError:
                st = None
            if st is not None and not stat.S_ISSOCK(st.st_mode):
                errors.append("proxy_socket: existing path must be a Unix domain socket")

    if errors:
        return None, errors
    return candidate, []


def load_policy(data: Any, *, check_symlinks: bool = True) -> SandboxPolicy:
    """載入並驗證策略，失敗時直接拋出 PolicyValidationError。"""
    policy, errors = validate_policy_dict(data, check_symlinks=check_symlinks)
    if errors or policy is None:
        raise PolicyValidationError(errors)
    return policy


def revalidate_policy(policy: SandboxPolicy) -> SandboxPolicy:
    """對直接實例化的 SandboxPolicy 執行完整欄位型別與安全邊界再驗證並回傳正規化實例，防止尾斜線或未正規化欄位繞過下游檢查。"""
    if not isinstance(policy, SandboxPolicy):
        raise TypeError("policy must be a validated SandboxPolicy")
    # 在呼叫 to_dict() 前先拒絕 str/bytes 等非 list/tuple 序列，避免 list("/etc") 被拆成單字元陣列或 list("") 被靜默清空。
    for seq_field in ("read_only_paths", "writable_paths", "denied_secret_paths", "allowed_domains"):
        seq_val = getattr(policy, seq_field)
        if not isinstance(seq_val, (list, tuple)):
            raise ValueError(f"{seq_field}: must be a list or tuple")
    # to_dict() 在設定 proxy_socket 且 proxy_port_explicit=False 時會省略 proxy_port，因此必須先直接驗證這兩個欄位。
    if not isinstance(policy.proxy_port_explicit, bool):
        raise ValueError("proxy_port_explicit: must be a boolean")
    if (
        isinstance(policy.proxy_port, bool)
        or not isinstance(policy.proxy_port, int)
        or not (1024 <= policy.proxy_port <= 65535)
    ):
        raise ValueError("proxy_port: must be an integer between 1024 and 65535")
    validated, errs = validate_policy_dict(policy.to_dict(), check_symlinks=False)
    if errs or validated is None:
        raise ValueError("; ".join(errs or ["policy: validation failed"]))
    return validated
