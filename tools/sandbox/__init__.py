"""檔案用途：匯出沙盒策略驗證、Seatbelt／bwrap 設定檔產生器與命令風險分類器公開介面。所在層：沙盒工具。主要關聯：tools/sandbox/policy.py、tools/sandbox/profile_generator.py、tools/sandbox/classifier.py。"""
from typing import Any

from .classifier import ClassificationResult, RiskFinding, classify_argv, classify_command
from .landlock import LandlockPlan, apply_landlock_rules, build_landlock_plan, detect_landlock_abi, run_under_landlock
from .policy import (
    ALLOWED_NETWORK_MODES,
    DEFAULT_HOME_SECRET_SUBPATHS,
    DEFAULT_SECRET_DIRECTORY_PATTERNS,
    DEFAULT_SECRET_FILENAME_PATTERNS,
    DEFAULT_SYSTEM_SECRET_PATHS,
    POLICY_SCHEMA_VERSION,
    PolicyValidationError,
    SandboxPolicy,
    load_policy,
    revalidate_policy,
    validate_domain,
    validate_policy_dict,
    validate_posix_path,
)
from .profile_generator import (
    build_proxy_manifest,
    escape_seatbelt_path_as_regex,
    escape_seatbelt_regex_literal,
    escape_seatbelt_string,
    generate_bwrap_argv,
    generate_seatbelt_profile,
)

__all__ = [
    "ALLOWED_NETWORK_MODES",
    "ClassificationResult",
    "DEFAULT_HOME_SECRET_SUBPATHS",
    "DEFAULT_SECRET_DIRECTORY_PATTERNS",
    "DEFAULT_SECRET_FILENAME_PATTERNS",
    "DEFAULT_SYSTEM_SECRET_PATHS",
    "LandlockPlan",
    "POLICY_SCHEMA_VERSION",
    "PolicyValidationError",
    "RiskFinding",
    "SandboxPolicy",
    "apply_landlock_rules",
    "build_landlock_plan",
    "build_proxy_manifest",
    "classify_argv",
    "classify_command",
    "detect_landlock_abi",
    "escape_seatbelt_path_as_regex",
    "escape_seatbelt_regex_literal",
    "escape_seatbelt_string",
    "generate_bwrap_argv",
    "generate_seatbelt_profile",
    "load_policy",
    "revalidate_policy",
    "run_live_probes",
    "run_under_landlock",
    "validate_domain",
    "validate_policy_dict",
    "validate_posix_path",
]


def __getattr__(name: str) -> Any:
    # 延遲載入 live_probe，避免執行 python3 -m tools.sandbox.live_probe 時因封包預先匯入觸發 runpy RuntimeWarning。
    if name == "run_live_probes":
        from .live_probe import run_live_probes

        return run_live_probes
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
