#!/usr/bin/env python3
"""檔案用途：零相依 Python 3.10+ AST 匯入與純核心邊界檢查器（不執行目標程式碼，攔截違規匯入、相對路徑逃逸、危險呼叫與符號連結）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。"""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

# 預設阻擋作業系統、子行程、網路、資料庫、並行執行緒與動態載入模組；保留 json、dataclasses、typing 等純資料標準函式庫。
DEFAULT_FORBIDDEN_MODULES = (
    "subprocess",
    "os",
    "pty",
    "fcntl",
    "resource",
    "signal",
    "ctypes",
    "mmap",
    "socket",
    "ssl",
    "urllib",
    "urllib3",
    "http",
    "ftplib",
    "poplib",
    "imaplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
    "websockets",
    "grpc",
    "shutil",
    "tempfile",
    "glob",
    "sqlite3",
    "dbm",
    "shelve",
    "psycopg",
    "psycopg2",
    "asyncpg",
    "sqlalchemy",
    "pymongo",
    "redis",
    "multiprocessing",
    "threading",
    "concurrent.futures",
    "asyncio",
    "importlib",
    "runpy",
    "code",
    "codeop",
    "zipimport",
    "pkgutil",
)

DEFAULT_FORBIDDEN_CALLS = (
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "input",
    "breakpoint",
)

REMEDIATION_FORBIDDEN_IMPORT = (
    "Move OS, subprocess, filesystem, network, and dynamic-loader imports out of the pure core "
    "into an imperative adapter/CLI shell, and pass plain immutable data structures "
    "(e.g. `dataclasses`, `TypedDict`, primitives) into the pure domain functions."
)

REMEDIATION_RELATIVE_ESCAPE = (
    "Keep dependency direction pointing inward: modules inside `--pure-dir` must not reach up to "
    "parent or sibling adapter packages via `from .. import ...`. Move shared pure value types "
    "into the pure package and have outer shells import from the pure core."
)

REMEDIATION_FORBIDDEN_CALL = (
    "Remove dynamic code evaluation (`eval`, `exec`, `compile`, `__import__`) and direct I/O calls "
    "(`open`, `input`) from the pure module: replace dynamic code execution with explicit dispatch "
    "tables or structured parsers (`json.loads`, `ast.literal_eval`), and perform file/stream I/O in the caller."
)

REMEDIATION_SYMLINK = (
    "Replace the symlink inside the pure boundary with a regular tracked `.py` file; symlinks are "
    "never dereferenced so boundary checks cannot be bypassed across directory borders."
)

REMEDIATION_SYNTAX = (
    "Fix the Python syntax error in this module so the static AST boundary verifier can parse every statement."
)


def _split_csv_items(values: list[str]) -> list[str]:
    items: list[str] = []
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return items


def _matches_module_rule(candidate: str, rules: set[str], allowed: set[str]) -> str | None:
    for allow in allowed:
        if candidate == allow or candidate.startswith(f"{allow}."):
            return None
    for rule in sorted(rules):
        if candidate == rule or candidate.startswith(f"{rule}."):
            return rule
    return None


def _dotted_expr_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_expr_name(node.value)
        if parent:
            return f"{parent}.{node.attr}"
    return None


def _relative_import_escapes(file_path: Path, pure_boundary: Path, level: int) -> bool:
    """依據 PEP 328 相對匯入規則計算錨點目錄：level=1 留在當前套件目錄，level>=2 向上攀升 level-1 層。"""
    if level <= 0:
        return False
    boundary_resolved = pure_boundary.resolve()
    anchor = file_path.resolve().parent
    steps_up = level - 1
    for _ in range(steps_up):
        parent = anchor.parent
        if parent == anchor:
            return True
        anchor = parent
    return not anchor.is_relative_to(boundary_resolved)


def scan_python_source(
    source: str,
    file_path: Path,
    *,
    pure_boundary: Path,
    forbidden_modules: set[str],
    allowed_modules: set[str] | None = None,
    forbidden_calls: set[str],
    allowed_calls: set[str] | None = None,
    display_path: str | None = None,
) -> list[dict[str, object]]:
    """純靜態 `ast.parse` 掃描單一 Python 原始碼，絕不 import 或執行目標模組。"""
    allowed_mod_set = allowed_modules or set()
    allowed_call_set = allowed_calls or set()
    reported_file = display_path or str(file_path)
    lines = source.splitlines()

    def snippet_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""

    try:
        tree = ast.parse(source, filename=reported_file)
    except SyntaxError as exc:
        lineno = exc.lineno or 1
        col = exc.offset or 1
        return [
            {
                "rule": "syntax-error",
                "file": reported_file,
                "line": lineno,
                "column": col,
                "snippet": snippet_at(lineno),
                "message": f"Unable to parse Python AST: {exc.msg}.",
                "remediation": REMEDIATION_SYNTAX,
            }
        ]

    violations: list[dict[str, object]] = []
    # 記錄別名映射（如 `import builtins as b`），防止以模組別名繞過 `b.eval(...)` 呼叫檢查。
    alias_map: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".", 1)[0]
                alias_map[local_name] = alias.name
                matched = _matches_module_rule(alias.name, forbidden_modules, allowed_mod_set)
                if matched:
                    violations.append(
                        {
                            "rule": "forbidden-import",
                            "file": reported_file,
                            "line": node.lineno,
                            "column": (node.col_offset or 0) + 1,
                            "snippet": snippet_at(node.lineno),
                            "message": (
                                f"Pure module imports forbidden module `{alias.name}` "
                                f"(matched rule `{matched}`)."
                            ),
                            "remediation": REMEDIATION_FORBIDDEN_IMPORT,
                        }
                    )

        elif isinstance(node, ast.ImportFrom):
            if node.level and _relative_import_escapes(file_path, pure_boundary, node.level):
                dots = "." * node.level
                target_label = f"{dots}{node.module or ''}"
                violations.append(
                    {
                        "rule": "relative-import-escape",
                        "file": reported_file,
                        "line": node.lineno,
                        "column": (node.col_offset or 0) + 1,
                        "snippet": snippet_at(node.lineno),
                        "message": (
                            f"Relative import `from {target_label} import ...` escapes pure boundary "
                            f"`{pure_boundary}`."
                        ),
                        "remediation": REMEDIATION_RELATIVE_ESCAPE,
                    }
                )
                continue

            base_mod = node.module or ""
            for alias in node.names:
                full_target = f"{base_mod}.{alias.name}" if base_mod else alias.name
                local_name = alias.asname or alias.name
                if alias.name != "*":
                    alias_map[local_name] = full_target

                matched = None
                if base_mod:
                    matched = _matches_module_rule(base_mod, forbidden_modules, allowed_mod_set)
                if not matched:
                    matched = _matches_module_rule(full_target, forbidden_modules, allowed_mod_set)

                if matched:
                    violations.append(
                        {
                            "rule": "forbidden-import",
                            "file": reported_file,
                            "line": node.lineno,
                            "column": (node.col_offset or 0) + 1,
                            "snippet": snippet_at(node.lineno),
                            "message": (
                                f"Pure module imports forbidden target `{full_target}` "
                                f"(matched rule `{matched}`)."
                            ),
                            "remediation": REMEDIATION_FORBIDDEN_IMPORT,
                        }
                    )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        raw_callee = _dotted_expr_name(node.func)
        if not raw_callee:
            continue

        candidates = [raw_callee]
        head, dot, tail = raw_callee.partition(".")
        if head in alias_map:
            resolved = f"{alias_map[head]}.{tail}" if dot else alias_map[head]
            candidates.append(resolved)
        for candidate in list(candidates):
            if candidate.startswith("builtins.") or candidate.startswith("__builtins__."):
                candidates.append(candidate.split(".", 1)[1])

        if any(
            c == allow or c.startswith(f"{allow}.")
            for c in candidates
            for allow in allowed_call_set
        ):
            continue

        matched_call: str | None = None
        for candidate in candidates:
            for rule in sorted(forbidden_calls):
                if candidate == rule or candidate.startswith(f"{rule}."):
                    matched_call = rule
                    break
            if matched_call:
                break

        if matched_call:
            violations.append(
                {
                    "rule": "forbidden-call",
                    "file": reported_file,
                    "line": node.lineno,
                    "column": (node.col_offset or 0) + 1,
                    "snippet": snippet_at(node.lineno),
                    "message": (
                        f"Pure module invokes forbidden call `{raw_callee}(...)` "
                        f"(matched rule `{matched_call}`)."
                    ),
                    "remediation": REMEDIATION_FORBIDDEN_CALL,
                }
            )

    violations.sort(key=lambda item: (int(item["line"]), int(item["column"]), str(item["rule"])))
    return violations


def collect_python_targets(
    pure_dirs: list[Path],
    pure_files: list[Path],
) -> tuple[list[tuple[Path, Path]], list[str], list[dict[str, object]]]:
    """收集受檢 `.py` 檔案並拒絕所有符號連結（不跟隨讀取外部檔案，同時回報 fail-closed 違規）。"""
    targets: list[tuple[Path, Path]] = []
    skipped_symlinks: list[str] = []
    violations: list[dict[str, object]] = []

    def reject_symlink(link_path: Path) -> None:
        link_str = str(link_path)
        skipped_symlinks.append(link_str)
        violations.append(
            {
                "rule": "symlink-rejected",
                "file": link_str,
                "line": 1,
                "column": 1,
                "snippet": "",
                "message": "Symlinked file or directory inside pure boundary is rejected and never followed.",
                "remediation": REMEDIATION_SYMLINK,
            }
        )

    for pure_dir in pure_dirs:
        if pure_dir.is_symlink():
            reject_symlink(pure_dir)
            continue
        if not pure_dir.exists():
            raise FileNotFoundError(f"Target pure directory does not exist: {pure_dir}")
        if not pure_dir.is_dir():
            raise NotADirectoryError(f"Target --pure-dir is not a directory: {pure_dir}")

        for current_root, dirnames, filenames in os.walk(pure_dir, followlinks=False):
            root_path = Path(current_root)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in IGNORED_DIRS:
                    continue
                candidate_dir = root_path / dname
                if candidate_dir.is_symlink():
                    reject_symlink(candidate_dir)
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                candidate_file = root_path / fname
                if candidate_file.is_symlink():
                    reject_symlink(candidate_file)
                    continue
                if candidate_file.suffix == ".py":
                    targets.append((candidate_file, pure_dir))

    for pure_file in pure_files:
        if pure_file.is_symlink():
            reject_symlink(pure_file)
            continue
        if not pure_file.exists():
            raise FileNotFoundError(f"Target pure file does not exist: {pure_file}")
        if not pure_file.is_file():
            raise IsADirectoryError(f"Target --pure-file is not a regular file: {pure_file}")
        targets.append((pure_file, pure_file.parent))

    return targets, skipped_symlinks, violations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Python AST import & pure-core boundary verifier.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--pure-dir",
        action="append",
        default=[],
        help="Pure directory boundary to verify (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--pure-file",
        action="append",
        default=[],
        help="Individual pure Python file to verify (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--forbid-module",
        action="append",
        default=[],
        help="Additional forbidden module or dotted symbol prefix (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--allow-module",
        action="append",
        default=[],
        help="Explicitly allowed module prefix overriding defaults.",
    )
    parser.add_argument(
        "--forbid-call",
        action="append",
        default=[],
        help="Additional forbidden function/method call name (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--allow-call",
        action="append",
        default=[],
        help="Explicitly allowed call name overriding defaults.",
    )
    parser.add_argument(
        "--no-defaults",
        action="store_true",
        help="Disable built-in default forbidden modules and calls.",
    )
    parser.add_argument(
        "--config",
        help="Path to JSON configuration file (`pureDirs`, `pureFiles`, `forbidModules`, `forbidCalls`, `useDefaults`).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report with remediation hints.",
    )
    return parser


def resolve_configuration(args: argparse.Namespace) -> dict[str, object]:
    use_defaults = not args.no_defaults
    pure_dirs = [Path(p) for p in _split_csv_items(args.pure_dir)]
    pure_files = [Path(p) for p in _split_csv_items(args.pure_file)]
    extra_modules = _split_csv_items(args.forbid_module)
    allow_modules = _split_csv_items(args.allow_module)
    extra_calls = _split_csv_items(args.forbid_call)
    allow_calls = _split_csv_items(args.allow_call)

    if args.config:
        cfg_path = Path(args.config)
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Configuration JSON root must be an object.")
        cfg_dir = cfg_path.resolve().parent

        def resolve_cfg_target(raw_target: str) -> Path:
            candidate = Path(raw_target)
            if candidate.is_absolute():
                return candidate
            rel_to_cfg = cfg_dir / candidate
            if rel_to_cfg.exists() or rel_to_cfg.is_symlink():
                return rel_to_cfg
            return candidate

        if raw.get("useDefaults") is False:
            use_defaults = False
        for item in raw.get("pureDirs", []):
            pure_dirs.append(resolve_cfg_target(str(item)))
        for item in raw.get("pureFiles", []):
            pure_files.append(resolve_cfg_target(str(item)))
        for item in raw.get("forbidModules", []):
            extra_modules.append(str(item).strip())
        for item in raw.get("allowModules", []):
            allow_modules.append(str(item).strip())
        for item in raw.get("forbidCalls", []):
            extra_calls.append(str(item).strip())
        for item in raw.get("allowCalls", []):
            allow_calls.append(str(item).strip())

    forbidden_modules = set(DEFAULT_FORBIDDEN_MODULES if use_defaults else ())
    forbidden_modules.update(m for m in extra_modules if m)

    forbidden_calls = set(DEFAULT_FORBIDDEN_CALLS if use_defaults else ())
    forbidden_calls.update(c for c in extra_calls if c)

    return {
        "pure_dirs": pure_dirs,
        "pure_files": pure_files,
        "forbidden_modules": forbidden_modules,
        "allowed_modules": {m for m in allow_modules if m},
        "forbidden_calls": forbidden_calls,
        "allowed_calls": {c for c in allow_calls if c},
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if exc.code is not None else 2

    try:
        cfg = resolve_configuration(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "invariant": "py-import-boundary",
                        "error": str(exc),
                        "violations": [],
                    },
                    indent=2,
                )
            )
        else:
            print(f"[py-import-boundary] Config error: {exc}", file=sys.stderr)
        return 2

    pure_dirs: list[Path] = cfg["pure_dirs"]  # type: ignore[assignment]
    pure_files: list[Path] = cfg["pure_files"]  # type: ignore[assignment]
    if not pure_dirs and not pure_files:
        msg = "Specify at least one --pure-dir, --pure-file, or --config with targets."
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "invariant": "py-import-boundary",
                        "error": msg,
                        "violations": [],
                    },
                    indent=2,
                )
            )
        else:
            print(f"[py-import-boundary] {msg}", file=sys.stderr)
        return 2

    try:
        targets, skipped_symlinks, violations = collect_python_targets(pure_dirs, pure_files)
        for file_path, boundary_dir in targets:
            source = file_path.read_text(encoding="utf-8")
            violations.extend(
                scan_python_source(
                    source,
                    file_path,
                    pure_boundary=boundary_dir,
                    forbidden_modules=cfg["forbidden_modules"],  # type: ignore[arg-type]
                    allowed_modules=cfg["allowed_modules"],  # type: ignore[arg-type]
                    forbidden_calls=cfg["forbidden_calls"],  # type: ignore[arg-type]
                    allowed_calls=cfg["allowed_calls"],  # type: ignore[arg-type]
                )
            )
    except OSError as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "invariant": "py-import-boundary",
                        "error": str(exc),
                        "violations": [],
                    },
                    indent=2,
                )
            )
        else:
            print(f"[py-import-boundary] Error: {exc}", file=sys.stderr)
        return 2

    ok = len(violations) == 0
    if args.json:
        print(
            json.dumps(
                {
                    "ok": ok,
                    "invariant": "py-import-boundary",
                    "checkedFiles": len(targets),
                    "skippedSymlinks": skipped_symlinks,
                    "violations": violations,
                },
                indent=2,
            )
        )
        return 0 if ok else 1

    if ok:
        print(
            f"[py-import-boundary] OK ({len(targets)} pure Python module(s) checked, 0 boundary violations)."
        )
        return 0

    for v in violations:
        print(
            f"{v['file']}:{v['line']}:{v['column']} [{v['rule']}] {v['message']}",
            file=sys.stderr,
        )
        if v.get("snippet"):
            print(f"  Snippet: {v['snippet']}", file=sys.stderr)
        print(f"  Remediation: {v['remediation']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
