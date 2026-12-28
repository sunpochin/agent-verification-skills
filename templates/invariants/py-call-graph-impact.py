#!/usr/bin/env python3
"""檔案用途：零相依 Python 3.10+ 靜態 AST 呼叫圖、函式簽章參數契約與失效匯入／Mock 目標檢查器（不執行目標程式碼，拒絕符號連結，輸出機械化修復指引）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、templates/invariants/call-graph-checklist.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import sys
import tokenize
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

ALLOWED_CONFIG_KEYS = {
    "scanDirs",
    "files",
    "symbols",
    "diffFile",
    "requireCallerReviewInDiff",
    "verifiedCallers",
    "checkDecorated",
}

DIFF_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
MOCK_DOTTED_TARGET_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")


class ModuleNameCollisionError(ValueError):
    """多個掃描根目錄映射出相同 Python 模組名稱時拋出，強制 fail-closed 回傳 exit 2。"""

REMEDIATION_ARITY = (
    "Align the call site with the target callable's current parameter signature (positional count, "
    "defaulted arguments, and positional-only `/` parameters), or introduce an explicit compatibility "
    "adapter/default parameter on the callee during multi-step refactors."
)

REMEDIATION_KEYWORD = (
    "Pass only keyword argument names declared on the target signature (and never pass positional-only "
    "`/` parameters by keyword), or update all incoming callers after renaming parameters."
)

REMEDIATION_MISSING_KWONLY = (
    "Supply every required keyword-only parameter (`def fn(*, required_arg):`) at the call site, or "
    "give the new keyword-only parameter a safe default value until all callers are migrated."
)

REMEDIATION_UNRESOLVED_IMPORT = (
    "Update or remove the stale `from <module> import <name>` binding so it references an existing "
    "symbol or re-export in the target module instead of a renamed or deleted identifier."
)

REMEDIATION_STALE_MOCK = (
    "Update `patch('<module>.<symbol>')` / `setattr` target strings after renaming or moving symbols "
    "so tests do not mock a non-existent attribute path."
)

REMEDIATION_UNINSPECTED_CALLER = (
    "Inspect every direct incoming caller and mock target of the refactored symbol (per "
    "`call-graph-checklist.md` Steps 2-3): update affected call sites in the same change or record "
    "verified-unchanged files explicitly via `--verified-caller <path>`."
)

REMEDIATION_SYMLINK = (
    "Replace symlinks inside scanned Python directories with real tracked files or move symlinked "
    "artifacts outside the checked source tree; invariant scanners never dereference symlinks."
)

REMEDIATION_SYNTAX = (
    "Fix the Python syntax or file encoding error in the target module so `ast.parse` can build "
    "a complete static call graph without executing code."
)


class ViolationRecord:
    """避免使用 @dataclass，確保在 Python 3.10-3.12 動態 importlib 載入且未預註冊 sys.modules 時仍穩定運作。"""

    def __init__(
        self,
        *,
        rule: str,
        file: str,
        line: int,
        column: int,
        message: str,
        remediation: str,
        snippet: str = "",
    ) -> None:
        self.rule = rule
        self.file = file
        self.line = max(1, int(line))
        self.column = max(1, int(column))
        self.message = message
        self.remediation = remediation
        self.snippet = snippet

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "message": self.message,
            "remediation": self.remediation,
        }


class CallableSignature:
    """表達單一可呼叫定義（或單一 @overload 分支）在呼叫端視角下的靜態參數契約。"""

    def __init__(
        self,
        *,
        qualname: str,
        module: str,
        file_rel: str,
        line: int,
        column: int,
        posonly_names: tuple[str, ...],
        pos_or_kw_names: tuple[str, ...],
        required_positional: int,
        has_varargs: bool,
        kwonly_names: tuple[str, ...],
        required_kwonly: frozenset[str],
        has_varkw: bool,
        skip_arity_check: bool,
    ) -> None:
        self.qualname = qualname
        self.module = module
        self.file_rel = file_rel
        self.line = line
        self.column = column
        self.posonly_names = posonly_names
        self.pos_or_kw_names = pos_or_kw_names
        self.required_positional = required_positional
        self.has_varargs = has_varargs
        self.kwonly_names = kwonly_names
        self.required_kwonly = required_kwonly
        self.has_varkw = has_varkw
        self.skip_arity_check = skip_arity_check

    @property
    def max_positional(self) -> int | None:
        if self.has_varargs:
            return None
        return len(self.posonly_names) + len(self.pos_or_kw_names)


class ModuleInfo:
    """保存單一 Python 模組的靜態符號表、別名匯入與 AST，供跨模組解析使用。"""

    def __init__(
        self,
        *,
        module_name: str,
        file_path: Path,
        file_rel: str,
        is_package_init: bool,
        source_lines: list[str],
        tree: ast.Module,
    ) -> None:
        self.module_name = module_name
        self.file_path = file_path
        self.file_rel = file_rel
        self.is_package_init = is_package_init
        self.source_lines = source_lines
        self.tree = tree
        self.defined_names: set[str] = set()
        self.class_Exported_attrs: dict[str, set[str]] = {}
        self.signatures: dict[str, list[CallableSignature]] = {}
        self.overload_signatures: dict[str, list[CallableSignature]] = {}
        self.import_modules: dict[str, str] = {}
        self.from_imports: dict[str, tuple[str, str, int, int]] = {}
        self.has_dynamic_exports = False


def _display_rel(path: Path, base: Path) -> str:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def _has_symlink_component_under_base(raw_arg: str, base_dir: Path) -> bool:
    """僅檢查使用者傳入之相對路徑在 base_dir 下的各層級是否含符號連結，避免在 macOS 向上攀升誤觸系統 /var -> /private/var。"""
    rel = Path(raw_arg)
    if rel.is_absolute():
        return rel.is_symlink()
    cursor = base_dir
    for part in rel.parts:
        if part in ("", "."):
            continue
        cursor = cursor / part
        if cursor.is_symlink():
            return True
    return False


def _decode_python_bytes(raw: bytes) -> str:
    if b"\x00" in raw:
        raise SyntaxError("NUL byte found in Python source")
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    text = raw.decode(encoding)
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _module_name_for_file(file_path: Path, scan_root: Path) -> tuple[str, bool]:
    rel = file_path.relative_to(scan_root)
    parts = list(rel.with_suffix("").parts)
    is_pkg_init = False
    if parts and parts[-1] == "__init__":
        is_pkg_init = True
        parts = parts[:-1]
    if not parts:
        return "__init__", True
    return ".".join(parts), is_pkg_init


def _resolve_relative_module(current_module: str, is_pkg_init: bool, level: int, mod: str | None) -> str | None:
    if level <= 0:
        return mod
    anchor_parts = [] if current_module == "__init__" else current_module.split(".")
    if not is_pkg_init:
        if not anchor_parts:
            return None
        anchor_parts = anchor_parts[:-1]
    ascend = level - 1
    if ascend > len(anchor_parts):
        return None
    base_parts = anchor_parts[: len(anchor_parts) - ascend]
    if mod:
        base_parts.extend(mod.split("."))
    if not base_parts:
        return "__init__"
    return ".".join(base_parts)


def _decorator_short_name(dec: ast.expr) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return "<complex>"


def _build_callable_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    module_name: str,
    qualname: str,
    file_rel: str,
    is_method: bool,
    check_decorated: bool,
) -> tuple[CallableSignature, bool]:
    dec_names = [_decorator_short_name(d) for d in node.decorator_list]
    is_overload = "overload" in dec_names
    is_staticmethod = "staticmethod" in dec_names
    is_classmethod = "classmethod" in dec_names
    is_property = any(d in {"property", "cached_property"} for d in dec_names)

    safe_decorators = {"staticmethod", "classmethod", "overload"}
    has_unknown_decorator = any(d not in safe_decorators for d in dec_names)
    skip_arity = is_property or (has_unknown_decorator and not check_decorated)

    posonly = [arg.arg for arg in node.args.posonlyargs]
    pos_or_kw = [arg.arg for arg in node.args.args]
    total_pos = len(posonly) + len(pos_or_kw)
    num_defaults = len(node.args.defaults)
    required_total = total_pos - num_defaults

    # 實例方法與 @classmethod 在外部透過實例或類別呼叫時會自動綁定首個 self/cls 參數。
    strip_receiver = is_method and not is_staticmethod
    if strip_receiver:
        if posonly:
            posonly = posonly[1:]
        elif pos_or_kw:
            pos_or_kw = pos_or_kw[1:]
        else:
            # 函式宣告為 def m(*args) 時仍可接收 self，但不強迫額外位置參數。
            pass
        required_total = max(0, required_total - 1)

    kwonly_names = tuple(arg.arg for arg in node.args.kwonlyargs)
    required_kwonly: set[str] = set()
    for kw_arg, kw_default in zip(node.args.kwonlyargs, node.args.kw_defaults):
        if kw_default is None:
            required_kwonly.add(kw_arg.arg)

    sig = CallableSignature(
        qualname=qualname,
        module=module_name,
        file_rel=file_rel,
        line=getattr(node, "lineno", 1),
        column=getattr(node, "col_offset", 0) + 1,
        posonly_names=tuple(posonly),
        pos_or_kw_names=tuple(pos_or_kw),
        required_positional=required_total,
        has_varargs=node.args.vararg is not None,
        kwonly_names=kwonly_names,
        required_kwonly=frozenset(required_kwonly),
        has_varkw=node.args.kwarg is not None,
        skip_arity_check=skip_arity,
    )
    return sig, is_overload


def _collect_assigned_names(target: ast.expr, out: set[str]) -> None:
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_assigned_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_assigned_names(target.value, out)


def _index_module(mod_info: ModuleInfo, *, check_decorated: bool) -> None:
    for stmt in mod_info.tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mod_info.defined_names.add(stmt.name)
            if stmt.name == "__getattr__":
                mod_info.has_dynamic_exports = True
            sig, is_ov = _build_callable_signature(
                stmt,
                module_name=mod_info.module_name,
                qualname=stmt.name,
                file_rel=mod_info.file_rel,
                is_method=False,
                check_decorated=check_decorated,
            )
            bucket = mod_info.overload_signatures if is_ov else mod_info.signatures
            bucket.setdefault(stmt.name, []).append(sig)
        elif isinstance(stmt, ast.ClassDef):
            mod_info.defined_names.add(stmt.name)
            cls_attrs: set[str] = set()
            has_custom_new_or_init = False
            has_bases = len(stmt.bases) > 0
            cls_decs = [_decorator_short_name(d) for d in stmt.decorator_list]
            has_cls_dec = len(cls_decs) > 0
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cls_attrs.add(item.name)
                    qual = f"{stmt.name}.{item.name}"
                    sig, is_ov = _build_callable_signature(
                        item,
                        module_name=mod_info.module_name,
                        qualname=qual,
                        file_rel=mod_info.file_rel,
                        is_method=True,
                        check_decorated=check_decorated,
                    )
                    bucket = mod_info.overload_signatures if is_ov else mod_info.signatures
                    bucket.setdefault(qual, []).append(sig)
                    if item.name in {"__init__", "__new__"}:
                        has_custom_new_or_init = True
                        if item.name == "__init__" and not has_cls_dec:
                            ctor_sig, ctor_ov = _build_callable_signature(
                                item,
                                module_name=mod_info.module_name,
                                qualname=stmt.name,
                                file_rel=mod_info.file_rel,
                                is_method=True,
                                check_decorated=check_decorated,
                            )
                            ctor_bucket = mod_info.overload_signatures if ctor_ov else mod_info.signatures
                            ctor_bucket.setdefault(stmt.name, []).append(ctor_sig)
                elif isinstance(item, ast.Assign):
                    for tgt in item.targets:
                        _collect_assigned_names(tgt, cls_attrs)
                elif isinstance(item, ast.AnnAssign):
                    _collect_assigned_names(item.target, cls_attrs)
            if not has_custom_new_or_init and not has_bases and not has_cls_dec:
                # 無基底類別、無裝飾器且未自訂 __init__/__new__ 的純類別建構子不接受任何位置或關鍵字參數。
                mod_info.signatures.setdefault(stmt.name, []).append(
                    CallableSignature(
                        qualname=stmt.name,
                        module=mod_info.module_name,
                        file_rel=mod_info.file_rel,
                        line=getattr(stmt, "lineno", 1),
                        column=getattr(stmt, "col_offset", 0) + 1,
                        posonly_names=(),
                        pos_or_kw_names=(),
                        required_positional=0,
                        has_varargs=False,
                        kwonly_names=(),
                        required_kwonly=frozenset(),
                        has_varkw=False,
                        skip_arity_check=False,
                    )
                )
            mod_info.class_Exported_attrs[stmt.name] = cls_attrs
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                _collect_assigned_names(tgt, mod_info.defined_names)
        elif isinstance(stmt, ast.AnnAssign):
            _collect_assigned_names(stmt.target, mod_info.defined_names)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname:
                    mod_info.defined_names.add(alias.asname)
                    mod_info.import_modules[alias.asname] = alias.name
                else:
                    top_name = alias.name.split(".")[0]
                    mod_info.defined_names.add(top_name)
                    mod_info.import_modules[top_name] = top_name
        elif isinstance(stmt, ast.ImportFrom):
            resolved_mod = _resolve_relative_module(
                mod_info.module_name,
                mod_info.is_package_init,
                stmt.level,
                stmt.module,
            )
            if resolved_mod is None:
                continue
            for alias in stmt.names:
                if alias.name == "*":
                    mod_info.has_dynamic_exports = True
                    continue
                local_name = alias.asname or alias.name
                mod_info.defined_names.add(local_name)
                mod_info.from_imports[local_name] = (
                    resolved_mod,
                    alias.name,
                    getattr(stmt, "lineno", 1),
                    getattr(stmt, "col_offset", 0) + 1,
                )


def _resolve_exported_symbol(
    modules: dict[str, ModuleInfo],
    target_module: str,
    symbol_name: str,
    *,
    max_hops: int = 8,
) -> tuple[str, str, list[CallableSignature]] | None:
    """沿著 barrel re-export（例如 __init__.py 的 from .sub import fn）追蹤真實定義與簽章，並防範循環匯入。"""
    visited: set[tuple[str, str]] = set()
    cur_mod = target_module
    cur_sym = symbol_name
    for _ in range(max_hops):
        state = (cur_mod, cur_sym)
        if state in visited:
            return None
        visited.add(state)

        info = modules.get(cur_mod)
        if info is None:
            return None
        ov_sigs = info.overload_signatures.get(cur_sym)
        impl_sigs = info.signatures.get(cur_sym)
        if ov_sigs:
            return (cur_mod, cur_sym, ov_sigs)
        if impl_sigs:
            return (cur_mod, cur_sym, impl_sigs)

        if cur_sym in info.from_imports:
            next_mod, next_sym, _, _ = info.from_imports[cur_sym]
            if next_mod in modules:
                cur_mod, cur_sym = next_mod, next_sym
                continue
            # 轉發至外部第三方套件：視為存在但不做靜態參數數量斷言。
            return (next_mod, next_sym, [])

        submod = f"{cur_mod}.{cur_sym}" if cur_mod != "__init__" else cur_sym
        if submod in modules:
            return (submod, "__module__", [])

        if cur_sym in info.defined_names or info.has_dynamic_exports:
            return (cur_mod, cur_sym, [])
        return None
    return None


def _validate_call_against_single_sig(
    call_node: ast.Call,
    sig: CallableSignature,
) -> tuple[str, str, str] | None:
    if sig.skip_arity_check:
        return None

    has_star = any(isinstance(arg, ast.Starred) for arg in call_node.args)
    non_star_pos_count = sum(0 if isinstance(arg, ast.Starred) else 1 for arg in call_node.args)
    has_kw_unpack = any(kw.arg is None for kw in call_node.keywords)
    explicit_kwargs = [kw.arg for kw in call_node.keywords if kw.arg is not None]

    posonly_set = set(sig.posonly_names)
    pos_or_kw_list = list(sig.pos_or_kw_names)
    pos_or_kw_set = set(pos_or_kw_list)
    kwonly_set = set(sig.kwonly_names)
    allowed_kw = pos_or_kw_set | kwonly_set

    for kw_name in explicit_kwargs:
        if kw_name in posonly_set and not sig.has_varkw:
            return (
                "unknown-keyword-argument",
                f"Positional-only parameter `{kw_name}` of `{sig.module}.{sig.qualname}` cannot be passed as a keyword argument.",
                REMEDIATION_KEYWORD,
            )
        if not sig.has_varkw and kw_name not in allowed_kw:
            return (
                "unknown-keyword-argument",
                f"Call to `{sig.module}.{sig.qualname}` passes unexpected keyword argument `{kw_name}`.",
                REMEDIATION_KEYWORD,
            )

    max_pos = sig.max_positional
    if max_pos is not None and non_star_pos_count > max_pos:
        return (
            "call-arity-mismatch",
            f"Call to `{sig.module}.{sig.qualname}` passes {non_star_pos_count} positional argument(s), exceeding maximum {max_pos}.",
            REMEDIATION_ARITY,
        )

    # 檢查位置參數與同名關鍵字參數重複傳入（例如 def f(a, b): f(1, a=2)）。
    if not has_star:
        bound_by_pos = set(list(sig.posonly_names)[:non_star_pos_count])
        rem_after_posonly = max(0, non_star_pos_count - len(sig.posonly_names))
        bound_by_pos.update(pos_or_kw_list[:rem_after_posonly])
        for kw_name in explicit_kwargs:
            if kw_name in bound_by_pos and not sig.has_varkw:
                return (
                    "call-arity-mismatch",
                    f"Call to `{sig.module}.{sig.qualname}` passes multiple values for parameter `{kw_name}`.",
                    REMEDIATION_ARITY,
                )

    if not has_star and not has_kw_unpack:
        # 計算前 required_positional 個必填位置／一般參數是否皆由位置或同名關鍵字覆蓋。
        all_pos_params = list(sig.posonly_names) + pos_or_kw_list
        required_pos_params = all_pos_params[: sig.required_positional]
        explicit_kw_set = set(explicit_kwargs)
        missing_pos: list[str] = []
        for idx, param_name in enumerate(required_pos_params):
            if idx < non_star_pos_count:
                continue
            if idx >= len(sig.posonly_names) and param_name in explicit_kw_set:
                continue
            missing_pos.append(param_name)
        if missing_pos:
            joined = ", ".join(f"`{p}`" for p in missing_pos)
            return (
                "call-arity-mismatch",
                f"Call to `{sig.module}.{sig.qualname}` is missing required positional argument(s): {joined}.",
                REMEDIATION_ARITY,
            )

    if not has_kw_unpack:
        explicit_kw_set = set(explicit_kwargs)
        missing_kw = sorted(sig.required_kwonly - explicit_kw_set)
        if missing_kw:
            joined = ", ".join(f"`{p}`" for p in missing_kw)
            return (
                "missing-required-kwonly",
                f"Call to `{sig.module}.{sig.qualname}` is missing required keyword-only argument(s): {joined}.",
                REMEDIATION_MISSING_KWONLY,
            )

    return None


def _collect_local_scope_bindings(scope_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """收集函式作用域內的參數與區域賦值名稱，避免區域變數遮蔽模組層級匯入時產生誤判。"""
    bound: set[str] = set()
    for arg in (
        list(scope_node.args.posonlyargs)
        + list(scope_node.args.args)
        + list(scope_node.args.kwonlyargs)
    ):
        bound.add(arg.arg)
    if scope_node.args.vararg:
        bound.add(scope_node.args.vararg.arg)
    if scope_node.args.kwarg:
        bound.add(scope_node.args.kwarg.arg)

    stack: list[ast.AST] = list(scope_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(cur.name)
            continue
        if isinstance(cur, ast.Lambda):
            # 巢狀 lambda 內的參數與海象運算子（`:=`）屬於 lambda 自身作用域，不會綁定至外層函式。
            continue
        if isinstance(cur, ast.Assign):
            for t in cur.targets:
                _collect_assigned_names(t, bound)
        elif isinstance(cur, ast.AnnAssign):
            _collect_assigned_names(cur.target, bound)
        elif isinstance(cur, ast.NamedExpr):
            _collect_assigned_names(cur.target, bound)
        elif isinstance(cur, (ast.For, ast.AsyncFor)):
            _collect_assigned_names(cur.target, bound)
        elif isinstance(cur, (ast.With, ast.AsyncWith)):
            for item in cur.items:
                if item.optional_vars is not None:
                    _collect_assigned_names(item.optional_vars, bound)
        elif isinstance(cur, ast.ExceptHandler) and cur.name:
            bound.add(cur.name)
        elif isinstance(cur, (ast.Import, ast.ImportFrom)):
            for alias in cur.names:
                if alias.name != "*":
                    bound.add(alias.asname or alias.name.split(".")[0])
        # 注意：Python 3 推導式的 `comprehension.target` 僅活在推導式子作用域，不得收錄至外層函式（但仍向下走訪以捕捉推導式內的 `:=` 海象運算子）。
        stack.extend(ast.iter_child_nodes(cur))
    return bound


def _extract_dotted_expr(expr: ast.expr) -> list[str] | None:
    parts: list[str] = []
    cur: ast.expr = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return parts
    return None


def _is_mock_patch_call(dotted: list[str]) -> bool:
    if not dotted:
        return False
    tail = dotted[-1]
    if tail == "patch" and (len(dotted) == 1 or "mock" in dotted or "unittest" in dotted):
        return True
    if len(dotted) >= 2 and dotted[-2:] == ["monkeypatch", "setattr"]:
        return True
    return False


def _parse_git_diff_header_path(raw_after_prefix: str, *, strip_b_prefix: bool) -> str:
    """解碼 Git `core.quotepath` 的 C 風格八進位／十六進位 UTF-8 路徑，並剝除未加引號標頭尾端的 `\\t<timestamp>`。"""
    trimmed = raw_after_prefix.lstrip(" ")
    if not trimmed.startswith('"'):
        decoded = trimmed.split("\t", 1)[0].strip()
    else:
        raw_bytes = bytearray()
        i = 1
        closed = False
        single_escapes = {
            "a": 0x07,
            "b": 0x08,
            "f": 0x0C,
            "n": 0x0A,
            "r": 0x0D,
            "t": 0x09,
            "v": 0x0B,
            "\\": 0x5C,
            '"': 0x22,
        }
        while i < len(trimmed):
            ch = trimmed[i]
            if ch == '"':
                closed = True
                i += 1
                break
            if ch != "\\":
                raw_bytes.extend(ch.encode("utf-8"))
                i += 1
                continue

            i += 1
            if i >= len(trimmed):
                raise ValueError(f"Malformed escape in diff path header: {raw_after_prefix}")
            esc = trimmed[i]
            if "0" <= esc <= "7":
                oct_digits = esc
                i += 1
                while len(oct_digits) < 3 and i < len(trimmed) and "0" <= trimmed[i] <= "7":
                    oct_digits += trimmed[i]
                    i += 1
                val = int(oct_digits, 8)
                if val > 255:
                    raise ValueError(f"Octal escape out of byte range in diff path: \\{oct_digits}")
                raw_bytes.append(val)
                continue
            if esc == "x":
                hex_digits = trimmed[i + 1 : i + 3]
                if len(hex_digits) != 2 or not all(c in "0123456789abcdefABCDEF" for c in hex_digits):
                    raise ValueError(f"Malformed hex escape in diff path header: {raw_after_prefix}")
                raw_bytes.append(int(hex_digits, 16))
                i += 3
                continue
            if esc in single_escapes:
                raw_bytes.append(single_escapes[esc])
                i += 1
                continue
            raise ValueError(f"Unsupported escape \\{esc} in diff path header: {raw_after_prefix}")

        if not closed:
            raise ValueError(f"Unterminated quoted path in diff header: {raw_after_prefix}")
        rest = trimmed[i:]
        if rest and rest[0] not in (" ", "\t"):
            raise ValueError(f"Unexpected trailing characters after quoted diff path: {raw_after_prefix}")
        try:
            decoded = bytes(raw_bytes).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid UTF-8 bytes in quoted diff path header: {raw_after_prefix}") from exc

    if strip_b_prefix and decoded != "/dev/null" and decoded.startswith("b/"):
        decoded = decoded[2:]
    return decoded


def _parse_changed_files_from_diff(diff_text: str) -> set[str]:
    """依據 `@@ -old,count +new,count @@` 精確追蹤 hunk 剩餘行數，防止新增程式碼偽造 `+++ b/...` 標頭，同時支援 C-quoted UTF-8 與純重新命名。"""
    changed: set[str] = set()
    raw_lines = diff_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    remaining_old = 0
    remaining_new = 0
    in_hunk = False

    for raw_line in raw_lines:
        if raw_line.startswith("\\ No newline at end of file"):
            continue

        if in_hunk and (remaining_old > 0 or remaining_new > 0):
            if raw_line.startswith("+") and remaining_new > 0:
                remaining_new -= 1
                continue
            if raw_line.startswith("-") and remaining_old > 0:
                remaining_old -= 1
                continue
            if (raw_line.startswith(" ") or raw_line == "") and remaining_old > 0 and remaining_new > 0:
                remaining_old -= 1
                remaining_new -= 1
                continue

        in_hunk = False
        if raw_line.startswith("diff --git ") or raw_line.startswith("--- "):
            continue

        if raw_line.startswith("+++ "):
            parsed = _parse_git_diff_header_path(raw_line[4:], strip_b_prefix=True)
            if parsed and parsed != "/dev/null":
                changed.add(Path(parsed).as_posix())
            continue

        if raw_line.startswith("rename to "):
            parsed = _parse_git_diff_header_path(raw_line[len("rename to ") :], strip_b_prefix=False)
            if parsed and parsed != "/dev/null":
                changed.add(Path(parsed).as_posix())
            continue

        if raw_line.startswith("copy to "):
            parsed = _parse_git_diff_header_path(raw_line[len("copy to ") :], strip_b_prefix=False)
            if parsed and parsed != "/dev/null":
                changed.add(Path(parsed).as_posix())
            continue

        hunk_match = DIFF_HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            remaining_old = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            remaining_new = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            in_hunk = True
            continue

    return changed


def _snippet_at(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:200]
    return ""


def _analyze_workspace(
    *,
    scan_dirs: list[tuple[Path, bool]],
    explicit_files: list[tuple[Path, bool]],
    display_base: Path,
    tracked_symbols: set[str],
    require_caller_review_in_diff: bool,
    changed_files: set[str],
    verified_callers: set[str],
    check_decorated: bool,
) -> tuple[int, list[str], list[ViolationRecord], dict[str, object]]:
    skipped_symlinks: list[str] = []
    violations: list[ViolationRecord] = []
    discovered: list[tuple[Path, Path]] = []
    seen_real_paths: set[Path] = set()
    resolved_display_base = display_base.resolve()

    for sdir, had_rel_symlink in scan_dirs:
        if had_rel_symlink or sdir.is_symlink():
            rel = _display_rel(sdir, display_base)
            skipped_symlinks.append(rel)
            violations.append(
                ViolationRecord(
                    rule="symlink-rejected",
                    file=rel,
                    line=1,
                    column=1,
                    message=f"Refusing to traverse symlinked scan directory `{rel}`.",
                    remediation=REMEDIATION_SYMLINK,
                )
            )
            continue
        # 確認目標目錄本身非符號連結後正規化系統前綴（如 macOS /var -> /private/var），確保 relative_to(resolved_display_base) 一致。
        clean_sdir = sdir.resolve()

        # 目錄走訪遇 PermissionError/OSError 必須 fail-closed 回報 unreadable-directory，絕不靜默跳過導致 checkedFiles=0 假通過。
        def handle_walk_error(err: OSError) -> None:
            err_path = Path(err.filename) if err.filename else clean_sdir
            rel_err = _display_rel(err_path, resolved_display_base)
            violations.append(
                ViolationRecord(
                    rule="unreadable-directory",
                    file=rel_err,
                    line=1,
                    column=1,
                    message=f"Unable to inspect directory `{rel_err}` during call-graph scan: {err.strerror or err}.",
                    remediation="Ensure target directories are readable before verifying call-graph impact.",
                )
            )

        for root_str, dirnames, filenames in os.walk(clean_sdir, followlinks=False, onerror=handle_walk_error):
            root_path = Path(root_str)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in IGNORED_DIRS:
                    continue
                dpath = root_path / dname
                if dpath.is_symlink():
                    rel = _display_rel(dpath, resolved_display_base)
                    skipped_symlinks.append(rel)
                    violations.append(
                        ViolationRecord(
                            rule="symlink-rejected",
                            file=rel,
                            line=1,
                            column=1,
                            message=f"Refusing to follow symlinked directory `{rel}`.",
                            remediation=REMEDIATION_SYMLINK,
                        )
                    )
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                fpath = root_path / fname
                if fpath.is_symlink():
                    rel = _display_rel(fpath, resolved_display_base)
                    skipped_symlinks.append(rel)
                    violations.append(
                        ViolationRecord(
                            rule="symlink-rejected",
                            file=rel,
                            line=1,
                            column=1,
                            message=f"Refusing to read symlinked Python file `{rel}`.",
                            remediation=REMEDIATION_SYMLINK,
                        )
                    )
                    continue
                resolved = fpath.resolve()
                if resolved not in seen_real_paths:
                    seen_real_paths.add(resolved)
                    discovered.append((resolved, clean_sdir))

    for fpath, had_rel_symlink in explicit_files:
        if had_rel_symlink or fpath.is_symlink():
            rel = _display_rel(fpath, display_base)
            skipped_symlinks.append(rel)
            violations.append(
                ViolationRecord(
                    rule="symlink-rejected",
                    file=rel,
                    line=1,
                    column=1,
                    message=f"Refusing to read symlinked Python target `{rel}`.",
                    remediation=REMEDIATION_SYMLINK,
                )
            )
            continue
        resolved = fpath.resolve()
        if resolved not in seen_real_paths:
            seen_real_paths.add(resolved)
            discovered.append((resolved, resolved.parent))

    modules: dict[str, ModuleInfo] = {}
    checked_files = 0
    for fpath, sroot in discovered:
        checked_files += 1
        rel = _display_rel(fpath, resolved_display_base)
        try:
            raw = fpath.read_bytes()
            text = _decode_python_bytes(raw)
            tree = ast.parse(text, filename=rel)
        except (SyntaxError, UnicodeDecodeError, ValueError, RecursionError, MemoryError) as exc:
            lineno = getattr(exc, "lineno", 1) or 1
            col = (getattr(exc, "offset", 1) or 1)
            violations.append(
                ViolationRecord(
                    rule="syntax-error",
                    file=rel,
                    line=lineno,
                    column=max(1, col),
                    message=f"Failed to parse Python AST without execution: {exc}",
                    remediation=REMEDIATION_SYNTAX,
                )
            )
            continue

        mod_name, is_pkg_init = _module_name_for_file(fpath, sroot)
        if mod_name in modules:
            existing = modules[mod_name]
            raise ModuleNameCollisionError(
                f"Duplicate module name `{mod_name}` mapped by `{existing.file_rel}` and `{rel}`; "
                "adjust `--scan-dir` roots so every indexed Python module has a unique dotted name."
            )
        info = ModuleInfo(
            module_name=mod_name,
            file_path=fpath,
            file_rel=rel,
            is_package_init=is_pkg_init,
            source_lines=text.splitlines(),
            tree=tree,
        )
        _index_module(info, check_decorated=check_decorated)
        modules[mod_name] = info

    incoming_edges: dict[str, list[dict[str, object]]] = {}
    mock_edges: dict[str, list[dict[str, object]]] = {}

    for mod_name, info in sorted(modules.items()):
        # 1. 驗證顯式 from <internal_mod> import <symbol> 是否指向真實存在的符號。
        for local_name, (target_mod, orig_sym, line, col) in sorted(info.from_imports.items()):
            if target_mod not in modules:
                continue
            resolved_sym = _resolve_exported_symbol(modules, target_mod, orig_sym)
            if resolved_sym is None:
                violations.append(
                    ViolationRecord(
                        rule="unresolved-explicit-import",
                        file=info.file_rel,
                        line=line,
                        column=col,
                        snippet=_snippet_at(info.source_lines, line),
                        message=f"Explicit import `{orig_sym}` from `{target_mod}` does not match any symbol or re-export in `{modules[target_mod].file_rel}`.",
                        remediation=REMEDIATION_UNRESOLVED_IMPORT,
                    )
                )

        def visit_ast_container(node: ast.AST, shadowed: set[str], enclosing_class: str | None) -> None:
            # 走訪 ast.withitem、ast.ExceptHandler、ast.match_case、ast.keyword 等非 stmt/expr 中繼容器節點。
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt):
                    visit_block([child], shadowed, enclosing_class)
                elif isinstance(child, ast.expr):
                    visit_expr(child, shadowed, enclosing_class)
                else:
                    visit_ast_container(child, shadowed, enclosing_class)

        # 2. 遞迴走訪語句與呼叫點，追蹤區域遮蔽變數。
        def visit_block(nodes: list[ast.stmt], shadowed: set[str], enclosing_class: str | None) -> None:
            for stmt in nodes:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in stmt.decorator_list:
                        visit_expr(dec, shadowed, enclosing_class)
                    for dflt in stmt.args.defaults:
                        visit_expr(dflt, shadowed, enclosing_class)
                    for kwd in stmt.args.kw_defaults:
                        if kwd is not None:
                            visit_expr(kwd, shadowed, enclosing_class)
                    inner_shadowed = shadowed | _collect_local_scope_bindings(stmt)
                    visit_block(stmt.body, inner_shadowed, enclosing_class)
                elif isinstance(stmt, ast.ClassDef):
                    for dec in stmt.decorator_list:
                        visit_expr(dec, shadowed, enclosing_class)
                    for base in stmt.bases:
                        visit_expr(base, shadowed, enclosing_class)
                    for kw in stmt.keywords:
                        visit_expr(kw.value, shadowed, enclosing_class)
                    visit_block(stmt.body, shadowed, stmt.name)
                else:
                    visit_ast_container(stmt, shadowed, enclosing_class)

        def resolve_call_target(
            func_expr: ast.expr,
            shadowed: set[str],
            enclosing_class: str | None,
        ) -> tuple[str, str, list[CallableSignature]] | None:
            dotted = _extract_dotted_expr(func_expr)
            if not dotted:
                return None

            if len(dotted) == 1:
                name = dotted[0]
                if name in shadowed:
                    return None
                if name in info.from_imports:
                    tmod, tsym, _, _ = info.from_imports[name]
                    if tmod in modules:
                        return _resolve_exported_symbol(modules, tmod, tsym)
                    return None
                return _resolve_exported_symbol(modules, mod_name, name)

            head = dotted[0]
            if head in {"self", "cls"} and enclosing_class and len(dotted) == 2:
                qual = f"{enclosing_class}.{dotted[1]}"
                return _resolve_exported_symbol(modules, mod_name, qual)

            if head in shadowed:
                return None

            # 情況 A：import pkg.mod as alias -> alias.fn(...) 或 import pkg.mod -> pkg.mod.fn(...)
            if head in info.import_modules:
                base_mod = info.import_modules[head]
                rest = dotted[1:]
                # 嘗試最長模組前綴匹配
                full_parts = base_mod.split(".") + rest
                for split_idx in range(len(full_parts) - 1, 0, -1):
                    cand_mod = ".".join(full_parts[:split_idx])
                    rem_parts = full_parts[split_idx:]
                    if cand_mod in modules and len(rem_parts) in (1, 2):
                        qual = ".".join(rem_parts)
                        return _resolve_exported_symbol(modules, cand_mod, qual)
                return None

            # 情況 B：from pkg import submod -> submod.fn(...) 或 ClassName.method(...)
            if head in info.from_imports and len(dotted) == 2:
                tmod, tsym, _, _ = info.from_imports[head]
                cand_submod = f"{tmod}.{tsym}" if tmod != "__init__" else tsym
                if cand_submod in modules:
                    return _resolve_exported_symbol(modules, cand_submod, dotted[1])
                if tmod in modules:
                    resolved_cls = _resolve_exported_symbol(modules, tmod, tsym)
                    if resolved_cls is not None:
                        real_mod, real_cls, _ = resolved_cls
                        return _resolve_exported_symbol(modules, real_mod, f"{real_cls}.{dotted[1]}")
                return None

            if len(dotted) == 2 and head in info.class_Exported_attrs:
                return _resolve_exported_symbol(modules, mod_name, f"{head}.{dotted[1]}")

            return None

        def check_mock_string_call(call_node: ast.Call, dotted_fn: list[str]) -> None:
            if not _is_mock_patch_call(dotted_fn) or not call_node.args:
                return
            first_arg = call_node.args[0]
            if not isinstance(first_arg, ast.Constant) or not isinstance(first_arg.value, str):
                return
            target_str = first_arg.value
            if not MOCK_DOTTED_TARGET_RE.match(target_str):
                return
            parts = target_str.split(".")
            for split_idx in range(len(parts) - 1, 0, -1):
                cand_mod = ".".join(parts[:split_idx])
                rem = parts[split_idx:]
                if cand_mod not in modules:
                    continue
                if len(rem) == 1:
                    attr = rem[0]
                    resolved = _resolve_exported_symbol(modules, cand_mod, attr)
                    canon_key = f"{cand_mod}:{attr}"
                    line = getattr(call_node, "lineno", 1)
                    col = getattr(call_node, "col_offset", 0) + 1
                    mock_edges.setdefault(canon_key, []).append(
                        {"file": info.file_rel, "line": line, "column": col, "target": target_str}
                    )
                    if resolved is None and not modules[cand_mod].has_dynamic_exports:
                        violations.append(
                            ViolationRecord(
                                rule="stale-mock-target",
                                file=info.file_rel,
                                line=line,
                                column=col,
                                snippet=_snippet_at(info.source_lines, line),
                                message=f"Mock target `{target_str}` references missing symbol `{attr}` on `{modules[cand_mod].file_rel}`.",
                                remediation=REMEDIATION_STALE_MOCK,
                            )
                        )
                    return
                if len(rem) == 2:
                    cls_name, meth_name = rem[0], rem[1]
                    mod_obj = modules[cand_mod]
                    cls_attrs = mod_obj.class_Exported_attrs.get(cls_name)
                    canon_key = f"{cand_mod}:{cls_name}.{meth_name}"
                    line = getattr(call_node, "lineno", 1)
                    col = getattr(call_node, "col_offset", 0) + 1
                    mock_edges.setdefault(canon_key, []).append(
                        {"file": info.file_rel, "line": line, "column": col, "target": target_str}
                    )
                    if cls_attrs is not None and meth_name not in cls_attrs and not mod_obj.has_dynamic_exports:
                        violations.append(
                            ViolationRecord(
                                rule="stale-mock-target",
                                file=info.file_rel,
                                line=line,
                                column=col,
                                snippet=_snippet_at(info.source_lines, line),
                                message=f"Mock target `{target_str}` references missing attribute `{meth_name}` on `{cls_name}` in `{mod_obj.file_rel}`.",
                                remediation=REMEDIATION_STALE_MOCK,
                            )
                        )
                    return

        def visit_expr(expr: ast.expr, shadowed: set[str], enclosing_class: str | None) -> None:
            if isinstance(expr, ast.Call):
                dotted_fn = _extract_dotted_expr(expr.func)
                if dotted_fn:
                    check_mock_string_call(expr, dotted_fn)

                resolved = resolve_call_target(expr.func, shadowed, enclosing_class)
                if resolved is not None:
                    def_mod, def_qual, sigs = resolved
                    canon_key = f"{def_mod}:{def_qual}"
                    line = getattr(expr, "lineno", 1)
                    col = getattr(expr, "col_offset", 0) + 1
                    incoming_edges.setdefault(canon_key, []).append(
                        {"file": info.file_rel, "line": line, "column": col}
                    )
                    if sigs and (not tracked_symbols or canon_key in tracked_symbols or def_qual in tracked_symbols):
                        first_err: tuple[str, str, str] | None = None
                        matched_any = False
                        for candidate_sig in sigs:
                            err = _validate_call_against_single_sig(expr, candidate_sig)
                            if err is None:
                                matched_any = True
                                break
                            if first_err is None:
                                first_err = err
                        if not matched_any and first_err is not None:
                            rule_id, msg, rem = first_err
                            violations.append(
                                ViolationRecord(
                                    rule=rule_id,
                                    file=info.file_rel,
                                    line=line,
                                    column=col,
                                    snippet=_snippet_at(info.source_lines, line),
                                    message=msg,
                                    remediation=rem,
                                )
                            )

            if isinstance(expr, ast.Lambda):
                for dflt in expr.args.defaults:
                    visit_expr(dflt, shadowed, enclosing_class)
                for kwd in expr.args.kw_defaults:
                    if kwd is not None:
                        visit_expr(kwd, shadowed, enclosing_class)
                lam_shadow = shadowed | {a.arg for a in expr.args.posonlyargs + expr.args.args + expr.args.kwonlyargs}
                if expr.args.vararg:
                    lam_shadow.add(expr.args.vararg.arg)
                if expr.args.kwarg:
                    lam_shadow.add(expr.args.kwarg.arg)
                visit_expr(expr.body, lam_shadow, enclosing_class)
                return

            if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                # Python 3 推導式首個 generator.iter 在外層作用域求值，而 generator.target 僅在後續 ifs、次級 generators 與主體運算式內生效。
                comp_shadow = set(shadowed)
                for idx, gen in enumerate(expr.generators):
                    iter_shadow = shadowed if idx == 0 else comp_shadow
                    visit_expr(gen.iter, iter_shadow, enclosing_class)
                    _collect_assigned_names(gen.target, comp_shadow)
                    for if_expr in gen.ifs:
                        visit_expr(if_expr, comp_shadow, enclosing_class)
                if isinstance(expr, ast.DictComp):
                    visit_expr(expr.key, comp_shadow, enclosing_class)
                    visit_expr(expr.value, comp_shadow, enclosing_class)
                else:
                    visit_expr(expr.elt, comp_shadow, enclosing_class)
                return

            for child in ast.iter_child_nodes(expr):
                if isinstance(child, ast.expr):
                    visit_expr(child, shadowed, enclosing_class)
                elif isinstance(child, ast.keyword):
                    visit_expr(child.value, shadowed, enclosing_class)

        try:
            visit_block(info.tree.body, set(), None)
        except (RecursionError, MemoryError) as exc:
            violations.append(
                ViolationRecord(
                    rule="syntax-error",
                    file=info.file_rel,
                    line=1,
                    column=1,
                    message=f"AST call-graph walk aborted safely ({exc.__class__.__name__}).",
                    remediation=REMEDIATION_SYNTAX,
                )
            )

    # 3. 若啟用 --require-caller-review-in-diff，確認受追蹤符號的所有直接呼叫端與字串 mock 皆已在 diff 或 --verified-caller 清單中審查。
    if require_caller_review_in_diff and tracked_symbols:
        all_keys = set(incoming_edges.keys()) | set(mock_edges.keys())
        for key in sorted(all_keys):
            short_sym = key.split(":", 1)[1] if ":" in key else key
            if key not in tracked_symbols and short_sym not in tracked_symbols:
                continue
            sites = list(incoming_edges.get(key, [])) + list(mock_edges.get(key, []))
            for site in sites:
                caller_file = str(site["file"])
                if caller_file in changed_files or caller_file in verified_callers:
                    continue
                line_no = int(site["line"])  # type: ignore[arg-type]
                col_no = int(site["column"])  # type: ignore[arg-type]
                violations.append(
                    ViolationRecord(
                        rule="uninspected-impact-caller",
                        file=caller_file,
                        line=line_no,
                        column=col_no,
                        message=f"Direct caller or mock site of `{key}` in `{caller_file}` was neither updated in the diff nor acknowledged via `--verified-caller`.",
                        remediation=REMEDIATION_UNINSPECTED_CALLER,
                    )
                )

    violations.sort(key=lambda v: (v.file, v.line, v.column, v.rule, v.message))
    summary = {
        "indexedModules": sorted(modules.keys()),
        "incomingCallers": {k: incoming_edges[k] for k in sorted(incoming_edges)},
        "mockTargets": {k: mock_edges[k] for k in sorted(mock_edges)},
    }
    return checked_files, sorted(set(skipped_symlinks)), violations, summary


def _emit_report(
    *,
    as_json: bool,
    ok: bool,
    checked_files: int,
    skipped_symlinks: list[str],
    violations: list[ViolationRecord],
    call_graph: dict[str, object] | None = None,
    config_error: str | None = None,
) -> None:
    if as_json:
        payload: dict[str, object] = {
            "ok": ok,
            "invariant": "py-call-graph-impact",
            "checkedFiles": checked_files,
            "skippedSymlinks": skipped_symlinks,
            "violations": [v.to_dict() for v in violations],
        }
        if call_graph is not None:
            payload["callGraph"] = call_graph
        if config_error is not None:
            payload["error"] = config_error
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return

    if config_error is not None:
        sys.stderr.write(f"[py-call-graph-impact] Config/usage error: {config_error}\n")
        return

    if ok:
        sys.stdout.write(
            f"[py-call-graph-impact] OK ({checked_files} file(s) checked, 0 call-graph violations).\n"
        )
        return

    for v in violations:
        sys.stderr.write(
            f"[py-call-graph-impact] {v.file}:{v.line}:{v.column} [{v.rule}] {v.message}\n"
            f"  Remediation: {v.remediation}\n"
        )


def _split_csv(items: list[str]) -> list[str]:
    out: list[str] = []
    for raw in items:
        for piece in raw.split(","):
            trimmed = piece.strip()
            if trimmed:
                out.append(trimmed)
    return out


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="py-call-graph-impact.py",
        description="Zero-dependency static AST Python call-graph, arity, re-export, and mock-target verifier.",
        add_help=False,
        allow_abbrev=False,
    )
    parser.add_argument("-h", "--help", action="store_true", help="Show this help message and exit.")
    parser.add_argument("--scan-dir", action="append", default=[], help="Python package/source root directory to index (repeatable).")
    parser.add_argument("--file", action="append", default=[], help="Explicit Python file to index (repeatable).")
    parser.add_argument("--symbol", action="append", default=[], help="Optional symbol filter (`pkg.mod:fn` or `fn`) for arity/caller impact checks.")
    parser.add_argument("--diff", default=None, help="Optional unified diff path used with --require-caller-review-in-diff.")
    parser.add_argument("--stdin-diff", action="store_true", help="Read unified diff from stdin.")
    parser.add_argument(
        "--require-caller-review-in-diff",
        action="store_true",
        help="Require every direct caller and mock target of --symbol to appear in the diff or --verified-caller.",
    )
    parser.add_argument(
        "--verified-caller",
        action="append",
        default=[],
        help="Relative file path whose callers of --symbol were manually verified safe (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--check-decorated",
        action="store_true",
        help="Also enforce static arity on callables wrapped with custom third-party decorators.",
    )
    parser.add_argument("--config", default=None, help="Path to JSON configuration file.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in raw_argv
    parser = _build_parser()

    try:
        # 攔截未知旗標或缺少參數，統一回傳 exit 2 與結構化 JSON。
        args, unknown = parser.parse_known_args(raw_argv)
    except SystemExit:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error="Invalid command-line arguments.",
        )
        return 2

    if args.help and not unknown:
        parser.print_help()
        return 0

    if unknown:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error=f"Unrecognized arguments: {' '.join(unknown)}",
        )
        return 2

    as_json = bool(args.json)
    cwd = Path.cwd()
    # 區分 CLI 與設定檔的相對路徑基準：CLI 參數永遠相對於 cwd，config 內路徑相對於設定檔目錄；diff 顯示基準維持 repo cwd。
    scan_dir_entries: list[tuple[str, Path]] = [(p, cwd) for p in args.scan_dir]
    file_entries: list[tuple[str, Path]] = [(p, cwd) for p in args.file]
    symbol_strs: list[str] = _split_csv(list(args.symbol))
    verified_caller_strs: list[str] = _split_csv(list(args.verified_caller))
    diff_path_entry: tuple[str, Path] | None = (args.diff, cwd) if args.diff is not None else None
    require_review = bool(args.require_caller_review_in_diff)
    check_decorated = bool(args.check_decorated)

    if args.config is not None:
        cfg_path = Path(args.config)
        if not cfg_path.is_absolute():
            cfg_path = cwd / cfg_path
        if cfg_path.is_symlink():
            rel_cfg = _display_rel(cfg_path, cwd)
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[rel_cfg],
                violations=[
                    ViolationRecord(
                        rule="symlink-rejected",
                        file=rel_cfg,
                        line=1,
                        column=1,
                        message=f"Refusing to load symlinked config file `{rel_cfg}`.",
                        remediation=REMEDIATION_SYMLINK,
                    )
                ],
            )
            return 1
        if not cfg_path.is_file():
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"Config file does not exist: {args.config}",
            )
            return 2
        try:
            cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"Failed to parse JSON config: {exc}",
            )
            return 2
        if not isinstance(cfg_obj, dict) or set(cfg_obj.keys()) - ALLOWED_CONFIG_KEYS:
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"Config must be a JSON object with keys in {sorted(ALLOWED_CONFIG_KEYS)}.",
            )
            return 2
        config_base = cfg_path.parent

        for list_key, entry_dest in (
            ("scanDirs", scan_dir_entries),
            ("files", file_entries),
        ):
            if list_key in cfg_obj:
                val = cfg_obj[list_key]
                if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                    _emit_report(
                        as_json=as_json,
                        ok=False,
                        checked_files=0,
                        skipped_symlinks=[],
                        violations=[],
                        config_error=f"Config `{list_key}` must be an array of non-empty strings.",
                    )
                    return 2
                entry_dest.extend((x.strip(), config_base) for x in val)

        for list_key, dest in (
            ("symbols", symbol_strs),
            ("verifiedCallers", verified_caller_strs),
        ):
            if list_key in cfg_obj:
                val = cfg_obj[list_key]
                if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                    _emit_report(
                        as_json=as_json,
                        ok=False,
                        checked_files=0,
                        skipped_symlinks=[],
                        violations=[],
                        config_error=f"Config `{list_key}` must be an array of non-empty strings.",
                    )
                    return 2
                dest.extend(x.strip() for x in val)

        for bool_key in ("requireCallerReviewInDiff", "checkDecorated"):
            if bool_key in cfg_obj and not isinstance(cfg_obj[bool_key], bool):
                _emit_report(
                    as_json=as_json,
                    ok=False,
                    checked_files=0,
                    skipped_symlinks=[],
                    violations=[],
                    config_error=f"Config `{bool_key}` must be a boolean.",
                )
                return 2
        if cfg_obj.get("requireCallerReviewInDiff") is True:
            require_review = True
        if cfg_obj.get("checkDecorated") is True:
            check_decorated = True
        if "diffFile" in cfg_obj:
            if not isinstance(cfg_obj["diffFile"], str) or not cfg_obj["diffFile"].strip():
                _emit_report(
                    as_json=as_json,
                    ok=False,
                    checked_files=0,
                    skipped_symlinks=[],
                    violations=[],
                    config_error="Config `diffFile` must be a non-empty string.",
                )
                return 2
            if diff_path_entry is None:
                diff_path_entry = (cfg_obj["diffFile"].strip(), config_base)

    if not scan_dir_entries and not file_entries:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error="Specify at least one `--scan-dir <dir>`, `--file <file.py>`, or `--config <file.json>`.",
        )
        return 2

    if require_review and not symbol_strs:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error="`--require-caller-review-in-diff` requires at least one `--symbol <module:symbol>`.",
        )
        return 2

    if diff_path_entry is not None and args.stdin_diff:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error="Specify at most one of `--diff` and `--stdin-diff`.",
        )
        return 2

    changed_files: set[str] = set()
    try:
        if diff_path_entry is not None:
            raw_diff_path, diff_base = diff_path_entry
            dpath = Path(raw_diff_path)
            if not dpath.is_absolute():
                dpath = diff_base / dpath
            if dpath.is_symlink():
                rel_d = _display_rel(dpath, cwd)
                _emit_report(
                    as_json=as_json,
                    ok=False,
                    checked_files=0,
                    skipped_symlinks=[rel_d],
                    violations=[
                        ViolationRecord(
                            rule="symlink-rejected",
                            file=rel_d,
                            line=1,
                            column=1,
                            message=f"Refusing to read symlinked diff file `{rel_d}`.",
                            remediation=REMEDIATION_SYMLINK,
                        )
                    ],
                )
                return 1
            if not dpath.is_file():
                _emit_report(
                    as_json=as_json,
                    ok=False,
                    checked_files=0,
                    skipped_symlinks=[],
                    violations=[],
                    config_error=f"Diff file does not exist: {raw_diff_path}",
                )
                return 2
            changed_files = _parse_changed_files_from_diff(dpath.read_text(encoding="utf-8", errors="replace"))
        elif args.stdin_diff:
            changed_files = _parse_changed_files_from_diff(sys.stdin.read())
        elif require_review:
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error="`--require-caller-review-in-diff` requires `--diff <path>` or `--stdin-diff`.",
            )
            return 2
    except ValueError as exc:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error=str(exc),
        )
        return 2

    scan_dirs: list[tuple[Path, bool]] = []
    for raw_dir, dir_base in scan_dir_entries:
        had_sym = _has_symlink_component_under_base(raw_dir, dir_base)
        p = Path(raw_dir)
        if not p.is_absolute():
            p = dir_base / p
        if not p.exists() and not p.is_symlink() and not had_sym:
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"Scan directory does not exist: {raw_dir}",
            )
            return 2
        if not had_sym and not p.is_symlink() and not p.is_dir():
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"`--scan-dir` target is not a directory: {raw_dir}",
            )
            return 2
        scan_dirs.append((p, had_sym))

    explicit_files: list[tuple[Path, bool]] = []
    for raw_file, file_base in file_entries:
        had_sym = _has_symlink_component_under_base(raw_file, file_base)
        p = Path(raw_file)
        if not p.is_absolute():
            p = file_base / p
        if not p.exists() and not p.is_symlink() and not had_sym:
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"Target Python file does not exist: {raw_file}",
            )
            return 2
        if not had_sym and not p.is_symlink() and not p.is_file():
            _emit_report(
                as_json=as_json,
                ok=False,
                checked_files=0,
                skipped_symlinks=[],
                violations=[],
                config_error=f"`--file` target is not a regular file: {raw_file}",
            )
            return 2
        explicit_files.append((p, had_sym))

    verified_norm = {Path(v).as_posix() for v in verified_caller_strs}
    try:
        checked_files, skipped_symlinks, violations, call_graph = _analyze_workspace(
            scan_dirs=scan_dirs,
            explicit_files=explicit_files,
            display_base=cwd,
            tracked_symbols=set(symbol_strs),
            require_caller_review_in_diff=require_review,
            changed_files=changed_files,
            verified_callers=verified_norm,
            check_decorated=check_decorated,
        )
    except ModuleNameCollisionError as exc:
        _emit_report(
            as_json=as_json,
            ok=False,
            checked_files=0,
            skipped_symlinks=[],
            violations=[],
            config_error=str(exc),
        )
        return 2

    ok = len(violations) == 0
    _emit_report(
        as_json=as_json,
        ok=ok,
        checked_files=checked_files,
        skipped_symlinks=skipped_symlinks,
        violations=violations,
        call_graph=call_graph,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
