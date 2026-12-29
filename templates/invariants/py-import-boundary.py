#!/usr/bin/env python3
"""檔案用途：零相依 Python 3.10+ AST 匯入與純核心邊界檢查器（不執行目標程式碼，攔截違規匯入、相對路徑逃逸、內建副作用別名與符號連結）。所在層：可複製標準件（templates/invariants）。主要關聯：templates/invariants/README.md、docs/INVARIANT_TEMPLATES.md、tests/test_invariant_templates.py。"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import sys
import tokenize
from pathlib import Path

# 在使用者明確指定的 --pure-dir 內僅跳過 VCS 與第三方快取，不跳過名為 build/、dist/、coverage/、venv/ 的純領域子套件。
IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
}

ALLOWED_CONFIG_KEYS = {
    "pureDirs",
    "pureFiles",
    "forbidModules",
    "allowModules",
    "forbidCalls",
    "allowCalls",
    "useDefaults",
}

# 預設阻擋作業系統、檔案系統、低階 I/O、反序列化執行、子行程、網路、資料庫、並行與動態載入模組；保留 json、dataclasses、typing 等純資料標準函式庫。
DEFAULT_FORBIDDEN_MODULES = (
    "builtins",
    "sys",
    "subprocess",
    "os",
    "posix",
    "nt",
    "pathlib",
    "io",
    "_io",
    "fileinput",
    "pty",
    "fcntl",
    "resource",
    "signal",
    "select",
    "selectors",
    "ctypes",
    "mmap",
    "pickle",
    "_pickle",
    "marshal",
    "socket",
    "_socket",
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
    "webbrowser",
    "requests",
    "httpx",
    "aiohttp",
    "websockets",
    "grpc",
    "shutil",
    "tempfile",
    "glob",
    "zipfile",
    "tarfile",
    "gzip",
    "bz2",
    "lzma",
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
    "_thread",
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
    "Move OS, subprocess, filesystem, network, serialization-loader, and runtime-state imports out "
    "of the pure core into an imperative adapter/CLI shell, and pass plain immutable data structures "
    "(e.g. `dataclasses`, `TypedDict`, primitives) into the pure domain functions."
)

REMEDIATION_RELATIVE_ESCAPE = (
    "Keep dependency direction pointing inward: modules inside `--pure-dir` must not reach up to "
    "parent or sibling adapter packages via `from .. import ...`. Move shared pure value types "
    "into the pure package and have outer shells import from the pure core."
)

REMEDIATION_FORBIDDEN_CALL = (
    "Remove dynamic code evaluation (`eval`, `exec`, `compile`, `__import__`), `__builtins__` access, "
    "and direct I/O builtins (`open`, `input`, including aliased references like `loader = open`) from "
    "the pure module: use explicit dispatch tables or structured parsers (`json.loads`, `ast.literal_eval`), "
    "and perform file/stream I/O in the caller."
)

REMEDIATION_SYMLINK = (
    "Replace the symlink inside the pure boundary with a regular tracked `.py` file; symlinks are "
    "never dereferenced so boundary checks cannot be bypassed across directory borders."
)

REMEDIATION_SYNTAX = (
    "Fix the Python syntax, encoding, or nesting error in this module so the static AST boundary "
    "verifier can parse every statement safely."
)


class _LexicalScope:
    # 使用原生 __slots__ 取代 @dataclass + PEP 563 字串型別註記，避免 Python 3.10–3.12 在 importlib 動態載入但未註冊 sys.modules 時存取 None.__dict__。
    __slots__ = ("locals", "aliases", "restricted_aliases", "globals_declared", "scope_kind")

    def __init__(self, scope_kind: str = "module") -> None:
        self.locals: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.restricted_aliases: set[str] = set()
        self.globals_declared: set[str] = set()
        self.scope_kind = scope_kind

    @property
    def is_class_scope(self) -> bool:
        return self.scope_kind == "class"


def _split_csv_items(values: list[str]) -> list[str]:
    items: list[str] = []
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return items


def _is_explicitly_allowed(candidate: str, allowed: set[str]) -> bool:
    return any(candidate == allow or candidate.startswith(f"{allow}.") for allow in allowed)


def _matches_module_rule(candidate: str, rules: set[str], allowed: set[str]) -> str | None:
    if _is_explicitly_allowed(candidate, allowed):
        return None
    for rule in sorted(rules):
        if candidate == rule or candidate.startswith(f"{rule}."):
            return rule
    return None


def _dotted_expr_name(node: ast.AST) -> str | None:
    """以迴圈展開 `a.b.c` 屬性鏈，避免超深巢狀屬性存取觸發 Python RecursionError。"""
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        parts.reverse()
        return ".".join(parts)
    return None


def _relative_import_escapes(file_path: Path, pure_boundary: Path, level: int) -> bool:
    """依據 PEP 328 計算相對匯入錨點：level=1 留在當前套件目錄，level>=2 向上攀升 level-1 層。"""
    if level <= 0:
        return False
    boundary_resolved = pure_boundary.resolve()
    anchor = file_path.resolve().parent
    for _ in range(level - 1):
        parent = anchor.parent
        if parent == anchor:
            return True
        anchor = parent
    return not anchor.is_relative_to(boundary_resolved)


def _decode_source_lines(raw_bytes: bytes) -> list[str]:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw_bytes).readline)
        text = raw_bytes.decode(encoding, errors="replace")
    except (SyntaxError, LookupError, UnicodeDecodeError):
        text = raw_bytes.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.splitlines()


def _collect_store_names(target: ast.AST) -> list[str]:
    """以非遞迴堆疊抽取賦值左值中的綁定名稱。"""
    names: list[str] = []
    stack = [target]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name) and isinstance(cur.ctx, ast.Store):
            names.append(cur.id)
        elif isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(cur.elts)
        elif isinstance(cur, ast.Starred):
            stack.append(cur.value)
    return names


def _collect_del_names(target: ast.AST) -> list[str]:
    """以非遞迴堆疊抽取 `del` 目標中的識別字名稱（涵蓋 `del x` 與 `del (x, y)`）。"""
    names: list[str] = []
    stack = [target]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name) and isinstance(cur.ctx, ast.Del):
            names.append(cur.id)
        elif isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(cur.elts)
        elif isinstance(cur, ast.Starred):
            stack.append(cur.value)
    return names


def _resolve_identifier(
    ident: str, scope_chain: list[_LexicalScope]
) -> tuple[str, str | None, bool]:
    """回傳 ('alias', target, is_restricted) | ('local', None, False) | ('ambient', None, False)。"""
    top = scope_chain[-1]
    if ident in top.globals_declared:
        mod_scope = scope_chain[0]
        if ident in mod_scope.aliases:
            return ("alias", mod_scope.aliases[ident], ident in mod_scope.restricted_aliases)
        if ident in mod_scope.locals:
            return ("local", None, False)
        return ("ambient", None, False)

    for idx in range(len(scope_chain) - 1, -1, -1):
        scope = scope_chain[idx]
        # Python 類別區塊（ClassDef）的綁定不會延伸至方法、lambda、巢狀類別或推導式主體作用域，避免 `def open(self)` 遮蔽內建 `open`。
        if scope.is_class_scope and idx != len(scope_chain) - 1:
            continue
        if ident in scope.aliases:
            return ("alias", scope.aliases[ident], ident in scope.restricted_aliases)
        if ident in scope.locals:
            return ("local", None, False)
    return ("ambient", None, False)


def _bind_local(name: str, scope_chain: list[_LexicalScope]) -> None:
    target_scope = (
        scope_chain[0] if name in scope_chain[-1].globals_declared else scope_chain[-1]
    )
    target_scope.locals.add(name)
    target_scope.aliases.pop(name, None)
    target_scope.restricted_aliases.discard(name)


def _bind_alias(
    name: str,
    resolved: str,
    scope_chain: list[_LexicalScope],
    *,
    restricted: bool = False,
) -> None:
    target_scope = (
        scope_chain[0] if name in scope_chain[-1].globals_declared else scope_chain[-1]
    )
    target_scope.aliases[name] = resolved
    if restricted:
        target_scope.restricted_aliases.add(name)
    else:
        target_scope.restricted_aliases.discard(name)
    target_scope.locals.discard(name)


def _unbind_name(name: str, scope_chain: list[_LexicalScope]) -> None:
    """移除 `del` 解除綁定的符號，防止 `open = safe; del open; open(...)` 刪除遮蔽後逃過內建呼叫檢查。"""
    target_scope = (
        scope_chain[0] if name in scope_chain[-1].globals_declared else scope_chain[-1]
    )
    target_scope.locals.discard(name)
    target_scope.aliases.pop(name, None)
    target_scope.restricted_aliases.discard(name)


def scan_python_bytes(
    raw_bytes: bytes,
    file_path: Path,
    *,
    pure_boundary: Path,
    forbidden_modules: set[str],
    allowed_modules: set[str] | None = None,
    forbidden_calls: set[str],
    allowed_calls: set[str] | None = None,
    display_path: str | None = None,
) -> list[dict[str, object]]:
    """以純 bytes 呼叫 `ast.parse`（原生支援 UTF-8 BOM 與 PEP 263 編碼標頭），並以非遞迴工作堆疊遍歷 AST。"""
    allowed_mod_set = allowed_modules or set()
    allowed_call_set = allowed_calls or set()
    reported_file = display_path or str(file_path)
    lines = _decode_source_lines(raw_bytes)

    def snippet_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""

    try:
        tree = ast.parse(raw_bytes, filename=reported_file)
    except (SyntaxError, ValueError, UnicodeDecodeError, RecursionError, MemoryError) as exc:
        lineno = getattr(exc, "lineno", None) or 1
        col = getattr(exc, "offset", None) or 1
        detail = getattr(exc, "msg", None) or str(exc) or exc.__class__.__name__
        return [
            {
                "rule": "syntax-error",
                "file": reported_file,
                "line": int(lineno),
                "column": int(col),
                "snippet": snippet_at(int(lineno)),
                "message": f"Unable to parse Python AST safely ({exc.__class__.__name__}): {detail}.",
                "remediation": REMEDIATION_SYNTAX,
            }
        ]

    violations: list[dict[str, object]] = []
    bare_forbidden_builtins = {
        rule for rule in forbidden_calls if "." not in rule and rule not in allowed_call_set
    }

    def check_call_node(node: ast.Call, scope_chain: list[_LexicalScope]) -> bool:
        """檢查呼叫節點；若已判定為違規或已作為直接識別字呼叫檢查完畢，回傳是否略過 node.func 的二次裸名檢查。"""
        raw_callee = _dotted_expr_name(node.func)
        if not raw_callee:
            return False

        head, dot, tail = raw_callee.partition(".")
        kind, alias_target, _ = _resolve_identifier(head, scope_chain)

        if kind == "local":
            return isinstance(node.func, ast.Name)

        candidates: list[str] = []
        if kind == "alias" and alias_target is not None:
            # 匯入的安全同名符號（例如 `from re import compile`）僅比對實際目標 `re.compile`，不誤判為內建 `compile`。
            resolved = f"{alias_target}.{tail}" if dot else alias_target
            candidates.append(resolved)
        else:
            candidates.append(raw_callee)

        for candidate in list(candidates):
            if candidate.startswith("builtins.") or candidate.startswith("__builtins__."):
                candidates.append(candidate.split(".", 1)[1])

        if any(_is_explicitly_allowed(c, allowed_call_set) for c in candidates):
            return isinstance(node.func, ast.Name)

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
            return True

        return isinstance(node.func, ast.Name)

    def check_load_name(node: ast.Name, scope_chain: list[_LexicalScope]) -> None:
        ident = node.id
        kind, alias_target, is_restricted = _resolve_identifier(ident, scope_chain)
        if kind == "local":
            return
        if kind == "alias" and alias_target is not None:
            if is_restricted:
                matched_mod = _matches_module_rule(
                    alias_target, forbidden_modules, allowed_mod_set
                )
                if matched_mod is not None:
                    violations.append(
                        {
                            "rule": "forbidden-import",
                            "file": reported_file,
                            "line": node.lineno,
                            "column": (node.col_offset or 0) + 1,
                            "snippet": snippet_at(node.lineno),
                            "message": (
                                f"Pure module references restricted root module `{ident}` "
                                f"(resolved to forbidden module `{alias_target}`, matched rule `{matched_mod}`)."
                            ),
                            "remediation": REMEDIATION_FORBIDDEN_IMPORT,
                        }
                    )
                    return
            stripped = (
                alias_target.split(".", 1)[1]
                if alias_target.startswith(("builtins.", "__builtins__."))
                else alias_target
            )
            if stripped in bare_forbidden_builtins:
                violations.append(
                    {
                        "rule": "forbidden-call",
                        "file": reported_file,
                        "line": node.lineno,
                        "column": (node.col_offset or 0) + 1,
                        "snippet": snippet_at(node.lineno),
                        "message": f"Pure module references forbidden builtin `{ident}` (resolved to `{alias_target}`).",
                        "remediation": REMEDIATION_FORBIDDEN_CALL,
                    }
                )
            return

        if ident == "__builtins__" and "__builtins__" not in allowed_call_set:
            violations.append(
                {
                    "rule": "forbidden-call",
                    "file": reported_file,
                    "line": node.lineno,
                    "column": (node.col_offset or 0) + 1,
                    "snippet": snippet_at(node.lineno),
                    "message": "Pure module accesses `__builtins__` directly.",
                    "remediation": REMEDIATION_FORBIDDEN_CALL,
                }
            )
            return

        if ident in bare_forbidden_builtins:
            violations.append(
                {
                    "rule": "forbidden-call",
                    "file": reported_file,
                    "line": node.lineno,
                    "column": (node.col_offset or 0) + 1,
                    "snippet": snippet_at(node.lineno),
                    "message": (
                        f"Pure module references forbidden builtin `{ident}` "
                        f"(aliasing or passing forbidden builtins is not allowed)."
                    ),
                    "remediation": REMEDIATION_FORBIDDEN_CALL,
                }
            )

    root_scope = _LexicalScope()
    # 工作堆疊元素：("node", ast_node, scope_chain) 或 ("bind_names", [names], scope_chain)
    work_stack: list[tuple[str, object, list[_LexicalScope]]] = [
        ("node", stmt, [root_scope]) for stmt in reversed(tree.body)
    ]

    try:
        while work_stack:
            op, payload, scopes = work_stack.pop()
            if op == "bind_names":
                for bound_name in payload:  # type: ignore[union-attr]
                    _bind_local(str(bound_name), scopes)
                continue
            if op == "unbind_names":
                for unbound_name in payload:  # type: ignore[union-attr]
                    _unbind_name(str(unbound_name), scopes)
                continue

            node = payload  # type: ignore[assignment]
            assert isinstance(node, ast.AST)

            if isinstance(node, ast.Global):
                scopes[-1].globals_declared.update(node.names)
                continue

            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".", 1)[0]
                    bound_target = alias.name if alias.asname else alias.name.split(".", 1)[0]
                    matched = _matches_module_rule(alias.name, forbidden_modules, allowed_mod_set)
                    # 當 `import os.path` 搭配 `--allow-module os.path` 放行時，Python 仍會將根模組 `os` 綁定至區域空間；
                    # 標記為受限根模組別名以放行 `os.path.*`，同時攔截 `os.system(...)`、`os.environ` 與 `f = os`。
                    root_matched = (
                        _matches_module_rule(bound_target, forbidden_modules, allowed_mod_set)
                        if matched is None and alias.asname is None and "." in alias.name
                        else None
                    )
                    _bind_alias(
                        local_name,
                        bound_target,
                        scopes,
                        restricted=root_matched is not None,
                    )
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
                continue

            if isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    if _relative_import_escapes(file_path, pure_boundary, node.level):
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
                    else:
                        # 留在純邊界內的相對匯入（如 `from .code import parse`）屬於同套件模組，不得套用標準函式庫黑名單。
                        dots = "." * node.level
                        rel_base = f"{dots}{node.module or ''}"
                        for alias in node.names:
                            if alias.name != "*":
                                local_name = alias.asname or alias.name
                                _bind_alias(local_name, f"{rel_base}.{alias.name}", scopes)
                    continue

                base_mod = node.module or ""
                for alias in node.names:
                    full_target = f"{base_mod}.{alias.name}" if base_mod else alias.name
                    if alias.name != "*":
                        local_name = alias.asname or alias.name
                        _bind_alias(local_name, full_target, scopes)

                    # 先檢查更精確的 `--allow-module`（例如 `--allow-module os.path` 放行 `from os import path`），再檢查上層 `base_mod`。
                    if _is_explicitly_allowed(full_target, allowed_mod_set) or (
                        base_mod and _is_explicitly_allowed(base_mod, allowed_mod_set)
                    ):
                        continue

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
                continue

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                fn_scope = _LexicalScope("function")
                all_args = [
                    *node.args.posonlyargs,
                    *node.args.args,
                    *node.args.kwonlyargs,
                ]
                if node.args.vararg:
                    all_args.append(node.args.vararg)
                if node.args.kwarg:
                    all_args.append(node.args.kwarg)
                for arg in all_args:
                    fn_scope.locals.add(arg.arg)

                inner_scopes = [*scopes, fn_scope]
                if isinstance(node, ast.Lambda):
                    work_stack.append(("node", node.body, inner_scopes))
                else:
                    for stmt in reversed(node.body):
                        work_stack.append(("node", stmt, inner_scopes))
                    work_stack.append(("bind_names", [node.name], scopes))
                    if node.returns:
                        work_stack.append(("node", node.returns, scopes))
                    for arg in reversed(all_args):
                        if arg.annotation:
                            work_stack.append(("node", arg.annotation, scopes))
                    for dec in reversed(node.decorator_list):
                        work_stack.append(("node", dec, scopes))

                # 預設參數值在外層作用域求值（`def f(x=open):` 必須攔截外層的 `open`）。
                for kw_def in reversed(node.args.kw_defaults):
                    if kw_def is not None:
                        work_stack.append(("node", kw_def, scopes))
                for pos_def in reversed(node.args.defaults):
                    work_stack.append(("node", pos_def, scopes))
                continue

            if isinstance(node, ast.ClassDef):
                cls_scope = _LexicalScope("class")
                inner_scopes = [*scopes, cls_scope]
                work_stack.append(("bind_names", [node.name], scopes))
                for stmt in reversed(node.body):
                    work_stack.append(("node", stmt, inner_scopes))
                for kw in reversed(node.keywords):
                    work_stack.append(("node", kw.value, scopes))
                for base in reversed(node.bases):
                    work_stack.append(("node", base, scopes))
                for dec in reversed(node.decorator_list):
                    work_stack.append(("node", dec, scopes))
                continue

            if isinstance(node, ast.Assign):
                bound: list[str] = []
                for target in node.targets:
                    bound.extend(_collect_store_names(target))
                # 先檢查右值再綁定左值，確保 `open = open` 或 `loader = open` 不會被左值自身遮蔽。
                work_stack.append(("bind_names", bound, scopes))
                for target in reversed(node.targets):
                    work_stack.append(("node", target, scopes))
                work_stack.append(("node", node.value, scopes))
                continue

            if isinstance(node, ast.AnnAssign):
                bound = _collect_store_names(node.target)
                # 模組與類別層級的裸型別註記（如 `open: object`）不會建立變數綁定，不得遮蔽後續對內建 `open` 的呼叫。
                top_scope = scopes[-1]
                if node.value is not None:
                    bound_to_record = bound
                elif top_scope.scope_kind == "function" and isinstance(node.target, ast.Name):
                    bound_to_record = [
                        name for name in bound if name not in top_scope.globals_declared
                    ]
                else:
                    bound_to_record = []
                if bound_to_record:
                    work_stack.append(("bind_names", bound_to_record, scopes))
                work_stack.append(("node", node.target, scopes))
                if node.annotation:
                    work_stack.append(("node", node.annotation, scopes))
                if node.value:
                    work_stack.append(("node", node.value, scopes))
                continue

            if isinstance(node, ast.NamedExpr):
                bound = _collect_store_names(node.target)
                work_stack.append(("bind_names", bound, scopes))
                work_stack.append(("node", node.target, scopes))
                work_stack.append(("node", node.value, scopes))
                continue

            if isinstance(node, ast.Delete):
                # 依左至右求值順序逐一檢查目標子樹（如 `del d[open("x")]`），再解除該目標的名稱綁定。
                for target in reversed(node.targets):
                    del_names = _collect_del_names(target)
                    if del_names:
                        work_stack.append(("unbind_names", del_names, scopes))
                    work_stack.append(("node", target, scopes))
                continue

            if isinstance(node, (ast.For, ast.AsyncFor)):
                bound = _collect_store_names(node.target)
                for stmt in reversed(node.orelse):
                    work_stack.append(("node", stmt, scopes))
                for stmt in reversed(node.body):
                    work_stack.append(("node", stmt, scopes))
                work_stack.append(("bind_names", bound, scopes))
                work_stack.append(("node", node.target, scopes))
                work_stack.append(("node", node.iter, scopes))
                continue

            if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                comp_scope = _LexicalScope("comprehension")
                comp_scopes = [*scopes, comp_scope]
                if isinstance(node, ast.DictComp):
                    work_stack.append(("node", node.value, comp_scopes))
                    work_stack.append(("node", node.key, comp_scopes))
                else:
                    work_stack.append(("node", node.elt, comp_scopes))
                for gen_idx in range(len(node.generators) - 1, -1, -1):
                    gen = node.generators[gen_idx]
                    for if_clause in reversed(gen.ifs):
                        work_stack.append(("node", if_clause, comp_scopes))
                    work_stack.append(("bind_names", _collect_store_names(gen.target), comp_scopes))
                    work_stack.append(("node", gen.target, comp_scopes))
                    iter_scopes = scopes if gen_idx == 0 else comp_scopes
                    work_stack.append(("node", gen.iter, iter_scopes))
                continue

            if isinstance(node, ast.Call):
                skip_func_bare_name = check_call_node(node, scopes)
                for kw in reversed(node.keywords):
                    work_stack.append(("node", kw.value, scopes))
                for arg_node in reversed(node.args):
                    work_stack.append(("node", arg_node, scopes))
                if not (skip_func_bare_name and isinstance(node.func, ast.Name)):
                    work_stack.append(("node", node.func, scopes))
                continue

            if isinstance(node, ast.Attribute):
                dotted = _dotted_expr_name(node)
                if dotted is not None:
                    head, _, tail = dotted.partition(".")
                    kind, alias_target, is_restricted = _resolve_identifier(head, scopes)
                    if kind == "alias" and alias_target is not None and is_restricted:
                        resolved_dotted = f"{alias_target}.{tail}"
                        matched_mod = _matches_module_rule(
                            resolved_dotted, forbidden_modules, allowed_mod_set
                        )
                        if matched_mod is not None:
                            violations.append(
                                {
                                    "rule": "forbidden-import",
                                    "file": reported_file,
                                    "line": node.lineno,
                                    "column": (node.col_offset or 0) + 1,
                                    "snippet": snippet_at(node.lineno),
                                    "message": (
                                        f"Pure module accesses forbidden module member `{resolved_dotted}` "
                                        f"via restricted root import `{head}` (matched rule `{matched_mod}`)."
                                    ),
                                    "remediation": REMEDIATION_FORBIDDEN_IMPORT,
                                }
                            )
                        # 已對完整點號存取鏈完成受限根模組驗證，不拆解內層屬性鏈以免誤報 `os.path.join` 的根名 `os`。
                        continue

            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                check_load_name(node, scopes)
                continue

            children = list(ast.iter_child_nodes(node))
            for child in reversed(children):
                work_stack.append(("node", child, scopes))
    except (RecursionError, MemoryError) as exc:
        return [
            {
                "rule": "syntax-error",
                "file": reported_file,
                "line": 1,
                "column": 1,
                "snippet": snippet_at(1),
                "message": f"AST traversal aborted safely ({exc.__class__.__name__}).",
                "remediation": REMEDIATION_SYNTAX,
            }
        ]

    violations.sort(key=lambda item: (int(item["line"]), int(item["column"]), str(item["rule"])))
    return violations


def scan_python_source(
    source: str | bytes,
    file_path: Path,
    *,
    pure_boundary: Path,
    forbidden_modules: set[str],
    allowed_modules: set[str] | None = None,
    forbidden_calls: set[str],
    allowed_calls: set[str] | None = None,
    display_path: str | None = None,
) -> list[dict[str, object]]:
    raw_bytes = source.encode("utf-8") if isinstance(source, str) else source
    return scan_python_bytes(
        raw_bytes,
        file_path,
        pure_boundary=pure_boundary,
        forbidden_modules=forbidden_modules,
        allowed_modules=allowed_modules,
        forbidden_calls=forbidden_calls,
        allowed_calls=allowed_calls,
        display_path=display_path,
    )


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

        # 目錄走訪遇 PermissionError/OSError 必須 fail-closed 回報 unreadable-directory，絕不靜默略過。
        def handle_walk_error(err: OSError) -> None:
            err_path = err.filename if err.filename else str(pure_dir)
            violations.append(
                {
                    "rule": "unreadable-directory",
                    "file": str(err_path),
                    "line": 1,
                    "column": 1,
                    "snippet": "",
                    "message": f"Unable to inspect directory `{err_path}` during boundary scan: {err.strerror or err}.",
                    "remediation": "Ensure target directories are readable or remove unreadable entries before verifying invariants.",
                }
            )

        for current_root, dirnames, filenames in os.walk(pure_dir, followlinks=False, onerror=handle_walk_error):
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
        help="Explicitly allowed module or dotted symbol prefix overriding defaults (e.g. os.path).",
    )
    parser.add_argument(
        "--forbid-call",
        action="append",
        default=[],
        help="Additional forbidden function/method call or builtin name (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--allow-call",
        action="append",
        default=[],
        help="Explicitly allowed call/builtin name overriding defaults.",
    )
    parser.add_argument(
        "--no-defaults",
        action="store_true",
        help="Disable built-in default forbidden modules and calls.",
    )
    parser.add_argument(
        "--config",
        help="Path to JSON configuration file (`pureDirs`, `pureFiles`, `forbidModules`, `allowModules`, `forbidCalls`, `allowCalls`, `useDefaults`).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report with remediation hints.",
    )
    return parser


def _require_string_list(raw_obj: dict[str, object], key: str) -> list[str]:
    if key not in raw_obj:
        return []
    val = raw_obj[key]
    if not isinstance(val, list) or any(
        not isinstance(item, str) or not item.strip() for item in val
    ):
        raise ValueError(f'Config field "{key}" must be an array of non-empty strings.')
    return [item.strip() for item in val]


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
        unknown_keys = sorted(set(raw.keys()) - ALLOWED_CONFIG_KEYS)
        if unknown_keys:
            raise ValueError(f"Unknown configuration field(s): {', '.join(unknown_keys)}.")
        cfg_dir = cfg_path.resolve().parent

        # 設定檔內的相對路徑固定相對於設定檔所在目錄解析，若路徑不存在由後續 collect_python_targets 直接 fail-closed 回傳 exit 2。
        def resolve_cfg_target(raw_target: str) -> Path:
            candidate = Path(raw_target)
            return candidate if candidate.is_absolute() else (cfg_dir / candidate)

        if "useDefaults" in raw:
            if not isinstance(raw["useDefaults"], bool):
                raise ValueError('Config field "useDefaults" must be a boolean.')
            if raw["useDefaults"] is False:
                use_defaults = False

        for item in _require_string_list(raw, "pureDirs"):
            pure_dirs.append(resolve_cfg_target(item))
        for item in _require_string_list(raw, "pureFiles"):
            pure_files.append(resolve_cfg_target(item))
        extra_modules.extend(_require_string_list(raw, "forbidModules"))
        allow_modules.extend(_require_string_list(raw, "allowModules"))
        extra_calls.extend(_require_string_list(raw, "forbidCalls"))
        allow_calls.extend(_require_string_list(raw, "allowCalls"))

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


def _emit_error(json_mode: bool, message: str) -> int:
    if json_mode:
        print(
            json.dumps(
                {
                    "ok": False,
                    "invariant": "py-import-boundary",
                    "error": message,
                    "violations": [],
                },
                indent=2,
            )
        )
    else:
        print(f"[py-import-boundary] Error: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    effective_argv = sys.argv[1:] if argv is None else list(argv)
    wants_json = "--json" in effective_argv
    parser = build_parser()

    if "-h" in effective_argv or "--help" in effective_argv:
        try:
            parser.parse_args(effective_argv)
        except SystemExit as exc:
            return int(exc.code) if exc.code is not None else 0
        return 0

    err_buf = io.StringIO()
    try:
        old_stderr = sys.stderr
        sys.stderr = err_buf
        try:
            args = parser.parse_args(effective_argv)
        finally:
            sys.stderr = old_stderr
    except SystemExit as exc:
        code = int(exc.code) if exc.code is not None else 2
        if code == 0:
            return 0
        msg = err_buf.getvalue().strip().splitlines()[-1] if err_buf.getvalue().strip() else "Invalid CLI arguments."
        return _emit_error(wants_json, msg)

    try:
        cfg = resolve_configuration(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _emit_error(args.json, str(exc))

    pure_dirs: list[Path] = cfg["pure_dirs"]  # type: ignore[assignment]
    pure_files: list[Path] = cfg["pure_files"]  # type: ignore[assignment]
    if not pure_dirs and not pure_files:
        return _emit_error(
            args.json,
            "Specify at least one --pure-dir, --pure-file, or --config with targets.",
        )

    try:
        targets, skipped_symlinks, violations = collect_python_targets(pure_dirs, pure_files)
        for file_path, boundary_dir in targets:
            raw_bytes = file_path.read_bytes()
            violations.extend(
                scan_python_bytes(
                    raw_bytes,
                    file_path,
                    pure_boundary=boundary_dir,
                    forbidden_modules=cfg["forbidden_modules"],  # type: ignore[arg-type]
                    allowed_modules=cfg["allowed_modules"],  # type: ignore[arg-type]
                    forbidden_calls=cfg["forbidden_calls"],  # type: ignore[arg-type]
                    allowed_calls=cfg["allowed_calls"],  # type: ignore[arg-type]
                )
            )
    except OSError as exc:
        return _emit_error(args.json, str(exc))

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
