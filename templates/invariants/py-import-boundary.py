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


_LOCAL_BINDING: tuple[str, str | None, bool] = ("local", None, False)
_UNBOUND_BINDING: tuple[str, str | None, bool] = ("unbound", None, False)


class _LexicalScope:
    # 使用原生 __slots__ 取代 @dataclass + PEP 563 字串型別註記，避免 Python 3.10–3.12 在 importlib 動態載入但未註冊 sys.modules 時存取 None.__dict__。
    __slots__ = (
        "bindings",
        "defn_overlay",
        "globals_declared",
        "scope_kind",
        "canonical",
        "_bindings_shared",
        "_overlay_shared",
        "_globals_shared",
    )

    def __init__(
        self,
        scope_kind: str = "module",
        canonical: _LexicalScope | None = None,
    ) -> None:
        # 每個識別字記錄可能出現的綁定狀態集合，以支援條件分支／迴圈合併後仍保留未綁定或危險別名路徑。
        self.bindings: dict[str, set[tuple[str, str | None, bool]]] = {}
        # 僅保存延後函式定義當下與模組結尾不一致的引用名稱快照，避免對整個模組符號表做 O(N^2) 複製。
        self.defn_overlay: dict[str, set[tuple[str, str | None, bool]]] | None = None
        self.globals_declared: set[str] = set()
        self.scope_kind = scope_kind
        self.canonical: _LexicalScope = self if canonical is None else canonical
        # 採寫入時複製（CoW）共享不可變快照，避免大量延後函式與分支對整個模組符號表重複做 O(N) 複製。
        self._bindings_shared = False
        self._overlay_shared = False
        self._globals_shared = False

    @property
    def is_class_scope(self) -> bool:
        return self.scope_kind == "class"

    def clone(self, *, preserve_canonical: bool = True) -> _LexicalScope:
        copied = _LexicalScope(
            scope_kind=self.scope_kind,
            canonical=self.canonical if preserve_canonical else None,
        )
        self._bindings_shared = True
        self._globals_shared = True
        copied.bindings = self.bindings
        copied.globals_declared = self.globals_declared
        copied._bindings_shared = True
        copied._globals_shared = True
        if self.defn_overlay is not None:
            self._overlay_shared = True
            copied.defn_overlay = self.defn_overlay
            copied._overlay_shared = True
        return copied

    def get_binding(self, name: str) -> set[tuple[str, str | None, bool]] | None:
        if self.defn_overlay is not None and name in self.defn_overlay:
            return self.defn_overlay[name]
        return self.bindings.get(name)

    def _drop_overlay(self, name: str) -> None:
        if self.defn_overlay is None or name not in self.defn_overlay:
            return
        if self._overlay_shared:
            self.defn_overlay = dict(self.defn_overlay)
            self._overlay_shared = False
        self.defn_overlay.pop(name, None)
        if not self.defn_overlay:
            self.defn_overlay = None

    def set_binding(
        self, name: str, states: set[tuple[str, str | None, bool]]
    ) -> None:
        self._drop_overlay(name)
        if self._bindings_shared:
            self.bindings = dict(self.bindings)
            self._bindings_shared = False
        self.bindings[name] = states

    def pop_binding(self, name: str) -> None:
        self._drop_overlay(name)
        if name not in self.bindings:
            return
        if self._bindings_shared:
            self.bindings = dict(self.bindings)
            self._bindings_shared = False
        self.bindings.pop(name, None)

    def add_globals(self, names: list[str]) -> None:
        if not names:
            return
        if self._globals_shared:
            self.globals_declared = set(self.globals_declared)
            self._globals_shared = False
        self.globals_declared.update(names)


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


def _resolve_relative_module_prefix(file_path: Path, pure_boundary: Path, level: int) -> str:
    """由相對匯入錨點沿 `__init__.py` 向上還原套件完整名稱（無 `__init__.py` 時退回相對於邊界上層目錄）。"""
    anchor = file_path.resolve().parent
    for _ in range(max(0, level - 1)):
        parent = anchor.parent
        if parent == anchor:
            return ""
        anchor = parent

    pkg_parts: list[str] = []
    cur = anchor
    while cur != cur.parent and (cur / "__init__.py").is_file():
        if cur.name:
            pkg_parts.append(cur.name)
        cur = cur.parent
    if pkg_parts:
        pkg_parts.reverse()
        return ".".join(pkg_parts)

    boundary_resolved = pure_boundary.resolve()
    boundary_parent = boundary_resolved.parent
    if anchor.is_relative_to(boundary_resolved) and boundary_parent != boundary_resolved:
        return ".".join(anchor.relative_to(boundary_parent).parts)
    return anchor.name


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


def _is_irrefutable_pattern(pattern: ast.AST) -> bool:
    stack: list[ast.AST] = [pattern]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.MatchAs):
            if cur.pattern is None:
                return True
            stack.append(cur.pattern)
        elif isinstance(cur, ast.MatchOr):
            stack.extend(cur.patterns)
    return False


def _collect_match_pattern_info(pattern: ast.AST) -> tuple[list[str], list[ast.AST], bool]:
    """抽取 `match` 樣式所綁定的名稱、內含運算式與無守衛時是否必定命中。"""
    bound_names: list[str] = []
    expr_nodes: list[ast.AST] = []
    stack: list[ast.AST] = [pattern]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.MatchAs):
            if cur.name:
                bound_names.append(cur.name)
            if cur.pattern is not None:
                stack.append(cur.pattern)
        elif isinstance(cur, ast.MatchStar):
            if cur.name:
                bound_names.append(cur.name)
        elif isinstance(cur, ast.MatchMapping):
            if cur.rest:
                bound_names.append(cur.rest)
            expr_nodes.extend(cur.keys)
            stack.extend(cur.patterns)
        elif isinstance(cur, ast.MatchSequence):
            stack.extend(cur.patterns)
        elif isinstance(cur, ast.MatchClass):
            expr_nodes.append(cur.cls)
            stack.extend(cur.patterns)
            stack.extend(cur.kwd_patterns)
        elif isinstance(cur, ast.MatchOr):
            stack.extend(cur.patterns)
        elif isinstance(cur, ast.MatchValue):
            expr_nodes.append(cur.value)
    return bound_names, expr_nodes, _is_irrefutable_pattern(pattern)


def _clone_scope_chain(scopes: list[_LexicalScope]) -> list[_LexicalScope]:
    return [scope.clone() for scope in scopes]


def _merge_scope_chains(
    branches: list[list[_LexicalScope]],
    target: list[_LexicalScope],
) -> None:
    """合併多條控制流程分支的名稱綁定集合；任一路徑未綁定或指向危險別名皆會保留。"""
    for idx, dst in enumerate(target):
        branch_scopes = [branch[idx] for branch in branches]
        if not branch_scopes:
            continue
        first = branch_scopes[0]
        if all(b.globals_declared is first.globals_declared for b in branch_scopes):
            # 所有分支皆未改寫此層 globals_declared 時直接共享快照，避免無謂複製。
            first._globals_shared = True
            dst.globals_declared = first.globals_declared
            dst._globals_shared = True
        else:
            merged_globals: set[str] = set(dst.globals_declared)
            for b in branch_scopes:
                merged_globals.update(b.globals_declared)
            dst.globals_declared = merged_globals
            dst._globals_shared = False

        same_bindings = all(b.bindings is first.bindings for b in branch_scopes)
        same_overlay = all(
            b.defn_overlay is first.defn_overlay for b in branch_scopes
        )
        if same_bindings and same_overlay:
            # 所有分支皆未寫入此作用域（例如未含 global 的函式內條件分支）時維持 O(1) 快照共享。
            first._bindings_shared = True
            dst.bindings = first.bindings
            dst._bindings_shared = True
            if first.defn_overlay is not None:
                first._overlay_shared = True
                dst.defn_overlay = first.defn_overlay
                dst._overlay_shared = True
            else:
                dst.defn_overlay = None
                dst._overlay_shared = False
            continue

        if same_bindings:
            first._bindings_shared = True
            dst.bindings = first.bindings
            dst._bindings_shared = True
        else:
            all_names: set[str] = set()
            for b in branch_scopes:
                all_names.update(b.bindings.keys())
            merged_bindings: dict[str, set[tuple[str, str | None, bool]]] = {}
            for name in all_names:
                merged_states: set[tuple[str, str | None, bool]] = set()
                for b in branch_scopes:
                    states = b.bindings.get(name)
                    if not states:
                        merged_states.add(_UNBOUND_BINDING)
                    else:
                        merged_states.update(states)
                if merged_states != {_UNBOUND_BINDING}:
                    merged_bindings[name] = merged_states
            dst.bindings = merged_bindings
            dst._bindings_shared = False

        if same_overlay:
            if first.defn_overlay is not None:
                first._overlay_shared = True
                dst.defn_overlay = first.defn_overlay
                dst._overlay_shared = True
            else:
                dst.defn_overlay = None
                dst._overlay_shared = False
        else:
            overlay_names: set[str] = set()
            for b in branch_scopes:
                if b.defn_overlay is not None:
                    overlay_names.update(b.defn_overlay.keys())
            merged_overlay: dict[str, set[tuple[str, str | None, bool]]] = {}
            for name in overlay_names:
                merged_states = set()
                for b in branch_scopes:
                    states = b.get_binding(name)
                    if not states:
                        merged_states.add(_UNBOUND_BINDING)
                    else:
                        merged_states.update(states)
                if merged_states != {_UNBOUND_BINDING} or name in dst.bindings:
                    merged_overlay[name] = merged_states
            dst.defn_overlay = merged_overlay or None
            dst._overlay_shared = False


def _collect_referenced_load_names(fn_node: ast.AST) -> set[str]:
    """以迭代方式收集函式主體內所有 Load 名稱（含巢狀函式），避免深層遞迴與全符號表複製。"""
    names: set[str] = set()
    stack: list[ast.AST] = []
    if isinstance(fn_node, ast.Lambda):
        stack.append(fn_node.body)
    elif isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        stack.extend(fn_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name) and isinstance(cur.ctx, ast.Load):
            names.add(cur.id)
        stack.extend(ast.iter_child_nodes(cur))
    return names


def _resolve_identifier_states(
    ident: str, scope_chain: list[_LexicalScope]
) -> list[tuple[str, str | None, bool]]:
    """回傳所有可能解析結果：('alias', target, is_restricted) | ('local', None, False) | ('ambient', None, False)。"""
    results: list[tuple[str, str | None, bool]] = []
    seen: set[tuple[str, str | None, bool]] = set()

    def add_state(state: tuple[str, str | None, bool]) -> None:
        if state not in seen:
            seen.add(state)
            results.append(state)

    top = scope_chain[-1]
    if ident in top.globals_declared:
        mod_states = scope_chain[0].get_binding(ident)
        if not mod_states:
            return [("ambient", None, False)]
        for state in sorted(mod_states, key=lambda s: (s[0], s[1] or "", s[2])):
            if state == _UNBOUND_BINDING:
                add_state(("ambient", None, False))
            else:
                add_state(state)
        return results

    may_fall_through = True
    for idx in range(len(scope_chain) - 1, -1, -1):
        scope = scope_chain[idx]
        # Python 類別區塊（ClassDef）的綁定不會延伸至方法、lambda、巢狀類別或推導式主體作用域，避免 `def open(self)` 遮蔽內建 `open`。
        if scope.is_class_scope and idx != len(scope_chain) - 1:
            continue
        states = scope.get_binding(ident)
        if not states:
            continue
        has_unbound = _UNBOUND_BINDING in states
        for state in sorted(states, key=lambda s: (s[0], s[1] or "", s[2])):
            if state != _UNBOUND_BINDING:
                add_state(state)
        if not has_unbound:
            may_fall_through = False
            break

    if may_fall_through:
        add_state(("ambient", None, False))
    return results


def _bind_local(name: str, scope_chain: list[_LexicalScope]) -> None:
    target_scope = (
        scope_chain[0] if name in scope_chain[-1].globals_declared else scope_chain[-1]
    )
    target_scope.set_binding(name, {_LOCAL_BINDING})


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
    target_scope.set_binding(name, {("alias", resolved, restricted)})


def _unbind_name(name: str, scope_chain: list[_LexicalScope]) -> None:
    """移除 `del` 解除綁定的符號，防止 `open = safe; del open; open(...)` 刪除遮蔽後逃過內建呼叫檢查。"""
    target_scope = (
        scope_chain[0] if name in scope_chain[-1].globals_declared else scope_chain[-1]
    )
    target_scope.pop_binding(name)


def scan_python_bytes(
    raw_bytes: bytes,
    file_path: Path,
    *,
    pure_boundary: Path,
    forbidden_modules: set[str],
    custom_forbidden_modules: set[str] | None = None,
    allowed_modules: set[str] | None = None,
    forbidden_calls: set[str],
    allowed_calls: set[str] | None = None,
    display_path: str | None = None,
) -> list[dict[str, object]]:
    """以純 bytes 呼叫 `ast.parse`（原生支援 UTF-8 BOM 與 PEP 263 編碼標頭），並以非遞迴工作堆疊遍歷 AST。"""
    allowed_mod_set = allowed_modules or set()
    allowed_call_set = allowed_calls or set()
    custom_forbidden_mod_set = (
        (forbidden_modules - set(DEFAULT_FORBIDDEN_MODULES))
        if custom_forbidden_modules is None
        else custom_forbidden_modules
    )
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

    def expand_call_candidates(target: str) -> list[str]:
        candidates = [target]
        if target.startswith(("builtins.", "__builtins__.")):
            candidates.append(target.split(".", 1)[1])
        return candidates

    def match_forbidden_call_candidates(candidates: list[str]) -> tuple[str | None, bool]:
        if any(_is_explicitly_allowed(c, allowed_call_set) for c in candidates):
            return (None, True)
        for candidate in candidates:
            for rule in sorted(forbidden_calls):
                if candidate == rule or candidate.startswith(f"{rule}."):
                    return (rule, False)
        return (None, False)

    def check_call_node(node: ast.Call, scope_chain: list[_LexicalScope]) -> bool:
        """檢查呼叫節點；若已判定為違規或已作為明確允許／直接識別字呼叫檢查完畢，回傳是否略過 node.func 的二次檢查。"""
        raw_callee = _dotted_expr_name(node.func)
        if not raw_callee:
            return False

        head, dot, tail = raw_callee.partition(".")
        states = _resolve_identifier_states(head, scope_chain)

        matched_call: str | None = None
        has_restricted = False
        all_explicitly_allowed = True
        has_non_local = False

        for kind, alias_target, is_restricted in states:
            if kind == "local":
                continue
            has_non_local = True
            if is_restricted:
                has_restricted = True
            target = (
                (f"{alias_target}.{tail}" if dot else alias_target)
                if (kind == "alias" and alias_target is not None)
                else raw_callee
            )
            matched_call, was_allowed = match_forbidden_call_candidates(
                expand_call_candidates(target)
            )
            if not was_allowed:
                all_explicitly_allowed = False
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

        if has_non_local and all_explicitly_allowed and not has_restricted:
            return True
        if not has_non_local:
            return True

        return isinstance(node.func, ast.Name)

    def check_load_name(node: ast.Name, scope_chain: list[_LexicalScope]) -> None:
        ident = node.id
        states = _resolve_identifier_states(ident, scope_chain)

        for kind, alias_target, is_restricted in states:
            if kind == "local":
                continue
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
                matched_call, _ = match_forbidden_call_candidates(
                    expand_call_candidates(alias_target)
                )
                if matched_call:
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
                continue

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

            matched_call, _ = match_forbidden_call_candidates([ident])
            if matched_call:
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
                return

    root_scope = _LexicalScope()
    # 延後檢查函式主體（保留預設參數與裝飾器於定義當下作用域），同時攜帶定義當下引用名稱快照以防後方同名遮蔽蓋掉內建呼叫。
    deferred_functions: list[
        tuple[
            ast.AST,
            _LexicalScope,
            list[_LexicalScope],
            list[dict[str, frozenset[tuple[str, str | None, bool]] | None] | None],
        ]
    ] = []
    # 工作堆疊元素：("node", ast_node, scope_chain) 與各種控制流程／綁定續接指令
    work_stack: list[tuple[str, object, list[_LexicalScope]]] = [
        ("node", stmt, [root_scope]) for stmt in reversed(tree.body)
    ]

    try:
        while True:
            if not work_stack:
                if not deferred_functions:
                    break
                fn_node, fn_scope, enclosing_canonical_scopes, defn_snapshots = (
                    deferred_functions.pop(0)
                )
                # 每個延後函式各自複製隔離的模組／外層作用域，避免未呼叫函式內的 `global open = str` 污染模組或兄弟函式狀態。
                isolated_enclosing = [
                    scope.clone(preserve_canonical=False)
                    for scope in enclosing_canonical_scopes
                ]
                for iso_scope, defn_snap in zip(isolated_enclosing, defn_snapshots):
                    if not defn_snap:
                        continue
                    # 僅將與模組／外層結尾狀態不同的名稱寫入輕量 overlay，保留定義時未綁定（_UNBOUND_BINDING）與當時別名。
                    overlay: dict[str, set[tuple[str, str | None, bool]]] = {}
                    for name, defn_states in defn_snap.items():
                        end_states = iso_scope.get_binding(name)
                        if defn_states is None:
                            if end_states:
                                overlay[name] = {*end_states, _UNBOUND_BINDING}
                        elif not end_states:
                            overlay[name] = {*defn_states, _UNBOUND_BINDING}
                        elif end_states != defn_states:
                            overlay[name] = {*defn_states, *end_states}
                    if overlay:
                        iso_scope.defn_overlay = overlay
                        iso_scope._overlay_shared = False
                inner_scopes = [*isolated_enclosing, fn_scope]
                if isinstance(fn_node, ast.Lambda):
                    work_stack.append(("node", fn_node.body, inner_scopes))
                elif isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for stmt in reversed(fn_node.body):
                        work_stack.append(("node", stmt, inner_scopes))
                continue

            op, payload, scopes = work_stack.pop()
            if op == "bind_names":
                for bound_name in payload:  # type: ignore[union-attr]
                    _bind_local(str(bound_name), scopes)
                continue
            if op == "unbind_names":
                for unbound_name in payload:  # type: ignore[union-attr]
                    _unbind_name(str(unbound_name), scopes)
                continue
            if op == "merge_scopes":
                _merge_scope_chains(payload, scopes)  # type: ignore[arg-type]
                continue
            if op == "if_branches":
                body_stmts, orelse_stmts = payload  # type: ignore[misc]
                then_scopes = _clone_scope_chain(scopes)
                else_scopes = _clone_scope_chain(scopes)
                work_stack.append(("merge_scopes", [then_scopes, else_scopes], scopes))
                for stmt in reversed(orelse_stmts):
                    work_stack.append(("node", stmt, else_scopes))
                for stmt in reversed(body_stmts):
                    work_stack.append(("node", stmt, then_scopes))
                continue
            if op == "boolop_tail":
                rest_values = payload  # type: ignore[assignment]
                collected_states = [_clone_scope_chain(scopes)]
                next_scopes = _clone_scope_chain(scopes)
                work_stack.append(
                    ("boolop_step", (rest_values[1:], collected_states, scopes), next_scopes)
                )
                work_stack.append(("node", rest_values[0], next_scopes))
                continue
            if op == "boolop_step":
                remaining, collected_states, target_scopes = payload  # type: ignore[misc]
                collected_states.append(_clone_scope_chain(scopes))
                if remaining:
                    work_stack.append(
                        (
                            "boolop_step",
                            (remaining[1:], collected_states, target_scopes),
                            scopes,
                        )
                    )
                    work_stack.append(("node", remaining[0], scopes))
                else:
                    _merge_scope_chains(collected_states, target_scopes)
                continue
            if op == "for_after_iter":
                for_node = payload  # type: ignore[assignment]
                assert isinstance(for_node, (ast.For, ast.AsyncFor))
                zero_iter_scopes = _clone_scope_chain(scopes)
                body_scopes = _clone_scope_chain(scopes)
                bound = _collect_store_names(for_node.target)
                work_stack.append(
                    ("loop_after_body", (for_node.orelse, zero_iter_scopes, body_scopes), scopes)
                )
                for stmt in reversed(for_node.body):
                    work_stack.append(("node", stmt, body_scopes))
                if bound:
                    work_stack.append(("bind_names", bound, body_scopes))
                work_stack.append(("node", for_node.target, body_scopes))
                continue
            if op == "while_after_test":
                while_node = payload  # type: ignore[assignment]
                assert isinstance(while_node, ast.While)
                zero_iter_scopes = _clone_scope_chain(scopes)
                body_scopes = _clone_scope_chain(scopes)
                work_stack.append(
                    ("loop_after_body", (while_node.orelse, zero_iter_scopes, body_scopes), scopes)
                )
                for stmt in reversed(while_node.body):
                    work_stack.append(("node", stmt, body_scopes))
                continue
            if op == "loop_after_body":
                orelse_stmts, zero_iter_scopes, body_scopes = payload  # type: ignore[misc]
                if not orelse_stmts:
                    _merge_scope_chains([zero_iter_scopes, body_scopes], scopes)
                else:
                    orelse_scopes = _clone_scope_chain(zero_iter_scopes)
                    _merge_scope_chains([zero_iter_scopes, body_scopes], orelse_scopes)
                    work_stack.append(("merge_scopes", [body_scopes, orelse_scopes], scopes))
                    for stmt in reversed(orelse_stmts):
                        work_stack.append(("node", stmt, orelse_scopes))
                continue
            if op == "try_after_body":
                try_node, entry_scopes, try_body_scopes = payload  # type: ignore[misc]
                handler_entry_base = _clone_scope_chain(entry_scopes)
                _merge_scope_chains([entry_scopes, try_body_scopes], handler_entry_base)

                exit_chains: list[list[_LexicalScope]] = []
                no_exc_scopes = (
                    _clone_scope_chain(try_body_scopes)
                    if try_node.orelse
                    else try_body_scopes
                )
                exit_chains.append(no_exc_scopes)

                handler_pairs: list[tuple[ast.ExceptHandler, list[_LexicalScope]]] = []
                for handler in try_node.handlers:
                    h_scopes = _clone_scope_chain(handler_entry_base)
                    handler_pairs.append((handler, h_scopes))
                    exit_chains.append(h_scopes)

                work_stack.append(
                    ("try_before_finally", (try_node.finalbody, exit_chains), scopes)
                )
                for handler, h_scopes in reversed(handler_pairs):
                    # Python 3 在离开 except 區塊後會自動解除 `as name` 綁定，避免錯誤遮蔽 try 之後的內建名稱。
                    if handler.name:
                        work_stack.append(("unbind_names", [handler.name], h_scopes))
                    for stmt in reversed(handler.body):
                        work_stack.append(("node", stmt, h_scopes))
                    if handler.name:
                        work_stack.append(("bind_names", [handler.name], h_scopes))
                    if handler.type:
                        work_stack.append(("node", handler.type, h_scopes))
                for stmt in reversed(try_node.orelse):
                    work_stack.append(("node", stmt, no_exc_scopes))
                continue
            if op == "try_before_finally":
                finalbody, exit_chains = payload  # type: ignore[misc]
                _merge_scope_chains(exit_chains, scopes)
                for stmt in reversed(finalbody):
                    work_stack.append(("node", stmt, scopes))
                continue
            if op == "match_after_subject":
                match_node = payload  # type: ignore[assignment]
                assert isinstance(match_node, ast.Match)
                case_items: list[
                    tuple[ast.match_case, list[_LexicalScope], list[str], list[ast.AST]]
                ] = []
                case_exit_chains: list[list[_LexicalScope]] = []
                has_irrefutable = False
                for case in match_node.cases:
                    c_scopes = _clone_scope_chain(scopes)
                    pat_bound, pat_exprs, irrefutable = _collect_match_pattern_info(case.pattern)
                    if case.guard is None and irrefutable:
                        has_irrefutable = True
                    case_items.append((case, c_scopes, pat_bound, pat_exprs))
                    case_exit_chains.append(c_scopes)
                exit_chains = (
                    case_exit_chains
                    if has_irrefutable
                    else [*case_exit_chains, _clone_scope_chain(scopes)]
                )
                work_stack.append(("merge_scopes", exit_chains, scopes))
                for case, c_scopes, pat_bound, pat_exprs in reversed(case_items):
                    for stmt in reversed(case.body):
                        work_stack.append(("node", stmt, c_scopes))
                    if case.guard:
                        work_stack.append(("node", case.guard, c_scopes))
                    if pat_bound:
                        work_stack.append(("bind_names", pat_bound, c_scopes))
                    for expr in reversed(pat_exprs):
                        work_stack.append(("node", expr, c_scopes))
                continue

            node = payload  # type: ignore[assignment]
            assert isinstance(node, ast.AST)

            if isinstance(node, ast.Global):
                scopes[-1].add_globals(node.names)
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
                        # 留在純邊界內的相對匯入需解析完整套件路徑以套用自訂規則，同時免除預設標準函式庫黑名單對同套件 `.http`／`.code` 的誤報。
                        pkg_prefix = _resolve_relative_module_prefix(
                            file_path, pure_boundary, node.level
                        )
                        base_mod = (
                            f"{pkg_prefix}.{node.module}"
                            if (pkg_prefix and node.module)
                            else (node.module or pkg_prefix)
                        )
                        for alias in node.names:
                            full_target = f"{base_mod}.{alias.name}" if base_mod else alias.name
                            if alias.name != "*":
                                local_name = alias.asname or alias.name
                                _bind_alias(local_name, full_target, scopes)

                            if _is_explicitly_allowed(full_target, allowed_mod_set) or (
                                base_mod and _is_explicitly_allowed(base_mod, allowed_mod_set)
                            ):
                                continue

                            matched = None
                            if base_mod:
                                matched = _matches_module_rule(
                                    base_mod, custom_forbidden_mod_set, allowed_mod_set
                                )
                            if not matched:
                                matched = _matches_module_rule(
                                    full_target, custom_forbidden_mod_set, allowed_mod_set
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
                                            f"Pure module imports forbidden target `{full_target}` "
                                            f"(matched rule `{matched}`)."
                                        ),
                                        "remediation": REMEDIATION_FORBIDDEN_IMPORT,
                                    }
                                )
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
                    fn_scope.bindings[arg.arg] = {_LOCAL_BINDING}

                # 記錄規範外層作用域與定義當下引用名稱狀態快照；裝飾器、預設參數與型別註記仍於定義當下作用域立即檢查。
                ref_names = _collect_referenced_load_names(node)
                defn_snapshots: list[
                    dict[str, frozenset[tuple[str, str | None, bool]] | None] | None
                ] = [
                    None
                    if (scope.is_class_scope or not ref_names)
                    else {
                        name: (
                            frozenset(cur_states)
                            if (cur_states := scope.get_binding(name))
                            else None
                        )
                        for name in ref_names
                    }
                    for scope in scopes
                ]
                deferred_functions.append(
                    (
                        node,
                        fn_scope,
                        [scope.canonical for scope in scopes],
                        defn_snapshots,
                    )
                )
                if not isinstance(node, ast.Lambda):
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
                # 模組、類別層級或函式內加括號目標（`simple == 0`，如 `(open): object`）的裸型別註記不會建立執行期綁定。
                top_scope = scopes[-1]
                if node.value is not None:
                    bound_to_record = bound
                elif (
                    top_scope.scope_kind == "function"
                    and bool(node.simple)
                    and isinstance(node.target, ast.Name)
                ):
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

            if isinstance(node, (ast.With, ast.AsyncWith)):
                # 依序求值 context_expr 並綁定對應 optional_vars 後才檢查主體，使後續項目與 body 都能看見新綁定。
                for stmt in reversed(node.body):
                    work_stack.append(("node", stmt, scopes))
                for item in reversed(node.items):
                    if item.optional_vars is not None:
                        bound = _collect_store_names(item.optional_vars)
                        if bound:
                            work_stack.append(("bind_names", bound, scopes))
                        work_stack.append(("node", item.optional_vars, scopes))
                    work_stack.append(("node", item.context_expr, scopes))
                continue

            if isinstance(node, ast.If):
                work_stack.append(("if_branches", (node.body, node.orelse), scopes))
                work_stack.append(("node", node.test, scopes))
                continue

            if isinstance(node, ast.IfExp):
                work_stack.append(("if_branches", ([node.body], [node.orelse]), scopes))
                work_stack.append(("node", node.test, scopes))
                continue

            if isinstance(node, ast.BoolOp):
                if not node.values:
                    continue
                if len(node.values) == 1:
                    work_stack.append(("node", node.values[0], scopes))
                    continue
                work_stack.append(("boolop_tail", node.values[1:], scopes))
                work_stack.append(("node", node.values[0], scopes))
                continue

            if isinstance(node, (ast.For, ast.AsyncFor)):
                work_stack.append(("for_after_iter", node, scopes))
                work_stack.append(("node", node.iter, scopes))
                continue

            if isinstance(node, ast.While):
                work_stack.append(("while_after_test", node, scopes))
                work_stack.append(("node", node.test, scopes))
                continue

            if isinstance(node, ast.Try) or (
                hasattr(ast, "TryStar") and isinstance(node, ast.TryStar)
            ):
                entry_scopes = _clone_scope_chain(scopes)
                try_body_scopes = _clone_scope_chain(scopes)
                work_stack.append(("try_after_body", (node, entry_scopes, try_body_scopes), scopes))
                for stmt in reversed(node.body):
                    work_stack.append(("node", stmt, try_body_scopes))
                continue

            if isinstance(node, ast.Match):
                work_stack.append(("match_after_subject", node, scopes))
                work_stack.append(("node", node.subject, scopes))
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
                if not skip_func_bare_name:
                    work_stack.append(("node", node.func, scopes))
                continue

            if isinstance(node, ast.Attribute):
                dotted = _dotted_expr_name(node)
                if dotted is not None:
                    head, _, tail = dotted.partition(".")
                    states = _resolve_identifier_states(head, scopes)
                    all_guarded = True
                    has_restricted = False
                    violated = False

                    for kind, alias_target, is_restricted in states:
                        if kind == "local":
                            continue
                        if kind == "alias" and alias_target is not None:
                            resolved_dotted = f"{alias_target}.{tail}"
                            if is_restricted:
                                has_restricted = True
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
                                    violated = True
                                    break
                            matched_call, was_allowed = match_forbidden_call_candidates(
                                expand_call_candidates(resolved_dotted)
                            )
                            if matched_call:
                                violations.append(
                                    {
                                        "rule": "forbidden-call",
                                        "file": reported_file,
                                        "line": node.lineno,
                                        "column": (node.col_offset or 0) + 1,
                                        "snippet": snippet_at(node.lineno),
                                        "message": (
                                            f"Pure module references forbidden call `{dotted}` "
                                            f"(resolved to `{resolved_dotted}`, matched rule `{matched_call}`)."
                                        ),
                                        "remediation": REMEDIATION_FORBIDDEN_CALL,
                                    }
                                )
                                violated = True
                                break
                            if not (is_restricted or was_allowed):
                                all_guarded = False
                            continue

                        all_guarded = False
                        matched_call, _ = match_forbidden_call_candidates(
                            expand_call_candidates(dotted)
                        )
                        if matched_call:
                            violations.append(
                                {
                                    "rule": "forbidden-call",
                                    "file": reported_file,
                                    "line": node.lineno,
                                    "column": (node.col_offset or 0) + 1,
                                    "snippet": snippet_at(node.lineno),
                                    "message": (
                                        f"Pure module references forbidden call `{dotted}` "
                                        f"(matched rule `{matched_call}`)."
                                    ),
                                    "remediation": REMEDIATION_FORBIDDEN_CALL,
                                }
                            )
                            violated = True
                            break

                    if violated or has_restricted or all_guarded:
                        # 已明確違規或由受限根模組／允許清單完整判定，不拆解內層屬性鏈以免誤報 `os.path.join` 的根名 `os`。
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
    custom_forbidden_modules: set[str] | None = None,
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
        custom_forbidden_modules=custom_forbidden_modules,
        allowed_modules=allowed_modules,
        forbidden_calls=forbidden_calls,
        allowed_calls=allowed_calls,
        display_path=display_path,
    )


class SymlinkRejectedError(Exception):
    """在讀取設定檔前攔截符號連結或符號連結祖先目錄，以便統一回傳 exit 1 與 symlink-rejected。"""

    def __init__(self, path: Path) -> None:
        super().__init__(f"Symlinked config file or ancestor directory is rejected: {path}")
        self.path = path


def _is_platform_symlink_prefix(path: Path) -> bool:
    # macOS 系統將 /var、/tmp、/etc 設為指向 private/* 的符號連結；僅在非最終元件且目標符合系統約定時放行。
    if sys.platform != "darwin":
        return False
    if path not in (Path("/var"), Path("/tmp"), Path("/etc")):
        return False
    try:
        target = os.readlink(path)
    except OSError:
        return False
    return target in (f"private/{path.name}", f"/private/{path.name}")


def _find_symlink_component(raw_or_path: Path, base_dir: Path | None = None) -> Path | None:
    # 不先 resolve，逐層檢查使用者供應的每一段路徑元件，避免工作區外或中間符號連結祖先目錄繞過拒讀。
    if not raw_or_path.is_absolute():
        cursor = base_dir if base_dir is not None else Path(".")
        for part in raw_or_path.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            if part == "..":
                continue
            if cursor.is_symlink():
                return cursor
        return None

    parts = raw_or_path.parts
    if not parts:
        return None
    cursor = Path(parts[0])
    for idx, part in enumerate(parts[1:], start=1):
        if part in ("", "."):
            continue
        cursor = cursor / part
        if part == "..":
            continue
        is_final = idx == len(parts) - 1
        if cursor.is_symlink():
            if not is_final and _is_platform_symlink_prefix(cursor):
                continue
            return cursor
    return None


def collect_python_targets(
    pure_dirs: list[Path],
    pure_files: list[Path],
    *,
    config_base: Path | None = None,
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

    def find_symlink_boundary(target: Path, *, is_dir_target: bool) -> Path | None:
        # 不論目標是否在 cwd/tempdir/config_base 之下，一律逐層檢查路徑元件（保留 macOS 系統根前綴例外）。
        _ = config_base
        _ = is_dir_target
        hit = _find_symlink_component(target)
        if hit is not None:
            return hit
        if not is_dir_target and target.parent.is_symlink():
            return target.parent
        return target if target.is_symlink() else None

    for pure_dir in pure_dirs:
        symlink_hit = find_symlink_boundary(pure_dir, is_dir_target=True)
        if symlink_hit is not None:
            reject_symlink(symlink_hit)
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
                # 統一轉小寫比對副檔名，避免 `.PY` 檔案在大小寫不敏感環境漏掃。
                if candidate_file.suffix.lower() == ".py":
                    targets.append((candidate_file, pure_dir))

    for pure_file in pure_files:
        symlink_boundary = find_symlink_boundary(pure_file, is_dir_target=False)
        if symlink_boundary is not None:
            reject_symlink(symlink_boundary)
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
    config_base: Path | None = None

    if args.config:
        cfg_path = Path(args.config)
        symlink_hit = _find_symlink_component(cfg_path)
        if symlink_hit is not None:
            raise SymlinkRejectedError(symlink_hit)
        if cfg_path.is_symlink():
            raise SymlinkRejectedError(cfg_path)
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Configuration JSON root must be an object.")
        unknown_keys = sorted(set(raw.keys()) - ALLOWED_CONFIG_KEYS)
        if unknown_keys:
            raise ValueError(f"Unknown configuration field(s): {', '.join(unknown_keys)}.")
        cfg_dir = cfg_path.resolve().parent
        config_base = cfg_dir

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
    custom_forbidden_modules = {m for m in extra_modules if m}
    forbidden_modules.update(custom_forbidden_modules)

    forbidden_calls = set(DEFAULT_FORBIDDEN_CALLS if use_defaults else ())
    forbidden_calls.update(c for c in extra_calls if c)

    return {
        "pure_dirs": pure_dirs,
        "pure_files": pure_files,
        "forbidden_modules": forbidden_modules,
        "custom_forbidden_modules": custom_forbidden_modules,
        "allowed_modules": {m for m in allow_modules if m},
        "forbidden_calls": forbidden_calls,
        "allowed_calls": {c for c in allow_calls if c},
        "config_base": config_base,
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
    except SymlinkRejectedError as exc:
        link_str = str(exc.path)
        violation = {
            "rule": "symlink-rejected",
            "file": link_str,
            "line": 1,
            "column": 1,
            "snippet": "",
            "message": f"Refusing to load symlinked config file or ancestor `{link_str}`.",
            "remediation": REMEDIATION_SYMLINK,
        }
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "invariant": "py-import-boundary",
                        "checkedFiles": 0,
                        "skippedSymlinks": [link_str],
                        "violations": [violation],
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"{violation['file']}:1:1 [{violation['rule']}] {violation['message']}",
                file=sys.stderr,
            )
            print(f"  Remediation: {violation['remediation']}", file=sys.stderr)
        return 1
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
        targets, skipped_symlinks, violations = collect_python_targets(
            pure_dirs,
            pure_files,
            config_base=cfg.get("config_base"),  # type: ignore[arg-type]
        )
        for file_path, boundary_dir in targets:
            raw_bytes = file_path.read_bytes()
            violations.extend(
                scan_python_bytes(
                    raw_bytes,
                    file_path,
                    pure_boundary=boundary_dir,
                    forbidden_modules=cfg["forbidden_modules"],  # type: ignore[arg-type]
                    custom_forbidden_modules=cfg["custom_forbidden_modules"],  # type: ignore[arg-type]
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
