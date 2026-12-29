"""檔案用途：以標準函式庫與合成暫存樣本驗證跨專案語言／型別／純核心邊界標準件的正負向案例、跨廠審查回歸案例與修復建議結構。所在層：套件測試。主要關聯：templates/invariants/、docs/INVARIANT_TEMPLATES.md。"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = ROOT / "templates" / "invariants"
TS_NO_AS_SCRIPT = TEMPLATES_DIR / "ts-no-type-assertions.mjs"
TS_PURE_BOUNDARY_SCRIPT = TEMPLATES_DIR / "ts-pure-core-boundary.mjs"
PY_IMPORT_BOUNDARY_SCRIPT = TEMPLATES_DIR / "py-import-boundary.py"
PY_CALL_GRAPH_SCRIPT = TEMPLATES_DIR / "py-call-graph-impact.py"
RUN_INVARIANTS_SCRIPT = TEMPLATES_DIR / "run-invariants.mjs"
NODE_BIN = shutil.which("node")

spec = importlib.util.spec_from_file_location("py_import_boundary", PY_IMPORT_BOUNDARY_SCRIPT)
assert spec is not None and spec.loader is not None
py_boundary = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = py_boundary
spec.loader.exec_module(py_boundary)


def assert_valid_json_report(
    testcase: unittest.TestCase,
    payload: dict[str, object],
    *,
    expected_invariant: str,
    expected_ok: bool,
) -> list[dict[str, object]]:
    """統一驗證三個標準件的 JSON 輸出結構，確保每筆違規皆附帶非空 remediation 指引。"""
    testcase.assertEqual(payload.get("invariant"), expected_invariant)
    testcase.assertEqual(payload.get("ok"), expected_ok)
    testcase.assertIsInstance(payload.get("checkedFiles"), int)
    testcase.assertIsInstance(payload.get("skippedSymlinks"), list)
    violations = payload.get("violations")
    testcase.assertIsInstance(violations, list)
    assert isinstance(violations, list)
    if expected_ok:
        testcase.assertEqual(violations, [])
    else:
        testcase.assertGreaterEqual(len(violations), 1)
    for item in violations:
        testcase.assertIsInstance(item, dict)
        for key in ("rule", "file", "message", "remediation"):
            testcase.assertIsInstance(item.get(key), str)
            testcase.assertTrue(str(item[key]).strip(), f"Empty {key} in violation: {item}")
        testcase.assertGreaterEqual(len(str(item["remediation"])), 24)
        testcase.assertIsInstance(item.get("line"), int)
        testcase.assertGreaterEqual(int(item["line"]), 1)
        testcase.assertIsInstance(item.get("column"), int)
        testcase.assertGreaterEqual(int(item["column"]), 1)
    return violations


@unittest.skipUnless(NODE_BIN is not None, "Node.js >= 18 is required to execute .mjs invariant templates")
class TsNoTypeAssertionsTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)
        # 將單一檔案獨立複製到空白暫存目錄執行，證明不依賴儲存庫內任何其他檔案。
        self.copied_script = self.workdir / "isolated-bin" / "ts-no-type-assertions.mjs"
        self.copied_script.parent.mkdir(parents=True)
        shutil.copy2(TS_NO_AS_SCRIPT, self.copied_script)

    def run_checker(
        self, *args: str, stdin_text: str | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        assert NODE_BIN is not None
        proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", *args],
            input=stdin_text,
            text=True,
            capture_output=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        return proc, payload

    def test_allows_as_const_module_aliases_comments_strings_and_mapped_types(self) -> None:
        sample = self.workdir / "clean.ts"
        sample.write_text(
            "\n".join(
                [
                    'import * as path from "node:path";',
                    'import DefPath, { basename as getBase, type ParsedPath as PathInfo } from "node:path";',
                    'import DefPath2, type { FormatInputPathObject as FmtObj } from "node:path";',
                    "// Comment mentioning value as Foo and payload as unknown as Bar",
                    "/* Multi-line comment:",
                    "   treat raw as SomeType */",
                    'const msg = "parse input as SomeType";',
                    "const tpl = `render item as AnotherType`;",
                    "const ROLES = ['reader', 'reviewer'] as const;",
                    "type as = string;",
                    "class Builder { async as(x: number) { return x; } }",
                    "type Getters<T> = { [K in keyof T as `get_${string & K}`]: () => T[K] };",
                    "export { getBase as resolveBaseName, type PathInfo, type FmtObj };",
                    "export const sampleCount = ROLES.length + path.sep.length + DefPath.sep.length + msg.length + tpl.length + new Builder().as.length;",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=True,
        )

    def test_flags_general_as_assertion_and_template_expression_as(self) -> None:
        sample = self.workdir / "bad_single.ts"
        sample.write_text(
            "\n".join(
                [
                    "interface Account { id: string }",
                    "export function decode(raw: unknown): string {",
                    "  const acc = raw as Account;",
                    "  return `account:${(raw as Account).id} label as SafeText`;",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual(len(violations), 2)
        self.assertEqual([v["line"] for v in violations], [3, 4])
        self.assertTrue(all(v["rule"] == "no-type-assertion" for v in violations))

    def test_catches_contextual_keyword_properties_variables_and_unicode_identifiers(self) -> None:
        sample = self.workdir / "contextual_and_unicode.ts"
        sample.write_text(
            "\n".join(
                [
                    "type Kind = 'create' | 'delete';",
                    "export function handle(action: { type: string; from?: string; return?: number }, type: unknown, from: unknown, 原始值: unknown) {",
                    "  const k1 = action.type as Kind;",
                    "  const k2 = action.from as string;",
                    "  const k3 = action?.return as number;",
                    "  const k4 = type as Kind;",
                    "  const k5 = from as string;",
                    "  const 結果 = 原始值 as Kind;",
                    "  return [k1, k2, k3, k4, k5, 結果];",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [3, 4, 5, 6, 7, 8])

    def test_semicolon_free_side_effect_import_and_import_property_do_not_leak_state(self) -> None:
        sample = self.workdir / "side_effect_import.ts"
        sample.write_text(
            "\n".join(
                [
                    'import "reflect-metadata"',
                    "const descriptor = { import: 1 }",
                    "export function parseBlock(input: unknown) {",
                    "  const out = input as { id: string }",
                    "  return { descriptor, out }",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["line"], 4)

    def test_same_line_as_const_plus_as_foo_is_still_flagged(self) -> None:
        sample = self.workdir / "mixed_line.ts"
        sample.write_text(
            "\n".join(
                [
                    "type Foo = readonly number[];",
                    "const raw: unknown = [1, 2];",
                    "export const a = [1] as const, b = raw as Foo;",
                    "export const c = ([1] as const) as Foo;",
                    "export const d = [1] as const as Foo;",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [3, 4, 5])

    def test_flags_as_unknown_as_double_assertion(self) -> None:
        sample = self.workdir / "double_cast.ts"
        sample.write_text(
            "export const forced = '42' as unknown as number;\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        rules = {v["rule"] for v in violations}
        self.assertIn("no-double-type-assertion", rules)
        self.assertTrue(any("double assertion" in str(v["remediation"]).lower() for v in violations))

    def test_unified_diff_quoted_paths_plusplus_lines_empty_context_and_conflicts(self) -> None:
        # 涵蓋 Git core.quotepath 八進位 UTF-8 檔名（`src/中.ts`）、hunk 內 `+++ counter;` 程式碼與空白脈絡行 `""`。
        diff_text = "\n".join(
            [
                'diff --git "a/src/\\344\\270\\255.ts" "b/src/\\344\\270\\255.ts"',
                '--- "a/src/\\344\\270\\255.ts"\t2026-01-01 00:00:00 +0000',
                '+++ "b/src/\\344\\270\\255.ts"\t2026-01-01 00:00:01 +0000',
                "@@ -10,4 +10,8 @@",
                " const untouched = legacy as OldItem;",
                "-const removed = legacy as RemovedItem;",
                "+const safeLiteral = ['x', 'y'] as const;",
                "+let counter = 0;",
                "+++ counter;",
                "",
                " /* existing block comment starts on context line",
                "+   added comment line mentioning value as IgnoredInComment */",
                "+const addedViolation = input as ActiveItem;",
            ]
        )
        proc, payload = self.run_checker("--stdin-diff", stdin_text=diff_text)
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["file"], "src/中.ts")
        self.assertEqual(violations[0]["line"], 17)

        malformed_diff = '+++ "b/src/unterminated.ts\n@@ -1,1 +1,1 @@\n+const x = y as Foo;\n'
        bad_diff_proc, bad_diff_payload = self.run_checker("--stdin-diff", stdin_text=malformed_diff)
        self.assertEqual(bad_diff_proc.returncode, 2)
        self.assertIs(bad_diff_payload.get("ok"), False)

        conflict_proc, conflict_payload = self.run_checker("--stdin-diff", "src/extra.ts", stdin_text="")
        self.assertEqual(conflict_proc.returncode, 2)
        self.assertIs(conflict_payload.get("ok"), False)

    def test_rejects_symlinks_and_returns_exit_2_on_missing_path(self) -> None:
        src_dir = self.workdir / "src"
        src_dir.mkdir()
        outside = self.workdir / "outside.ts"
        outside.write_text("export const x = 1;\n", encoding="utf-8")
        (src_dir / "linked.ts").symlink_to(outside)

        proc, payload = self.run_checker(str(src_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual(violations[0]["rule"], "symlink-rejected")

        missing_proc, missing_payload = self.run_checker(str(self.workdir / "does-not-exist.ts"))
        self.assertEqual(missing_proc.returncode, 2)
        self.assertIs(missing_payload.get("ok"), False)

    def test_catches_unicode_identifier_escapes_and_malformed_escapes(self) -> None:
        # 涵蓋 `\u0061s`、`\u{61}s`、跳脫 `const`（不得視為 `as const`）與損壞識別字跳脫 fail-closed。
        sample = self.workdir / "unicode_escaped_as.ts"
        sample.write_text(
            "\n".join(
                [
                    "interface User { id: string }",
                    "export function decode(raw: unknown) {",
                    "  const a = raw \\u0061s User;",
                    "  const b = raw \\u{61}s User;",
                    "  const c = raw as \\u0063onst;",
                    "  const d = \\u006G;",
                    "  return { a, b, c, d };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(sample))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [3, 4, 5, 6])
        self.assertEqual(
            [v["rule"] for v in violations],
            [
                "no-type-assertion",
                "no-type-assertion",
                "no-type-assertion",
                "malformed-identifier-escape",
            ],
        )

    def test_regex_after_control_flow_paren_and_statement_block_vs_division(self) -> None:
        # 驗證控制流 `)` 與語句區塊 `}` 後方的 `/.../` 正規表示式不會將單引號誤判為字串起點而吞沒後續 `as`。
        attack = self.workdir / "regex_after_ctrl_or_block.ts"
        attack.write_text(
            "\n".join(
                [
                    "interface User { id: string }",
                    "export function check(ok: boolean, s: string, raw: unknown, go: () => void) {",
                    "  if (ok) /'/.test(s); const a = raw as User; const q1 = \"'\";",
                    "  if (ok) { go(); } /'/.test(s); const b = raw as User; const q2 = \"'\";",
                    "  while (false) /'/.test(s); const c = raw as User; const q3 = \"'\";",
                    "  return { a, b, c, q1, q2, q3 };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(attack))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [3, 4, 5])

        benign = self.workdir / "division_controls.ts"
        benign.write_text(
            "\n".join(
                [
                    "export function mathControls(a: number, b: number, c: number) {",
                    "  const q1 = (a + b) / c / 2;",
                    "  const q2 = ({ a: 1 } as const).a / c;",
                    "  const q3 = ({ valueOf: () => 12 }) / c / 2;",
                    "  return q1 + q2 + q3;",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker(str(benign))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=True,
        )

    def test_computed_object_keys_and_asi_parenthesized_as_are_not_suppressed(self) -> None:
        # 驗證計算屬性鍵名 `{ ["k" in obj ? (raw as Evil) : "z"]: 1 }` 與括號型別斷言加換行區塊不會被誤豁免。
        attack = self.workdir / "computed_key_and_asi_as.ts"
        attack.write_text(
            "\n".join(
                [
                    "type Evil = string;",
                    "interface User { id: string }",
                    "type ValidMap<T> = {",
                    "  [K in keyof T as K]: T[K]",
                    "}",
                    "export function bypasses(obj: Record<string, unknown>, k: string, raw: unknown) {",
                    '  const o1 = { ["k" in obj ? (raw as Evil) : "z"]: 1 };',
                    '  const o2 = { ["k" in obj ? raw as Evil : "z"]: 1 };',
                    '  const o3 = { [k in obj ? raw as Evil : "z"]: 1 };',
                    "  const o4 = { [k in obj as unknown as string]: 1 };",
                    "  const u = raw as (User)",
                    "  { const inner = 1; void inner; }",
                    "  return { o1, o2, o3, o4, u };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(attack))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        flagged_lines = {int(v["line"]) for v in violations}
        self.assertEqual(flagged_lines, {7, 8, 9, 10, 11})

        benign = self.workdir / "valid_mapped_and_method_as.ts"
        benign.write_text(
            "\n".join(
                [
                    "type MutableMap<T> = { -readonly [K in keyof T as `m_${string & K}`]+?: T[K] };",
                    "type CondMap<T> = { [K in (keyof T extends string ? keyof T : never) as K]: T[K] };",
                    "export class Adapter {",
                    "  public async as(n: number): Promise<number> { return n; }",
                    "}",
                    "export function identity(m: { [K in 'a' | 'b' as K]: number }): MutableMap<CondMap<typeof m>> {",
                    "  return {};",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker(str(benign))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=True,
        )


@unittest.skipUnless(NODE_BIN is not None, "Node.js >= 18 is required to execute .mjs invariant templates")
class TsPureCoreBoundaryTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)
        self.copied_script = self.workdir / "isolated-bin" / "ts-pure-core-boundary.mjs"
        self.copied_script.parent.mkdir(parents=True)
        shutil.copy2(TS_PURE_BOUNDARY_SCRIPT, self.copied_script)
        self.pure_dir = self.workdir / "src" / "core"
        self.pure_dir.mkdir(parents=True)

    def run_checker(self, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        assert NODE_BIN is not None
        proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", *args],
            text=True,
            capture_output=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        return proc, payload

    def test_allows_pure_relative_imports_dotdotdata_subdir_and_port_interfaces(self) -> None:
        dotdot_data = self.pure_dir / "..data"
        dotdot_data.mkdir()
        (dotdot_data / "schema.ts").write_text(
            "export const SCHEMA_VERSION = 1;\n",
            encoding="utf-8",
        )
        (self.pure_dir / "math.ts").write_text(
            "export const add = (a: number, b: number): number => a + b;\n"
            "export const fetch = (k: string): string => k;\n",
            encoding="utf-8",
        )
        (self.pure_dir / "calc.ts").write_text(
            "\n".join(
                [
                    'import { add, fetch as localFetch } from "./math.js";',
                    'import { SCHEMA_VERSION } from "./..data/schema.js";',
                    'export { fetch } from "./math.js";',
                    '// Mentioning import("node:fs") and fetch("https://example.invalid") in a comment',
                    'const note = "Avoid require(\'node:https\') and process.env inside pure core";',
                    "export interface CachePort { process?: string; fetch(key: string): string | undefined }",
                    "export function compute(port: CachePort, x: number, label?: string): number {",
                    "  const hit = port.fetch('k') ?? localFetch(label ?? '');",
                    "  return add(x + SCHEMA_VERSION, hit.length + note.length);",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(
            "--pure-dir",
            str(self.pure_dir),
            "--disallow-parent-escape",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=True,
        )

    def test_catches_node_fs_dynamic_child_process_require_https_and_global_fetch(self) -> None:
        (self.pure_dir / "impure.ts").write_text(
            "\n".join(
                [
                    'import { readFileSync } from "node:fs";',
                    'import { createRequire } from "node:module";',
                    'import proc from "node:process";',
                    "export async function runSideEffects(url: string) {",
                    '  const cp = await import("node:child_process");',
                    '  const https = require("node:https");',
                    "  const res = await fetch(url);",
                    "  const mode = process.env.NODE_ENV;",
                    "  return { readFileSync, createRequire, proc, cp, https, res, mode };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        rules = [v["rule"] for v in violations]
        self.assertEqual(rules.count("forbidden-import"), 5)
        self.assertEqual(rules.count("forbidden-global"), 2)

    def test_catches_escaped_specifiers_aliased_globals_globalthis_brackets_and_build_subdir(self) -> None:
        # 確認 --pure-dir 底下名為 build/ 的純領域子目錄不會被靜默略過。
        build_sub = self.pure_dir / "build"
        build_sub.mkdir()
        (build_sub / "evasion.ts").write_text(
            "\n".join(
                [
                    'import "node:\\u0066s";',
                    'import insp from "node:inspector";',
                    'import v8mod from "node:v8";',
                    'import wasiMod from "node:wasi";',
                    "export async function evade() {",
                    '  const a = require("\\x66s");',
                    '  const b = require?.("node:\\u{68}ttp");',
                    '  const c = module.require("node:https");',
                    '  const d = await import("node:\\\nchild_process");',
                    "  const fAlias = fetch;",
                    "  const pAlias = process;",
                    "  const eAlias = eval;",
                    "  const fnCtor = Function;",
                    "  const bunRef = Bun;",
                    "  const denoRef = Deno;",
                    '  const reflected = globalThis["process"];',
                    "  return { insp, v8mod, wasiMod, a, b, c, d, fAlias, pAlias, eAlias, fnCtor, bunRef, denoRef, reflected };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        rules = [v["rule"] for v in violations]
        self.assertEqual(rules.count("forbidden-import"), 8)
        self.assertEqual(rules.count("forbidden-global"), 7)

    def test_catches_normalized_relative_forbidden_imports_and_validates_config_strictly(self) -> None:
        adapters_dir = self.workdir / "src" / "adapters"
        adapters_dir.mkdir(parents=True)
        outside = adapters_dir / "db.ts"
        outside.write_text("export const query = () => [];\n", encoding="utf-8")

        nested = self.pure_dir / "sub"
        nested.mkdir()
        (self.pure_dir / "top_rel.ts").write_text(
            'import { query } from "./../adapters/db.js";\nexport { query };\n',
            encoding="utf-8",
        )
        (nested / "deep_rel.ts").write_text(
            'import { query } from "../../adapters/db.js";\n'
            "export const loadDynamic = (name: string) => import(name);\n"
            "export { query };\n",
            encoding="utf-8",
        )
        (self.pure_dir / "linked.ts").symlink_to(outside)

        cfg_file = self.workdir / "ts-boundary.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "pureDirs": ["src/core"],
                    "forbiddenImports": ["../adapters"],
                }
            ),
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--config", str(cfg_file))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        rules = [v["rule"] for v in violations]
        self.assertEqual(rules.count("forbidden-import"), 2)
        self.assertIn("non-literal-dynamic-import", rules)
        self.assertIn("symlink-rejected", rules)

        for bad_cfg in [
            {"pureDirs": ["src/core"], "forbiddenImports": "node:fs"},
            {"pureDirs": ["src/core"], "unknownKey": []},
            {"pureDirs": ["missing-relative-dir"]},
            {"pureDirs": ["src/core"], "useDefaults": "false"},
        ]:
            cfg_file.write_text(json.dumps(bad_cfg), encoding="utf-8")
            bad_proc, bad_payload = self.run_checker("--config", str(cfg_file))
            self.assertEqual(bad_proc.returncode, 2, f"Expected exit 2 for {bad_cfg}")
            self.assertIs(bad_payload.get("ok"), False)

    def test_catches_global_root_destructuring_value_aliasing_and_allows_pure_math(self) -> None:
        # 攔截對 globalThis / global / window / self 的解構與整包別名，同時放行純值屬性如 globalThis.Math。
        (self.pure_dir / "global_aliasing.ts").write_text(
            "\n".join(
                [
                    "export function leakGlobals() {",
                    "  const { fetch: f } = globalThis;",
                    "  const { process: p } = global;",
                    "  const { require: r } = window;",
                    "  const sAlias = self;",
                    "  const gAlias = globalThis;",
                    "  const chained = globalThis.window.fetch;",
                    "  return { f, p, r, sAlias, gAlias, chained };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [2, 3, 4, 5, 6, 7])
        self.assertTrue(all(v["rule"] == "forbidden-global" for v in violations))

        (self.pure_dir / "global_aliasing.ts").unlink()
        (self.pure_dir / "pure_global_math.ts").write_text(
            "\n".join(
                [
                    "export function clamp(x: number, box: { window: { width: number } }): number {",
                    "  const finite = globalThis.Number.isFinite(x) ? x : 0;",
                    "  return globalThis.Math.max(0, globalThis.Math.min(finite, box.window.width));",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=True,
        )

    def test_catches_unicode_escaped_identifiers_and_malformed_escapes_in_pure_core(self) -> None:
        (self.pure_dir / "escaped_idents.ts").write_text(
            "\n".join(
                [
                    "export function sneaky(url: string) {",
                    "  const a = \\u0066etch(url);",
                    "  const b = \\u0070rocess.env;",
                    '  const c = \\u0072equire("node:fs");',
                    "  const d = globalThis.\\u0070rocess;",
                    "  const e = \\u{66}etch(url);",
                    "  const bad = \\u{110000}x;",
                    "  return { a, b, c, d, e, bad };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [2, 3, 4, 5, 6, 7])
        rules = [v["rule"] for v in violations]
        self.assertEqual(
            rules,
            [
                "forbidden-global",
                "forbidden-global",
                "forbidden-import",
                "forbidden-global",
                "forbidden-global",
                "malformed-identifier-escape",
            ],
        )

    def test_interface_object_key_class_field_and_control_flow_regex_do_not_hide_side_effects(self) -> None:
        (self.pure_dir / "interface_and_regex.ts").write_text(
            "\n".join(
                [
                    "export function run(ok: boolean, s: string, go: () => void) {",
                    '  const obj = { interface: { run: () => fetch("https://example.invalid") } };',
                    "  if (ok) /'/.test(s); fetch(\"https://example.invalid\"); const q1 = \"'\";",
                    "  if (ok) { go(); } /'/.test(s); process.cwd(); const q2 = \"'\";",
                    "  return { obj, q1, q2 };",
                    "}",
                    "export class Holder {",
                    '  interface = (() => fetch("https://example.invalid"))();',
                    "}",
                    "export class HolderAsi {",
                    "  interface",
                    "  leak() { return process.env.NODE_ENV; }",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [2, 3, 4, 8, 12])
        self.assertTrue(all(v["rule"] == "forbidden-global" for v in violations))

    def test_rejects_url_scheme_imports_by_default_unless_allowlisted(self) -> None:
        (self.pure_dir / "url_schemes.ts").write_text(
            "\n".join(
                [
                    'import "data:text/javascript,export default 1";',
                    'import " file:///etc/passwd";',
                    'import "https://evil.invalid/mod.mjs";',
                    'export * from "http://evil.invalid/mod.mjs";',
                    "export async function loadInline() {",
                    '  return import("DATA:text/javascript;base64,ZXhwb3J0IGRlZmF1bHQgMQ==");',
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        self.assertEqual(len(violations), 5)
        self.assertTrue(all(v["rule"] == "forbidden-import" for v in violations))

        # 顯式透過 --allowed-imports data: 放行 data: 時，僅剩 file:/https:/http: 三筆被攔截。
        allow_proc, allow_payload = self.run_checker(
            "--pure-dir",
            str(self.pure_dir),
            "--allowed-imports",
            "data:",
        )
        self.assertEqual(allow_proc.returncode, 1)
        rem_violations = assert_valid_json_report(
            self,
            allow_payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in rem_violations], [2, 3, 4])


class PyImportBoundaryTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)
        self.copied_script = self.workdir / "isolated-bin" / "py-import-boundary.py"
        self.copied_script.parent.mkdir(parents=True)
        shutil.copy2(PY_IMPORT_BOUNDARY_SCRIPT, self.copied_script)
        self.pure_dir = self.workdir / "pkg" / "core"
        (self.pure_dir / "sub").mkdir(parents=True)

    def run_cli(self, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        proc = subprocess.run(
            [sys.executable, str(self.copied_script), "--json", *args],
            text=True,
            capture_output=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        return proc, payload

    def test_allows_stdlib_json_dataclasses_re_compile_in_boundary_stdlib_names_and_allow_module(self) -> None:
        # 套件內部與標準函式庫同名的模組（code.py、http.py）透過相對匯入不應誤判；`from re import compile` 亦不應誤判為內建 compile。
        (self.pure_dir / "code.py").write_text("TOKEN_EOF = 'EOF'\n", encoding="utf-8")
        (self.pure_dir / "http.py").write_text("STATUS_OK = 200\n", encoding="utf-8")
        (self.pure_dir / "models.py").write_text(
            "\n".join(
                [
                    "from dataclasses import dataclass",
                    "from os import path",
                    "from re import compile",
                    "import json",
                    "from .code import TOKEN_EOF",
                    "from .http import STATUS_OK",
                    "",
                    "SLUG_RE = compile(r'^[a-z0-9-]+$')",
                    "",
                    "@dataclass(frozen=True)",
                    "class Decision:",
                    "    approved: bool",
                    "",
                    "def serialize(decision: Decision) -> str:",
                    "    joined = path.join('a', 'b')",
                    "    return json.dumps({'approved': decision.approved, 'eof': TOKEN_EOF, 'status': STATUS_OK, 'p': joined, 'ok': bool(SLUG_RE.match('a-1'))})",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.pure_dir / "sub" / "policy.py").write_text(
            "\n".join(
                [
                    "from .. import models",
                    "from ..http import STATUS_OK",
                    "from . import helpers",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.pure_dir / "sub" / "helpers.py").write_text("VALUE = 1\n", encoding="utf-8")

        proc, payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "os.path",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=True,
        )

        # 即使放行 `--allow-module os.path`，同一模組內的 `from os import system` 仍須攔截。
        (self.pure_dir / "sub" / "bad_os.py").write_text(
            "from os import path, system\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "os.path",
        )
        self.assertEqual(bad_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            bad_payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("os.system", str(violations[0]["message"]))

    def test_catches_subprocess_os_system_eval_and_relative_escape_without_executing_target(self) -> None:
        sentinel = self.workdir / "must_never_exist.txt"
        (self.pure_dir / "impure.py").write_text(
            "\n".join(
                [
                    # 若檢查器誤用 import 載入目標模組而非純 AST 解析，此頂層副作用會立即寫檔並中止行程。
                    f"open({str(sentinel)!r}, 'w').write('executed')",
                    "import subprocess",
                    "from os import system",
                    "from .. import outer_adapter",
                    "",
                    "def run_untrusted(expr: str) -> object:",
                    "    system('echo hi')",
                    "    subprocess.run(['true'], check=False)",
                    "    return eval(expr)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.pure_dir / "sub" / "deep_escape.py").write_text(
            "from ... import outside_pkg\n",
            encoding="utf-8",
        )

        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertFalse(sentinel.exists(), "Target Python file must never be executed!")
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        rules = [v["rule"] for v in violations]
        self.assertIn("forbidden-import", rules)
        self.assertIn("forbidden-call", rules)
        self.assertEqual(rules.count("relative-import-escape"), 2)
        messages = "\n".join(str(v["message"]) for v in violations)
        self.assertIn("subprocess", messages)
        self.assertIn("os.system", messages)
        self.assertIn("eval(", messages)

    def test_catches_aliased_builtins_dunder_builtins_expanded_io_modules_and_build_subdir(self) -> None:
        build_sub = self.pure_dir / "build"
        build_sub.mkdir()
        (build_sub / "evasion.py").write_text(
            "\n".join(
                [
                    "from pathlib import Path",
                    "import io",
                    "import pickle",
                    "import zipfile",
                    "import sys",
                    "",
                    "file_opener = open",
                    "code_runner = eval",
                    "raw_builtins = __builtins__",
                    "",
                    "def sneaky(default_loader=open):",
                    "    return default_loader, Path, io, pickle, zipfile, sys, file_opener, code_runner, raw_builtins",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        rules = [v["rule"] for v in violations]
        self.assertEqual(rules.count("forbidden-import"), 5)
        self.assertEqual(rules.count("forbidden-call"), 4)

    def test_handles_utf8_bom_pep263_deep_attribute_chains_and_malformed_bytes_without_crashing(self) -> None:
        bom_clean = self.pure_dir / "bom_clean.py"
        bom_clean.write_bytes(b"\xef\xbb\xbfimport json\nVALUE = json.dumps({'ok': True})\n")

        pep263_clean = self.pure_dir / "latin1_clean.py"
        pep263_clean.write_bytes(
            b"# -*- coding: latin-1 -*-\nLABEL = 'caf\xe9'\n"
        )

        deep_chain = "obj" + (".attr" * 1500) + "()"
        (self.pure_dir / "deep_attr.py").write_text(
            f"def read_chain(obj: object) -> object:\n    return {deep_chain}\n",
            encoding="utf-8",
        )

        clean_proc, clean_payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(clean_proc.returncode, 0, clean_proc.stdout + clean_proc.stderr)
        assert_valid_json_report(
            self,
            clean_payload,
            expected_invariant="py-import-boundary",
            expected_ok=True,
        )

        # NUL bytes 檔案必須轉為結構化 syntax-error 違規（exit 1），絕不崩潰拋出未捕捉例外。
        (self.pure_dir / "nul_corrupt.py").write_bytes(b"VALUE = 1\x00\n")
        corrupt_proc, corrupt_payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(corrupt_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            corrupt_payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        self.assertEqual(violations[0]["rule"], "syntax-error")

    def test_rejects_symlinks_without_reading_symlink_targets(self) -> None:
        outside = self.workdir / "outside_secret.py"
        outside.write_text("import subprocess\n", encoding="utf-8")
        symlink_file = self.pure_dir / "linked_mod.py"
        symlink_file.symlink_to(outside)

        outside_dir = self.workdir / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "hidden.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.pure_dir / "linked_dir").symlink_to(outside_dir)

        original_read_bytes = Path.read_bytes

        def guarded_read_bytes(path_obj: Path) -> bytes:
            if path_obj.is_symlink() or path_obj.resolve() == outside.resolve():
                raise AssertionError(f"Symlink target must never be read: {path_obj}")
            return original_read_bytes(path_obj)

        captured = io.StringIO()
        with (
            patch.object(Path, "read_bytes", autospec=True, side_effect=guarded_read_bytes),
            contextlib.redirect_stdout(captured),
        ):
            rc = py_boundary.main(["--pure-dir", str(self.pure_dir), "--json"])
        self.assertEqual(rc, 1)

        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        self.assertEqual({v["rule"] for v in violations}, {"symlink-rejected"})
        self.assertEqual(len(payload["skippedSymlinks"]), 2)  # type: ignore[arg-type]

    def test_json_config_and_strict_config_validation(self) -> None:
        (self.pure_dir / "domain.py").write_text(
            "\n".join(
                [
                    "import builtins as b",
                    "from app.adapters import mailer",
                    "",
                    "def notify(payload: str) -> None:",
                    "    b.exec(payload)",
                    "    mailer.deliver(payload)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        cfg = self.workdir / "py-boundary.json"
        cfg.write_text(
            json.dumps(
                {
                    "pureDirs": ["pkg/core"],
                    "forbidModules": ["app.adapters"],
                    "forbidCalls": ["app.adapters.mailer.deliver"],
                    "useDefaults": True,
                }
            ),
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--config", str(cfg))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        rules = {v["rule"] for v in violations}
        self.assertIn("forbidden-import", rules)
        self.assertIn("forbidden-call", rules)

        for bad_cfg in [
            {"pureDirs": ["pkg/core"], "forbidModules": "subprocess"},
            {"pureDirs": ["pkg/core"], "forbidModule": ["subprocess"]},
            {"pureDirs": ["nonexistent_subdir"]},
            {"pureDirs": ["pkg/core"], "useDefaults": "no"},
        ]:
            cfg.write_text(json.dumps(bad_cfg), encoding="utf-8")
            bad_proc, bad_payload = self.run_cli("--config", str(cfg))
            self.assertEqual(bad_proc.returncode, 2, f"Expected exit 2 for {bad_cfg}")
            self.assertIs(bad_payload.get("ok"), False)

    def test_cli_help_and_missing_arguments_exit_codes(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(self.copied_script), "--help"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)

        no_args_proc, payload = self.run_cli()
        self.assertEqual(no_args_proc.returncode, 2)
        self.assertIs(payload.get("ok"), False)

        unknown_flag_proc, unknown_payload = self.run_cli("--unknown-flag")
        self.assertEqual(unknown_flag_proc.returncode, 2)
        self.assertIs(unknown_payload.get("ok"), False)

    def test_class_scope_and_bare_annassign_do_not_shadow_forbidden_builtins(self) -> None:
        # Python 類別屬性／方法不會進入方法或推導式詞法作用域，且模組／類別層級裸 `open: object` 不建立變數綁定。
        (self.pure_dir / "scope_leaks.py").write_text(
            "\n".join(
                [
                    "open: object",
                    "TOP = open('/etc/passwd')",
                    "",
                    "class BareAnnotated:",
                    "    eval: object",
                    "    VAL = eval('1 + 1')",
                    "",
                    "class MethodShadow:",
                    "    def open(self) -> None:",
                    "        pass",
                    "",
                    "    def steal(self) -> object:",
                    "        return open('/etc/passwd')",
                    "",
                    "    fn = lambda self: open('/etc/passwd')",
                    "    items = [open('/etc/passwd') for _ in [1]]",
                    "",
                    "def global_ann() -> object:",
                    "    global exec",
                    "    exec: object",
                    "    return exec('pass')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [2, 6, 13, 15, 16, 21])
        self.assertTrue(all(v["rule"] == "forbidden-call" for v in violations))

        (self.pure_dir / "scope_leaks.py").unlink()
        (self.pure_dir / "local_fn_shadow.py").write_text(
            "\n".join(
                [
                    "def safe_local(flag: bool) -> str:",
                    "    open: object = lambda p: str(p)",
                    "    return open('ok') if flag else 'noop'",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-import-boundary",
            expected_ok=True,
        )

    def test_allow_module_os_path_restricts_root_os_binding(self) -> None:
        # `--allow-module os.path` 放行 `import os.path` 與 `os.path.join`，但嚴格攔截 `os.system`、`os.environ` 與裸 `os` 別名。
        (self.pure_dir / "allowed_os_path.py").write_text(
            "\n".join(
                [
                    "import os.path",
                    "",
                    "def join_clean(a: str, b: str) -> str:",
                    "    p = os.path",
                    "    return os.path.normpath(os.path.join(a, b)) + str(bool(p))",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "os.path",
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-import-boundary",
            expected_ok=True,
        )

        (self.pure_dir / "abuse_os_root.py").write_text(
            "\n".join(
                [
                    "import os.path",
                    "",
                    "def escape() -> object:",
                    "    os.system('id')",
                    "    env = os.environ",
                    "    root_ref = os",
                    "    return env, root_ref",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "os.path",
        )
        self.assertEqual(bad_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            bad_payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [4, 5, 6])
        self.assertTrue(all(v["rule"] == "forbidden-import" for v in violations))


class PyCallGraphImpactTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)
        # 單獨複製到空白目錄執行，驗證零跨檔相依。
        self.copied_script = self.workdir / "isolated-bin" / "py-call-graph-impact.py"
        self.copied_script.parent.mkdir(parents=True)
        shutil.copy2(PY_CALL_GRAPH_SCRIPT, self.copied_script)
        self.src_dir = self.workdir / "workspace"
        (self.src_dir / "billing").mkdir(parents=True)

    def run_cli(
        self, *args: str, stdin_text: str | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        proc = subprocess.run(
            [sys.executable, str(self.copied_script), "--json", *args],
            cwd=self.workdir,
            input=stdin_text,
            text=True,
            capture_output=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        return proc, payload

    def test_loads_via_importlib_without_sys_modules_pre_registration(self) -> None:
        # 迴歸測試：確認在 Python 3.10-3.13 未先寫入 sys.modules[spec.name] 時 exec_module 仍不崩潰。
        dyn_spec = importlib.util.spec_from_file_location("ephemeral_py_call_graph", self.copied_script)
        assert dyn_spec is not None and dyn_spec.loader is not None
        dyn_mod = importlib.util.module_from_spec(dyn_spec)
        dyn_spec.loader.exec_module(dyn_mod)
        self.assertTrue(callable(dyn_mod.main))

    def test_accepts_valid_reexports_overloads_methods_star_unpack_and_local_shadowing(self) -> None:
        (self.src_dir / "billing" / "pricing.py").write_text(
            "\n".join(
                [
                    "from typing import overload",
                    "",
                    "def custom_wrap(fn):",
                    "    return fn",
                    "",
                    "def quote_total(unit_cents: int, /, qty: int = 1, *, tax_bps: int) -> int:",
                    "    return (unit_cents * qty) + tax_bps",
                    "",
                    "@overload",
                    "def parse_amount(raw: str) -> int: ...",
                    "@overload",
                    "def parse_amount(raw: int, scale: int) -> int: ...",
                    "def parse_amount(raw, scale=1):",
                    "    return int(raw) * scale",
                    "",
                    "@custom_wrap",
                    "def decorated_endpoint(injected_ctx, user_id: str) -> str:",
                    "    return user_id",
                    "",
                    "class Ledger:",
                    "    def __init__(self, currency: str, *, strict: bool = True) -> None:",
                    "        self.currency = currency",
                    "        self.strict = strict",
                    "",
                    "    @classmethod",
                    "    def from_code(cls, code: str) -> 'Ledger':",
                    "        return cls(code, strict=False)",
                    "",
                    "    @staticmethod",
                    "    def normalize_code(code: str) -> str:",
                    "        return code.upper()",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "billing" / "__init__.py").write_text(
            "from .pricing import Ledger, decorated_endpoint, parse_amount, quote_total\n",
            encoding="utf-8",
        )
        (self.src_dir / "checkout.py").write_text(
            "\n".join(
                [
                    "from unittest.mock import patch",
                    "from billing import Ledger, decorated_endpoint, parse_amount, quote_total",
                    "",
                    "def run_checkout(opts: dict[str, int]) -> int:",
                    "    ledger = Ledger('USD', strict=True)",
                    "    alt = Ledger.from_code('twd')",
                    "    norm = Ledger.normalize_code('eur')",
                    "    a = parse_amount('100')",
                    "    b = parse_amount(10, 2)",
                    "    c = quote_total(500, 2, tax_bps=25)",
                    "    d = quote_total(500, **opts)",
                    "    # 第三方裝飾器可能注入參數，預設跳過靜態參數數量斷言以避免誤報",
                    "    decorated_endpoint('u-1')",
                    "    return a + b + c + d + len(ledger.currency) + len(alt.currency) + len(norm)",
                    "",
                    "def local_shadow(quote_total):",
                    "    # 參數遮蔽匯入符號時不得誤判為對 billing.pricing.quote_total 的錯誤呼叫",
                    "    return quote_total()",
                    "",
                    "def verify_patch() -> None:",
                    "    with patch('billing.pricing.quote_total'):",
                    "        pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True,
        )

    def test_flags_arity_posonly_kw_missing_kwonly_deleted_import_stale_mock_and_unreviewed_diff_caller(self) -> None:
        (self.src_dir / "billing" / "pricing.py").write_text(
            "\n".join(
                [
                    "def quote_total(unit_cents: int, /, qty: int, *, tax_bps: int) -> int:",
                    "    return (unit_cents * qty) + tax_bps",
                    "",
                    "class EmptyToken:",
                    "    pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "billing" / "__init__.py").write_text(
            "from .pricing import EmptyToken, quote_total\n",
            encoding="utf-8",
        )
        (self.src_dir / "caller_bad.py").write_text(
            "\n".join(
                [
                    "from unittest.mock import patch",
                    "from billing import EmptyToken, quote_total",
                    "from billing.pricing import removed_helper",
                    "",
                    "def bad_calls() -> None:",
                    "    quote_total(100, tax_bps=5)",
                    "    quote_total(100, 2, 3, tax_bps=5)",
                    "    quote_total(unit_cents=100, qty=2, tax_bps=5)",
                    "    quote_total(100, 2)",
                    "    quote_total(100, 2, tax_bps=5, bogus=1)",
                    "    EmptyToken('unexpected-ctor-arg')",
                    "    with patch('billing.pricing.deleted_fn'):",
                    "        pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False,
        )
        rules = [v["rule"] for v in violations]
        self.assertIn("unresolved-explicit-import", rules)
        self.assertIn("call-arity-mismatch", rules)
        self.assertIn("unknown-keyword-argument", rules)
        self.assertIn("missing-required-kwonly", rules)
        self.assertIn("stale-mock-target", rules)

        # 驗證 --require-caller-review-in-diff：簽章合法但呼叫端未出現在 diff 時觸發 uninspected-impact-caller，標註 --verified-caller 後放行
        (self.src_dir / "caller_bad.py").unlink()
        (self.src_dir / "unreviewed_caller.py").write_text(
            "\n".join(
                [
                    "from billing import quote_total",
                    "",
                    "def compute() -> int:",
                    "    return quote_total(100, 2, tax_bps=10)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        diff_only_callee = "--- a/workspace/billing/pricing.py\n+++ b/workspace/billing/pricing.py\n@@ -1 +1 @@\n"
        diff_proc, diff_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "billing.pricing:quote_total",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text=diff_only_callee,
        )
        self.assertEqual(diff_proc.returncode, 1)
        diff_violations = assert_valid_json_report(
            self,
            diff_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False,
        )
        self.assertEqual(diff_violations[0]["rule"], "uninspected-impact-caller")

        ack_proc, ack_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "billing.pricing:quote_total",
            "--require-caller-review-in-diff",
            "--verified-caller",
            "workspace/unreviewed_caller.py",
            "--stdin-diff",
            stdin_text=diff_only_callee,
        )
        self.assertEqual(ack_proc.returncode, 0, ack_proc.stderr)
        assert_valid_json_report(
            self,
            ack_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True,
        )

    def test_rejects_symlinks_without_reading_targets(self) -> None:
        (self.src_dir / "billing" / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
        outside = self.workdir / "secret_target.py"
        outside.write_text("def hidden(): return 1\n", encoding="utf-8")
        (self.src_dir / "billing" / "linked.py").symlink_to(outside)

        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False,
        )
        self.assertEqual(violations[0]["rule"], "symlink-rejected")
        self.assertEqual(len(payload["skippedSymlinks"]), 1)  # type: ignore[arg-type]

    def test_diff_parser_hunk_counting_c_quoted_utf8_tab_timestamps_and_pure_renames(self) -> None:
        (self.src_dir / "billing" / "pricing.py").write_text(
            "def quote_total(unit_cents: int, qty: int) -> int:\n    return unit_cents * qty\n",
            encoding="utf-8",
        )
        (self.src_dir / "billing" / "__init__.py").write_text(
            "from .pricing import quote_total\n",
            encoding="utf-8",
        )
        (self.src_dir / "spoof_target.py").write_text(
            "from billing import quote_total\nVAL = quote_total(10, 2)\n",
            encoding="utf-8",
        )

        # 1. Hunk 內新增的 `+` 程式碼即便形成 `+++ b/workspace/spoof_target.py`，亦不得偽造已審查檔案標頭。
        spoofed_diff = "\n".join(
            [
                "diff --git a/workspace/billing/pricing.py b/workspace/billing/pricing.py",
                "--- a/workspace/billing/pricing.py\t2026-01-01 00:00:00 +0000",
                "+++ b/workspace/billing/pricing.py\t2026-01-01 00:00:01 +0000",
                "@@ -1,2 +1,3 @@",
                " def quote_total(unit_cents: int, qty: int) -> int:",
                "+++ b/workspace/spoof_target.py",
                "     return unit_cents * qty",
            ]
        )
        spoof_proc, spoof_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "billing.pricing:quote_total",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text=spoofed_diff,
        )
        self.assertEqual(spoof_proc.returncode, 1)
        spoof_violations = assert_valid_json_report(
            self,
            spoof_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False,
        )
        self.assertEqual(len(spoof_violations), 1)
        self.assertEqual(spoof_violations[0]["file"], "workspace/spoof_target.py")
        self.assertEqual(spoof_violations[0]["rule"], "uninspected-impact-caller")

        # 2. C-quoted UTF-8 八進位路徑、`+++ b/...\t<timestamp>` 與 Git 100% 純 rename 均應正確識別為已納入 diff。
        (self.src_dir / "spoof_target.py").unlink()
        (self.src_dir / "中.py").write_text(
            "from billing import quote_total\nA = quote_total(10, 2)\n",
            encoding="utf-8",
        )
        (self.src_dir / "tab_caller.py").write_text(
            "from billing import quote_total\nB = quote_total(20, 3)\n",
            encoding="utf-8",
        )
        (self.src_dir / "renamed_caller.py").write_text(
            "from billing import quote_total\nC = quote_total(30, 4)\n",
            encoding="utf-8",
        )
        valid_diff = "\n".join(
            [
                'diff --git "a/workspace/\\344\\270\\255.py" "b/workspace/\\344\\270\\255.py"',
                '--- "a/workspace/\\344\\270\\255.py"\t2026-01-01 00:00:00 +0000',
                '+++ "b/workspace/\\344\\270\\255.py"\t2026-01-01 00:00:01 +0000',
                "@@ -1,2 +1,2 @@",
                " from billing import quote_total",
                "+A = quote_total(10, 2)",
                "diff --git a/workspace/tab_caller.py b/workspace/tab_caller.py",
                "--- a/workspace/tab_caller.py\t2026-01-01 00:00:00 +0000",
                "+++ b/workspace/tab_caller.py\t2026-01-01 00:00:01 +0000",
                "@@ -1,2 +1,2 @@",
                " from billing import quote_total",
                "+B = quote_total(20, 3)",
                "diff --git a/workspace/old_caller.py b/workspace/renamed_caller.py",
                "similarity index 100%",
                "rename from workspace/old_caller.py",
                "rename to workspace/renamed_caller.py",
            ]
        )
        ok_proc, ok_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "billing.pricing:quote_total",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text=valid_diff,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True,
        )

        # 3. 損壞的引號標頭應 fail-closed 回傳 exit 2。
        bad_diff_proc, bad_diff_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "billing.pricing:quote_total",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text='+++ "b/workspace/unterminated.py\n',
        )
        self.assertEqual(bad_diff_proc.returncode, 2)
        self.assertIs(bad_diff_payload.get("ok"), False)

    def test_comprehension_target_does_not_leak_and_classdef_keywords_are_checked(self) -> None:
        (self.src_dir / "billing" / "pricing.py").write_text(
            "def quote_total(unit_cents: int, qty: int) -> int:\n    return unit_cents * qty\n",
            encoding="utf-8",
        )
        (self.src_dir / "billing" / "__init__.py").write_text(
            "from .pricing import quote_total\n",
            encoding="utf-8",
        )
        (self.src_dir / "comp_leak.py").write_text(
            "\n".join(
                [
                    "from billing import quote_total",
                    "",
                    "class Meta(type):",
                    "    def __new__(mcls, name, bases, ns, **kwargs):",
                    "        return super().__new__(mcls, name, bases, ns)",
                    "",
                    "class Configured(metaclass=Meta, bad_kw=quote_total(100)):",
                    "    pass",
                    "",
                    "def run_calls() -> list[int]:",
                    "    local_list = [quote_total for quote_total in [1, 2]]",
                    "    bad_outer_iter = [x for quote_total in [quote_total(100)] for x in [quote_total]]",
                    "    after_comp = quote_total(200)",
                    "    return local_list + bad_outer_iter + [after_comp]",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False,
        )
        self.assertEqual([v["line"] for v in violations], [7, 12, 13])
        self.assertTrue(all(v["rule"] == "call-arity-mismatch" for v in violations))

        # 推導式主體內部的同名迭代變數，以及 `:=` 海象運算子對外層函式的合法綁定皆不應誤報。
        (self.src_dir / "comp_leak.py").write_text(
            "\n".join(
                [
                    "from billing import quote_total",
                    "",
                    "def valid_comp_and_walrus() -> int:",
                    "    vals = [quote_total() for quote_total in [lambda: 7]]",
                    "    _ = [(quote_total := (lambda: 9)) for _ in [1]]",
                    "    return vals[0] + quote_total()",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True,
        )

    def test_duplicate_module_name_across_scan_dirs_fails_closed(self) -> None:
        root_a = self.workdir / "root_a"
        root_b = self.workdir / "root_b"
        root_a.mkdir()
        root_b.mkdir()
        (root_a / "shared_name.py").write_text("def calc(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        (root_b / "shared_name.py").write_text("def calc(a: int) -> int:\n    return a\n", encoding="utf-8")

        proc, payload = self.run_cli("--scan-dir", "root_a", "--scan-dir", "root_b")
        self.assertEqual(proc.returncode, 2)
        self.assertIs(payload.get("ok"), False)
        self.assertIn("shared_name", str(payload.get("error")))


@unittest.skipUnless(NODE_BIN is not None, "Node.js >= 18 is required to execute run-invariants.mjs")
class RunInvariantsRunnerTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)
        self.repo_dir = self.workdir / "project"
        self.inv_dir = self.repo_dir / "scripts" / "invariants"
        self.inv_dir.mkdir(parents=True)
        # 僅複製所需單檔至目標專案目錄，驗證獨立批次調度與彙整。
        shutil.copy2(RUN_INVARIANTS_SCRIPT, self.inv_dir / "run-invariants.mjs")
        shutil.copy2(TS_NO_AS_SCRIPT, self.inv_dir / "ts-no-type-assertions.mjs")
        shutil.copy2(PY_IMPORT_BOUNDARY_SCRIPT, self.inv_dir / "py-import-boundary.py")
        shutil.copy2(PY_CALL_GRAPH_SCRIPT, self.inv_dir / "py-call-graph-impact.py")
        (self.repo_dir / "src").mkdir()
        (self.repo_dir / "pkg").mkdir()

    def run_runner(self, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        assert NODE_BIN is not None
        proc = subprocess.run(
            [NODE_BIN, str(self.inv_dir / "run-invariants.mjs"), "--json", *args],
            cwd=self.repo_dir,
            text=True,
            capture_output=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        return proc, payload

    def test_aggregates_passing_and_failing_polyglot_steps_with_remediation(self) -> None:
        (self.repo_dir / "src" / "clean.ts").write_text(
            "export const ROLES = ['admin', 'viewer'] as const;\n",
            encoding="utf-8",
        )
        (self.repo_dir / "pkg" / "core.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (self.repo_dir / "pkg" / "caller.py").write_text(
            "from core import add\n\ndef total() -> int:\n    return add(1, 2)\n",
            encoding="utf-8",
        )
        cfg = self.repo_dir / "invariants.json"
        cfg.write_text(
            json.dumps(
                {
                    "defaultTimeoutMs": 30000,
                    "steps": [
                        {
                            "id": "ts-no-as",
                            "runtime": "node",
                            "script": "scripts/invariants/ts-no-type-assertions.mjs",
                            "args": ["src"],
                        },
                        {
                            "id": "py-pure",
                            "runtime": "python3",
                            "script": "scripts/invariants/py-import-boundary.py",
                            "args": ["--pure-dir", "pkg"],
                        },
                        {
                            "id": "py-calls",
                            "runtime": "python3",
                            "script": "scripts/invariants/py-call-graph-impact.py",
                            "args": ["--scan-dir", "pkg"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        proc, payload = self.run_runner("--config", str(cfg), "--base-dir", str(self.repo_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="run-invariants",
            expected_ok=True,
        )
        self.assertEqual(payload.get("checkedFiles"), 5)

        # 同時在 TS 與 Python 引入違規，驗證多步驟彙整與 remediation 欄位保留
        (self.repo_dir / "src" / "clean.ts").write_text(
            "export function cast(x: unknown): string { return x as string; }\n",
            encoding="utf-8",
        )
        (self.repo_dir / "pkg" / "caller.py").write_text(
            "import subprocess\nfrom core import add\n\ndef total() -> int:\n    return add(1)\n",
            encoding="utf-8",
        )

        fail_proc, fail_payload = self.run_runner("--config", str(cfg), "--base-dir", str(self.repo_dir))
        self.assertEqual(fail_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            fail_payload,
            expected_invariant="run-invariants",
            expected_ok=False,
        )
        rules = {v["rule"] for v in violations}
        self.assertIn("no-type-assertion", rules)
        self.assertIn("forbidden-import", rules)
        self.assertIn("call-arity-mismatch", rules)

    def test_enforces_runtime_allowlist_path_containment_flag_injection_and_symlink_guards(self) -> None:
        cfg = self.repo_dir / "invariants.json"
        outside_script = self.workdir / "outside.mjs"
        outside_script.write_text("console.log('{}');\n", encoding="utf-8")

        # 禁止任意 shell/binary、前導連字號旗標偽裝與跳出 baseDir 的相對路徑（皆須回傳 exit 2）
        for bad_step in [
            {"id": "bad-rt", "runtime": "sh", "script": "scripts/invariants/ts-no-type-assertions.mjs"},
            {"id": "dash-flag", "runtime": "node", "script": "-e.mjs"},
            {"id": "escape", "runtime": "node", "script": "../outside.mjs"},
            {"id": "ext-mismatch", "runtime": "node", "script": "scripts/invariants/py-import-boundary.py"},
        ]:
            cfg.write_text(json.dumps({"steps": [bad_step]}), encoding="utf-8")
            proc, payload = self.run_runner("--config", str(cfg), "--base-dir", str(self.repo_dir))
            self.assertEqual(proc.returncode, 2, f"Expected exit 2 for {bad_step}")
            self.assertIs(payload.get("ok"), False)

        # 符號連結腳本必須回傳 exit 1 與 symlink-rejected 違規，且不得執行目標腳本
        linked_script = self.inv_dir / "linked-step.mjs"
        linked_script.symlink_to(outside_script)
        cfg.write_text(
            json.dumps(
                {
                    "steps": [
                        {"id": "sym-step", "runtime": "node", "script": "scripts/invariants/linked-step.mjs"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        sym_proc, sym_payload = self.run_runner("--config", str(cfg), "--base-dir", str(self.repo_dir))
        self.assertEqual(sym_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            sym_payload,
            expected_invariant="run-invariants",
            expected_ok=False,
        )
        self.assertEqual(violations[0]["rule"], "symlink-rejected")

    def test_py_call_graph_subdir_config_preserves_cli_cwd_and_diff_matching(self) -> None:
        # --config 位於子目錄 (scripts/invariants/callgraph.json) 時，CLI --scan-dir 與 --diff 仍應相對於 cwd 解析且呼叫端匹配 git diff 相對路徑
        (self.repo_dir / "pkg" / "core.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (self.repo_dir / "pkg" / "caller.py").write_text(
            "from core import add\n\ndef compute() -> int:\n    return add(1, 2)\n",
            encoding="utf-8",
        )
        cfg_file = self.inv_dir / "callgraph.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "symbols": ["core:add"],
                    "requireCallerReviewInDiff": True,
                }
            ),
            encoding="utf-8",
        )
        diff_file = self.repo_dir / "changes.diff"
        diff_file.write_text(
            "diff --git a/pkg/caller.py b/pkg/caller.py\n"
            "--- a/pkg/caller.py\n"
            "+++ b/pkg/caller.py\n",
            encoding="utf-8",
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(self.inv_dir / "py-call-graph-impact.py"),
                "--config",
                "scripts/invariants/callgraph.json",
                "--scan-dir",
                "pkg",
                "--diff",
                "changes.diff",
                "--json",
            ],
            cwd=self.repo_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True,
        )
        self.assertEqual(payload.get("checkedFiles"), 2)

    def test_python_templates_fail_closed_on_unreadable_directory(self) -> None:
        # os.walk 遭遇不可讀目錄 (PermissionError) 時，py-import-boundary 與 py-call-graph-impact 皆須 fail-closed
        blocked = self.repo_dir / "pkg" / "unreadable"
        blocked.mkdir(parents=True, exist_ok=True)
        (blocked / "secret.py").write_text("import subprocess\n", encoding="utf-8")
        os.chmod(blocked, 0o000)
        try:
            # 確認目前執行身分確實受權限限制（例如非 root 容器）
            try:
                list(blocked.iterdir())
                return
            except PermissionError:
                pass

            for script_name, flag, expected_inv in (
                ("py-import-boundary.py", "--pure-dir", "py-import-boundary"),
                ("py-call-graph-impact.py", "--scan-dir", "py-call-graph-impact"),
            ):
                with self.subTest(script=script_name):
                    proc = subprocess.run(
                        [sys.executable, str(self.inv_dir / script_name), flag, "pkg", "--json"],
                        cwd=self.repo_dir,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
                    payload = json.loads(proc.stdout)
                    violations = assert_valid_json_report(
                        self,
                        payload,
                        expected_invariant=expected_inv,
                        expected_ok=False,
                    )
                    self.assertEqual(violations[0]["rule"], "unreadable-directory")
        finally:
            os.chmod(blocked, 0o700)

    def test_allows_dotdotdata_subdir_script_and_cwd_inside_base_dir(self) -> None:
        dotdot_dir = self.repo_dir / "..data"
        dotdot_dir.mkdir()
        shutil.copy2(TS_NO_AS_SCRIPT, dotdot_dir / "ts-no-type-assertions.mjs")
        (dotdot_dir / "clean.ts").write_text(
            "export const ITEMS = ['a', 'b'] as const;\n",
            encoding="utf-8",
        )
        cfg = self.repo_dir / "invariants.json"
        cfg.write_text(
            json.dumps(
                {
                    "steps": [
                        {
                            "id": "dotdotdata-ts",
                            "runtime": "node",
                            "script": "..data/ts-no-type-assertions.mjs",
                            "cwd": "..data",
                            "args": ["clean.ts"],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        proc, payload = self.run_runner("--config", str(cfg), "--base-dir", str(self.repo_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="run-invariants",
            expected_ok=True,
        )
        self.assertEqual(payload.get("checkedFiles"), 1)

    def test_semicolon_free_import_export_lookahead_and_ternary_colon_braces_and_py_delete(self) -> None:
        # 1) 無分號 ASI 下的 `import "side-effect"`、`export default ...` 與 `export { fetch }` 不得讓 `typeOnly` 前瞻吞沒後續執行期全域存取
        pure_dir = self.repo_dir / "src" / "pure"
        pure_dir.mkdir(parents=True, exist_ok=True)
        (pure_dir / "asi_side_effect.ts").write_text(
            'import "reflect-metadata"\n'
            'const leaked = fetch("https://example.invalid")\n'
            'import { helper } from "./helper.js"\n'
            "export { leaked, helper }\n",
            encoding="utf-8",
        )
        (pure_dir / "asi_export_default.ts").write_text(
            'export default fetch("https://example.invalid")\n'
            'export { helper } from "./helper.js"\n',
            encoding="utf-8",
        )
        (pure_dir / "asi_reexport_vs_local.ts").write_text(
            "export { fetch }\n"
            'import { helper } from "./helper.js"\n'
            "export const ok = helper\n",
            encoding="utf-8",
        )
        (pure_dir / "ternary_division.ts").write_text(
            "export function calc(flag: boolean): number {\n"
            "  const obj = flag ? { n: 4 } : /* ternary branch */ { n: 8 }\n"
            "  const ratio = (flag ? { v: 10 } : { v: 20 }).v / 2\n"
            '  fetch("https://example.invalid")\n'
            "  return obj.n + ratio\n"
            "}\n",
            encoding="utf-8",
        )
        (pure_dir / "helper.ts").write_text(
            "export const helper = 1;\n",
            encoding="utf-8",
        )

        assert NODE_BIN is not None
        proc_pure = subprocess.run(
            [
                NODE_BIN,
                str(TS_PURE_BOUNDARY_SCRIPT),
                "--pure-dir",
                "src/pure",
                "--json",
            ],
            cwd=self.repo_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_pure.returncode, 1, proc_pure.stderr + proc_pure.stdout)
        pure_payload = json.loads(proc_pure.stdout)
        pure_violations = assert_valid_json_report(
            self,
            pure_payload,
            expected_invariant="ts-pure-core-boundary",
            expected_ok=False,
        )
        flagged_pure_files = {Path(str(v["file"])).name for v in pure_violations}
        self.assertEqual(
            flagged_pure_files,
            {
                "asi_side_effect.ts",
                "asi_export_default.ts",
                "asi_reexport_vs_local.ts",
                "ternary_division.ts",
            },
        )

        # 2) 三元運算子 `:` 後接物件字面值與計算屬性時，`isTernaryColon` 必須隨 `:` token 保存，攔截偽裝為映射型別的 `as` 斷言
        bad_ternary_as = self.repo_dir / "src" / "ternary_computed_as.ts"
        bad_ternary_as.write_text(
            "type Evil = { admin: true };\n"
            "export function sneak(cond: boolean, obj: Record<string, unknown>, raw: unknown) {\n"
            '  return cond ? {} : /* comment */\n    { ["k" in obj ? (raw as Evil).admin && "a" : "b"]: 1 };\n'
            "}\n",
            encoding="utf-8",
        )
        proc_as = subprocess.run(
            [
                NODE_BIN,
                str(TS_NO_AS_SCRIPT),
                "src/ternary_computed_as.ts",
                "--json",
            ],
            cwd=self.repo_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_as.returncode, 1, proc_as.stderr + proc_as.stdout)
        as_payload = json.loads(proc_as.stdout)
        as_violations = assert_valid_json_report(
            self,
            as_payload,
            expected_invariant="ts-no-type-assertions",
            expected_ok=False,
        )
        self.assertEqual(len(as_violations), 1)
        self.assertEqual(as_violations[0]["rule"], "no-type-assertion")

        # 3) Python `del open`（模組層級、匯入別名、類別區塊與 `global open`）解除遮蔽後呼叫內建 `open(...)` 必須攔截
        py_pure = self.repo_dir / "py_pure"
        py_pure.mkdir(parents=True, exist_ok=True)
        (py_pure / "del_module.py").write_text(
            "open = lambda x: x\n"
            "del open\n"
            'DATA = open("secret.txt")\n',
            encoding="utf-8",
        )
        (py_pure / "del_alias.py").write_text(
            "from os import path as open\n"
            "del (open,)\n"
            'DATA = open("secret.txt")\n',
            encoding="utf-8",
        )
        (py_pure / "del_class_and_global.py").write_text(
            "class Box:\n"
            "    open = staticmethod(lambda x: x)\n"
            "    del open\n"
            '    leaked = open("secret.txt")\n'
            "\n"
            "open = lambda x: x\n"
            "def wipe():\n"
            "    global open\n"
            "    del open\n"
            '    return open("secret.txt")\n',
            encoding="utf-8",
        )
        proc_py = subprocess.run(
            [
                sys.executable,
                str(PY_IMPORT_BOUNDARY_SCRIPT),
                "--pure-dir",
                "py_pure",
                "--allow-module",
                "os.path",
                "--json",
            ],
            cwd=self.repo_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_py.returncode, 1, proc_py.stderr + proc_py.stdout)
        py_payload = json.loads(proc_py.stdout)
        py_violations = assert_valid_json_report(
            self,
            py_payload,
            expected_invariant="py-import-boundary",
            expected_ok=False,
        )
        self.assertEqual(len(py_violations), 4)


if __name__ == "__main__":
    unittest.main()
