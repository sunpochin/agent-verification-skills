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
import time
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


    def test_flags_as_identifier_and_generic_callable_assertion_targets(self) -> None:
        # #11: identifier named `as` as assertion operand; #12: generic callable `<T>() => T` target.
        bad = self.workdir / "as_ident_and_generic.ts"
        bad.write_text(
            "\n".join(
                [
                    "const as = 1;",
                    "const x = as as number;",
                    "const y = 10 * as as number;",
                    "const f = (() => 1) as <T>() => T;",
                    "export default as as number;",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(bad))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual([v["line"] for v in violations], [2, 3, 4, 5])

        # Valid uses of `as` identifier/method/generic method must pass cleanly.
        clean = self.workdir / "clean_as_uses.ts"
        clean.write_text(
            "\n".join(
                [
                    'import * as as from "node:path";',
                    'export * as asNs from "node:path";',
                    "const asVal = 1;",
                    "const ratio = asVal / 2;",
                    "class Holder {",
                    "  x = 1",
                    "  public async as<T>(v: T): Promise<T> { return v; }",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker(str(clean))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-no-type-assertions", expected_ok=True
        )

    def test_decodes_unquoted_supplementary_unicode_diff_paths(self) -> None:
        # #13: Git core.quotePath=false emits raw astral characters inside C-quoted headers.
        diff_text = "\n".join(
            [
                'diff --git "a/😀\\".ts" "b/😀\\".ts"',
                "new file mode 100644",
                '--- /dev/null',
                '+++ "b/😀\\".ts"',
                "@@ -0,0 +1,2 @@",
                "+const raw: unknown = 1;",
                "+const n = raw as number;",
            ]
        )
        proc, payload = self.run_checker("--stdin-diff", stdin_text=diff_text)
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["file"], '😀".ts')
        self.assertEqual(violations[0]["line"], 2)

    def test_contextual_of_division_and_asi_block_do_not_hide_assertions(self) -> None:
        # #14 (sibling) & #16 (sibling): `of` variable division and `raw as (number)\n{ ... }`.
        bad = self.workdir / "of_and_asi_block.ts"
        bad.write_text(
            "\n".join(
                [
                    "const of = 10;",
                    "const raw: unknown = 2;",
                    "const x = of / (raw as number) / 2;",
                    "async function g() {",
                    "  for (let i = await of / (raw as number) / 2; i < 1; i++) {}",
                    "  for (const item of await of / (raw as number) / 2) { void item; }",
                    "}",
                    "const y = raw as (number)",
                    "{ console.log(y); }",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(str(bad))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual([v["line"] for v in violations], [3, 5, 6, 8])

    def test_ecmascript_line_terminators_in_comments_strings_and_crlf_lines(self) -> None:
        # 驗證單行註解在 CR、U+2028、U+2029 處結束，未跳脫 CR 可中斷字串，且合法 ES2019 字串內 U+2028/U+2029 不誤拆。
        bad = self.workdir / "terminators.ts"
        bad.write_bytes(
            (
                "// cmt\rconst a = x as User;\r\n"
                "// ls\u2028const b = y as Admin;\n"
                "// ps\u2029const c = z as Owner;\n"
                'const s1 = "unterminated\rconst d = w as Guest;\n'
                "const s2 = 'unterminated\rconst e = q as Role;\n"
            ).encode("utf-8")
        )
        proc, payload = self.run_checker(str(bad))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual([v["line"] for v in violations], [2, 4, 6, 8, 10])

        clean = self.workdir / "clean_es2019.ts"
        clean.write_bytes(
            (
                'export const ok1 = "a\u2028raw as Fake";\r\n'
                "export const ok2 = 'b\u2029raw as Fake';\r\n"
                "export const ok3 = ok1 as const;\r\n"
            ).encode("utf-8")
        )
        ok_proc, ok_payload = self.run_checker(str(clean))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-no-type-assertions", expected_ok=True
        )

    def test_rejects_symlinked_diff_file_and_symlink_ancestors(self) -> None:
        outside_dir = self.workdir / "outside"
        outside_dir.mkdir()
        diff_real = outside_dir / "change.diff"
        diff_real.write_text(
            "--- a/src/app.ts\n+++ b/src/app.ts\n@@ -1,0 +1,1 @@\n+const x = y as User;\n",
            encoding="utf-8",
        )
        (outside_dir / "target.ts").write_text("export const a = 1;\n", encoding="utf-8")
        real_sibling = self.workdir / "real_sibling.ts"
        real_sibling.write_text("export const b = 2;\n", encoding="utf-8")

        link_dir = self.workdir / "link_dir"
        link_dir.symlink_to(outside_dir)
        link_diff = self.workdir / "linked.diff"
        link_diff.symlink_to(diff_real)

        for args in (
            ("--diff", str(link_diff)),
            ("--diff", str(link_dir / "change.diff")),
            (str(link_dir / "target.ts"),),
            (str(link_dir / ".." / "real_sibling.ts"),),
        ):
            proc, payload = self.run_checker(*args)
            self.assertEqual(proc.returncode, 1, f"Expected symlink rejection for {args}: {proc.stdout}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
            )
            self.assertEqual(violations[0]["rule"], "symlink-rejected")
            self.assertTrue(payload["skippedSymlinks"])

    def test_diff_line_mapping_survives_embedded_ls_ps_and_bare_cr(self) -> None:
        assert NODE_BIN is not None
        cases = [
            (
                "ls-comment",
                b"+++ b/src/a.ts\n@@ -0,0 +1,1 @@\n+const x = 1; // c\xe2\x80\xa8const y = raw as User;\n",
                1,
            ),
            (
                "ps-comment",
                b"+++ b/src/a.ts\n@@ -0,0 +1,1 @@\n+const x = 1; // c\xe2\x80\xa9const y = raw as User;\n",
                1,
            ),
            (
                "bare-cr-comment",
                b"+++ b/src/a.ts\n@@ -0,0 +1,1 @@\n+const x = 1; // c\rconst y = raw as User;\n",
                1,
            ),
            (
                "ls-in-string-next-line",
                b'+++ b/src/a.ts\n@@ -1,0 +1,2 @@\n+const s = "a\xe2\x80\xa8b";\n+const y = raw as User;\n',
                2,
            ),
        ]
        for name, raw_diff, expected_line in cases:
            stdin_proc = subprocess.run(
                [NODE_BIN, str(self.copied_script), "--json", "--stdin-diff"],
                input=raw_diff,
                capture_output=True,
                check=False,
            )
            self.assertEqual(stdin_proc.returncode, 1, f"{name} stdin: {stdin_proc.stdout} {stdin_proc.stderr}")
            stdin_payload = json.loads(stdin_proc.stdout.decode("utf-8"))
            stdin_violations = assert_valid_json_report(
                self, stdin_payload, expected_invariant="ts-no-type-assertions", expected_ok=False
            )
            self.assertEqual(
                [(v["rule"], v["line"]) for v in stdin_violations],
                [("no-type-assertion", expected_line)],
                name,
            )

            diff_path = self.workdir / f"{name}.diff"
            diff_path.write_bytes(raw_diff)
            file_proc = subprocess.run(
                [NODE_BIN, str(self.copied_script), "--json", "--diff", str(diff_path)],
                capture_output=True,
                check=False,
            )
            self.assertEqual(file_proc.returncode, 1, f"{name} file: {file_proc.stdout} {file_proc.stderr}")
            file_payload = json.loads(file_proc.stdout.decode("utf-8"))
            file_violations = assert_valid_json_report(
                self, file_payload, expected_invariant="ts-no-type-assertions", expected_ok=False
            )
            self.assertEqual(
                [(v["rule"], v["line"]) for v in file_violations],
                [("no-type-assertion", expected_line)],
                name,
            )

    def test_type_alias_state_resets_inside_callbacks_and_nested_delimiters(self) -> None:
        cases = [
            (
                "describe_callback_semi",
                'describe("suite", () => {\n  type Row = { id: string };\n  const r = { id: "1" } as Row;\n});\n',
                [("no-type-assertion", 3)],
            ),
            (
                "map_callback_asi",
                "items.map(() => {\n  type Foo = { a: number }\n  return { a: 1 } as Foo;\n});\n",
                [("no-type-assertion", 3)],
            ),
            (
                "bracket_and_paren_nested",
                "const arr = [(() => {\n  type Item = { v: number };\n  return { v: 1 } as Item;\n})()];\n",
                [("no-type-assertion", 3)],
            ),
            (
                "closing_brace_drops_below_base_depth",
                "const f = (x: unknown) => { type T = { a: number } }\nconst y = { a: 1 } as any;\n",
                [("no-type-assertion", 2)],
            ),
        ]
        for name, src, expected in cases:
            f = self.workdir / f"{name}.ts"
            f.write_text(src, encoding="utf-8")
            proc = subprocess.run(
                [NODE_BIN, str(self.copied_script), "--json", str(f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            payload = json.loads(proc.stdout)
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
            )
            self.assertEqual([(v["rule"], v["line"]) for v in violations], expected, name)

        clean = self.workdir / "callback_mapped_type_clean.ts"
        clean.write_text(
            'describe("suite", () => {\n  type Mapped<U> = { [K in keyof U as string]: number };\n  return 1;\n});\n',
            encoding="utf-8",
        )
        clean_proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(clean)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean_proc.returncode, 0, clean_proc.stdout + clean_proc.stderr)
        assert_valid_json_report(
            self, json.loads(clean_proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=True
        )

    def test_expression_braces_and_uppercase_ts_extensions(self) -> None:
        cases = [
            ("spread_object", "const x = { ...{ a: 1 } as Foo };\n", [("no-type-assertion", 1)]),
            ("spread_array", "const x = [...{ a: 1 } as Foo];\n", [("no-type-assertion", 1)]),
            ("func_expr", "const f = function() {} as Foo;\n", [("no-type-assertion", 1)]),
            ("async_gen_func_expr", "const f = async function* gen() {} as Foo;\n", [("no-type-assertion", 1)]),
            (
                "func_expr_object_return_type",
                "const f = function(): { a: number } { return { a: 1 }; } as Foo;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_arrow_return_type",
                "const f = function(): (x: number) => { a: number } { return (x) => ({ a: x }); } as Foo;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_in_obj_literal_return_type",
                "const o = { a: function(): { x: number } { return { x: 1 }; } as any };\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_type_predicate_return",
                "const f = function(x: unknown): x is { a: number } { return true; } as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_asserts_predicate_return",
                "const f = function(x: unknown): asserts x is { a: number } {} as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_union_return",
                'const f = function(): string | { a: number } { return "x"; } as any;\n',
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_intersection_return",
                "const f = function(): { a: 1 } & { b: 2 } { return { a: 1, b: 2 }; } as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_paren_object_return",
                "const f = function(): ({ a: number }) { return { a: 1 }; } as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_keyof_object_return",
                'const f = function(): keyof { a: number } { return "a"; } as any;\n',
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_conditional_return",
                "const f = function<T>(): T extends string ? { a: 1 } : { b: 2 } { return { a: 1 }; } as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_generic_return",
                "const f = function(): Map<string, { a: number }> { return new Map(); } as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_readonly_array_return",
                "const f = function(): readonly { a: number }[] { return []; } as any;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_conditional_extends_obj_in_obj",
                "const o = { a: function<T>(): T extends { x: 1 } ? { a: 1 } : { b: 2 } { return { a: 1 }; } as any };\n",
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_generic_default_type_param",
                'const f = function<T = { a: 1 }, U = string>(x: T): { y: T; u: U } { return { y: x, u: "" }; } as any;\n',
                [("no-type-assertion", 1)],
            ),
            (
                "func_expr_mapped_return_plus_outer_as",
                "const o = { a: function<T>(): { [K in keyof T as string]: number } { return {}; } as any };\n",
                [("no-type-assertion", 1)],
            ),
            (
                "obj_prop_ternary_paren_value_as",
                "const o = { k: cond ? (foo()) : { a: 1 } as any };\n",
                [("no-type-assertion", 1)],
            ),
            ("relational_lt_regex_obj_as", "const x = a < { re: /}>/ } as any;\n", [("no-type-assertion", 1)]),
            (
                "relational_lt_regex_obj_div_as",
                "const x = a < { re: /}>/ } / (y as any) / 2;\n",
                [("no-type-assertion", 1)],
            ),
            (
                "relational_lt_comma_div_as",
                "const x = f(a < { b: 1 }, c / d > e) as any;\n",
                [("no-type-assertion", 1)],
            ),
            ("class_expr_with_as_method", "const C = class { as() {} } as any;\n", [("no-type-assertion", 1)]),
            (
                "class_expr_extends_generic",
                "const C = class extends Base<T> { as(x: number) { return x; } } as any;\n",
                [("no-type-assertion", 1)],
            ),
            ("relational_lt_object", "const x = a < { b: 1 } as boolean;\n", [("no-type-assertion", 1)]),
            ("relational_lt_in_call", "const x = f(a < { b: 1 } as boolean, c);\n", [("no-type-assertion", 1)]),
        ]
        for name, src, expected in cases:
            f = self.workdir / f"{name}.ts"
            f.write_text(src, encoding="utf-8")
            proc = subprocess.run(
                [NODE_BIN, str(self.copied_script), "--json", str(f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            payload = json.loads(proc.stdout)
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-no-type-assertions", expected_ok=False
            )
            self.assertEqual([(v["rule"], v["line"]) for v in violations], expected, name)

        clean_cases = [
            ("generic_mapped", "type T = Foo<{ [K in keyof U as string]: 1 }>;\n"),
            ("generic_map_arrow", "type M = Map<{ [K in keyof U as string]: 1 }, (x: number) => void>;\n"),
            ("generic_block_comment_slash", "type T = Foo<{ a: string /* a/b */ }>;\n"),
            ("generic_map_block_comment_slash", "type M = Map<{ a: string /* a/b */ }, string /* c/d */>;\n"),
            ("func_decl_obj_return_regex", "function foo(): { a: number } { return { a: 1 }; }\n/x as any/.test(s);\n"),
            (
                "func_overload_obj_return_regex",
                "function foo(): { a: number };\nfunction foo() { return { a: 1 }; }\n/x as any/.test(s);\n",
            ),
            (
                "func_asi_overload_before_const",
                "declare function foo(): { a: number }\nconst x = { a: 1 };\n",
            ),
            (
                "obj_method_mapped_return_type",
                "const o = { m(): { [K in keyof T as string]: number } { return {}; } };\n",
            ),
            ("export_default_decl_regex", "export default function() {}\n/foo as any/.test(s);\n"),
            ("class_decl_regex", "class C {}\n/foo as any/.test(s);\n"),
        ]
        for name, src in clean_cases:
            f = self.workdir / f"{name}.ts"
            f.write_text(src, encoding="utf-8")
            proc = subprocess.run(
                [NODE_BIN, str(self.copied_script), "--json", str(f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stdout} {proc.stderr}")
            assert_valid_json_report(
                self, json.loads(proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=True
            )

        # 驗證大寫副檔名 `.TS` / `.TSX` 在目錄掃描與 diff 掃描中皆不會繞過檢查。
        upper_dir = self.workdir / "upper_ext"
        upper_dir.mkdir()
        (upper_dir / "A.TS").write_text("const a = x as any;\n", encoding="utf-8")
        (upper_dir / "B.TSX").write_text("const b = y as any;\n", encoding="utf-8")
        walk_proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(upper_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(walk_proc.returncode, 1, walk_proc.stdout + walk_proc.stderr)
        walk_violations = assert_valid_json_report(
            self, json.loads(walk_proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual(len(walk_violations), 2)

        upper_diff = (
            "+++ b/src/A.TS\n@@ -0,0 +1,1 @@\n+const a = x as any;\n"
            "+++ b/src/B.TSX\n@@ -0,0 +1,1 @@\n+const b = y as any;\n"
        )
        diff_proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", "--stdin-diff"],
            input=upper_diff,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(diff_proc.returncode, 1, diff_proc.stdout + diff_proc.stderr)
        diff_violations = assert_valid_json_report(
            self, json.loads(diff_proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual(len(diff_violations), 2)

    def test_class_property_key_and_type_literal_expr_end_keep_assertion_detection(self) -> None:
        # 驗證物件屬性鍵 `class` 不會誤判為 `class_body`，且 `as` / `satisfies` 型別字面值閉合 `}` 保留後續斷言語境。
        src = (
            "const o = { class: { x: 1 } as unknown };\n"
            "const o2 = { class() { return { x: 1 } as unknown; } };\n"
            "const s = 10 satisfies {} as unknown;\n"
            "type X = { a: number };\n"
            "class Base { a = 1; }\n"
            "const C = class extends Base { b = 2; };\n"
            "export { o, o2, s, C };\n"
            "export type { X };\n"
        )
        target = self.workdir / "class_and_type_body.ts"
        target.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, json.loads(proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual(sorted(v["line"] for v in violations), [1, 2, 3])

        diff_input = (
            "--- a/src/sample.ts\n"
            "+++ b/src/sample.ts\n"
            "@@ -1,3 +1,3 @@\n"
            " const x = raw as {\n"
            "   a: number\n"
            "-}\n"
            "+} as unknown;\n"
        )
        diff_proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", "--stdin-diff"],
            input=diff_input,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(diff_proc.returncode, 1, diff_proc.stdout + diff_proc.stderr)
        diff_violations = assert_valid_json_report(
            self, json.loads(diff_proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual([v["line"] for v in diff_violations], [3])

    def test_escaped_class_name_heritage_comparison_arrow_and_keyof_type_exprs(self) -> None:
        # 驗證 Unicode 跳脫類別名、extends 內比較運算子、箭頭函式主體與 `keyof`/函式型別字面值皆維持正確語境。
        src = (
            "class \\u0046oo { async as(x: number): Promise<number> { return x; } }\n"
            "const c1 = class \\u0046oo {} as unknown;\n"
            "const c2 = class extends getBase(1 > 0) {} as unknown;\n"
            "const c3 = class extends Bases[1 > 0 ? 0 : 1] {} as unknown;\n"
            "const fn1 = () => { return 1; } as unknown;\n"
            "const fn2 = (): { a: number } => { return { a: 1 }; } as unknown;\n"
            'const k1 = "a" satisfies keyof { a: number } as string;\n'
            "const fn3 = (() => ({ a: 1 })) satisfies () => { a: number } as unknown;\n"
            "type F<T> = () => { a: T };\n"
            "export { c1, c2, c3, fn1, fn2, k1, fn3 };\n"
            "export type { F };\n"
        )
        target = self.workdir / "round1_ts_as_edges.ts"
        target.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, json.loads(proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual(sorted(v["line"] for v in violations), [2, 3, 4, 5, 6, 7, 8])

    def test_arrow_labels_asi_type_compound_keyof_and_class_generic_type_body(self) -> None:
        # 驗證 label/case/default 冒號、跨行 ASI `type\nfn =`、複合 `as`/`satisfies keyof` 皆保留斷言語境，且類別泛型內物件型別不誤判為 class_body。
        src = (
            "label: () => { return 1; } as unknown;\n"
            "switch (1) { case 1: () => { return 1; } as unknown; default: () => { return 2; } as unknown; }\n"
            "const a = type\n"
            "fn = () => { return 1; } as unknown;\n"
            'const k1 = "a" satisfies "b" | keyof { a: number } as unknown;\n'
            'const k2 = "a" satisfies string extends number ? never : keyof { a: number } as unknown;\n'
            "class Foo<T extends { [K in keyof Obj as string]: number }> { x = 1; }\n"
            "export { a, k1, k2, Foo };\n"
        )
        target = self.workdir / "round2_ts_as_edges.ts"
        target.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, json.loads(proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual(sorted(v["line"] for v in violations), [1, 2, 2, 4, 5, 6])

    def test_shift_comparison_braces_and_trailing_backslash_regex_escape(self) -> None:
        # 驗證 `>` / `>>` / `>>>` 後的 `{` 視為執行期物件字面值，泛型標頭維持正確類別，且正規表示式尾端反斜線不跨行吞字。
        src = (
            "declare const a: number;\n"
            "declare const b: number;\n"
            "const c1 = a > { valueOf() { return 1; } } as any;\n"
            "const c2 = a >> { valueOf() { return 1; } } as any;\n"
            "const c3 = a >>> { valueOf() { return 1; } } as any;\n"
            "const c4 = a > { k: 1, m: { n: 1 as unknown } };\n"
            "const c5 = a >> { k: 1, m: { n: 1 as unknown } };\n"
            "const c6 = a >>> { k: 1, m: { n: 1 as unknown } };\n"
            "const c7 = (a < b) > { k: 1 } as any;\n"
            "const c8 = a < b >> { k: 1 } as any;\n"
            "const re1 = 1 /\\\n"
            "  (1 as number);\n"
            "const re2 = /abc\\\n"
            "  (1 as number);\n"
            "interface Box<T> { x: string; }\n"
            "interface DeepBox<T extends Array<string>> { x: T; }\n"
            "class Impl<T extends Array<string>> { m(): Array<Array<T>> { return []; } }\n"
            "function f<T>(x: T): Array<{ a: T }> { return [{ a: x }]; }\n"
            "export { c1, c2, c3, c4, c5, c6, c7, c8, re1, re2, Impl, f };\n"
            "export type { Box, DeepBox };\n"
        )
        target = self.workdir / "shift_and_regex_bs.ts"
        target.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, json.loads(proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        # 尾端反斜線緊接換行時 `scanRegexEnd` 退回 -1 不跨行吞字，因此後續 `as number` 仍會被攔截。
        self.assertEqual(sorted(v["line"] for v in violations), [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14])

        # 確認正規表示式尾端反斜線緊接檔案結尾時不會越界，並由詞法器 fail-closed 回報 `malformed-identifier-escape`。
        eof_target = self.workdir / "regex_bs_eof.ts"
        eof_target.write_text("const eof = 1 /\\", encoding="utf-8")
        eof_proc = subprocess.run(
            [NODE_BIN, str(self.copied_script), "--json", str(eof_target)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(eof_proc.returncode, 1, eof_proc.stdout + eof_proc.stderr)
        eof_violations = assert_valid_json_report(
            self, json.loads(eof_proc.stdout), expected_invariant="ts-no-type-assertions", expected_ok=False
        )
        self.assertEqual([(v["line"], v["rule"]) for v in eof_violations], [(1, "malformed-identifier-escape")])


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


    def test_contextual_of_division_and_asi_block_do_not_hide_side_effects(self) -> None:
        # #14 & #16: contextual `of` division and `fetch("x")\n{}` ASI separate block.
        (self.pure_dir / "bad.ts").write_text(
            "\n".join(
                [
                    "const of = 4;",
                    'const n = of / fetch("x") / 2;',
                    "async function run() {",
                    '  for (let i = await of / fetch("x") / 2; i < 1; i++) {}',
                    '  for (const item of await of / fetch("x") / 2) { void item; }',
                    "}",
                    'fetch("x")',
                    "{}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual([v["line"] for v in violations], [2, 4, 5, 7])
        self.assertTrue(all(v["rule"] == "forbidden-global" for v in violations))

        # True `for...of` regex literal must still be parsed as regex without crashing/false flags.
        (self.pure_dir / "bad.ts").unlink()
        (self.pure_dir / "clean_for_of.ts").write_text(
            "\n".join(
                [
                    'for (const m of [/fetch\\("x"\\)/, /process\\.env/]) { void m; }',
                    'for (const ch of "abc") { void ch; }',
                    "const obj = { fetch(url: string) { return url; } };",
                    "class Client {",
                    "  x = 1",
                    "  fetch(url: string) { return url; }",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
        )

    def test_preserves_dot_slash_relative_forbidden_import_target_across_subdirs(self) -> None:
        # #15: `./adapters` normalized to `adapters` must still match `../adapters/db.js` from subdir.
        adapters = self.pure_dir / "adapters"
        adapters.mkdir()
        (adapters / "db.ts").write_text("export const db = 1;\n", encoding="utf-8")

        sub = self.pure_dir / "sub"
        sub.mkdir()
        (sub / "index.ts").write_text(
            'import { db } from "../adapters/db.js";\nexport { db };\n',
            encoding="utf-8",
        )
        # Same-named subdir under `sub/adapters` should NOT match `./adapters` (which means `<pure_dir>/adapters`).
        sub_adapters = sub / "adapters"
        sub_adapters.mkdir()
        (sub_adapters / "local.ts").write_text("export const ok = 1;\n", encoding="utf-8")
        (sub / "clean.ts").write_text(
            'import { ok } from "./adapters/local.js";\nexport { ok };\n',
            encoding="utf-8",
        )

        proc, payload = self.run_checker(
            "--pure-dir", str(self.pure_dir), "--forbidden-imports", "./adapters"
        )
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["rule"], "forbidden-import")
        self.assertTrue(str(violations[0]["file"]).endswith("sub/index.ts"))

    def test_excludes_methods_and_interface_members_named_import(self) -> None:
        # #17: methods and interface/type members named `import(...)` are allowed; real dynamic import is flagged.
        (self.pure_dir / "ports.ts").write_text(
            "\n".join(
                [
                    "export interface ModulePort {",
                    "  import(name: string): unknown;",
                    "}",
                    "export type PortAlias = {",
                    "  import(name: string): unknown",
                    "};",
                    "export const port = {",
                    "  import(name: string) { return name; },",
                    "};",
                    "export class Loader {",
                    "  import(name: string) { return name; }",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
        )

        (self.pure_dir / "real_dynamic.ts").write_text(
            "\n".join(
                [
                    "export const holder = {",
                    "  import(name: string) { return name; },",
                    "  load(name: string) { return import(name); },",
                    "};",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(bad_proc.returncode, 1)
        violations = assert_valid_json_report(
            self, bad_payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["rule"], "non-literal-dynamic-import")
        self.assertEqual(violations[0]["line"], 3)

    def test_ecmascript_line_terminators_in_pure_core_lexer(self) -> None:
        bad = self.pure_dir / "terminators.ts"
        bad.write_bytes(
            (
                '// cmt\rimport "node:fs";\r\n'
                '// ls\u2028import "node:http";\n'
                '// ps\u2029import "node:net";\n'
                'const s1 = "unterminated\rconst a = fetch;\n'
                "const s2 = 'unterminated\rconst b = process;\n"
                "export { s1, s2, a, b };\n"
            ).encode("utf-8")
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual([v["line"] for v in violations], [2, 4, 6, 8, 10])
        self.assertEqual(
            [v["rule"] for v in violations],
            [
                "forbidden-import",
                "forbidden-import",
                "forbidden-import",
                "forbidden-global",
                "forbidden-global",
            ],
        )

        # ES2019 字串字面值內合法原始 U+2028/U+2029 不應被誤當成註解結尾而露出假匯入。
        clean_dir = self.workdir / "clean_pure"
        clean_dir.mkdir()
        (clean_dir / "ok.ts").write_bytes(
            (
                'export const msg1 = "line\u2028import \'node:fs\'";\r\n'
                "export const msg2 = 'line\u2029fetch(url)';\r\n"
            ).encode("utf-8")
        )
        ok_proc, ok_payload = self.run_checker("--pure-dir", str(clean_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
        )

    def test_blocks_percent_encoded_query_hash_and_unnormalized_allowed_imports(self) -> None:
        (self.pure_dir / "esm_bypass.ts").write_text(
            "\n".join(
                [
                    'import a from "./%2e%2e/adapters/db.js";',
                    'import b from "%2e%2e/adapters/db.js";',
                    'import c from "./foo%2f..%2f..%2fadapters/db.js";',
                    'import d from "./foo%5c..%5cadapters/db.js";',
                    'import e from "./safe.js%00.ts";',
                    'import f from "./broken%ZZ.js";',
                    'import g from "node:%66s";',
                    'import h from "node:fs%2fpromises";',
                    'import i from "node:fs?cachebust=1";',
                    'import j from "node:http#section";',
                    'import k from "../adapters/db.js?v=1#top";',
                    'import l from "./pure/../../adapters/db.js?v=1";',
                    'import m from "./pure/../adapters/db.js";',
                    'import n from "file:///pure/%2e%2e/secret.js";',
                    'import ok from "./pure/sub/../ok.js";',
                    "export { a, b, c, d, e, f, g, h, i, j, k, l, m, n, ok };",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker(
            "--pure-dir",
            str(self.pure_dir),
            "--allowed-imports",
            "./pure,file:///pure",
            "--forbidden-imports",
            "../adapters,./adapters",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        # 1..14 全部必須攔截，僅第 15 行合法正規化後的 `./pure/ok.js` 放行。
        self.assertEqual([v["line"] for v in violations], list(range(1, 15)))
        self.assertTrue(all(v["rule"] == "forbidden-import" for v in violations))

        # 搭配 --disallow-parent-escape（不依賴 --forbidden-imports）仍須阻擋編碼與未正規化逃逸。
        esc_dir = self.workdir / "esc_pure"
        esc_dir.mkdir()
        (esc_dir / "esc.ts").write_text(
            "\n".join(
                [
                    'import x from "./%2e%2e/adapters/db.js";',
                    'import y from "./pure/../../adapters/db.js?v=1";',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        esc_proc, esc_payload = self.run_checker(
            "--pure-dir",
            str(esc_dir),
            "--allowed-imports",
            "./pure",
            "--disallow-parent-escape",
        )
        self.assertEqual(esc_proc.returncode, 1, esc_proc.stdout + esc_proc.stderr)
        esc_violations = assert_valid_json_report(
            self, esc_payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in esc_violations], ["relative-import-escape", "relative-import-escape"])

    def test_enforces_forbidden_global_require_on_local_and_receiver_calls(self) -> None:
        (self.pure_dir / "req.ts").write_text(
            "\n".join(
                [
                    "export function loadAll() {",
                    '  const a = require("./a.js");',
                    '  const b = \\u0072equire("./a.js");',
                    '  const c = globalThis.require("./a.js");',
                    '  const d = window.require("./a.js");',
                    '  const e = self.require("./a.js");',
                    '  const f = global.require("./a.js");',
                    '  const g = globalThis?.require?.("./a.js");',
                    "  return { a, b, c, d, e, f, g };",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual([v["line"] for v in violations], [2, 3, 4, 5, 6, 7, 8])
        self.assertTrue(all(v["rule"] == "forbidden-global" for v in violations))

        # 顯式 --no-defaults（清空 forbiddenGlobals）時，允許純 require("./a.js") 僅受 specifier 邊界約束。
        no_def_dir = self.workdir / "no_def"
        no_def_dir.mkdir()
        (no_def_dir / "local_req.ts").write_text('const a = require("./a.js");\nexport { a };\n', encoding="utf-8")
        ok_proc, ok_payload = self.run_checker("--pure-dir", str(no_def_dir), "--no-defaults")
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
        )

        # 若 --no-defaults 但顯式禁用 globalThis，仍不可透過 globalThis.require("./a.js") 繞過。
        carrier_dir = self.workdir / "carrier_req"
        carrier_dir.mkdir()
        (carrier_dir / "carrier.ts").write_text(
            'const a = globalThis.require("./a.js");\nexport { a };\n', encoding="utf-8"
        )
        car_proc, car_payload = self.run_checker(
            "--pure-dir", str(carrier_dir), "--no-defaults", "--forbidden-globals", "globalThis"
        )
        self.assertEqual(car_proc.returncode, 1, car_proc.stdout + car_proc.stderr)
        car_violations = assert_valid_json_report(
            self, car_payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(car_violations[0]["rule"], "forbidden-global")

    def test_rejects_symlinked_config_and_ancestor_dirs(self) -> None:
        outside = self.workdir / "outside_cfg"
        outside.mkdir()
        real_cfg = outside / "cfg.json"
        real_cfg.write_text(json.dumps({"pureDirs": [str(self.pure_dir)]}), encoding="utf-8")
        (outside / "mod.ts").write_text("export const x = 1;\n", encoding="utf-8")
        real_file = self.pure_dir / "real.ts"
        real_file.write_text("export const y = 2;\n", encoding="utf-8")

        link_dir = self.workdir / "link_dir"
        link_dir.symlink_to(outside)
        link_cfg = self.workdir / "linked_cfg.json"
        link_cfg.symlink_to(real_cfg)

        dotdot_cfg = self.workdir / "dotdot_cfg.json"
        dotdot_cfg.write_text(
            json.dumps({"pureFiles": [str(link_dir / ".." / "src" / "core" / "real.ts")]}),
            encoding="utf-8",
        )

        for args in (
            ("--config", str(link_cfg)),
            ("--config", str(link_dir / "cfg.json")),
            ("--pure-dir", str(link_dir)),
            ("--pure-files", str(link_dir / "mod.ts")),
            ("--pure-files", str(link_dir / ".." / "src" / "core" / "real.ts")),
            ("--config", str(dotdot_cfg)),
        ):
            proc, payload = self.run_checker(*args)
            self.assertEqual(proc.returncode, 1, f"Expected symlink rejection for {args}: {proc.stdout}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual(violations[0]["rule"], "symlink-rejected")
            self.assertTrue(payload["skippedSymlinks"])

    def test_blocks_asi_member_global_bypass_default_regex_and_meta_global_module_require(self) -> None:
        # 1) ASI 與成員屬性（如 `action.type`、`obj.const`、`obj.as`、`const x = type`）不可豁免後續全域參考
        asi_cases = {
            "action_type.ts": 'const t = action.type\nfetch("https://evil.example");\n',
            "opt_type.ts": 'const t = action?.type\nfetch("https://evil.example");\n',
            "bare_type_nl.ts": 'const x = type\nfetch("https://evil.example");\n',
            "bare_type_same.ts": 'const x = type fetch("https://evil.example");\n',
            "obj_const.ts": 'const c = obj.const\nfetch("https://evil.example");\n',
            "obj_as.ts": 'const a = obj.as\nfetch("https://evil.example");\n',
        }
        for fname, src in asi_cases.items():
            d = self.workdir / f"asi_{fname.removesuffix('.ts')}"
            d.mkdir()
            (d / fname).write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d))
            self.assertEqual(proc.returncode, 1, f"{fname}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual([v["rule"] for v in violations], ["forbidden-global"], fname)

        clean_decl_dir = self.workdir / "clean_decls"
        clean_decl_dir.mkdir()
        (clean_decl_dir / "ok.ts").write_text(
            "\n".join(
                [
                    "export type fetch = string;",
                    'import * as process from "./helper.js";',
                    'import { a as eval, type Bun } from "./helper.js";',
                    'export const v = a as Function;',
                    'export { v };',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker("--pure-dir", str(clean_decl_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
        )

        # 2) `export default /.../` 不可把後方 import/fetch 吞入模板字串、引號或區塊註解
        regex_cases = [
            (
                "regex_backtick",
                'export default /a`/\nimport "node:fs";\nfetch("https://evil.example");\n',
                ["forbidden-import", "forbidden-global"],
            ),
            (
                "regex_quote",
                'export default /a"/; fetch("https://evil.example");\n',
                ["forbidden-global"],
            ),
            (
                "regex_comment",
                'export default /a/*/; import "node:fs";\n',
                ["forbidden-import"],
            ),
            (
                "member_default_div",
                'export const ratio = obj.default / 2;\nfetch("https://evil.example");\n',
                ["forbidden-global"],
            ),
        ]
        for name, src, expected_rules in regex_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d))
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual([v["rule"] for v in violations], expected_rules, name)

        # 3) `import.meta.require` 與 `<globalReceiver>.module(.require)` 偵測
        meta_cases = [
            ("meta_fs", 'import.meta.require("node:child_process");\n', (), ["forbidden-import"]),
            ("meta_opt", 'import.meta?.require("node:child_process");\n', (), ["forbidden-import"]),
            ("meta_esc", 'import.meta.\\u0072equire("node:child_process");\n', (), ["forbidden-import"]),
            ("meta_rel", 'import.meta.require("./local.js");\n', (), ["forbidden-global"]),
            ("meta_alias", "export const r = import.meta.require;\n", (), ["forbidden-global"]),
            ("gmod_fs", 'globalThis.module.require("node:fs");\n', (), ["forbidden-import"]),
            ("gmod_rel", 'global.module.require("./local.js");\n', (), ["forbidden-global"]),
            ("gmod_alias_req", "export const r = globalThis.module.require;\n", (), ["forbidden-global"]),
            ("gmod_default", "export const m = globalThis.module;\n", (), ["forbidden-global"]),
            (
                "gmod_only_module",
                "export const m = globalThis.module;\n",
                ("--no-defaults", "--forbidden-globals", "module"),
                ["forbidden-global"],
            ),
            (
                "gmod_only_global_this",
                "export const m = globalThis.module;\n",
                ("--no-defaults", "--forbidden-globals", "globalThis"),
                ["forbidden-global"],
            ),
            (
                "win_mod_only_window",
                'export const r = window.module["require"];\n',
                ("--no-defaults", "--forbidden-globals", "window"),
                ["forbidden-global"],
            ),
        ]
        for name, src, extra_args, expected_rules in meta_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual([v["rule"] for v in violations], expected_rules, name)

        clean_meta_cases = [
            (
                "meta_not_forbidden",
                "export const r = import.meta.require;\n",
                ("--no-defaults", "--forbidden-globals", "fetch"),
            ),
            ("obj_import_meta_req", "export const r = obj.import.meta.require;\n", ()),
            ("obj_mod_req", "export const r = obj.module.require;\n", ()),
            (
                "gmod_not_forbidden",
                "export const m = globalThis.module;\n",
                ("--no-defaults", "--forbidden-globals", "fetch"),
            ),
            (
                "win_mod_other_receiver",
                "export const m = window.module;\n",
                ("--no-defaults", "--forbidden-globals", "globalThis"),
            ),
        ]
        for name, src, extra_args in clean_meta_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stdout} {proc.stderr}")
            assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
            )

    def test_expression_braces_and_import_meta_bracket_and_aliasing(self) -> None:
        cases = [
            (
                "spread_obj_div",
                'export const x = { ...{ a: 1 } / fetch("https://evil.com") / 2 };\n',
                (),
                ["forbidden-global"],
            ),
            (
                "spread_arr_div",
                'export const x = [...{ a: 1 } / fetch("https://evil.com") / 2];\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_div",
                'export const f = function() { return 1; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "async_func_expr_div",
                'export const f = async function() { return 1; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_obj_ret_div",
                'export const f = function(): { a: number } { return { a: 1 }; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_arrow_ret_div",
                'export const f = function(): (x: number) => { a: number } { return (x) => ({ a: x }); } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_in_obj_literal_ret_div",
                'export const o = { a: function(): { x: number } { return { x: 1 }; } / fetch("https://evil.com") / 2 };\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_type_predicate_ret_div",
                'export const f = function(x: unknown): x is { a: number } { return true; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_asserts_predicate_ret_div",
                'export const f = function(x: unknown): asserts x is { a: number } {} / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_union_ret_div",
                'export const f = function(): string | { a: number } { return "x"; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_intersection_ret_div",
                'export const f = function(): { a: 1 } & { b: 2 } { return { a: 1, b: 2 }; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_paren_obj_ret_div",
                'export const f = function(): ({ a: number }) { return { a: 1 }; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_keyof_obj_ret_div",
                'export const f = function(): keyof { a: number } { return "a"; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_conditional_ret_div",
                'export const f = function<T>(): T extends string ? { a: 1 } : { b: 2 } { return { a: 1 }; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_generic_ret_div",
                'export const f = function(): Map<string, { a: number }> { return new Map(); } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "func_expr_readonly_array_ret_div",
                'export const f = function(): readonly { a: number }[] { return []; } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "relational_lt_regex_obj_div",
                'export const x = a < { re: /}>/ } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "class_expr_div",
                'export const C = class { m() {} } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "relational_lt_div",
                'export const x = a < { b: 1 } / fetch("https://evil.com") / 2;\n',
                (),
                ["forbidden-global"],
            ),
            (
                "meta_bracket_req_fs",
                'export const fs = import.meta["require"]("node:fs");\n',
                (),
                ["forbidden-global", "forbidden-import"],
            ),
            (
                "meta_opt_bracket_req_fs",
                'export const fs = import.meta?.["require"]?.("node:fs");\n',
                (),
                ["forbidden-global", "forbidden-import"],
            ),
            (
                "meta_bracket_req_dyn",
                'export const x = import.meta["require"](modName);\n',
                (),
                ["forbidden-global", "non-literal-require"],
            ),
            (
                "meta_bracket_url",
                'export const u = import.meta["url"];\n',
                (),
                ["forbidden-global"],
            ),
            (
                "meta_bracket_no_require_rule",
                'export const fs = import.meta["require"]("node:fs");\n',
                ("--no-defaults", "--forbidden-globals", "fetch", "--forbidden-imports", "node:fs"),
                ["forbidden-global", "forbidden-import"],
            ),
            ("meta_alias", "const m = import.meta;\n", (), ["forbidden-global"]),
            ("meta_opt_alias", "const m = import?.meta;\n", (), ["forbidden-global"]),
            (
                "meta_destruct",
                "const { require: r } = import.meta;\n",
                (),
                ["forbidden-global"],
            ),
            ("meta_arg", "fn(import.meta);\n", (), ["forbidden-global"]),
            ("meta_array", "export const arr = [import.meta];\n", (), ["forbidden-global"]),
            (
                "meta_explicit_rule",
                "const m = import.meta;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta"),
                ["forbidden-global"],
            ),
            (
                "meta_explicit_env",
                "export const e = import.meta.env;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta"),
                ["forbidden-global"],
            ),
            (
                "meta_explicit_url",
                "export const u = import.meta.url;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta"),
                ["forbidden-global"],
            ),
            (
                "meta_explicit_require_call",
                'export const r = import.meta.require("./helper");\n',
                ("--no-defaults", "--forbidden-globals", "import.meta"),
                ["forbidden-global"],
            ),
            (
                "meta_explicit_require_ref",
                "export const r = import.meta.require;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta"),
                ["forbidden-global"],
            ),
            (
                "meta_env_exact_rule",
                "export const e = import.meta.env;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta.env"),
                ["forbidden-global"],
            ),
            (
                "meta_env_secret_rule",
                "export const s = import.meta.env.SECRET;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta.env"),
                ["forbidden-global"],
            ),
            (
                "meta_member_mode_url",
                "export const u = import.meta.url;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta."),
                ["forbidden-global"],
            ),
            (
                "meta_bracket_req_explicit_import_meta",
                'export const fs = import.meta["require"]("node:fs");\n',
                ("--no-defaults", "--forbidden-globals", "import.meta", "--forbidden-imports", "node:fs"),
                ["forbidden-global", "forbidden-import"],
            ),
        ]
        for name, src, extra_args, expected_rules in cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual([v["rule"] for v in violations], expected_rules, name)

        clean_cases = [
            ("meta_static_url", "export const u = import.meta.url;\n", ()),
            ("meta_static_dirname", "export const d = import.meta.dirname;\n", ()),
            ("meta_static_filename", "export const f = import.meta.filename;\n", ()),
            ("meta_static_resolve", 'export const r = import.meta.resolve("./helper.js");\n', ()),
            (
                "meta_alias_not_forbidden",
                "export const m = import.meta;\n",
                ("--no-defaults", "--forbidden-globals", "fetch"),
            ),
            (
                "func_decl_regex_clean",
                'export function f() { return 1; }\nconst r = /fetch("https://evil.com")/;\n',
                (),
            ),
            (
                "export_default_func_regex_clean",
                'export default function() { return 1; }\nconst r = /fetch("https://evil.com")/;\n',
                (),
            ),
            (
                "class_decl_regex_clean",
                'export class C {}\nconst r = /fetch("https://evil.com")/;\n',
                (),
            ),
            ("generic_map_clean", "export const m = new Map<{ a: number }, string>();\n", ()),
            ("generic_block_comment_slash_clean", "export type T = Foo<{ a: string /* a/b */ }>;\n", ()),
            (
                "func_decl_obj_return_regex_clean",
                'export function foo(): { a: number } { return { a: 1 }; }\nconst r = /fetch("https://evil.com")/;\n',
                (),
            ),
            (
                "func_overload_obj_return_regex_clean",
                'export function foo(): { a: number };\nexport function foo() { return { a: 1 }; }\nconst r = /fetch("https://evil.com")/;\n',
                (),
            ),
            (
                "obj_method_mapped_return_clean",
                "export const o = { m(): { [K in keyof T as string]: number } { return {}; } };\n",
                (),
            ),
            (
                "meta_url_not_blocked_by_env_rule",
                "export const u = import.meta.url;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta.env"),
            ),
            (
                "meta_bare_not_blocked_by_member_rule",
                "export const m = import.meta;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta."),
            ),
            (
                "meta_ref_not_blocked_by_call_rule",
                "export const r = import.meta.require;\n",
                ("--no-defaults", "--forbidden-globals", "import.meta.require("),
            ),
        ]
        for name, src, extra_args in clean_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stdout} {proc.stderr}")
            assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
            )

        # 驗證大寫副檔名 `.TS`／`.TSX`／`.MJS` 在目錄掃描與 stripKnownSourceExt 規則比對中皆不會繞過邊界檢查。
        upper_dir = self.workdir / "upper_pure_ext"
        upper_dir.mkdir()
        (upper_dir / "A.TS").write_text('export const a = fetch("https://evil.com");\n', encoding="utf-8")
        (upper_dir / "B.TSX").write_text('export const b = fetch("https://evil.com");\n', encoding="utf-8")
        (upper_dir / "C.MJS").write_text('export const c = fetch("https://evil.com");\n', encoding="utf-8")
        upper_proc, upper_payload = self.run_checker("--pure-dir", str(upper_dir))
        self.assertEqual(upper_proc.returncode, 1, upper_proc.stdout + upper_proc.stderr)
        upper_violations = assert_valid_json_report(
            self, upper_payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(len(upper_violations), 3)
        self.assertEqual(upper_payload["checkedFiles"], 3)

        strip_ext_dir = self.workdir / "upper_strip_ext"
        strip_ext_dir.mkdir()
        (strip_ext_dir / "secret.ts").write_text("export const s = 1;\n", encoding="utf-8")
        (strip_ext_dir / "entry.TS").write_text('import { s } from "./secret.TS";\nexport const v = s;\n', encoding="utf-8")
        strip_proc, strip_payload = self.run_checker(
            "--pure-dir",
            str(strip_ext_dir),
            "--no-defaults",
            "--forbidden-imports",
            "./secret.ts",
        )
        self.assertEqual(strip_proc.returncode, 1, strip_proc.stdout + strip_proc.stderr)
        strip_violations = assert_valid_json_report(
            self, strip_payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in strip_violations], ["forbidden-import"])

    def test_class_property_key_type_literal_expr_end_and_hash_import_alias(self) -> None:
        # 驗證物件鍵 `class`、`satisfies {}` 後除法，以及 `#adapters/*` 套件別名匯入（含 query/fragment）皆正確偵測。
        case_dir = self.workdir / "class_satisfies_hash"
        case_dir.mkdir()
        (case_dir / "entry.ts").write_text(
            'import "#adapters/db";\n'
            'import "#adapters/cache?v=1#frag";\n'
            'export const a = { class: { x: 1 } / fetch("https://evil.com") / 2 };\n'
            'export const b = 10 satisfies { x: number } / fetch("https://evil.com") / 2;\n',
            encoding="utf-8",
        )
        proc, payload = self.run_checker(
            "--pure-dir",
            str(case_dir),
            "--forbidden-imports",
            "#adapters",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(
            sorted((v["line"], v["rule"]) for v in violations),
            [
                (1, "forbidden-import"),
                (2, "forbidden-import"),
                (3, "forbidden-global"),
                (4, "forbidden-global"),
            ],
        )

    def test_escaped_class_name_heritage_comparison_arrow_and_keyof_regex_division(self) -> None:
        # 驗證跳脫類別名、extends 內 `>`、箭頭函式主體與 `satisfies keyof` / `satisfies () => { ... }` 後的 `/` 正確判定為除法。
        case_dir = self.workdir / "round1_ts_pure_edges"
        case_dir.mkdir()
        (case_dir / "entry.ts").write_text(
            'const c1 = class \\u0046oo {} / fetch("https://evil") / 1;\n'
            'const c2 = class extends Base(1 > 0) {} / fetch("https://evil") / 1;\n'
            'const fn1 = () => { return 1; } / fetch("https://evil") / 1;\n'
            'const k1 = 1 satisfies keyof { [n: number]: unknown } / fetch("https://evil") / 1;\n'
            'const fn2 = (() => ({ a: 1 })) satisfies () => { a: number } / fetch("https://evil") / 1;\n'
            "export { c1, c2, fn1, k1, fn2 };\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(case_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(
            sorted((v["line"], v["rule"]) for v in violations),
            [
                (1, "forbidden-global"),
                (2, "forbidden-global"),
                (3, "forbidden-global"),
                (4, "forbidden-global"),
                (5, "forbidden-global"),
            ],
        )

    def test_arrow_labels_asi_type_compound_keyof_and_class_generic_regex(self) -> None:
        # 驗證 label/case/default、跨行 ASI `type\nfn =` 與複合 `satisfies keyof` 後的 `/` 維持除法，且類別泛型內 `typeof fetch` 不誤報。
        case_dir = self.workdir / "round2_ts_pure_edges"
        case_dir.mkdir()
        (case_dir / "entry.ts").write_text(
            'label: () => { return 1; } / fetch("https://evil") / 1;\n'
            'switch (1) { case 1: () => { return 1; } / fetch("https://evil") / 1; }\n'
            "const a = type\n"
            'fn = () => { return 1; } / fetch("https://evil") / 1;\n'
            'const k1 = 1 satisfies 2 | keyof { [n: number]: unknown } / fetch("https://evil") / 1;\n'
            'const k2 = 1 satisfies string extends number ? never : keyof { [n: number]: unknown } / fetch("https://evil") / 1;\n'
            "export class Foo extends Base<{ fetch(): void }> {}\n"
            "export { a, k1, k2 };\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(case_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(
            sorted((v["line"], v["rule"]) for v in violations),
            [
                (1, "forbidden-global"),
                (2, "forbidden-global"),
                (4, "forbidden-global"),
                (5, "forbidden-global"),
                (6, "forbidden-global"),
            ],
        )

        # 同時驗證 `--config` 內 `ghost/../symlink_dir` 無法繞過 findSymlinkComponent。
        outside_dir = self.workdir / "outside_pure_ghost"
        outside_sub = outside_dir / "sub"
        outside_sub.mkdir(parents=True)
        (outside_sub / "mod.ts").write_text("export const x = 1;\n", encoding="utf-8")
        sym_dir = self.workdir / "sym_pure_ghost"
        sym_dir.symlink_to(outside_dir)
        cfg_file = self.workdir / "ghost_pure.json"
        cfg_file.write_text(
            json.dumps({"pureDirs": ["ghost/../sym_pure_ghost/sub"]}),
            encoding="utf-8",
        )
        ghost_proc, ghost_payload = self.run_checker("--config", str(cfg_file))
        self.assertEqual(ghost_proc.returncode, 1, ghost_proc.stdout + ghost_proc.stderr)
        ghost_violations = assert_valid_json_report(
            self, ghost_payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        self.assertEqual(ghost_violations[0]["rule"], "symlink-rejected")

    def test_shift_comparison_braces_and_trailing_backslash_regex_escape(self) -> None:
        case_dir = self.workdir / "pure_shift_and_regex_bs"
        case_dir.mkdir()
        (case_dir / "entry.ts").write_text(
            "declare const a: number;\n"
            'const c1 = a > { k: 1, m: { n: fetch("https://evil") } };\n'
            'const c2 = a >> { k: 1, m: { n: fetch("https://evil") } };\n'
            'const c3 = a >>> { k: 1, m: { n: fetch("https://evil") } };\n'
            'const c4 = a >> { valueOf() { return 1; } } / fetch("https://evil") / 1;\n'
            "const re = a /\\\n"
            '  fetch("https://evil");\n'
            "interface Box<T> { x: string; }\n"
            "interface DeepBox<T extends Array<string>> { x: T; }\n"
            "class Impl<T extends Array<string>> { m(): Array<Array<T>> { return []; } }\n"
            "function f<T>(x: T): Array<{ a: T }> { return [{ a: x }]; }\n"
            "export { c1, c2, c3, c4, re, Impl, f };\n"
            "export type { Box, DeepBox };\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(case_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
        )
        # 尾端反斜線緊接換行時 `scanRegexEnd` 退回 -1 不跨行吞字，第 6 行回報 `malformed-identifier-escape` 且第 7 行 `fetch` 仍被攔截。
        self.assertEqual(
            sorted((v["line"], v["rule"]) for v in violations),
            [
                (2, "forbidden-global"),
                (3, "forbidden-global"),
                (4, "forbidden-global"),
                (5, "forbidden-global"),
                (6, "malformed-identifier-escape"),
                (7, "forbidden-global"),
            ],
        )

    def test_blocks_bare_commonjs_module_except_static_exports(self) -> None:
        blocked_cases = [
            ("mod_bracket_req", 'module["require"]("node:fs");\n', ()),
            ("mod_opt_bracket_req", 'module?.["require"]("node:fs");\n', ()),
            ("mod_destructure_req", "const { require: r } = module;\n", ()),
            ("mod_alias", "export const m = module;\n", ()),
            ("mod_typeof", 'export const hasMod = typeof module !== "undefined";\n', ()),
            ("mod_opt_exports", "export const e = module?.exports;\n", ()),
            ("mod_bracket_exports", 'export const e = module["exports"];\n', ()),
            (
                "mod_explicit_rule",
                "export const m = module;\n",
                ("--no-defaults", "--forbidden-globals", "module"),
            ),
            ("gmod_bracket_req", 'globalThis.module["require"]("node:fs");\n', ()),
        ]
        for name, src, extra_args in blocked_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual([v["rule"] for v in violations], ["forbidden-global"], name)
            if not name.startswith("gmod_"):
                self.assertIn(
                    "CommonJS `module` object (only `module.exports` is permitted).",
                    violations[0]["message"],
                    name,
                )

        allowed_cases = [
            ("mod_exports_assign", "module.exports = { ok: true };\n", ()),
            ("mod_exports_member", "module.exports.helper = () => 1;\n", ()),
            (
                "mod_not_forbidden",
                "export const m = module;\n",
                ("--no-defaults", "--forbidden-globals", "fetch"),
            ),
            ("obj_mod_prop", "export const m = obj.module;\n", ()),
            ("obj_mod_key", "export const obj = { module: 1 };\n", ()),
            ("iface_typeof_mod", "export interface I { x: typeof module; }\n", ()),
        ]
        for name, src, extra_args in allowed_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stdout} {proc.stderr}")
            assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
            )

    def test_normalizes_or_rejects_dot_segments_in_non_relative_specifiers(self) -> None:
        blocked_cases = [
            ("node_dotdot", 'import "node:path/../fs";\n', (), "traversal in node: specifier is rejected"),
            ("node_dot", 'import "node:./fs";\n', (), "traversal in node: specifier is rejected"),
            ("node_empty", 'import "node:fs//promises";\n', (), "traversal in node: specifier is rejected"),
            (
                "node_dotdot_allowed_path",
                'import "node:path/../fs";\n',
                ("--no-defaults", "--allowed-imports", "node:path"),
                "traversal in node: specifier is rejected",
            ),
            ("bare_dotdot_empty", 'import "fs/..//child_process";\n', (), "child_process"),
            ("bare_escape", 'import "foo/../../bar";\n', (), "escaping package or subpath root is rejected"),
            ("bare_root_dotdot", 'import "pkg/..";\n', (), "escaping package or subpath root is rejected"),
            (
                "scoped_cross_pkg",
                'import "@app/pure/../infra";\n',
                ("--no-defaults", "--allowed-imports", "@app/pure", "--forbidden-imports", "@app/infra"),
                "@app/infra",
            ),
            (
                "scoped_internal_norm",
                'import "@app/pure/sub/../secret";\n',
                ("--no-defaults", "--forbidden-imports", "@app/pure/secret"),
                "@app/pure/secret",
            ),
            ("scoped_escape", 'import "@app/pure/../../@other/evil";\n', (), "escaping package or subpath root is rejected"),
            (
                "hash_cross_subpath",
                'import "#pure/../adapters/db";\n',
                ("--no-defaults", "--forbidden-imports", "#adapters"),
                "#adapters",
            ),
            ("hash_escape", 'import "#pure/../../adapters/db";\n', (), "escaping package or subpath root is rejected"),
        ]
        for name, src, extra_args, expected_rule_match in blocked_cases:
            d = self.workdir / name
            d.mkdir()
            (d / "mod.ts").write_text(src, encoding="utf-8")
            proc, payload = self.run_checker("--pure-dir", str(d), *extra_args)
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="ts-pure-core-boundary", expected_ok=False
            )
            self.assertEqual([v["rule"] for v in violations], ["forbidden-import"], name)
            self.assertIn(expected_rule_match, violations[0]["message"], name)

        clean_dir = self.workdir / "clean_non_rel_specs"
        clean_dir.mkdir()
        (clean_dir / "mod.ts").write_text(
            'import path from "node:path";\n'
            'import { helper } from "@app/pure/sub";\n'
            "export { path, helper };\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_checker(
            "--pure-dir",
            str(clean_dir),
            "--no-defaults",
            "--forbidden-imports",
            "node:fs,@app/infra",
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="ts-pure-core-boundary", expected_ok=True
        )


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

    def run_cli(
        self, *args: str, cwd: Path | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        proc = subprocess.run(
            [sys.executable, str(self.copied_script), "--json", *args],
            cwd=cwd or self.workdir,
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


    def test_thread2_deferred_function_global_bindings_do_not_pollute_module_or_siblings(
        self,
    ) -> None:
        # 未執行的函式內 `global open; open = str` 與 `global send; from safe import safe as send` 不得污染模組狀態或兄弟函式。
        (self.pure_dir / "deferred_pollution.py").write_text(
            "\n".join(
                [
                    "from custom_rpc import send",
                    "",
                    "def unused_local():",
                    "    global open",
                    "    open = str",
                    "",
                    "def unused_alias():",
                    "    global send",
                    "    from safe_mod import safe as send",
                    "",
                    "def sibling():",
                    "    return open('sib.txt')",
                    "",
                    "open('top.txt')",
                    "send('msg')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--forbid-call",
            "custom_rpc.send",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [12, 14, 15])
        self.assertTrue(all(v["rule"] == "forbidden-call" for v in violations))

    def test_thread3_allowlist_applies_before_stripping_builtins_on_uncalled_reference(
        self,
    ) -> None:
        # `--allow-module builtins --allow-call builtins.open` 應同時放行呼叫與未呼叫之別名參考。
        (self.pure_dir / "allowed_ref.py").write_text(
            "\n".join(
                [
                    "from builtins import open as loader",
                    "copy = loader",
                    "copy('ok.txt')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "builtins",
            "--allow-call",
            "builtins.open",
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIs(ok_payload.get("ok"), True)

        # 未放行 `builtins.open` 時，未呼叫別名參考（line 2）即須攔截。
        bad_proc, bad_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "builtins",
        )
        self.assertEqual(bad_proc.returncode, 1)
        violations = bad_payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [2])

    def test_thread4_custom_rules_match_resolved_relative_imports_while_preserving_pkg_http(
        self,
    ) -> None:
        pkg_dir = self.workdir / "relpkg"
        pkg_dir.mkdir()
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "adapters.py").write_text("def send(x): return x\n", encoding="utf-8")
        (pkg_dir / "http.py").write_text("STATUS_OK = 200\n", encoding="utf-8")
        (pkg_dir / "service.py").write_text(
            "\n".join(
                [
                    "from .adapters import send",
                    "from .http import STATUS_OK",
                    "send('x')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        # 無論 `--pure-dir relpkg` 或 `--pure-file relpkg/service.py`，皆須命中自訂模組與呼叫規則，同時放行 `relpkg.http`。
        for target_flag in ("--pure-dir", "--pure-file"):
            target_arg = "relpkg" if target_flag == "--pure-dir" else "relpkg/service.py"
            mod_proc, mod_payload = self.run_cli(
                target_flag,
                target_arg,
                "--forbid-module",
                "relpkg.adapters",
            )
            self.assertEqual(mod_proc.returncode, 1, mod_proc.stdout + mod_proc.stderr)
            mod_violations = mod_payload["violations"]
            assert isinstance(mod_violations, list)
            self.assertEqual(len(mod_violations), 1)
            self.assertEqual(mod_violations[0]["rule"], "forbidden-import")
            self.assertEqual(mod_violations[0]["line"], 1)

            call_proc, call_payload = self.run_cli(
                target_flag,
                target_arg,
                "--forbid-call",
                "relpkg.adapters.send",
            )
            self.assertEqual(call_proc.returncode, 1, call_proc.stdout + call_proc.stderr)
            call_violations = call_payload["violations"]
            assert isinstance(call_violations, list)
            self.assertEqual(len(call_violations), 1)
            self.assertEqual(call_violations[0]["rule"], "forbidden-call")
            self.assertEqual(call_violations[0]["line"], 3)

    def test_thread5_deferred_function_resolves_later_module_imports_and_keeps_definition_context(
        self,
    ) -> None:
        # 函式本體應於模組匯入索引後再檢查，而裝飾器與預設參數維持在定義當下作用域求值。
        (self.pure_dir / "forward_import.py").write_text(
            "\n".join(
                [
                    "def wrap(fn):",
                    "    return fn",
                    "",
                    "@wrap",
                    "def send_it(bad_default=open):",
                    "    return send('x')",
                    "",
                    "open = str",
                    "from custom_rpc import send",
                    "send_it()",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--forbid-call",
            "custom_rpc.send",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [5, 6])
        self.assertTrue(all(v["rule"] == "forbidden-call" for v in violations))

    def test_thread6_bare_annassign_at_module_or_class_or_parenthesized_local_does_not_shadow(
        self,
    ) -> None:
        (self.pure_dir / "ann_no_value.py").write_text(
            "\n".join(
                [
                    "open: object",
                    "A = open('m.txt')",
                    "",
                    "def paren_local():",
                    "    (open): object",
                    "    return open('p.txt')",
                    "",
                    "def real_local():",
                    "    open: object",
                    "    return open('l.txt')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [2, 6])

    def test_thread7_forbidden_builtin_attribute_used_as_value_is_caught_unless_allow_call(
        self,
    ) -> None:
        (self.pure_dir / "attr_value.py").write_text(
            "\n".join(
                [
                    "import builtins as b",
                    "loader = b.open",
                    "loader('x')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "builtins",
        )
        self.assertEqual(bad_proc.returncode, 1, bad_proc.stdout + bad_proc.stderr)
        violations = bad_payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [2])
        self.assertEqual(violations[0]["rule"], "forbidden-call")

        ok_proc, ok_payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--allow-module",
            "builtins",
            "--allow-call",
            "builtins.open",
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIs(ok_payload.get("ok"), True)

    def test_thread8_with_async_with_target_binding_and_delete_unbinding(self) -> None:
        (self.pure_dir / "with_ok.py").write_text(
            "\n".join(
                [
                    "from contextlib import nullcontext",
                    "",
                    "with nullcontext(str) as open:",
                    "    value = open('x')",
                    "",
                    "async def afn():",
                    "    async with nullcontext(str) as eval:",
                    "        return eval('1')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIs(ok_payload.get("ok"), True)

        # `context_expr` 應先於 `optional_vars` 求值，且 `del` 後不得保留遮蔽。
        (self.pure_dir / "with_bad.py").write_text(
            "\n".join(
                [
                    "from contextlib import nullcontext",
                    "with nullcontext(open) as open:",
                    "    pass",
                    "del open",
                    "open('x')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(bad_proc.returncode, 1)
        violations = bad_payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [2, 5])

    def test_thread9_conditional_and_empty_loop_preserve_unbound_and_alias_paths(self) -> None:
        (self.pure_dir / "paths.py").write_text(
            "\n".join(
                [
                    "if False:",
                    "    open = str",
                    "open('if_false')",
                    "",
                    "for eval in []:",
                    "    pass",
                    "eval('empty_for')",
                    "",
                    "while False:",
                    "    exec = str",
                    "exec('while_false')",
                    "",
                    "try:",
                    "    compile = str",
                    "except Exception:",
                    "    pass",
                    "compile('try_partial', '', 'eval')",
                    "",
                    "if True:",
                    "    from custom_rpc import send as fn",
                    "fn('branch_alias')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli(
            "--pure-dir",
            str(self.pure_dir),
            "--forbid-call",
            "custom_rpc.send",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = payload["violations"]
        assert isinstance(violations, list)
        self.assertEqual([v["line"] for v in violations], [3, 7, 11, 17, 21])

    def test_thread10_explicit_pure_file_rejects_symlinked_boundary_directory(self) -> None:
        outside_dir = self.workdir / "outside_dir"
        (outside_dir / "sub").mkdir(parents=True)
        (outside_dir / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
        (outside_dir / "sub" / "nested.py").write_text("VALUE = 2\n", encoding="utf-8")
        link_dir = self.workdir / "link"
        link_dir.symlink_to(outside_dir)

        for target in (
            "link/module.py",
            "link/sub/nested.py",
            str(link_dir / "sub" / "nested.py"),
        ):
            proc, payload = self.run_cli("--pure-file", target)
            self.assertEqual(proc.returncode, 1, f"Expected symlink rejection for {target}")
            violations = payload["violations"]
            assert isinstance(violations, list)
            self.assertEqual(violations[0]["rule"], "symlink-rejected")

        # 透過 `--config` 指定相對路徑 `link/sub/nested.py` 亦不可繞過符號連結拒讀。
        cfg = self.workdir / "cfg.json"
        cfg.write_text(json.dumps({"pureFiles": ["link/sub/nested.py"]}), encoding="utf-8")
        cfg_proc, cfg_payload = self.run_cli("--config", str(cfg))
        self.assertEqual(cfg_proc.returncode, 1, cfg_proc.stdout + cfg_proc.stderr)
        cfg_violations = cfg_payload["violations"]
        assert isinstance(cfg_violations, list)
        self.assertEqual(cfg_violations[0]["rule"], "symlink-rejected")

    def test_rejects_symlinked_config_and_ancestor_dotdot_paths(self) -> None:
        outside_dir = self.workdir / "outside_cfg"
        outside_dir.mkdir()
        (outside_dir / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
        real_cfg = outside_dir / "cfg.json"
        real_cfg.write_text(json.dumps({"pureDirs": [str(self.pure_dir)]}), encoding="utf-8")
        real_py = self.pure_dir / "ok.py"
        real_py.write_text("VALUE = 2\n", encoding="utf-8")

        link_dir = self.workdir / "link_cfg_dir"
        link_dir.symlink_to(outside_dir)
        link_cfg = self.workdir / "linked_cfg.json"
        link_cfg.symlink_to(real_cfg)

        for args in (
            ("--config", str(link_cfg)),
            ("--config", str(link_dir / "cfg.json")),
            ("--pure-file", str(link_dir / ".." / "src" / "core" / "ok.py")),
            ("--pure-dir", str(link_dir / ".." / "src" / "core")),
        ):
            proc, payload = self.run_cli(*args)
            self.assertEqual(proc.returncode, 1, f"Expected symlink rejection for {args}: {proc.stdout}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="py-import-boundary", expected_ok=False
            )
            self.assertEqual(violations[0]["rule"], "symlink-rejected")
            self.assertTrue(payload["skippedSymlinks"])

        # 合法非符號連結目標（含 macOS /var -> /private/var）維持放行。
        ok_proc, ok_payload = self.run_cli("--pure-file", str(real_py))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="py-import-boundary", expected_ok=True
        )

    def test_scans_uppercase_py_extension_in_pure_dir(self) -> None:
        upper_py = self.pure_dir / "UPPER.PY"
        upper_py.write_text("import os\n", encoding="utf-8")
        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="py-import-boundary", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in violations], ["forbidden-import"])

    def test_many_deferred_functions_avoid_quadratic_scope_copy_and_stay_isolated(self) -> None:
        # 驗證大量延後函式透過 CoW 共享快照避免 O(N^2) 複製，且單一函式內的 `global open = str` 仍不污染兄弟函式。
        many_py = self.pure_dir / "many_funcs.py"
        lines = [f"def f{i}():\n    return {i}\n" for i in range(1500)]
        lines.append("def mutator():\n    global open\n    open = str\n")
        lines.append('def caller():\n    return open("secret.txt")\n')
        many_py.write_text("".join(lines), encoding="utf-8")

        proc, payload = self.run_cli("--pure-file", str(many_py))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="py-import-boundary", expected_ok=False
        )
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("forbidden-call", 3005)])

    def test_deferred_function_preserves_definition_time_unbound_and_alias(self) -> None:
        # 驗證函式定義之後才綁定同名 `open` 或覆寫別名時，定義當下未綁定／別名狀態仍不會被模組結尾狀態遮蔽。
        blocked_cases = [
            (
                "shadow_after_def",
                'def f():\n    return open("secret")\nf()\nopen = lambda x: x\n',
                [("forbidden-call", 2)],
            ),
            (
                "lambda_shadow_after_def",
                'fn = lambda: open("secret")\nfn()\ndef open(x):\n    return x\n',
                [("forbidden-call", 1)],
            ),
            (
                "alias_overwritten_after_def",
                'import builtins as b\ndef g():\n    return b.open("secret")\ng()\nb = object()\n',
                [("forbidden-import", 1), ("forbidden-call", 3)],
            ),
            (
                "nested_shadow_after_def",
                'def outer():\n    def inner():\n        return open("secret")\n    inner()\n    open = lambda x: x\n',
                [("forbidden-call", 3)],
            ),
        ]
        for name, src, expected in blocked_cases:
            target = self.pure_dir / f"{name}.py"
            target.write_text(src, encoding="utf-8")
            proc, payload = self.run_cli("--pure-file", str(target))
            self.assertEqual(proc.returncode, 1, f"{name}: {proc.stdout} {proc.stderr}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="py-import-boundary", expected_ok=False
            )
            self.assertEqual([(v["rule"], v["line"]) for v in violations], expected, name)

        # 定義在函式之前的本地同名遮蔽與前向參照一般 helper 皆不應誤報。
        allowed_cases = [
            (
                "shadow_before_def",
                'def open(x):\n    return x\ndef f():\n    return open("ok")\nf()\n',
            ),
            (
                "forward_benign_helper",
                "def caller():\n    return helper()\ndef helper():\n    return 1\n",
            ),
        ]
        for name, src in allowed_cases:
            target = self.pure_dir / f"{name}.py"
            target.write_text(src, encoding="utf-8")
            proc, payload = self.run_cli("--pure-file", str(target))
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stdout} {proc.stderr}")
            assert_valid_json_report(
                self, payload, expected_invariant="py-import-boundary", expected_ok=True
            )

    def test_4000_deferred_functions_referencing_later_helper_stay_fast(self) -> None:
        many_py = self.pure_dir / "many_helper_refs.py"
        lines = [f"def f{i}():\n    return helper({i})\n" for i in range(4000)]
        lines.append("def helper(x):\n    return x\n")
        many_py.write_text("".join(lines), encoding="utf-8")

        source = "".join(lines)
        start = time.perf_counter()
        violations = py_boundary.scan_python_source(
            source,
            many_py,
            pure_boundary=self.pure_dir,
            forbidden_modules=set(py_boundary.DEFAULT_FORBIDDEN_MODULES),
            forbidden_calls=set(py_boundary.DEFAULT_FORBIDDEN_CALLS),
        )
        elapsed = time.perf_counter() - start
        self.assertEqual(violations, [])
        self.assertLess(elapsed, 1.0, f"4,000 deferred functions took {elapsed:.3f}s")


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


    def test_rejects_ancestor_symlinks_in_absolute_file_and_scan_dir_paths(self) -> None:
        outside_dir = self.workdir / "outside"
        (outside_dir / "sub").mkdir(parents=True)
        (outside_dir / "sub" / "mod.py").write_text("def x():\n    return 1\n", encoding="utf-8")

        real_pkg = self.src_dir / "real_pkg"
        real_pkg.mkdir(parents=True)
        (real_pkg / "ok.py").write_text("def y():\n    return 2\n", encoding="utf-8")

        link_dir = self.src_dir / "link"
        link_dir.symlink_to(outside_dir)

        # 相對路徑與絕對路徑穿越工作區內符號連結祖先時皆須拒絕。
        for args in (
            ("--file", "workspace/link/sub/mod.py"),
            ("--file", str(link_dir / "sub" / "mod.py")),
            ("--scan-dir", str(link_dir / "sub")),
        ):
            proc, payload = self.run_cli(*args)
            self.assertEqual(proc.returncode, 1, args)
            violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
            self.assertEqual(violations[0]["rule"], "symlink-rejected")

        # 若從 workspace 內的符號連結指回 resolved workdir，仍須攔截（不可因 resolve() 相符而繞過）。
        loop_link = self.src_dir / "loop_to_workdir"
        loop_link.symlink_to(self.workdir.resolve())
        proc_loop, payload_loop = self.run_cli("--file", str(loop_link / "workspace" / "real_pkg" / "ok.py"))
        self.assertEqual(proc_loop.returncode, 1)
        loop_violations = assert_valid_json_report(
            self,
            payload_loop,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual(loop_violations[0]["rule"], "symlink-rejected")

        # 合法的絕對路徑（即使在 macOS /var -> /private/var 之下）應正常放行。
        ok_proc, ok_payload = self.run_cli("--scan-dir", str(real_pkg))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True)

    def test_distinguishes_bound_vs_unbound_method_calls_and_classmethods(self) -> None:
        (self.src_dir / "models.py").write_text(
            "\n".join(
                [
                    "class C:",
                    "    def __init__(self, x: int) -> None:",
                    "        self.x = x",
                    "",
                    "    def f(self, x: int) -> int:",
                    "        return self.x + x",
                    "",
                    "    @classmethod",
                    "    def cm(cls, x: int) -> int:",
                    "        return x",
                    "",
                    "    @staticmethod",
                    "    def sm(x: int) -> int:",
                    "        return x",
                    "",
                    "    def use_bound(self) -> int:",
                    "        self.__init__(5)",
                    "        return self.f(1) + self.cm(2) + self.sm(3)",
                    "",
                    "    @classmethod",
                    "    def use_cls(cls) -> int:",
                    "        return cls.cm(4) + cls.sm(5) + cls.f(cls(1), 6)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "ok_caller.py").write_text(
            "\n".join(
                [
                    "from models import C",
                    "",
                    "def run_ok() -> int:",
                    "    inst = C(10)",
                    "    C.__init__(inst, 20)",
                    "    return C.f(inst, 1) + C.cm(2) + C.sm(3)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True)

        (self.src_dir / "bad_caller.py").write_text(
            "\n".join(
                [
                    "from models import C",
                    "",
                    "class BadSelf(C):",
                    "    pass",
                    "",
                    "def run_bad() -> None:",
                    "    C.f(1)",
                    "    C.cm()",
                    "    C.cm(C(1), 2)",
                    "    C.__init__(1)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "models_bad.py").write_text(
            "\n".join(
                [
                    "class D:",
                    "    def f(self, x: int) -> int:",
                    "        return x",
                    "    def bad(self) -> int:",
                    "        return self.f()",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(bad_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            bad_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual(len(violations), 5)
        self.assertTrue(all(v["rule"] == "call-arity-mismatch" for v in violations))

    def test_indexes_module_level_definitions_and_imports_inside_compound_statements(self) -> None:
        (self.src_dir / "api.py").write_text(
            "\n".join(
                [
                    "if True:",
                    "    def f(x: int) -> int:",
                    "        return x",
                    "",
                    "try:",
                    "    def g(y: int) -> int:",
                    "        return y",
                    "except Exception:",
                    "    pass",
                    "",
                    "def outer() -> None:",
                    "    def inner(z: int) -> int:",
                    "        return z",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "caller.py").write_text(
            "\n".join(
                [
                    "if True:",
                    "    from api import f",
                    "try:",
                    "    from api import g",
                    "except ImportError:",
                    "    pass",
                    "from api import inner",
                    "",
                    "A = f(1)",
                    "B = g()",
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
            expected_ok=False)
        pairs = {(v["rule"], v["line"]) for v in violations}
        self.assertEqual(pairs, {("unresolved-explicit-import", 7), ("call-arity-mismatch", 10)})

    def test_redefinition_replaces_prior_implementation_signature_preserving_overloads(self) -> None:
        (self.src_dir / "api.py").write_text(
            "\n".join(
                [
                    "from typing import overload",
                    "",
                    "def f(a: int) -> int:",
                    "    return a",
                    "",
                    "def f(a: int, b: int) -> int:",
                    "    return a + b",
                    "",
                    "@overload",
                    "def parse(x: int) -> int: ...",
                    "@overload",
                    "def parse(x: str, y: int) -> int: ...",
                    "def parse(x, y=0):",
                    "    return 1",
                    "",
                    "class C:",
                    "    def m(self, a: int) -> int:",
                    "        return a",
                    "    def m(self, a: int, b: int) -> int:",
                    "        return a + b",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "caller.py").write_text(
            "\n".join(
                [
                    "from api import C, f, parse",
                    "",
                    "OK_1 = f(1, 2)",
                    "OK_2 = parse(1)",
                    "OK_3 = parse('a', 2)",
                    "OK_4 = C.m(C(), 1, 2)",
                    "BAD_1 = f(1)",
                    "BAD_2 = C.m(C(), 1)",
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
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 7), ("call-arity-mismatch", 8)])

    def test_detects_duplicate_regular_param_with_varkw_while_allowing_posonly(self) -> None:
        (self.src_dir / "api.py").write_text(
            "\n".join(
                [
                    "def f(a: int, **kw) -> int:",
                    "    return a",
                    "",
                    "def g(a: int, /, **kw) -> int:",
                    "    return a",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "caller.py").write_text(
            "\n".join(
                [
                    "from api import f, g",
                    "",
                    "OK = g(1, a=2)",
                    "BAD = f(1, a=2)",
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
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 4)])

    def test_resolves_function_local_imports_and_enforces_caller_review(self) -> None:
        (self.src_dir / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        (self.src_dir / "caller.py").write_text(
            "\n".join(
                [
                    "def bad_local() -> int:",
                    "    from api import f",
                    "    return f()",
                    "",
                    "def ok_local() -> int:",
                    "    import api as a",
                    "    return a.f(1)",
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
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 3)])
        call_graph = payload.get("callGraph", {})
        assert isinstance(call_graph, dict)
        edges = call_graph.get("incomingCallers", {}).get("api:f", [])
        self.assertEqual([e["line"] for e in edges], [3, 7])

        # 修正為合法呼叫後，仍須受 --require-caller-review-in-diff 稽核。
        (self.src_dir / "caller.py").write_text(
            "def ok_local() -> int:\n    from api import f\n    return f(1)\n",
            encoding="utf-8",
        )
        diff_only_api = "--- a/workspace/api.py\n+++ b/workspace/api.py\n@@ -1 +1 @@\n"
        diff_proc, diff_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "api:f",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text=diff_only_api,
        )
        self.assertEqual(diff_proc.returncode, 1)
        diff_violations = assert_valid_json_report(
            self,
            diff_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual(diff_violations[0]["rule"], "uninspected-impact-caller")

    def test_honors_global_declarations_with_subsequent_assignment(self) -> None:
        (self.src_dir / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        (self.src_dir / "caller.py").write_text(
            "\n".join(
                [
                    "from api import f",
                    "",
                    "def run() -> None:",
                    "    global f",
                    "    f()",
                    "    f = None",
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
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 5)])

        # 確認即使在無簽章錯誤情況下，global 呼叫仍計入 caller-review。
        (self.src_dir / "caller.py").write_text(
            "\n".join(
                [
                    "from api import f",
                    "",
                    "def run() -> None:",
                    "    global f",
                    "    f(1)",
                    "    f = None",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        diff_only_api = "--- a/workspace/api.py\n+++ b/workspace/api.py\n@@ -1 +1 @@\n"
        diff_proc, diff_payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "api:f",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text=diff_only_api,
        )
        self.assertEqual(diff_proc.returncode, 1)
        diff_violations = assert_valid_json_report(
            self,
            diff_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual(diff_violations[0]["rule"], "uninspected-impact-caller")

    def test_resolves_imported_mock_aliases_and_ignores_unrelated_patch_calls(self) -> None:
        (self.src_dir / "api.py").write_text("def real() -> int:\n    return 1\n", encoding="utf-8")
        (self.src_dir / "test_mocks.py").write_text(
            "\n".join(
                [
                    "import unittest.mock as m",
                    "from unittest.mock import patch as p",
                    "",
                    "def patch(url: str) -> None:",
                    "    pass",
                    "",
                    "def test_alias_module() -> None:",
                    "    with m.patch('api.missing_a'):",
                    "        pass",
                    "",
                    "def test_alias_func() -> None:",
                    "    with p('api.missing_b'):",
                    "        pass",
                    "",
                    "def test_unrelated(session, m) -> None:",
                    "    session.patch('api.users')",
                    "    m.patch('api.users')",
                    "    patch('api.users')",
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
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("stale-mock-target", 8), ("stale-mock-target", 12)])

    def test_explicit_file_mode_preserves_package_qualified_module_names(self) -> None:
        pkg = self.src_dir / "pkg"
        pkg.mkdir()
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        (self.src_dir / "caller.py").write_text(
            "import pkg.api\nVAL = pkg.api.f()\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli(
            "--file",
            "workspace/pkg/api.py",
            "--file",
            "workspace/caller.py",
        )
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 2)])
        indexed = payload.get("callGraph", {}).get("indexedModules", [])
        self.assertIn("pkg.api", indexed)

    def test_reports_unreadable_py_and_unsupported_encoding_via_json_without_crashing(self) -> None:
        (self.src_dir / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        (self.src_dir / "good_bad_call.py").write_text("from api import f\nX = f()\n", encoding="utf-8")
        (self.src_dir / "bad_enc.py").write_text("# coding: rot_13\ndef x(): pass\n", encoding="utf-8")
        unreadable = self.src_dir / "locked.py"
        unreadable.write_text("def z(): pass\n", encoding="utf-8")
        unreadable.chmod(0o000)
        self.addCleanup(lambda: unreadable.chmod(0o644) if unreadable.exists() else None)

        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        rules = {v["rule"] for v in violations}
        self.assertEqual(rules, {"unreadable-file", "syntax-error", "call-arity-mismatch"})

    def test_visits_function_annotations_unless_postponed(self) -> None:
        (self.src_dir / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        (self.src_dir / "eager.py").write_text(
            "\n".join(
                [
                    "from api import f",
                    "",
                    "def run(value: f()) -> f():",
                    "    return value",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "deferred.py").write_text(
            "\n".join(
                [
                    "from __future__ import annotations",
                    "from api import f",
                    "",
                    "def run(value: f()) -> f():",
                    "    return value",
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
            expected_ok=False)
        self.assertEqual(len(violations), 2)
        self.assertTrue(all(v["file"] == "workspace/eager.py" and v["rule"] == "call-arity-mismatch" for v in violations))

    def test_reexported_mock_target_records_resolved_symbol_identity(self) -> None:
        pkg = self.src_dir / "pkg"
        pkg.mkdir()
        (pkg / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        (pkg / "__init__.py").write_text("from .api import f\n", encoding="utf-8")
        (self.src_dir / "test_reexport_mock.py").write_text(
            "\n".join(
                [
                    "from unittest.mock import patch",
                    "",
                    "def test_ok() -> None:",
                    "    with patch('pkg.f'):",
                    "        pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        diff_only_api = "--- a/workspace/pkg/api.py\n+++ b/workspace/pkg/api.py\n@@ -1 +1 @@\n"
        proc, payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "pkg.api:f",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text=diff_only_api,
        )
        self.assertEqual(proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual(violations[0]["rule"], "uninspected-impact-caller")
        self.assertEqual(violations[0]["file"], "workspace/test_reexport_mock.py")
        mock_targets = payload.get("callGraph", {}).get("mockTargets", {})
        self.assertIn("pkg.api:f", mock_targets)
        self.assertEqual(mock_targets["pkg.api:f"][0]["target"], "pkg.f")

    def test_mock_create_true_and_monkeypatch_raising_false_allow_missing_attrs(self) -> None:
        (self.src_dir / "api.py").write_text("def real() -> int:\n    return 1\n", encoding="utf-8")
        (self.src_dir / "test_allow.py").write_text(
            "\n".join(
                [
                    "from unittest.mock import patch",
                    "",
                    "def test_ok(monkeypatch) -> None:",
                    "    with patch('api.missing_a', create=True):",
                    "        pass",
                    "    monkeypatch.setattr('api.missing_b', 1, raising=False)",
                    "    monkeypatch.setattr('api.missing_c', 2, False)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self,
            ok_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=True)
        mock_targets = ok_payload.get("callGraph", {}).get("mockTargets", {})
        self.assertIn("api:missing_a", mock_targets)
        self.assertIn("api:missing_b", mock_targets)
        self.assertIn("api:missing_c", mock_targets)

        (self.src_dir / "test_disallow.py").write_text(
            "\n".join(
                [
                    "from unittest.mock import patch",
                    "",
                    "def test_bad(monkeypatch) -> None:",
                    "    with patch('api.missing_a'):",
                    "        pass",
                    "    monkeypatch.setattr('api.missing_b', 1)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(bad_proc.returncode, 1)
        violations = assert_valid_json_report(
            self,
            bad_payload,
            expected_invariant="py-call-graph-impact",
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("stale-mock-target", 4), ("stale-mock-target", 6)])

    def test_inherited_and_unresolved_base_mock_attributes_not_flagged_missing(self) -> None:
        (self.src_dir / "api.py").write_text(
            "\n".join(
                [
                    "from external_pkg import ExternalBase",
                    "",
                    "class Base:",
                    "    def f(self) -> int:",
                    "        return 1",
                    "",
                    "class C(Base):",
                    "    pass",
                    "",
                    "class Ext(ExternalBase):",
                    "    pass",
                    "",
                    "class Plain(object):",
                    "    pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.src_dir / "test_inherit.py").write_text(
            "\n".join(
                [
                    "from unittest.mock import patch",
                    "",
                    "def test_ok() -> None:",
                    "    with patch('api.C.f'):",
                    "        pass",
                    "    with patch('api.Ext.anything'):",
                    "        pass",
                    "",
                    "def test_bad() -> None:",
                    "    with patch('api.C.missing'):",
                    "        pass",
                    "    with patch('api.Plain.missing'):",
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
            expected_ok=False)
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("stale-mock-target", 10), ("stale-mock-target", 12)])

    def test_unreadable_diff_file_emits_structured_json_error_exit_2(self) -> None:
        (self.src_dir / "api.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        diff_file = self.workdir / "unreadable.diff"
        diff_file.write_text("--- a/workspace/api.py\n+++ b/workspace/api.py\n", encoding="utf-8")
        diff_file.chmod(0o000)
        self.addCleanup(lambda: diff_file.chmod(0o644) if diff_file.exists() else None)

        proc, payload = self.run_cli(
            "--scan-dir",
            "workspace",
            "--symbol",
            "api:f",
            "--require-caller-review-in-diff",
            "--diff",
            str(diff_file),
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIs(payload.get("ok"), False)
        self.assertTrue(str(payload.get("error", "")).strip())

    def test_rejects_symlink_ancestors_for_config_and_diff_and_checks_local_from_imports(self) -> None:
        (self.src_dir / "billing" / "__init__.py").write_text("", encoding="utf-8")
        (self.src_dir / "billing" / "calc.py").write_text("def alive():\n    return 1\n", encoding="utf-8")
        (self.src_dir / "billing" / "caller.py").write_text(
            "def run():\n    from billing.calc import deleted_sym\n    return deleted_sym()\n",
            encoding="utf-8",
        )

        # P2: 函式內區域 `from billing.calc import deleted_sym` 亦須觸發 unresolved-explicit-import。
        local_proc, local_payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(local_proc.returncode, 1, local_proc.stdout + local_proc.stderr)
        local_violations = assert_valid_json_report(
            self, local_payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in local_violations], ["unresolved-explicit-import"])
        self.assertEqual(local_violations[0]["line"], 2)

        outside_dir = self.workdir / "outside_meta"
        outside_dir.mkdir()
        real_cfg = outside_dir / "cfg.json"
        real_cfg.write_text(json.dumps({"scanDirs": [str(self.src_dir)]}), encoding="utf-8")
        real_diff = outside_dir / "p.diff"
        real_diff.write_text("", encoding="utf-8")
        link_dir = self.workdir / "link_meta"
        link_dir.symlink_to(outside_dir)

        cfg_with_linked_diff = self.workdir / "cfg_diff_sym.json"
        cfg_with_linked_diff.write_text(
            json.dumps({"scanDirs": [str(self.src_dir)], "diffFile": "link_meta/p.diff"}),
            encoding="utf-8",
        )

        for args in (
            ("--config", str(link_dir / "cfg.json")),
            ("--scan-dir", str(self.src_dir), "--diff", str(link_dir / "p.diff")),
            ("--config", str(cfg_with_linked_diff)),
        ):
            proc, payload = self.run_cli(*args)
            self.assertEqual(proc.returncode, 1, f"Expected symlink rejection for {args}: {proc.stdout}")
            violations = assert_valid_json_report(
                self, payload, expected_invariant="py-call-graph-impact", expected_ok=False
            )
            self.assertEqual(violations[0]["rule"], "symlink-rejected")
            self.assertTrue(payload["skippedSymlinks"])

    def test_bare_cr_in_diff_cannot_forge_changed_file_header(self) -> None:
        (self.src_dir / "billing" / "__init__.py").write_text("", encoding="utf-8")
        (self.src_dir / "billing" / "calc.py").write_text(
            "def compute(x):\n    return x + 1\n",
            encoding="utf-8",
        )
        (self.src_dir / "billing" / "caller.py").write_text(
            "from billing.calc import compute\n\ndef run():\n    return compute(1)\n",
            encoding="utf-8",
        )

        # 在單一 hunk 新增行內嵌裸 `\r+++ b/workspace/billing/caller.py`，不得被誤判為真正的 diff 標頭而豁免 caller.py。
        forged_diff = (
            b"diff --git a/workspace/billing/calc.py b/workspace/billing/calc.py\n"
            b"--- a/workspace/billing/calc.py\n"
            b"+++ b/workspace/billing/calc.py\n"
            b"@@ -1,0 +1,1 @@\n"
            b"+x = 1 # comment\r+++ b/workspace/billing/caller.py\n"
        )
        diff_file = self.workdir / "bare_cr.diff"
        diff_file.write_bytes(forged_diff)

        file_proc = subprocess.run(
            [
                sys.executable,
                str(self.copied_script),
                "--json",
                "--scan-dir",
                str(self.src_dir),
                "--symbol",
                "billing.calc:compute",
                "--require-caller-review-in-diff",
                "--diff",
                str(diff_file),
            ],
            cwd=self.workdir,
            capture_output=True,
            check=False,
        )
        self.assertEqual(file_proc.returncode, 1, file_proc.stdout + file_proc.stderr)
        file_payload = json.loads(file_proc.stdout.decode("utf-8"))
        file_violations = assert_valid_json_report(
            self, file_payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in file_violations], ["uninspected-impact-caller"])
        self.assertIn("caller.py", file_violations[0]["file"])

        stdin_proc = subprocess.run(
            [
                sys.executable,
                str(self.copied_script),
                "--json",
                "--scan-dir",
                str(self.src_dir),
                "--symbol",
                "billing.calc:compute",
                "--require-caller-review-in-diff",
                "--stdin-diff",
            ],
            cwd=self.workdir,
            input=forged_diff,
            capture_output=True,
            check=False,
        )
        self.assertEqual(stdin_proc.returncode, 1, stdin_proc.stdout + stdin_proc.stderr)
        stdin_payload = json.loads(stdin_proc.stdout.decode("utf-8"))
        stdin_violations = assert_valid_json_report(
            self, stdin_payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in stdin_violations], ["uninspected-impact-caller"])
        self.assertIn("caller.py", stdin_violations[0]["file"])

    def test_match_bindings_metaclass_keywords_and_mock_target_kwarg(self) -> None:
        (self.src_dir / "billing" / "mod.py").write_text(
            "\n".join(
                [
                    "def target():",
                    "    return 1",
                    "",
                    "def rest():",
                    "    return 2",
                    "",
                    "def tail():",
                    "    return 3",
                    "",
                    "class Meta(type):",
                    "    def __call__(cls, *args, **kwargs):",
                    "        return super().__call__(*args, **kwargs)",
                    "",
                    "class Configured(metaclass=Meta):",
                    "    pass",
                    "",
                    "def handler(payload):",
                    "    match payload:",
                    '        case {"a": target, **rest}:',
                    "            return target(1), rest(2)",
                    "        case [_, *tail]:",
                    "            return tail(3)",
                    "    return Configured(1, 2)",
                    "",
                    "def use_mock():",
                    "    from unittest.mock import patch",
                    '    with patch(target="billing.mod.missing"):',
                    "        pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        # match 模式綁定（MatchAs/MatchMapping/MatchStar）與 metaclass 類別不得誤報簽章不符；僅 `patch(target=...)` 須舉報。
        self.assertEqual(
            [v["rule"] for v in violations],
            ["stale-mock-target"],
            violations,
        )
        self.assertIn("billing.mod.missing", violations[0]["message"])

    def test_scans_uppercase_py_extension_in_scan_dir(self) -> None:
        (self.src_dir / "billing" / "mod.py").write_text("def existing() -> None:\n    pass\n", encoding="utf-8")
        upper_mod = self.src_dir / "billing" / "UPPER_CALLER.PY"
        upper_mod.write_text(
            "from unittest.mock import patch\n"
            "def f():\n"
            '    with patch("billing.mod.missing"):\n'
            "        pass\n",
            encoding="utf-8",
        )
        proc, payload = self.run_cli("--scan-dir", str(self.src_dir))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertIn("billing.UPPER_CALLER", payload["callGraph"]["indexedModules"])
        self.assertEqual([v["rule"] for v in violations], ["stale-mock-target"])

    def test_static_init_preserves_declared_parameters(self) -> None:
        ok_mod = self.src_dir / "static_init_ok.py"
        ok_mod.write_text(
            "class C:\n"
            "    @staticmethod\n"
            "    def __init__(x):\n"
            "        pass\n"
            "class E:\n"
            "    def __init__(self, x):\n"
            "        pass\n"
            "C(1)\n"
            "E(1)\n",
            encoding="utf-8",
        )
        ok_proc, ok_payload = self.run_cli("--file", str(ok_mod))
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        assert_valid_json_report(
            self, ok_payload, expected_invariant="py-call-graph-impact", expected_ok=True
        )

        bad_mod = self.src_dir / "static_init_bad.py"
        bad_mod.write_text(
            "class D:\n"
            "    @staticmethod\n"
            "    def __init__(x):\n"
            "        pass\n"
            "D()\n",
            encoding="utf-8",
        )
        bad_proc, bad_payload = self.run_cli("--file", str(bad_mod))
        self.assertEqual(bad_proc.returncode, 1, bad_proc.stdout + bad_proc.stderr)
        violations = assert_valid_json_report(
            self, bad_payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 5)])

    def test_explicit_file_mode_unpackaged_files_preserve_parent_module_names(self) -> None:
        src_dir = self.workdir / "unpackaged_src"
        tests_dir = self.workdir / "unpackaged_tests"
        src_dir.mkdir()
        tests_dir.mkdir()
        api_py = src_dir / "api.py"
        caller_py = tests_dir / "caller.py"
        api_py.write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        caller_py.write_text("from api import f\nVAL = f()\n", encoding="utf-8")

        proc, payload = self.run_cli("--file", str(api_py), "--file", str(caller_py))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        violations = assert_valid_json_report(
            self, payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertEqual([(v["rule"], v["line"]) for v in violations], [("call-arity-mismatch", 2)])
        indexed = payload.get("callGraph", {}).get("indexedModules", [])
        self.assertIn("api", indexed)
        self.assertIn("caller", indexed)

        caller_py.write_text("from api import f\nVAL = f(1)\n", encoding="utf-8")
        diff_proc, diff_payload = self.run_cli(
            "--file",
            str(api_py),
            "--file",
            str(caller_py),
            "--symbol",
            "api:f",
            "--require-caller-review-in-diff",
            "--stdin-diff",
            stdin_text="",
        )
        self.assertEqual(diff_proc.returncode, 1, diff_proc.stdout + diff_proc.stderr)
        diff_violations = assert_valid_json_report(
            self, diff_payload, expected_invariant="py-call-graph-impact", expected_ok=False
        )
        self.assertEqual([v["rule"] for v in diff_violations], ["uninspected-impact-caller"])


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


    def test_rejects_symlinked_config_parent_enforces_sigkill_timeout_and_malformed_violations(self) -> None:
        # 1) #36: --config 的父目錄為指向工作區外之符號連結時必須拒絕載入（exit 1, symlink-rejected）
        outside_cfg_dir = self.workdir / "outside_cfg"
        outside_cfg_dir.mkdir(parents=True, exist_ok=True)
        (outside_cfg_dir / "invariants.json").write_text(
            json.dumps({"steps": []}),
            encoding="utf-8",
        )
        linked_cfg_dir = self.repo_dir / "configs_link"
        linked_cfg_dir.symlink_to(outside_cfg_dir)
        sym_cfg_proc, sym_cfg_payload = self.run_runner(
            "--config",
            str(linked_cfg_dir / "invariants.json"),
            "--base-dir",
            str(self.repo_dir),
        )
        self.assertEqual(sym_cfg_proc.returncode, 1, sym_cfg_proc.stderr + sym_cfg_proc.stdout)
        sym_violations = assert_valid_json_report(
            self,
            sym_cfg_payload,
            expected_invariant="run-invariants",
            expected_ok=False,
        )
        self.assertEqual(sym_violations[0]["rule"], "symlink-rejected")

        # 2) #37: 子行程攔截 SIGTERM 時，timeoutMs 必須透過不可忽略的 SIGKILL 在有界時間內強制終止
        sigterm_ignorer = self.inv_dir / "ignore_sigterm.mjs"
        sigterm_ignorer.write_text(
            "process.on('SIGTERM', () => {});\nsetInterval(() => {}, 100);\n",
            encoding="utf-8",
        )
        cfg_timeout = self.repo_dir / "timeout.json"
        cfg_timeout.write_text(
            json.dumps(
                {
                    "steps": [
                        {
                            "id": "hang-step",
                            "runtime": "node",
                            "script": "scripts/invariants/ignore_sigterm.mjs",
                            "timeoutMs": 150,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        t0 = time.monotonic()
        timeout_proc, timeout_payload = self.run_runner(
            "--config", str(cfg_timeout), "--base-dir", str(self.repo_dir)
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0, f"Runner took too long to kill SIGTERM-ignoring child: {elapsed:.2f}s")
        self.assertEqual(timeout_proc.returncode, 2, timeout_proc.stderr + timeout_proc.stdout)
        self.assertEqual(timeout_payload.get("invariant"), "run-invariants")
        self.assertIs(timeout_payload.get("ok"), False)
        self.assertIn("ETIMEDOUT", str(timeout_payload.get("error", "")))

        # 3) #38: 子行程回傳 exit 0 + ok: true 但缺少或非陣列 violations 時，必須判定為失敗而非空違規通過
        malformed_child = self.inv_dir / "malformed_child.mjs"
        malformed_child.write_text(
            "console.log(JSON.stringify({ ok: true, violations: 'not-an-array' }));\n",
            encoding="utf-8",
        )
        cfg_malformed = self.repo_dir / "malformed.json"
        cfg_malformed.write_text(
            json.dumps(
                {
                    "steps": [
                        {
                            "id": "malformed-step",
                            "runtime": "node",
                            "script": "scripts/invariants/malformed_child.mjs",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        mal_proc, mal_payload = self.run_runner(
            "--config", str(cfg_malformed), "--base-dir", str(self.repo_dir)
        )
        self.assertEqual(mal_proc.returncode, 1, mal_proc.stderr + mal_proc.stdout)
        mal_violations = assert_valid_json_report(
            self,
            mal_payload,
            expected_invariant="run-invariants",
            expected_ok=False,
        )
        self.assertEqual(mal_violations[0]["rule"], "malformed-step:step-failed")

        # 4) 驗證 resolved --base-dir 搭配未展開系統前綴之 --config（如 macOS /var vs /private/var）可正常判定為工作區內，
        # 且工作區內符號連結設定檔父目錄仍會被 symlink-rejected 攔截。
        ok_child = self.inv_dir / "ok_child.mjs"
        ok_child.write_text(
            "console.log(JSON.stringify({ ok: true, checkedFiles: 1, violations: [] }));\n",
            encoding="utf-8",
        )
        prefix_cfg = self.repo_dir / "prefix_ok.json"
        prefix_cfg.write_text(
            json.dumps(
                {
                    "steps": [
                        {
                            "id": "ok-step",
                            "runtime": "node",
                            "script": "scripts/invariants/ok_child.mjs",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        prefix_ok_proc, prefix_ok_payload = self.run_runner(
            "--config", str(prefix_cfg), "--base-dir", str(self.repo_dir.resolve())
        )
        self.assertEqual(prefix_ok_proc.returncode, 0, prefix_ok_proc.stderr + prefix_ok_proc.stdout)
        assert_valid_json_report(
            self, prefix_ok_payload, expected_invariant="run-invariants", expected_ok=True
        )
        prefix_sym_proc, prefix_sym_payload = self.run_runner(
            "--config", str(linked_cfg_dir / "invariants.json"), "--base-dir", str(self.repo_dir.resolve())
        )
        self.assertEqual(prefix_sym_proc.returncode, 1, prefix_sym_proc.stderr + prefix_sym_proc.stdout)
        prefix_sym_violations = assert_valid_json_report(
            self, prefix_sym_payload, expected_invariant="run-invariants", expected_ok=False
        )
        self.assertEqual(prefix_sym_violations[0]["rule"], "symlink-rejected")

    def test_inserts_json_before_double_dash_and_clamps_negative_checked_files(self) -> None:
        args_capture_path = self.repo_dir / "captured_args.json"
        child = self.inv_dir / "capture_args_and_negative_count.mjs"
        child.write_text(
            "\n".join(
                [
                    "import fs from 'node:fs';",
                    f"fs.writeFileSync({json.dumps(str(args_capture_path))}, JSON.stringify(process.argv.slice(2)));",
                    "console.log(JSON.stringify({ ok: true, checkedFiles: -5, violations: [] }));",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        cfg = self.repo_dir / "dashdash.json"
        cfg.write_text(
            json.dumps(
                {
                    "steps": [
                        {
                            "id": "dashdash-step",
                            "runtime": "node",
                            "script": "scripts/invariants/capture_args_and_negative_count.mjs",
                            "args": ["alpha", "--", "positional-tail"],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        proc, payload = self.run_runner(
            "--config", str(cfg), "--base-dir", str(self.repo_dir)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        assert_valid_json_report(
            self, payload, expected_invariant="run-invariants", expected_ok=True
        )
        captured_args = json.loads(args_capture_path.read_text(encoding="utf-8"))
        self.assertEqual(captured_args, ["alpha", "--json", "--", "positional-tail"])
        self.assertEqual(payload["checkedFiles"], 0)
        self.assertEqual(payload["steps"][0]["checkedFiles"], 0)

    def test_rejects_symlinked_ancestor_in_config_and_base_dir(self) -> None:
        # 驗證 `--config symlink_dir/sub/invariants.json` 與 `--base-dir symlink_dir/sub` 皆會在 resolve 前被逐層拒讀。
        outside_root = self.workdir / "outside_ancestor_root"
        outside_sub = outside_root / "sub"
        outside_sub.mkdir(parents=True)
        outside_cfg = outside_sub / "invariants.json"
        outside_cfg.write_text(json.dumps({"steps": []}), encoding="utf-8")

        link_dir = self.repo_dir / "symlink_dir"
        link_dir.symlink_to(outside_root)

        cfg_proc, cfg_payload = self.run_runner(
            "--config", str(link_dir / "sub" / "invariants.json")
        )
        self.assertEqual(cfg_proc.returncode, 1, cfg_proc.stderr + cfg_proc.stdout)
        cfg_violations = assert_valid_json_report(
            self, cfg_payload, expected_invariant="run-invariants", expected_ok=False
        )
        self.assertEqual(cfg_violations[0]["rule"], "symlink-rejected")

        real_cfg = self.repo_dir / "valid_cfg.json"
        real_cfg.write_text(json.dumps({"steps": []}), encoding="utf-8")
        base_proc, base_payload = self.run_runner(
            "--config", str(real_cfg), "--base-dir", str(link_dir / "sub")
        )
        self.assertEqual(base_proc.returncode, 1, base_proc.stderr + base_proc.stdout)
        base_violations = assert_valid_json_report(
            self, base_payload, expected_invariant="run-invariants", expected_ok=False
        )
        self.assertEqual(base_violations[0]["rule"], "symlink-rejected")

    def test_rejects_ghost_dotdot_symlink_ancestor_bypass(self) -> None:
        # 驗證 `ghost/../symlink_dir/sub/...` 與檔案路徑 `README.md/sub/../../symlink_dir/sub/...` 折疊後仍會觸發 symlink-rejected。
        outside_root = self.workdir / "outside_ghost_root"
        outside_sub = outside_root / "sub"
        outside_sub.mkdir(parents=True)
        (outside_sub / "invariants.json").write_text(json.dumps({"steps": []}), encoding="utf-8")

        link_dir = self.repo_dir / "symlink_dir"
        if not link_dir.exists():
            link_dir.symlink_to(outside_root)

        ghost_cfg = self.repo_dir / "ghost" / ".." / "symlink_dir" / "sub" / "invariants.json"
        ghost_proc, ghost_payload = self.run_runner("--config", str(ghost_cfg))
        self.assertEqual(ghost_proc.returncode, 1, ghost_proc.stderr + ghost_proc.stdout)
        ghost_violations = assert_valid_json_report(
            self, ghost_payload, expected_invariant="run-invariants", expected_ok=False
        )
        self.assertEqual(ghost_violations[0]["rule"], "symlink-rejected")

        real_cfg = self.repo_dir / "valid_ghost_cfg.json"
        real_cfg.write_text(json.dumps({"steps": []}), encoding="utf-8")
        ghost_base = self.repo_dir / "ghost" / ".." / "symlink_dir" / "sub"
        base_proc, base_payload = self.run_runner(
            "--config", str(real_cfg), "--base-dir", str(ghost_base)
        )
        self.assertEqual(base_proc.returncode, 1, base_proc.stderr + base_proc.stdout)
        base_violations = assert_valid_json_report(
            self, base_payload, expected_invariant="run-invariants", expected_ok=False
        )
        self.assertEqual(base_violations[0]["rule"], "symlink-rejected")


if __name__ == "__main__":
    unittest.main()
