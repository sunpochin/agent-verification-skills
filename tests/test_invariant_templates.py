"""檔案用途：以標準函式庫與合成暫存樣本驗證跨專案語言／型別／純核心邊界標準件的正負向案例與修復建議結構。所在層：套件測試。主要關聯：templates/invariants/、docs/INVARIANT_TEMPLATES.md。"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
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
NODE_BIN = shutil.which("node")

spec = importlib.util.spec_from_file_location("py_import_boundary", PY_IMPORT_BOUNDARY_SCRIPT)
assert spec is not None and spec.loader is not None
py_boundary = importlib.util.module_from_spec(spec)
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
                    'import { basename as getBase, type ParsedPath as PathInfo } from "node:path";',
                    "// Comment mentioning value as Foo and payload as unknown as Bar",
                    "/* Multi-line comment:",
                    "   treat raw as SomeType */",
                    'const msg = "parse input as SomeType";',
                    "const tpl = `render item as AnotherType`;",
                    "const ROLES = ['reader', 'reviewer'] as const;",
                    "type Getters<T> = { [K in keyof T as `get_${string & K}`]: () => T[K] };",
                    "export { getBase as resolveBaseName, type PathInfo };",
                    "export const sampleCount = ROLES.length + path.sep.length + msg.length + tpl.length;",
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

    def test_unified_diff_scans_only_added_lines_and_preserves_hunk_comment_context(self) -> None:
        diff_text = "\n".join(
            [
                "diff --git a/src/item.ts b/src/item.ts",
                "--- a/src/item.ts\t2026-01-01 00:00:00 +0000",
                "+++ b/src/item.ts\t2026-01-01 00:00:01 +0000",
                "@@ -10,3 +10,5 @@",
                " const untouched = legacy as OldItem;",
                "-const removed = legacy as RemovedItem;",
                "+const safeLiteral = ['x', 'y'] as const;",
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
        self.assertEqual(violations[0]["file"], "src/item.ts")
        self.assertEqual(violations[0]["line"], 14)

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

        missing_proc, _ = self.run_checker(str(self.workdir / "does-not-exist.ts"))
        self.assertEqual(missing_proc.returncode, 2)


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

    def test_allows_pure_relative_imports_comments_strings_and_method_named_fetch(self) -> None:
        (self.pure_dir / "math.ts").write_text(
            "export const add = (a: number, b: number): number => a + b;\n",
            encoding="utf-8",
        )
        (self.pure_dir / "calc.ts").write_text(
            "\n".join(
                [
                    'import { add } from "./math.js";',
                    '// Mentioning import("node:fs") and fetch("https://example.invalid") in a comment',
                    'const note = "Avoid require(\'node:https\') and process.env inside pure core";',
                    "export interface CachePort { fetch(key: string): string | undefined }",
                    "export function compute(port: CachePort, x: number): number {",
                    "  const hit = port.fetch('k');",
                    "  return add(x, (hit ?? '').length + note.length);",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        proc, payload = self.run_checker("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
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

    def test_catches_parent_escape_non_literal_dynamic_import_and_symlink(self) -> None:
        adapters_dir = self.workdir / "src" / "adapters"
        adapters_dir.mkdir(parents=True)
        outside = adapters_dir / "db.ts"
        outside.write_text("export const query = () => [];\n", encoding="utf-8")

        (self.pure_dir / "escape.ts").write_text(
            "\n".join(
                [
                    'import { query } from "../adapters/db.js";',
                    "export const loadDynamic = (name: string) => import(name);",
                    "export { query };",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.pure_dir / "linked.ts").symlink_to(outside)

        cfg_file = self.workdir / "ts-boundary.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "pureDirs": [str(self.pure_dir)],
                    "disallowParentEscape": True,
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
        rules = {v["rule"] for v in violations}
        self.assertIn("relative-import-escape", rules)
        self.assertIn("non-literal-dynamic-import", rules)
        self.assertIn("symlink-rejected", rules)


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

    def test_allows_stdlib_json_dataclasses_and_in_boundary_relative_imports(self) -> None:
        (self.pure_dir / "models.py").write_text(
            "\n".join(
                [
                    "from dataclasses import dataclass",
                    "import json",
                    "",
                    "@dataclass(frozen=True)",
                    "class Decision:",
                    "    approved: bool",
                    "",
                    "def serialize(decision: Decision) -> str:",
                    "    return json.dumps({'approved': decision.approved})",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.pure_dir / "sub" / "policy.py").write_text(
            "\n".join(
                [
                    "from .. import models",
                    "from . import helpers",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.pure_dir / "sub" / "helpers.py").write_text("VALUE = 1\n", encoding="utf-8")

        proc, payload = self.run_cli("--pure-dir", str(self.pure_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        assert_valid_json_report(
            self,
            payload,
            expected_invariant="py-import-boundary",
            expected_ok=True,
        )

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

    def test_rejects_symlinks_without_reading_symlink_targets(self) -> None:
        outside = self.workdir / "outside_secret.py"
        outside.write_text("import subprocess\n", encoding="utf-8")
        symlink_file = self.pure_dir / "linked_mod.py"
        symlink_file.symlink_to(outside)

        outside_dir = self.workdir / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "hidden.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.pure_dir / "linked_dir").symlink_to(outside_dir)

        original_read_text = Path.read_text

        def guarded_read_text(path_obj: Path, *args: object, **kwargs: object) -> str:
            if path_obj.is_symlink() or path_obj.resolve() == outside.resolve():
                raise AssertionError(f"Symlink target must never be read: {path_obj}")
            return original_read_text(path_obj, *args, **kwargs)  # type: ignore[arg-type]

        captured = io.StringIO()
        with (
            patch.object(Path, "read_text", autospec=True, side_effect=guarded_read_text),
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

    def test_json_config_and_custom_forbidden_module_and_call(self) -> None:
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
                    "pureDirs": [str(self.pure_dir)],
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


if __name__ == "__main__":
    unittest.main()
