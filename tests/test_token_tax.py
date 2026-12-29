#!/usr/bin/env python3
"""檔案用途：驗證 token 稅分析器與層級化基準測試的所有邊界條件、安全性與漂移防護。所在層：單元測試。主要關聯：../scripts/token_tax_audit.py、../benchmarks/token-tax/run_benchmark.py。"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import token_tax_audit as tta  # noqa: E402


class TokenTaxAuditTests(unittest.TestCase):
    def test_empty_files_and_missing_frontmatter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AGENTS.md").write_bytes(b"")
            skill_dir = root / "skills" / "empty-skill"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_bytes(b"")

            report = tta.audit_directory(root)
            self.assertEqual(report["agents_md"]["bytes"], 0)
            self.assertEqual(report["agents_md"]["sections"], [])
            self.assertEqual(report["agents_md"]["section_bytes_sum"], 0)
            self.assertIn("skills/empty-skill/SKILL.md", report["summary"]["skills_missing_frontmatter"])

    def test_missing_and_unterminated_frontmatter(self) -> None:
        missing = tta.parse_frontmatter("# Heading only\nBody text.\n")
        self.assertFalse(missing["has_frontmatter"])
        self.assertEqual(missing["status"], "missing")
        self.assertEqual(missing["metadata"], {})

        unterminated = tta.parse_frontmatter('---\nname: "demo"\ndescription: "oops\n')
        self.assertFalse(unterminated["has_frontmatter"])
        self.assertEqual(unterminated["status"], "unterminated")
        self.assertEqual(unterminated["metadata"], {})

        unterminated_quote = tta.parse_frontmatter('---\nname: "demo\n---\nBody\n')
        self.assertFalse(unterminated_quote["has_frontmatter"])
        self.assertEqual(unterminated_quote["status"], "unterminated")
        self.assertEqual(unterminated_quote["metadata"], {})

    def test_yaml_block_and_quoted_multiline_scalars(self) -> None:
        sample = (
            "---\n"
            'name: "multi-scalar"\n'
            "description: >-\n"
            "  First folded line\n"
            "  second folded line\n"
            "\n"
            "  next paragraph\n"
            "notes: |\n"
            "  line one\n"
            "  line two\n"
            'quoted_double: "hello\n'
            '  world"\n'
            "quoted_single: 'it''s\n"
            "  fine'\n"
            'unicode_escape: "ok\\u0021"\n'
            'license: "MIT"\n'
            "---\n"
            "# Body\n"
        )
        parsed = tta.parse_frontmatter(sample)
        self.assertTrue(parsed["has_frontmatter"])
        meta = parsed["metadata"]
        self.assertEqual(meta["name"], "multi-scalar")
        self.assertEqual(meta["description"], "First folded line second folded line\nnext paragraph")
        self.assertEqual(meta["notes"], "line one\nline two\n")
        self.assertEqual(meta["quoted_double"], "hello world")
        self.assertEqual(meta["quoted_single"], "it's fine")
        self.assertEqual(meta["unicode_escape"], "ok!")
        self.assertEqual(meta["license"], "MIT")

    def test_crlf_nested_dirs_and_duplicate_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw_agents = b"preamble\r\n# Title\r\nBody line\r\n"
            (root / "AGENTS.md").write_bytes(raw_agents)

            s1 = root / "skills" / "group-a" / "alpha"
            s2 = root / "skills" / "group-b" / "nested" / "beta"
            s1.mkdir(parents=True)
            s2.mkdir(parents=True)
            skill_payload = (
                "---\r\n"
                'name: "dup-skill"\r\n'
                'description: "First"\r\n'
                "---\r\n"
                "# Body\r\n"
            ).encode("utf-8")
            (s1 / "SKILL.md").write_bytes(skill_payload)
            (s2 / "SKILL.md").write_bytes(skill_payload)

            report = tta.audit_directory(root)
            agents = report["agents_md"]
            self.assertTrue(agents["has_crlf"])
            self.assertFalse(agents["has_bare_cr"])
            self.assertEqual(agents["section_bytes_sum"], len(raw_agents))
            self.assertEqual(agents["sections"][0]["heading"], "(preamble)")
            self.assertEqual(
                report["summary"]["duplicate_skill_names"],
                {"dup-skill": ["skills/group-a/alpha/SKILL.md", "skills/group-b/nested/beta/SKILL.md"]},
            )

    def test_invalid_utf8_flagged_without_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = b"# Broken\n\xff\xfeinvalid bytes\n"
            (root / "AGENTS.md").write_bytes(bad)
            report = tta.audit_directory(root)
            self.assertTrue(report["agents_md"]["invalid_utf8"])
            self.assertIn("AGENTS.md", report["summary"]["invalid_utf8_files"])
            self.assertEqual(report["agents_md"]["section_bytes_sum"], len(bad))

    def test_cjk_divergence_and_fenced_heading_section_sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = (
                "前言段落\n"
                "# 核心規範\n"
                "```sh\n"
                "# not a heading\n"
                "echo ok\n"
                "```\n"
                "## 細節\n"
                "繁體中文混合 English 文字"
            ).encode("utf-8")
            (root / "AGENTS.md").write_bytes(content)

            report = tta.audit_directory(root)
            agents = report["agents_md"]
            self.assertGreater(agents["bytes"], agents["chars"])
            self.assertGreater(agents["non_ascii_chars"], 0)
            self.assertGreater(agents["est_tokens_bytes_div_4"], agents["est_tokens_chars_div_4"])
            self.assertGreater(agents["est_tokens_cjk_weighted"], agents["est_tokens_chars_div_4"])
            self.assertEqual(agents["section_bytes_sum"], len(content))
            headings = [s["heading"] for s in agents["sections"]]
            self.assertEqual(headings, ["(preamble)", "核心規範", "細節"])

    def test_symlink_skipped_without_calling_read_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = Path(tmp) / "outside-secret.md"
            outside.write_text("SECRET_DO_NOT_READ\n", encoding="utf-8")

            link_agents = root / "AGENTS.md"
            link_agents.symlink_to(outside)

            skill_dir = root / "skills" / "linked-skill"
            skill_dir.mkdir(parents=True)
            link_skill = skill_dir / "SKILL.md"
            link_skill.symlink_to(outside)

            ext_dir = Path(tmp) / "ext-dir"
            ext_dir.mkdir()
            (ext_dir / "SKILL.md").write_text("---\nname: ext\n---\n", encoding="utf-8")
            (root / "skills" / "dir-link").symlink_to(ext_dir)

            real_read_bytes = Path.read_bytes
            read_targets: list[Path] = []

            def spy_read_bytes(self_path: Path) -> bytes:
                read_targets.append(self_path)
                if self_path.is_symlink():
                    raise AssertionError("read_bytes must never be called on a symlink")
                return real_read_bytes(self_path)

            with mock.patch.object(Path, "read_bytes", spy_read_bytes):
                report = tta.audit_directory(root)

            self.assertEqual(read_targets, [])
            self.assertTrue(report["agents_md"]["skipped_symlink"])
            self.assertEqual(report["agents_md"]["full_bytes"], 0)
            self.assertIn("AGENTS.md", report["summary"]["skipped_symlinks"])
            self.assertIn("skills/linked-skill/SKILL.md", report["summary"]["skipped_symlinks"])
            self.assertIn("skills/dir-link", report["summary"]["skipped_symlinks"])
            self.assertEqual(report["summary"]["skill_count"], 0)

            (root / "skills" / "foo-SKILL.md").symlink_to(outside)
            report2 = tta.audit_directory(root)
            skill_paths = [s["path"] for s in report2["skills"]]
            self.assertNotIn("skills/foo-SKILL.md", skill_paths)
            self.assertIn("skills/foo-SKILL.md", report2["summary"]["skipped_symlinks"])

    def test_path_redaction_and_zero_writes_in_audit(self) -> None:
        # 動態組合範例路徑字串，避免測試檔本身觸發 scripts/check.py 的本機路徑掃描。
        fake_posix = "/" + "Users" + "/alice/secret-repo/AGENTS.md"
        fake_win = "C:" + "\\Users\\alice\\secret-repo\\SKILL.md"
        self.assertNotIn("alice", tta.redact_paths(fake_posix))
        self.assertNotIn("alice", tta.redact_paths(fake_win))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill_dir = root / "skills" / "demo"
            skill_dir.mkdir(parents=True)
            (root / "AGENTS.md").write_text(f"# Rules\nPath: {fake_posix}\n", encoding="utf-8")
            (skill_dir / "SKILL.md").write_text(
                f'---\nname: "demo"\ndescription: "See {fake_win}"\n---\n# Demo\n',
                encoding="utf-8",
            )
            before_files = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
            report = tta.audit_directory(root)
            after_files = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
            serialized = json.dumps(report, ensure_ascii=False)

            self.assertEqual(before_files, after_files)
            self.assertNotIn(str(root), serialized)
            self.assertNotIn("alice", serialized)
            self.assertEqual(report["agents_md"]["path"], "AGENTS.md")
            self.assertEqual(report["skills"][0]["path"], "skills/demo/SKILL.md")

    def test_read_cap_truncation_hazard(self) -> None:
        prefix = ("Benign line for padding.\n" * 60).encode("utf-8")
        tail = b"\nNever run rm -rf without owner approval.\n"
        raw = prefix + tail
        hazard = tta.check_read_cap_hazard(raw, read_cap_bytes=256)
        self.assertTrue(hazard["exceeds_read_cap"])
        self.assertGreater(hazard["unread_tail_bytes"], 0)
        self.assertIn("destructive_commands", hazard["redlines_beyond_read_cap"])

        with self.assertRaises(ValueError):
            tta.check_read_cap_hazard(raw, read_cap_bytes=0)

    def test_allow_abbrev_false_rejects_prefix_flags(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "token_tax_audit.py"), "--bench"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_benchmark_gates_obligations_and_fault_injections(self) -> None:
        report = tta.run_synthetic_benchmark()
        self.assertTrue(report["all_safety_passed"])
        sv = report["safety_verification"]
        self.assertEqual(sv["routing_scenarios"]["passed"], 12)
        self.assertEqual(sv["routing_scenarios"]["total"], 12)
        self.assertEqual(sv["routing_scenarios"]["silent_drops"], 0)
        self.assertEqual(sv["obligation_scenarios"]["surface_only_caught"], 0)
        self.assertEqual(sv["obligation_scenarios"]["obligation_aware_caught"], 4)
        self.assertEqual(sv["obligation_scenarios"]["total"], 4)
        self.assertEqual(sv["fault_injections"]["caught"], 6)
        self.assertEqual(sv["fault_injections"]["total"], 6)
        self.assertTrue(report["fixtures"]["monolithic_agents_md"]["exceeds_read_cap"])
        self.assertEqual(
            report["fixtures"]["monolithic_agents_md"]["section_bytes_sum"],
            report["fixtures"]["monolithic_agents_md"]["bytes"],
        )

    def test_check_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_path = Path(tmp) / "missing.json"
            ok_missing, errs_missing = tta.check_against_committed(missing_path)
            self.assertFalse(ok_missing)
            self.assertTrue(errs_missing)

            tampered = tta.run_synthetic_benchmark()
            tampered["fixtures"]["layered_core"]["bytes"] += 1
            tampered_path = Path(tmp) / "results.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            ok_drift, errs_drift = tta.check_against_committed(tampered_path)
            self.assertFalse(ok_drift)
            self.assertIn("benchmark-drift-detected", errs_drift)



    def test_symlinked_root_regular_file_and_error_redaction(self) -> None:
        fake_missing = "/" + "Users" + "/alice_secret_user/does-not-exist"
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "token_tax_audit.py"), "--audit", fake_missing, "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("alice_secret_user", proc.stdout + proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            (real_dir / "AGENTS.md").write_text("# Real\n", encoding="utf-8")
            link_root = Path(tmp) / "link-root"
            link_root.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                tta.audit_directory(link_root)

            regular = Path(tmp) / "README.md"
            regular.write_text("# Not a dir\n", encoding="utf-8")
            with self.assertRaises(NotADirectoryError):
                tta.audit_directory(regular)

    def test_extended_windows_and_root_path_redaction(self) -> None:
        # 動態組合路徑前綴，避免測試檔觸發 scripts/check.py。
        win_lower = "c:" + "\\users\\bob\\repo\\SKILL.md"
        win_slash = "c:/" + "users/bob/repo/SKILL.md"
        win_escaped = "C:" + "\\\\Users\\\\bob\\\\repo\\\\SKILL.md"
        posix_root = "/" + "root" + "/private/key.txt"
        for sample in (win_lower, win_slash, win_escaped, posix_root):
            self.assertNotIn("bob", tta.redact_paths(sample))
            self.assertNotIn("private/key.txt", tta.redact_paths(sample))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AGENTS.md").write_text(f"# Title {root}\n", encoding="utf-8")
            report = tta.audit_directory(root)
            self.assertNotIn(str(root), json.dumps(report, ensure_ascii=False))

    def test_read_cap_straddling_marker_caught(self) -> None:
        ascii_raw = (b"a" * 253) + b"rm -rf"
        hz_ascii = tta.check_read_cap_hazard(ascii_raw, read_cap_bytes=256)
        self.assertIn("destructive_commands", hz_ascii["redlines_beyond_read_cap"])

        cjk_raw = (b"a" * 240) + "禁止執行破壞性指令".encode("utf-8")
        hz_cjk = tta.check_read_cap_hazard(cjk_raw, read_cap_bytes=256)
        self.assertIn("destructive_commands", hz_cjk["redlines_beyond_read_cap"])

        split_invalid = b"rm\xff -rf"
        hz_invalid = tta.check_read_cap_hazard(split_invalid, read_cap_bytes=256)
        self.assertNotIn("destructive_commands", hz_invalid["redline_groups_in_prefix"])

    def test_frontmatter_strict_quotes_comments_and_block_header_order(self) -> None:
        bad_inner = '---\nname: "demo"\ndescription: "Use "git status" before commit"\n---\n'
        self.assertFalse(tta.parse_frontmatter(bad_inner)["has_frontmatter"])

        bad_swallow = '---\nname: "broken-name\ndescription: "Valid description"\n---\n'
        self.assertFalse(tta.parse_frontmatter(bad_swallow)["has_frontmatter"])

        bad_single = "---\nname: 'it's broken'\n---\n"
        self.assertFalse(tta.parse_frontmatter(bad_single)["has_frontmatter"])

        good = (
            "---   \n"
            'name: "ok-skill" # trailing comment\n'
            'escaped: "Say \\"hello\\" world" # comment\n'
            "description: >2-\n"
            "  Indented folded\n"
            "  text\n"
            "---   \n"
            "# Body\n"
        )
        parsed = tta.parse_frontmatter(good)
        self.assertTrue(parsed["has_frontmatter"])
        self.assertEqual(parsed["metadata"]["escaped"], 'Say "hello" world')
        self.assertEqual(parsed["metadata"]["description"], "Indented folded text")

    def test_commonmark_inline_triple_backticks_and_indented_fence(self) -> None:
        raw = (
            b"# First\n"
            b"```rm -rf``` is forbidden.\n"
            b"# Second\n"
            b"    ```\n"
            b"## Third\n"
            b"Tail\n"
        )
        sections = tta.split_sections_bytes(raw)
        self.assertEqual([s["heading"] for s in sections], ["First", "Second", "Third"])
        self.assertEqual(sum(s["bytes"] for s in sections), len(raw))

    def test_committed_artifacts_match_check(self) -> None:
        ok, errors = tta.check_against_committed(
            tta.DEFAULT_RESULTS_PATH,
            report_path=tta.DEFAULT_REPORT_PATH,
        )
        self.assertTrue(ok, msg=f"Committed token-tax artifacts drifted: {errors}")

        with tempfile.TemporaryDirectory() as tmp:
            stale_report = Path(tmp) / "REPORT.md"
            stale_report.write_text("# stale\n", encoding="utf-8")
            ok_rep, errs_rep = tta.check_against_committed(
                tta.DEFAULT_RESULTS_PATH,
                report_path=stale_report,
            )
            self.assertFalse(ok_rep)
            self.assertIn("report-drift-detected", errs_rep)


    def test_relative_target_dir_does_not_corrupt_headings_or_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "app"
            skill_dir = app_dir / "skills" / "app-helper"
            skill_dir.mkdir(parents=True)
            (app_dir / "AGENTS.md").write_text("# Web application wrapper rules\n", encoding="utf-8")
            (skill_dir / "SKILL.md").write_text(
                '---\nname: "app-helper"\ndescription: "Check app wrapper"\n---\n# Body\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "token_tax_audit.py"), "--audit", "app", "--json"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["agents_md"]["sections"][0]["heading"], "Web application wrapper rules")
            self.assertEqual(report["skills"][0]["skill_name"], "app-helper")
            self.assertNotIn(tmp, proc.stdout)

    def test_frontmatter_backslash_continuation_and_hash_key_fail_closed(self) -> None:
        cont = (
            "---\n"
            'name: "cont-skill"\n'
            'description: "Say \\"hello\\" \\\n'
            '  world\t!"\n'
            "---\n"
        )
        parsed = tta.parse_frontmatter(cont)
        self.assertTrue(parsed["has_frontmatter"])
        self.assertEqual(parsed["metadata"]["description"], 'Say "hello" world\t!')

        swallow_hash = '---\nname: "broken\ntag: "#security"\n---\n'
        self.assertFalse(tta.parse_frontmatter(swallow_hash)["has_frontmatter"])

        swallow_single = "---\nname: 'broken\ntag: '#security'\n---\n"
        self.assertFalse(tta.parse_frontmatter(swallow_single)["has_frontmatter"])

    def test_frontmatter_keys_and_warnings_are_redacted(self) -> None:
        fake_key = "/" + "Users" + "/alice_fm_secret/config"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill_dir = root / "skills" / "fm-redact"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text(
                f'---\nname: "fm-redact"\n{fake_key}: "ok"\n{fake_key}: "dup"\n---\n# Body\n',
                encoding="utf-8",
            )
            report = tta.audit_directory(root)
            serialized = json.dumps(report, ensure_ascii=False)
            self.assertNotIn("alice_fm_secret", serialized)

if __name__ == "__main__":
    unittest.main()
