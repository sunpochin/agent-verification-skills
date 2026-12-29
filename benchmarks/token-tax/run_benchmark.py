#!/usr/bin/env python3
"""檔案用途：執行合成 token 稅與層級化基準測試，委派共用分析器以避免重複實作。所在層：基準測試入口。主要關聯：../../scripts/token_tax_audit.py、results.json、REPORT.md。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parents[1]
RESULTS_PATH = BENCH_DIR / "results.json"
REPORT_PATH = BENCH_DIR / "REPORT.md"

# 以倉庫根目錄匯入 scripts/token_tax_audit.py，確保解析器與基準邏輯維持單一真相來源。
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import token_tax_audit as tta  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or check the synthetic token-tax and layering benchmark.",
        allow_abbrev=False,
    )
    parser.add_argument("--check", action="store_true", help="Fail closed if deterministic output drifts from results.json.")
    parser.add_argument("--write", action="store_true", help="Write deterministic results.json and REPORT.md.")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    parser.add_argument(
        "--read-cap-bytes",
        type=tta._positive_int,
        default=tta.DEFAULT_READ_CAP_BYTES,
        help="Host per-read byte cap used for truncation hazard checks (default: 8192).",
    )
    args = parser.parse_args(argv)

    if args.check:
        ok, errors = tta.check_against_committed(
            RESULTS_PATH,
            read_cap_bytes=args.read_cap_bytes,
            report_path=REPORT_PATH,
        )
        if args.json:
            print(json.dumps({"ok": ok, "errors": errors}, ensure_ascii=False))
        elif ok:
            print("Token-tax benchmark check passed: results.json matches deterministic projection and all safety gates passed.")
        else:
            print("Token-tax benchmark check failed: " + ", ".join(errors), file=sys.stderr)
        return 0 if ok else 1

    report = tta.run_synthetic_benchmark(read_cap_bytes=args.read_cap_bytes)
    if args.write:
        RESULTS_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        REPORT_PATH.write_text(tta.render_markdown_report(report), encoding="utf-8")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(tta._format_benchmark_human(report))
        if args.write:
            print(f"Wrote {RESULTS_PATH.name} and {REPORT_PATH.name}.")

    return 0 if report["all_safety_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
