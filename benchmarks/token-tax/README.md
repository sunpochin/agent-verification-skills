<!-- 檔案用途：說明唯讀 token 稅分析器與層級化基準測試的用法與量測邊界。所在層：基準測試文件。主要關聯：run_benchmark.py、REPORT.md、results.json、../../scripts/token_tax_audit.py。 -->
# Token-Tax Analyzer & Layering Benchmark

Measure how much context budget `AGENTS.md` and `SKILL.md` frontmatter consume every turn, flag files that exceed a host tool's per-read byte cap (where tail redlines can go unread), and compare **Monolithic** eager loading against **Layered** loading using 100% synthetic fixtures.

Python 3.10+ standard library only. Zero external packages, zero network access, zero writes during `--audit`, and zero changes under `skills/`.

## Quick Start

```sh
# 1. Read-only audit of this repository (redacts absolute paths to relative POSIX paths)
python3 scripts/token_tax_audit.py --audit . --json

# 2. Check a custom host read-cap threshold (default: 8192 bytes)
python3 scripts/token_tax_audit.py --audit . --read-cap-bytes 4096

# 3. Verify deterministic benchmark output matches committed results.json
python3 benchmarks/token-tax/run_benchmark.py --check

# 4. Run or regenerate the synthetic benchmark report
python3 benchmarks/token-tax/run_benchmark.py
python3 benchmarks/token-tax/run_benchmark.py --write
```

Latest generated output: [REPORT.md](REPORT.md) and [results.json](results.json).

## What It Measures vs. Models

| Category | Metrics | Caveat |
| --- | --- | --- |
| **Measured (exact)** | UTF-8 bytes, characters, ASCII/non-ASCII counts, exact Markdown heading section byte sums, frontmatter status, symlink skips, read-cap overflow, deterministic redline/obligation/fault-injection gates | Does not execute any code inside audited skills or follow symlinks |
| **Modeled (approximate)** | `chars/4` (primary), `bytes/4` (sensitivity check), CJK-weighted (`ascii/4 + non_ascii/1.5`), conservative resend factor `(turns + 1) / 2` for `turns > 1`, and `32k`/`128k`/`200k` window headroom | Not a real BPE tokenizer: on UTF-8 CJK text, `chars/4` diverges sharply from `bytes/4`, and real BPE tokenizers often charge roughly `1–2` chars/token for Traditional Chinese |
| **Not measured** | Live LLM adherence/recall, prompt-cache dollar pricing discounts, client-specific manifest formatting overhead, OS limits | Deterministic routing and fault injection verify rule presence and routing logic, not live model behavior |

## Strategies Compared

1. **Monolithic eager loading**: full synthetic `AGENTS.md` (~15 KB, CJK + English mix) + all 40 skill descriptors every turn.
2. **Compact 40-skill index**: small always-on core (4 mandatory safety redline groups) + 1-line index of 40 skills.
3. **Surface-only domain router**: always-on core + path/extension router table across 5 domains (`web`, `db`, `ci`, `docs`, `audit`).
4. **Obligation-aware layered router**: always-on core + router keyed by both file surface and implied semantic obligations (user-facing strings → `web` + `docs`, public function signatures → `docs`, skipped tests → `ci`, outbound network calls → `audit`).

## Host Read-Cap Hazard & Safety Checks

Large monolithic instruction files can exceed a host agent harness's per-read byte guard (for example, `8,192` bytes). When a mandatory redline appears **only** past `read_cap_bytes`, `--audit` flags it under `redlines_beyond_read_cap`. **Put mandatory redlines first.**

The benchmark also enforces:

- **12/12 core & adversarial routing scenarios** retain all 4 mandatory redline groups (`destructive_commands`, `secrets_and_credentials`, `approval_gates`, `fail_closed_verification`) with `0` silent drops.
- **4/4 cross-cutting semantic-obligation scenarios** show surface-only routing misses implied domains (`0/4`) while obligation-aware routing loads them (`4/4`).
- **6/6 single-site fault injections** (`F01`–`F06`, including pushing a redline past `read_cap_bytes`) fail closed.

## Files

- [../../scripts/token_tax_audit.py](../../scripts/token_tax_audit.py): reusable read-only analyzer CLI and benchmark core (single source of truth).
- [run_benchmark.py](run_benchmark.py): thin CLI delegating to `scripts/token_tax_audit.py` with `--check` and `--write`.
- [REPORT.md](REPORT.md) / [results.json](results.json): deterministic synthetic benchmark outputs.
- [../../tests/test_token_tax.py](../../tests/test_token_tax.py): unit and edge-case test suite.
