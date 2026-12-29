<!-- 檔案用途：英文公開專案入口、技能總覽與快速開始。所在層：公開入口。主要關聯：README.zh-TW.md、CONTRIBUTING.md、docs/ADOPTION.md、docs/AI_WORKFLOWS.md、TECHNICAL.md、skills/。 -->
# Agent Verification Skills

[![CI](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml/badge.svg)](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Standalone, evidence-led behavioral playbooks for AI coding agents — onboarding, debugging, review verification, frontend user journeys, and external skill safety.**

[繁體中文](README.zh-TW.md) · [Adoption & Updates](docs/ADOPTION.md) · [AI Workflows](docs/AI_WORKFLOWS.md) · [Technical Architecture](TECHNICAL.md) · [Validation & Limits](docs/VALIDATION.md) · [Contributing](CONTRIBUTING.md)

![Agent Verification Skills lifecycle playbooks and 3-layer agent reliability suite](assets/hero-skills-flow.svg)

Each skill in `skills/` is a self-contained folder (`SKILL.md`, `references/guide.md`, `LICENSE`, `NOTICE.md`) with **zero runtime dependencies** and **zero project lock-in**. Every playbook specifies when to apply it, what evidence must be verified, and where not to jump to conclusions—while leaving your repository's branch model, test commands, package manager, language, and release rules strictly in your own project.

| Skill | Purpose |
| --- | --- |
| [awm-onboarding](skills/awm-onboarding/SKILL.md) | Orient within an unfamiliar repository and locate entrypoints and checks |
| [awm-debugging](skills/awm-debugging/SKILL.md) | Reproduce defects and isolate root causes without weakening assertions |
| [awm-review-evidence](skills/awm-review-evidence/SKILL.md) | Tie review findings, checks, and handoff evidence to the exact source revision |
| [awm-frontend-review](skills/awm-frontend-review/SKILL.md) | Verify real user journeys across loading, error, cancellation, and retry states |
| [awm-skill-safety](skills/awm-skill-safety/SKILL.md) | Audit unfamiliar external skills for side effects and boundaries before adoption |

> **Compatibility & Boundary Note**: The five `skills/awm-*` directory names and skill IDs are preserved unchanged for downstream lockfile compatibility. `awm-review-evidence` is a **portable behavioral playbook** (how an agent ties findings and checks to a source revision); for **deterministic, fail-closed GitHub PR enforcement and merged-history auditing**, pair it with [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch).

## Quick Start

1. Check out or inspect a reviewed commit of this repository and read the skill you need.
2. Copy the **entire skill directory** (`SKILL.md`, `references/`, `LICENSE`, and `NOTICE.md`).
3. Place it where your agent client discovers skills, or point the agent directly to the copied `SKILL.md`. Confirm on first use that the client actually loaded it; this repository never mutates global tool settings.
4. Keep all project policy local to your repository. When updating, diff the candidate commit against your pinned revision first.

See [Adoption & Updates](docs/ADOPTION.md) for detailed instructions. No package install, account, paid service, or secondary product checkout is required. The format follows the [Agent Skills specification](https://agentskills.io/specification); structural compatibility does not guarantee discovery or adherence across every client.

## Maintenance & Verification

Python 3.10+ runs all repository integrity checks with **zero external packages** (Python is not needed just to read or copy a skill):

```sh
python3 scripts/check.py
python3 -m unittest discover -s tests -v
```

`bun run check` is an optional maintainer shortcut for the same commands. These checks validate packaging completeness, relative link boundaries, frontmatter invariants, and representative negative cases; they do not benchmark agent quality or certify arbitrary third-party skills as safe. See [Validation & Limits](docs/VALIDATION.md) and [Technical Architecture](TECHNICAL.md).

## Tool Evaluation & Pilot Notes

After comparing pinned versions of Superpowers (`v7.0.1`), BMad Method (`v6.12.4`), and Spec Kit (`v1.2.6`), a bounded small-task pilot with **Spec Kit's official Lean preset** was completed on a downstream project. Explicit loading and local rule boundaries worked, but the extra specification/task documentation overhead exceeded the small fix without evidence of faster or cheaper delivery. Small fixes remain on native workflows with no shared AWM adapter added, while larger-task suitability remains untested. See [Tool Evaluation & Pilot Limits](docs/TOOL_EVALUATION.md) for the exact evidence boundary and [AI Workflows & Frameworks](docs/AI_WORKFLOWS.md) for the broader workflow inventory.

## Companion Ecosystem (3-Layer Agent Reliability Suite)

| Layer | Repository | Focus |
| --- | --- | --- |
| 1. Behavioral Methodology | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | Five portable verification playbooks (`awm-*`) for onboarding, debugging, review evidence, frontend checks, and skill safety (this repo) |
| 2. Session Continuity | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | Sub-second session discovery, safety-gated parallel resume, and `O(1)` auto-archiving |
| 3. Delivery Enforcement | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR gate, read-only `audit-history`, merge-head lock, and cross-vendor review loop SSOT |

## Offline Synthetic Harness Benchmark

A completely offline, deterministic, zero-secret 36-case benchmark (`23` landmines + `13` benign controls, Python stdlib only) compares naive single-pass Bare Agent heuristics against pure-Python replicas of the 3-Piece Harness invariants (ReviewLatch + optional external Compaction Guard handoff + Session Radar):

| System | Landmine Catch Rate | Benign False-Positive Rate | F1 | Median Suite Latency |
| --- | ---: | ---: | ---: | ---: |
| Bare Agent (naive heuristics) | 2/23 (8.7%) | 4/13 (30.8%) | 13.8% | 0.0356 ms |
| **3-Piece Harness** | **23/23 (100.0%)** | **0/13 (0.0%)** | **100.0%** | **0.4995 ms** |

These numbers measure deterministic local verifier logic only — not live LLM inference, token cost, real GitHub merges, or IDE hook execution. See [benchmark usage & portfolio snippet](benchmarks/synthetic-harness/README.md) and the [reproducible report](benchmarks/synthetic-harness/REPORT.md).

## Cross-Harness Lifecycle & AST Mutation Arena

Separately from the 36-case synthetic harness above, an offline stdlib-only stateful multi-turn simulator and AST mutation test harness evaluates the **3 self-built suite repositories** (`Agent Verification Skills` × `Antigravity Session Radar` × `ReviewLatch`) alongside **optional external host handoff interop ([`Compaction Guard`](https://github.com/Riho-He/antigravity-compaction-guard))** across `50` multi-turn lifecycle traces (`34` chaos campaigns + `16` paired benign controls) and `195` single-site AST mutants:

| System | Chaos Catch Rate | Control False-Positive Rate | Behavioral Mismatches | Schema Mismatches | Replay Drift |
| --- | ---: | ---: | ---: | ---: | ---: |
| Naive Baseline | 0/34 (0.0%) | 3/16 (18.75%) | 2/16 (12.5%) | 0/16 (0.0%) | — |
| **Hardened 3-Layer Stack** | **34/34 (100.0%)** | **0/16 (0.0%)** | **0/16 (0.0%)** | **0/16 (0.0%)** | **0** |

- **AST Mutation Kill Score**: **195/195 (100.0%)** semantic mutants killed (`chaos_only=90`, `killed_by_both=62`, `control_only=43`; inclusive totals: `killed_by_chaos=152`, `killed_by_control=105`; `0` exception-only, `0` survived).
- **AST Attribution**: Layer 1 AVS `25/25`, Optional External Interop (Compaction Guard) `34/34`, Layer 2 Session Radar `43/43`, Layer 3 ReviewLatch `93/93`.

These numbers measure deterministic local Python replicas only — not live LLM inference, token cost, real GitHub merges, or IDE hook execution. See [Lifecycle & Mutation Arena Guide](benchmarks/lifecycle-mutation-arena/README.md) and [Latest Arena Report](benchmarks/lifecycle-mutation-arena/REPORT.md).

## Read-Only Token-Tax Analyzer & Layering Benchmark

`scripts/token_tax_audit.py` is a pure-stdlib, read-only analyzer that measures `AGENTS.md` and `SKILL.md` frontmatter footprints (with path redaction, symlink skipping, YAML multiline scalar parsing, UTF-8 CJK divergence, and host read-cap truncation checks). A companion 100% synthetic benchmark in `benchmarks/token-tax/` compares monolithic eager loading against compact-index, surface-only, and obligation-aware layered routing across `1`, `10`, and `30` turns:

| Metric | Monolithic | Obligation-Aware Layered |
| --- | ---: | ---: |
| 1-turn total (`1` load) | 26,283 B (`6,080` est. tok) | 5,308 B (`-79.8%`) |
| 10-turn conservative (`3` loads) | 262,830 B (`60,798` est. tok) | 79,119 B (`-69.9%`) |
| 30-turn conservative (`6` loads) | 788,490 B (`182,393` est. tok) | 411,618 B (`-47.8%`; once-injected `-92.0%`) |
| Core & adversarial redlines | — | **12/12** (`0` silent drops) |
| Cross-cutting semantic obligations | — | **4/4** (vs. `0/4` surface-only) |
| Single-site fault injections caught | — | **6/6** (`100.0%`) |

These figures separate **measured** byte/char/gate results from **modeled** token (`chars/4`, `bytes/4`, CJK-weighted) and window-headroom estimates; they do not measure real BPE tokenization or live LLM recall. See [Token-Tax Guide](benchmarks/token-tax/README.md) and [Report](benchmarks/token-tax/REPORT.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and check open [`good first issue`](https://github.com/sunpochin/agent-verification-skills/labels/good%20first%20issue) tasks for well-scoped starter improvements.

## License

[MIT](LICENSE). Origin and baseline attribution are documented in [NOTICE.md](NOTICE.md) and [provenance.json](provenance.json).
