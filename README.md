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

## Companion Ecosystem (Host-Attached 3-Layer Governance Suite)

This 3-layer suite is a **host-attached, cross-vendor governance layer** for **low/medium-throughput, high-defense** workflows. It relies on your host CLI, IDE, or CI runner for OS sandboxing, inference loops, and native compaction — it does **not** compete as a runtime host or a high-throughput autonomous software factory.

| Layer | Repository | Actual Scope & Boundary |
| --- | --- | --- |
| 1. Behavioral Playbooks | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | Five portable text-only verification playbooks (`awm-*`) plus bundle integrity checker `scripts/check.py` (this repo). Does not replace project-native compilers, linters, or runtime tests. |
| 2. Session Continuity | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | External session rediscovery, safety-gated parallel resume, and `O(1)` auto-archiving — distinct from solving single-task long-horizon context-window anxiety. |
| 3. Delivery Process Gate | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR **delivery process gate**, read-only `audit-history`, merge-head lock, and cross-vendor review loop SSOT — distinct from product-code anti-slop evaluation. |

> **Open gap (inner-loop runtime verification)**: Outer-loop session discovery and fail-closed PR merge gates do **not** verify that business logic works or is free of slop. Real inner-loop verification — running the actual app, hidden acceptance tests, or an independent non-self-grading evaluator — complements these gates and lives outside static `.md` playbooks.

## Frozen Deterministic Process-Gate Benchmarks

Two **frozen**, offline, Python-stdlib benchmark suites remain in `benchmarks/` for cross-repository documentation continuity with [`reviewlatch`](https://github.com/sunpochin/reviewlatch) and [`antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar). They test deterministic **process-gate & bundle-integrity replicas** only — **not** product-code anti-slop quality, live LLM inference, token cost, real GitHub merges, or IDE hooks. No new synthetic replica suites are accepted; see [AGENTS.md](AGENTS.md) and [Technical Architecture](TECHNICAL.md) for **Scaffold Decay** retirement conditions.

| Frozen Suite | Scope | Baseline vs. Hardened Replica | Details |
| --- | --- | --- | --- |
| [`synthetic-harness`](benchmarks/synthetic-harness/README.md) | 36 single-pass cases (`23` landmines + `13` controls; ReviewLatch + Session Radar + optional Compaction Guard interop) | `2/23 (8.7%)` caught, `4/13 (30.8%)` FP, `13.8%` F1 vs. **`23/23 (100.0%)` caught, `0/13 (0.0%)` FP, `100.0%` F1** (`0.4995 ms` median local CPU) | [Report](benchmarks/synthetic-harness/REPORT.md) |
| [`lifecycle-mutation-arena`](benchmarks/lifecycle-mutation-arena/README.md) | 50 multi-turn traces (`34` chaos + `16` controls) & `195` single-site AST mutants across 4 attribution buckets (`AVS 25`, `Compaction Guard interop 34`, `Session Radar 43`, `ReviewLatch 93`) | `0/34 (0.0%)` caught, `3/16 (18.75%)` FP, `2/16` behavioral mismatches vs. **`34/34 (100.0%)` caught, `0/16 (0.0%)` FP, `0` replay drift** (`195/195` mutants killed: `chaos_only=90`, `both=62`, `control_only=43`) | [Report](benchmarks/lifecycle-mutation-arena/REPORT.md) |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and check open [`good first issue`](https://github.com/sunpochin/agent-verification-skills/labels/good%20first%20issue) tasks for well-scoped starter improvements.

## License

[MIT](LICENSE). Origin and baseline attribution are documented in [NOTICE.md](NOTICE.md) and [provenance.json](provenance.json).
