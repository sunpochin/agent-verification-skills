<!-- 檔案用途：英文公開專案入口、技能總覽與快速開始。所在層：公開入口。主要關聯：README.zh-TW.md、CONTRIBUTING.md、docs/ADOPTION.md、docs/AI_WORKFLOWS.md、TECHNICAL.md、skills/。 -->
# Agent Verification Skills

[![CI](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml/badge.svg)](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**Standalone, evidence-led verification playbooks for AI coding agents.** Zero runtime dependencies, zero project lock-in.

🌐 **English** · [繁體中文](README.zh-TW.md) · _Help translate:_ [日本語 / 한국어 / Español / 简体中文](#contributing)

[Adoption](docs/ADOPTION.md) · [AI Workflows](docs/AI_WORKFLOWS.md) · [Tool Evaluation](docs/TOOL_EVALUATION.md) · [Technical](TECHNICAL.md) · [Validation](docs/VALIDATION.md) · [Contributing](CONTRIBUTING.md)

![Agent Verification Skills lifecycle playbooks and 3-layer agent reliability suite](assets/hero-skills-flow.svg)

Each folder in `skills/` is self-contained (`SKILL.md`, `references/guide.md`, `LICENSE`, `NOTICE.md`). Playbooks define when to apply, what evidence to verify, and where not to guess—your repo keeps its own branch model, test commands, language, and release rules.

| Skill | Purpose |
| --- | --- |
| [awm-onboarding](skills/awm-onboarding/SKILL.md) | Orient in an unfamiliar repo; find entrypoints and checks |
| [awm-debugging](skills/awm-debugging/SKILL.md) | Reproduce bugs and isolate root causes without weakening assertions |
| [awm-review-evidence](skills/awm-review-evidence/SKILL.md) | Tie review findings and checks to the exact source revision |
| [awm-frontend-review](skills/awm-frontend-review/SKILL.md) | Verify real user journeys (loading, error, cancel, retry) |
| [awm-skill-safety](skills/awm-skill-safety/SKILL.md) | Audit external skills for side effects before adopting |

> `awm-*` IDs are preserved for downstream lockfile compatibility. For **fail-closed GitHub PR enforcement**, pair `awm-review-evidence` with [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch).

## Quick Start

1. Copy the **entire skill folder** from a reviewed commit (`SKILL.md`, `references/`, `LICENSE`, `NOTICE.md`).
2. Place it where your agent client loads skills, or point the agent directly to `SKILL.md`.
3. Keep all project rules in your own repo; diff before updating a pinned revision.

Full guide: [docs/ADOPTION.md](docs/ADOPTION.md) · Format: [Agent Skills specification](https://agentskills.io/specification) (structural compatibility does not guarantee discovery in every client).

## Verify Locally

Python 3.10+ stdlib only (not needed just to read or copy a skill):

```sh
python3 scripts/check.py
python3 -m unittest discover -s tests -v
```

Validates bundle completeness, relative links, frontmatter invariants, and negative cases—not live agent behavior or third-party skill safety. See [Validation & Limits](docs/VALIDATION.md) and [Tool Evaluation](docs/TOOL_EVALUATION.md) (Spec Kit Lean pilot notes).

## 3-Layer Governance Suite

Host-attached, cross-vendor governance for **low/medium-throughput, high-defense** workflows. Not a runtime host or autonomous software factory.

| Layer | Repo | Scope & Boundary |
| --- | --- | --- |
| 1. Playbooks | [`agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | Five text-only `awm-*` playbooks + `scripts/check.py` (this repo); not a compiler/linter replacement |
| 2. Session Continuity | [`antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | External session discovery & safe resume — distinct from single-task context anxiety |
| 3. Delivery Gate | [`reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed PR merge gate & `audit-history` — distinct from product-code anti-slop evaluation |

> Outer-loop gates do not replace **inner-loop runtime verification** (running the real app, hidden acceptance tests, or an independent evaluator), which lives outside static `.md` playbooks.

## Frozen Process-Gate Benchmarks

Two offline Python-stdlib suites remain **frozen** solely to preserve cross-repo links from `reviewlatch` and `antigravity-session-radar`. They test deterministic **process-gate replicas only**—not anti-slop quality, live LLM inference, token cost, or IDE hooks. Retirement conditions: [AGENTS.md](AGENTS.md) · [TECHNICAL.md](TECHNICAL.md).

| Frozen Suite | Scope | Baseline vs. Hardened Replica | Report |
| --- | --- | --- | --- |
| [`synthetic-harness`](benchmarks/synthetic-harness/README.md) | 36 single-pass cases (`23` landmines, `13` controls) | `8.7%` caught / `30.8%` FP vs. **`100.0%` caught / `0.0%` FP** (`100.0%` F1) | [REPORT](benchmarks/synthetic-harness/REPORT.md) |
| [`lifecycle-mutation-arena`](benchmarks/lifecycle-mutation-arena/README.md) | 50 traces (`34` chaos, `16` controls) & `195` AST mutants | `0.0%` caught / `18.75%` FP vs. **`100.0%` caught / `0.0%` FP** (`195/195` killed) | [REPORT](benchmarks/lifecycle-mutation-arena/REPORT.md) |

## Contributing

Contributions are welcome — especially:

- **Translations**: Only English and 繁體中文 exist today. Open a PR adding `README.<lang>.md` (e.g., 日本語 `ja`, 한국어 `ko`, Español `es`, 简体中文 `zh-CN`, Français `fr`, Deutsch `de`) and link it in the language bar above.
- **Starter tasks**: Browse open [`good first issue`](https://github.com/sunpochin/agent-verification-skills/labels/good%20first%20issue) issues.
- **Docs & checks**: Tight wording fixes, clearer examples, and regression tests for `scripts/check.py`.

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the anti-bloat gate in [AGENTS.md](AGENTS.md) before opening a PR.

## License

[MIT](LICENSE) · Origin & attribution: [NOTICE.md](NOTICE.md), [provenance.json](provenance.json).
