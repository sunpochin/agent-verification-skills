<!-- 檔案用途：說明跨層生命週期模擬與 AST 變異測試競技場之架構、接縫契約與重現指令。所在層：基準說明文件。主要關聯：REPORT.md、seam_contracts.py、arena_engine.py、mutation_engine.py。 -->
# Cross-Harness Lifecycle & AST Mutation Arena

This benchmark evaluates end-to-end reliability, security, and concurrency invariants across the **3 self-built suite repositories** (`sunpochin/agent-verification-skills`, `sunpochin/antigravity-session-radar`, `sunpochin/reviewlatch`) and **optional external host handoff interop (`Compaction Guard`)**, reported as four distinct buckets without importing runtime code across repositories:

1. **Layer 1 — Agent Verification Skills** (`25` AST mutants): `scripts/check.py` and `awm-skill-safety` invariants (symlink-before-read rejection, escaped/missing link rejection, narrow JSON-quoted YAML frontmatter bounds, product-dependency/credential/personal-path scanning, execution-path & README-escalation audits).
2. **Optional External Interop — Compaction Guard** (`34` AST mutants; external host-level handoff interop, not a 4th suite repo or a 6th `awm-*` skill): complete PEM/secret redaction, framing normalization, 5-section anchor validation, Git drift, offer caps, and outbox `CREATE_UNKNOWN` reconciliation.
3. **Layer 2 — Session Radar** (`43` AST mutants): Dual-source supersession DAG collapse (with parent reactivation preservation and sink-cycle fail-closed), CommonMark fence/code-aware 6-state classification, bilingual continue-fix intent guards, normalized worktree collision detection, stateful dispatch cooldown locks, and `--enrich` 260k context-cliff advisories.
4. **Layer 3 — ReviewLatch** (`93` AST mutants): Receipt-derived `handoff-plan` stop-loss state machine (`completedRounds = max(...)`), edited/untrusted receipt fail-closed, `@codex` / `/gemini` bot-trigger smuggling defense, multi-vendor review/check `appId` validation, and double-read `--expect-head` TOCTOU merge locking.

## Architecture & Read-Only Seams

- [Seam contracts](seam_contracts.py): Typed frozen dataclasses (`SkillBundleAndHandoffSeam`, `SessionRadarFleetSeam`, `ReviewLatchDeliverySeam`) defining the three read-only boundaries.
- [Hardened lifecycle engine](arena_engine.py): Deterministic stateful multi-turn simulator (`simulate_lifecycle_trace`) enforcing all 3-layer invariants.
- [Naive baseline](naive_stack.py): Uncoordinated baseline (`simulate_naive_trace`) omitting bundle boundary checks, normalization, locking, receipt chaining, and double-read merge verification.
- [AST mutation engine](mutation_engine.py): Generates single-site Python AST mutants across 5 systematic operators (`BoundaryComparisonMutator`, `EqualityPredicateMutator`, `BooleanConjunctionMutator`, `AggregationSwapMutator`, `DefenseBypassMutator`).
- [Live conformance harness](live_conformance.py): Opt-in differential runner against local sibling checkouts (`--verify-live-siblings`).
- [Benchmark runner & report](run_arena.py): Generates and verifies [results.json](results.json), [REPORT.md](REPORT.md), and [arena-overview.svg](arena-overview.svg).

## Scenario Suites (50 Multi-Turn Traces)

- [Seam 0: Agent Verification Skills Bundle & Skill-Safety](scenarios/seam0_avs_skill_safety.json) (`4` chaos + `2` controls)
- [Seam 1: Optional External Handoff Interop <-> Session Radar](scenarios/seam1_cg_radar.json) (`8` chaos + `3` controls)
- [Seam 2: Fleet Concurrency & --enrich](scenarios/seam2_fleet_concurrency.json) (`7` chaos + `4` controls)
- [Seam 3: ReviewLatch Relay & Bot-Trigger Guards](scenarios/seam3_review_relay.json) (`7` chaos + `3` controls)
- [Seam 4: End-to-End Delivery & Merge Latch](scenarios/seam4_e2e_delivery.json) (`8` chaos + `4` controls)

## Reproduction

```sh
# Regenerate results.json, REPORT.md, and arena-overview.svg
PYTHONDONTWRITEBYTECODE=1 python3 -B benchmarks/lifecycle-mutation-arena/run_arena.py --iterations 50

# Verify committed artifacts match deterministic output
PYTHONDONTWRITEBYTECODE=1 python3 -B benchmarks/lifecycle-mutation-arena/run_arena.py --check

# Optional differential verification against local 3-layer sibling checkouts
PYTHONDONTWRITEBYTECODE=1 python3 -B benchmarks/lifecycle-mutation-arena/run_arena.py \
  --verify-live-siblings \
  --session-radar-dir /Users/example/session-radar \
  --reviewlatch-dir /Users/example/reviewlatch
```
