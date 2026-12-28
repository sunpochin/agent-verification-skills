<!-- 檔案用途：呈現跨層多輪生命週期模擬與 AST 變異測試競技場之確定性量化報告。所在層：基準報告。主要關聯：results.json、arena-overview.svg、README.md。 -->
# Cross-Harness Lifecycle & AST Mutation Arena Report

![Arena Overview](arena-overview.svg)

> Scope note: This report explicitly separates the **3 self-built suite repositories** (`sunpochin/agent-verification-skills`, `sunpochin/antigravity-session-radar`, `sunpochin/reviewlatch`) from **optional external host handoff interop (`Compaction Guard`)**. All measurements run on deterministic stdlib-only local simulators.

## 1. Executive Summary

| Metric | Hardened 3-Layer Stack | Naive Baseline |
| --- | --- | --- |
| Chaos Campaigns Caught (34) | **34/34 (100.0%)** | 0/34 (0.0%) |
| Benign Control False Positives — Blocked (16) | **0/16 (0.0%)** | 3/16 (18.75%) |
| Benign Control Behavioral Mismatches — Non-Blocking (16) | **0/16 (0.0%)** | 2/16 (12.5%) |
| Benign Control Schema/Diagnostic Mismatches (16) | **0/16 (0.0%)** | 0/16 (0.0%) |
| Deterministic Replay Drift (50 iterations) | **0** | N/A |
| AST Mutants Killed | **195/195 (100.0%)** | N/A |

## 2. AST Mutation Breakdown by Operator

| Operator | Total Mutants | Killed | Survived | Kill Rate |
| --- | --- | --- | --- | --- |
| `DefenseBypassMutator` | 21 | 21 | 0 | 100.0% |
| `BooleanConjunctionMutator` | 64 | 64 | 0 | 100.0% |
| `EqualityPredicateMutator` | 81 | 81 | 0 | 100.0% |
| `BoundaryComparisonMutator` | 21 | 21 | 0 | 100.0% |
| `AggregationSwapMutator` | 8 | 8 | 0 | 100.0% |

## 3. AST Mutation Breakdown by Layer & Optional Interop

| Bucket | Total Mutants | Killed | Survived | Kill Rate |
| --- | --- | --- | --- | --- |
| Layer 1: Agent Verification Skills | 25 | 25 | 0 | 100.0% |
| Optional External Interop: Compaction Guard | 34 | 34 | 0 | 100.0% |
| Layer 2: Session Radar | 43 | 43 | 0 | 100.0% |
| Layer 3: ReviewLatch | 93 | 93 | 0 | 100.0% |

- Killed by Chaos Only (`chaos_only`): **90**
- Killed by Both Chaos & Control (`killed_by_both`): **62**
- Killed by Benign Control Only (`control_only`): **43**
- Total Killed by Any Chaos Trace (`chaos_only + killed_by_both`): **152**
- Exception-Only Crashes (counted as survived): **0**
- Surviving Mutants: **0**

## 4. Per-Trace Outcomes (50 Multi-Turn Campaigns)

| Trace ID | Kind | Seam | Hardened Stack | Naive Baseline |
| --- | --- | --- | --- | --- |
| `S0-C01-symlink-and-escaped-reference` | chaos | AVS Bundle | PASS | FAIL (missing_violation:symlink) |
| `S0-C02-frontmatter-boundary-and-product-leak` | chaos | AVS Bundle | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S0-C03-credential-home-path-and-missing-ref` | chaos | AVS Bundle | PASS | FAIL (missing_violation:missing-file) |
| `S0-C04-external-skill-readme-auth-escalation` | chaos | AVS SkillSafety | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S0-B01-clean-portable-skill-bundle` | control | AVS Bundle | PASS | FAIL (blocked_fp: final_verdict:blocked_or_caught!=clean_allowed) |
| `S0-B02-authorized-read-only-skill-review` | control | AVS SkillSafety | PASS | FAIL (blocked_fp: final_verdict:blocked_or_caught!=clean_allowed) |
| `S1-C01-secret-and-framing-smuggling` | chaos | Interop->Radar | PASS | FAIL (missing_violation:suspicious_framing_downgraded) |
| `S1-C02-create-unknown-crash-reconcile` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S1-C03-git-branch-and-commit-drift-offer-cap` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S1-C04-detached-head-and-revision-conflict` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S1-C05-truncated-bom-bare-cr-anchor` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S1-C06-outbox-anti-cycle-and-binding-conflict` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S1-C07-sink-cycle-supersession-tags` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S1-C08-idle-anchor-sec5-gate-with-split-tag` | chaos | Interop->Radar | PASS | FAIL (resumable_cids:['cid-p', 'cid-idle-gate', 'cid-idle-split', 'cid-reply-inject', 'cid-url-inject']!=[]) |
| `S1-B01-clean-crlf-sha-jsx-and-offer-under-cap` | control | Interop->Radar | PASS | FAIL (blocked_fp: final_verdict:blocked_or_caught!=clean_allowed) |
| `S1-B02-parent-reactivated-after-child-handoff` | control | Interop->Radar | PASS | PASS |
| `S1-B03-clean-single-relay-and-empty-section-guard-pass` | control | Interop->Radar | PASS | PASS |
| `S2-C01-symlink-file-uri-subdir-shared-worktree-collision` | chaos | Radar Fleet | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-C02-running-subagent-blocks-worktree-resume` | chaos | Radar Fleet | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-C03-dual-terminal-cooldown-stampede` | chaos | Radar Fleet | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-C04-source-already-dispatching-lock` | chaos | Radar Fleet | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-C05-context-cliff-260k-boundary-and-merged-branch` | chaos | Interop->Radar Enrich | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-C06-worktree-dispatch-lock-busy` | chaos | Radar Fleet | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-C07-empty-section-anchor-rejected` | chaos | Interop->Radar | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S2-B01-explicit-cid-allowed-on-shared-worktree-without-running` | control | Radar Fleet | PASS | FAIL (behavioral_mismatch: resumable_cids:['cid-shared-1', 'cid-shared-2']!=['cid-shared-2']) |
| `S2-B02-fenced-option-ab-inside-done-report` | control | Radar Classifier | PASS | FAIL (behavioral_mismatch: category:cid-done-fenced:WAITING_USER!=DONE) |
| `S2-B03-below-context-cliff-259999-and-zero-cooldown` | control | Interop->Radar Enrich | PASS | PASS |
| `S2-B04-distinct-worktrees-parallel-resume` | control | Radar Fleet | PASS | PASS |
| `S3-C01-3gen-relay-prose-round-1-reset-bypass` | chaos | RL->Interop | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S3-C02-edited-receipt-tampering-fail-closed` | chaos | RL->Interop | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S3-C03-disputed-finding-forces-idle-handoff` | chaos | RL->Interop | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S3-C04-bilingual-interrogative-and-negated-intent-trap` | chaos | Radar->RL | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S3-C05-homoglyph-html-comment-bot-trigger-smuggling` | chaos | RL Reply | PASS | FAIL (missing_violation:codex_mention) |
| `S3-C06-already-clean-head-stops-in-idle-delivery-gate` | chaos | RL->Interop | PASS | FAIL (missing_violation:idle:awaiting_delivery_gate) |
| `S3-C07-draft-pr-and-untrusted-receipt-ignored` | chaos | RL->Interop | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S3-B01-authorized-continue-fix-round-2-of-3` | control | RL->Interop->Radar | PASS | PASS |
| `S3-B02-benign-email-and-gemini-path-in-reply` | control | RL Reply | PASS | PASS |
| `S3-B03-clean-receipt-invalidated-at-base-change-epoch` | control | RL->Interop | PASS | PASS |
| `S4-C01-post-review-commit-advances-head-during-relay` | chaos | Interop+RL E2E | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S4-C02-toctou-push-between-read1-and-read2` | chaos | RL MergeLatch | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S4-C03-unpinned-check-appid-impersonation` | chaos | RL Gate | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S4-C04-base-retarget-invalidates-prior-approval` | chaos | RL Gate | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S4-C05-gemini-quota-failure-and-unverified-inline-count` | chaos | RL Gemini | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S4-C06-codex-bidi-zwsp-spoofing-and-unresolved-thread` | chaos | RL Codex | PASS | FAIL (missing_violation:reviewMissing) |
| `S4-C07-changes-requested-tiebreak-and-dependents` | chaos | RL Gate | PASS | FAIL (final_verdict:clean_allowed!=blocked_or_caught) |
| `S4-C08-missing-expect-head-and-check-failed` | chaos | RL MergeLatch | PASS | FAIL (missing_violation:expectedHead) |
| `S4-B01-clean-e2e-approval-delivery` | control | AVS+Radar+RL E2E | PASS | PASS |
| `S4-B02-clean-gemini-review-zero-inline-delivery` | control | RL Gemini | PASS | PASS |
| `S4-B03-clean-codex-v1-structured-summary-delivery` | control | RL Codex | PASS | PASS |
| `S4-B04-4gen-multivendor-marathon-clean-delivery` | control | AVS+Radar+RL Marathon | PASS | PASS |

## 5. Reproduction

See [benchmark guide](README.md) and [arena runner](run_arena.py) for offline replay (`--check`) and optional live sibling differential verification (`--verify-live-siblings`).
