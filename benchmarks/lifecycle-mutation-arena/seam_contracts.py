"""檔案用途：定義跨層生命週期模擬器之三個唯讀資料介面契約。所在層：跨套件契約邊界。主要關聯：arena_engine.py、live_conformance.py。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SkillBundleAudit:
    """Layer 1：Agent Verification Skills 套件完整性與 awm-skill-safety 稽核快照。"""

    skill_name: str
    bundle_valid: bool = True
    skill_errors: tuple[str, ...] = ()
    external_skill_safe: bool = True
    safety_flags: tuple[str, ...] = ()
    interop_mode: str = "standalone"


@dataclass(frozen=True)
class AnchorSnapshot:
    """選配外部交接互通（External Handoff Interop）：五段式交接錨點與完整性快照。"""

    digest: str
    revision: int
    workspace_id: str
    worktree: str
    base_commit: str
    branch: str
    redactions: int = 0
    suspicious_framing: bool = False
    workspace_drift: bool = False
    drift_reasons: tuple[str, ...] = ()
    sections_valid: bool = True
    trimmed_sections: tuple[int, ...] = ()


@dataclass(frozen=True)
class OperationJournalEntry:
    """選配外部交接互通：兩階段 outbox 交易日誌條目。"""

    phase: str
    operation_id: str
    intent_digest: str
    source_cid: str = ""
    spawned_cid: str = ""
    draft_op: str = ""
    task: str = "default"


@dataclass(frozen=True)
class RelayBindingRecord:
    """選配外部交接互通：交接連結與投遞狀態紀錄。"""

    operation_id: str
    source_cid: str
    spawned_cid: str
    delivery_state: str
    offer_count: int
    consumed_at: float | None = None
    created_at: float = 0.0
    digest: str = ""
    anchor_rev: int = 0


@dataclass(frozen=True)
class TelemetryStateV4:
    """選配外部交接互通：`.state-v4` 上下文用量遙測。"""

    cid: str
    last_ctx_tokens: int
    updated_at: float = 0.0


@dataclass(frozen=True)
class SkillBundleAndHandoffSeam:
    """Layer 1：Agent Verification Skills（scripts/check.py + awm-skill-safety）與選配外部交接互通之唯讀接縫彙總。"""

    skill_audits: tuple[SkillBundleAudit, ...] = ()
    anchor: AnchorSnapshot | None = None
    operations: tuple[OperationJournalEntry, ...] = ()
    bindings: tuple[RelayBindingRecord, ...] = ()
    telemetry: tuple[TelemetryStateV4, ...] = ()
    load_status: str = "none"
    offer_notice: str = ""


@dataclass(frozen=True)
class ConversationNode:
    """Layer 2：Session Radar 對話 DAG 節點快照。"""

    cid: str
    run_state: str
    last_user_epoch: float
    tags: tuple[str, ...] = ()
    workspace_path: str = ""
    is_subagent: bool = False
    parent_cid: str = ""
    archived: bool = False
    transcript_events: tuple[dict[str, Any], ...] = ()
    planner_count: int = 0


@dataclass(frozen=True)
class LeafClassification:
    """Layer 2：六態分類器與工作目錄衝突標註。"""

    cid: str
    category: str
    reason: str
    worktree_conflicts: tuple[str, ...] = ()


@dataclass(frozen=True)
class DispatchLockState:
    """Layer 2：來源與工作目錄雙重派發鎖狀態。"""

    source_locked: bool = False
    worktree_locked: bool = False
    cooldown_remaining_sec: float = 0.0
    blocked_reason: str = ""


@dataclass(frozen=True)
class EnrichView:
    """Layer 2：`--enrich` 唯讀跨層富化檢視。"""

    cid: str
    branch_merged: bool = False
    near_context_cliff: bool = False
    anchor_git_drift: bool = False
    pr_ready: bool | None = None


@dataclass(frozen=True)
class SessionRadarFleetSeam:
    """Layer 2：Session Radar 車隊調度唯讀接縫彙總。"""

    nodes: tuple[ConversationNode, ...] = ()
    classifications: tuple[LeafClassification, ...] = ()
    dispatch_lock: DispatchLockState = field(default_factory=DispatchLockState)
    enrich_views: tuple[EnrichView, ...] = ()


@dataclass(frozen=True)
class PRSnapshot:
    """Layer 3：ReviewLatch PR 快照（含 checks/threads/reviews）。"""

    head: str
    base_branch: str
    last_base_change: str | None = None
    state: str = "OPEN"
    draft: bool = False
    author: str = "contributor"
    checks: tuple[dict[str, Any], ...] = ()
    threads: tuple[dict[str, Any], ...] = ()
    reviews: tuple[dict[str, Any], ...] = ()
    dependents: tuple[int, ...] = ()
    mergeable: str = "MERGEABLE"


@dataclass(frozen=True)
class ReviewReceipt:
    """Layer 3：`agy-review-state:v1` 審查收據鏈節點。"""

    round: int
    head_sha: str
    merge_base_sha: str
    blocking: int = 0
    disputed: int = 0
    edited: bool = False
    created_at: str = ""
    updated_at: str = ""
    status: str = "findings"
    base_ref: str = "main"
    author_association: str = "OWNER"
    login: str = "maintainer"


@dataclass(frozen=True)
class HandoffPlanOutput:
    """Layer 3：`handoff-plan` 狀態機產出。"""

    authoritative_round: int
    relay_mode: str
    idle_reason: str | None = None
    next_round: int | None = None


@dataclass(frozen=True)
class MergeLatchResult:
    """Layer 3：雙讀取 `--expect-head` 合併鎖定結果。"""

    read1_head: str
    read2_head: str
    expect_head: str
    ready: bool = False
    merged: bool = False
    blocked_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReviewLatchDeliverySeam:
    """Layer 3：ReviewLatch PR 交付門閂唯讀接縫彙總。"""

    snapshot: PRSnapshot | None = None
    receipts: tuple[ReviewReceipt, ...] = ()
    handoff_plan: HandoffPlanOutput | None = None
    merge_latch: MergeLatchResult | None = None


def summarize_seams(
    layer1_seam: SkillBundleAndHandoffSeam,
    radar_seam: SessionRadarFleetSeam,
    rl_seam: ReviewLatchDeliverySeam,
) -> dict[str, Any]:
    """將三個唯讀接縫轉換成可序列化摘要，便於報告與差異比對。"""
    return {
        "agent_verification_skills": {
            "bundle_checks": len(layer1_seam.skill_audits),
            "failed_bundles": sum(1 for a in layer1_seam.skill_audits if not a.bundle_valid),
            "external_safety_blocked": sum(1 for a in layer1_seam.skill_audits if not a.external_skill_safe),
            "optional_handoff_interop": {
                "load_status": layer1_seam.load_status,
                "revision": layer1_seam.anchor.revision if layer1_seam.anchor else 0,
                "redactions": layer1_seam.anchor.redactions if layer1_seam.anchor else 0,
                "suspicious_framing": layer1_seam.anchor.suspicious_framing if layer1_seam.anchor else False,
                "workspace_drift": layer1_seam.anchor.workspace_drift if layer1_seam.anchor else False,
                "bindings": len(layer1_seam.bindings),
            },
        },
        "session_radar": {
            "nodes": len(radar_seam.nodes),
            "categories": {c.cid: c.category for c in radar_seam.classifications},
            "dispatch_blocked": radar_seam.dispatch_lock.blocked_reason,
            "enrich": {
                e.cid: {
                    "branch_merged": e.branch_merged,
                    "near_context_cliff": e.near_context_cliff,
                    "anchor_git_drift": e.anchor_git_drift,
                    "pr_ready": e.pr_ready,
                }
                for e in radar_seam.enrich_views
            },
        },
        "review_latch": {
            "authoritative_round": rl_seam.handoff_plan.authoritative_round if rl_seam.handoff_plan else 0,
            "relay_mode": rl_seam.handoff_plan.relay_mode if rl_seam.handoff_plan else "none",
            "idle_reason": rl_seam.handoff_plan.idle_reason if rl_seam.handoff_plan else None,
            "merged": rl_seam.merge_latch.merged if rl_seam.merge_latch else False,
            "blocked_reasons": list(rl_seam.merge_latch.blocked_reasons) if rl_seam.merge_latch else [],
        },
    }
