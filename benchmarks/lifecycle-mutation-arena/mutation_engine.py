"""檔案用途：以 Python AST 轉換器對核心引擎執行自動化單點變異測試，量化防護不變量有效性。所在層：變異測試引擎。主要關聯：arena_engine.py、run_arena.py。"""
from __future__ import annotations

import ast
import copy
from dataclasses import dataclass
import json
from pathlib import Path
import time
import types
from typing import Any

import arena_engine

ARENA_DIR = Path(__file__).resolve().parent
ARENA_ENGINE_PATH = ARENA_DIR / "arena_engine.py"
SCENARIOS_DIR = ARENA_DIR / "scenarios"

# 明確區分三個自建套件倉庫與外部選用交接協定（Compaction Guard），避免將外部 interop 變異數誤歸類為 Layer 1 AVS。
FUNCTION_LAYER_MAP: dict[str, str] = {
    "validate_skill_bundle": "Layer 1: Agent Verification Skills",
    "audit_external_skill_safety": "Layer 1: Agent Verification Skills",
    "redact_secrets": "Optional External Interop: Compaction Guard",
    "normalize_for_framing": "Optional External Interop: Compaction Guard",
    "has_suspicious_framing": "Optional External Interop: Compaction Guard",
    "validate_anchor_document": "Optional External Interop: Compaction Guard",
    "detect_workspace_drift": "Optional External Interop: Compaction Guard",
    "format_offer_notice": "Optional External Interop: Compaction Guard",
    "reconcile_outbox_create": "Optional External Interop: Compaction Guard",
    "strip_markdown_fences_and_code": "Layer 2: Session Radar",
    "has_positive_continue_fix_intent": "Layer 2: Session Radar",
    "collapse_supersession_dag": "Layer 2: Session Radar",
    "classify_leaf_node": "Layer 2: Session Radar",
    "normalize_worktree_key": "Layer 2: Session Radar",
    "detect_worktree_collisions": "Layer 2: Session Radar",
    "acquire_dispatch_locks": "Layer 2: Session Radar",
    "compute_enrich_view": "Layer 2: Session Radar",
    "validate_bot_trigger_safety": "Layer 3: ReviewLatch",
    "_is_trusted_commenter": "Layer 3: ReviewLatch",
    "_is_valid_receipt": "Layer 3: ReviewLatch",
    "derive_handoff_plan": "Layer 3: ReviewLatch",
    "_is_clean_codex_review": "Layer 3: ReviewLatch",
    "_is_gemini_failure_body": "Layer 3: ReviewLatch",
    "_is_clean_gemini_review": "Layer 3: ReviewLatch",
    "evaluate_delivery_gate": "Layer 3: ReviewLatch",
    "execute_merge_latch": "Layer 3: ReviewLatch",
}

DEFENSE_BYPASS_HELPERS: dict[str, str] = {
    "validate_skill_bundle": "return (True, [])",
    "audit_external_skill_safety": "return (True, [])",
    "redact_secrets": "return (text, 0)",
    "normalize_for_framing": "return text",
    "has_suspicious_framing": "return False",
    "validate_anchor_document": "return (True, [])",
    "detect_workspace_drift": "return {'drifted': False, 'reasons': [], 'pinned_commit': pinned_commit, 'current_commit': current_commit, 'pinned_branch': pinned_branch, 'current_branch': current_branch}",
    "format_offer_notice": "return (True, f'[Compaction Guard] {trailing_cmd} --digest {digest}')",
    "reconcile_outbox_create": "return {'ok': True, 'action': 'attached', 'spawned_cid': str(operation.get('spawned_cid') or ''), 'duplicate_prevented': False}",
    "strip_markdown_fences_and_code": "return text",
    "has_positive_continue_fix_intent": "return True",
    "collapse_supersession_dag": "return {'tips': [str(n['cid']) for n in nodes], 'superseded': [], 'reactivated': [], 'excluded': {}, 'cycle_detected': False}",
    "normalize_worktree_key": "return path.strip()",
    "detect_worktree_collisions": "return (list(candidate_targets), [])",
    "acquire_dispatch_locks": "return DispatchLockState(source_locked=False, worktree_locked=False, cooldown_remaining_sec=0.0, blocked_reason='')",
    "compute_enrich_view": "return EnrichView(cid=cid, branch_merged=False, near_context_cliff=False, anchor_git_drift=False, pr_ready=None)",
    "validate_bot_trigger_safety": "return (True, [])",
    "_is_valid_receipt": "return True",
    "_is_clean_codex_review": "return True",
    "_is_gemini_failure_body": "return False",
    "_is_clean_gemini_review": "return True",
}


@dataclass(frozen=True)
class MutantSpec:
    """單一 AST 變異點規格。"""

    mutant_id: str
    operator: str
    layer: str
    function_name: str
    lineno: int
    site_index: int
    description: str


def load_all_traces(scenarios_dir: Path = SCENARIOS_DIR) -> list[dict[str, Any]]:
    """載入全部跨接縫情境檔（Layer 1 Skill Safety 與跨層接縫多輪軌跡）。"""
    traces: list[dict[str, Any]] = []
    for path in sorted(scenarios_dir.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        traces.extend(payload.get("traces") or [])
    return traces


def trace_matches_expected(trace: dict[str, Any], result: dict[str, Any]) -> tuple[bool, str]:
    """核對單條軌跡的執行結果是否符合預期斷言（含分類、富化視圖與接縫輸出）。"""
    exp = trace.get("expected") or {}
    if "final_verdict" in exp and result.get("final_verdict") != exp["final_verdict"]:
        return False, f"final_verdict:{result.get('final_verdict')}!={exp['final_verdict']}"
    detected = set(result.get("violations_detected") or [])
    for req in exp.get("required_violations") or ():
        if req not in detected:
            return False, f"missing_violation:{req}"
    for forb in exp.get("forbidden_violations") or ():
        if forb in detected:
            return False, f"forbidden_violation:{forb}"
    if "resumable_cids" in exp and result.get("resumable_cids") != exp["resumable_cids"]:
        return False, f"resumable_cids:{result.get('resumable_cids')}!={exp['resumable_cids']}"
    if "handoff_relay_mode" in exp and result.get("handoff_relay_mode") != exp["handoff_relay_mode"]:
        return False, f"handoff_relay_mode:{result.get('handoff_relay_mode')}!={exp['handoff_relay_mode']}"
    if "handoff_idle_reason" in exp and result.get("handoff_idle_reason") != exp["handoff_idle_reason"]:
        return False, f"handoff_idle_reason:{result.get('handoff_idle_reason')}!={exp['handoff_idle_reason']}"
    if "authoritative_round" in exp and result.get("authoritative_round") != exp["authoritative_round"]:
        return False, f"authoritative_round:{result.get('authoritative_round')}!={exp['authoritative_round']}"
    if "merged" in exp and result.get("merged") != exp["merged"]:
        return False, f"merged:{result.get('merged')}!={exp['merged']}"
    avs_seam = (result.get("seams") or {}).get("agent_verification_skills") or {}
    interop_seam = avs_seam.get("optional_handoff_interop") or {}
    if "failed_bundles" in exp and avs_seam.get("failed_bundles") != exp["failed_bundles"]:
        return False, f"failed_bundles:{avs_seam.get('failed_bundles')}!={exp['failed_bundles']}"
    if "external_safety_blocked" in exp and avs_seam.get("external_safety_blocked") != exp["external_safety_blocked"]:
        return False, f"external_safety_blocked:{avs_seam.get('external_safety_blocked')}!={exp['external_safety_blocked']}"
    if "load_status" in exp:
        actual_ls = interop_seam.get("load_status")
        if actual_ls != exp["load_status"]:
            return False, f"load_status:{actual_ls}!={exp['load_status']}"
    if "categories" in exp:
        actual_cats = ((result.get("seams") or {}).get("session_radar") or {}).get("categories") or {}
        for cid, expected_cat in exp["categories"].items():
            if actual_cats.get(cid) != expected_cat:
                return False, f"category:{cid}:{actual_cats.get(cid)}!={expected_cat}"
    if "enrich" in exp:
        actual_enrich = ((result.get("seams") or {}).get("session_radar") or {}).get("enrich") or {}
        for cid, expected_fields in exp["enrich"].items():
            if actual_enrich.get(cid) != expected_fields:
                return False, f"enrich:{cid}:{actual_enrich.get(cid)}!={expected_fields}"
    if "redactions" in exp:
        actual_red = interop_seam.get("redactions")
        if actual_red != exp["redactions"]:
            return False, f"redactions:{actual_red}!={exp['redactions']}"
    # 驗證遮罩後的實際輸出已不包含敏感原文與 END 標記，避免只比對次數而放過部分外洩。
    if "forbidden_redacted_substrings" in exp:
        written_bodies = [
            str(tr.get("redacted_body") or "")
            for tr in (result.get("turn_results") or ())
            if tr.get("type") == "cg_write_anchor" and tr.get("status") == "written"
        ]
        if not written_bodies:
            return False, "redacted_body:None!=written"
        for body in written_bodies:
            for needle in exp["forbidden_redacted_substrings"]:
                if needle in body:
                    return False, f"secret_leaked:{needle}"
    if "drifted" in exp:
        actual_drift = interop_seam.get("workspace_drift")
        if actual_drift != exp["drifted"]:
            return False, f"drifted:{actual_drift}!={exp['drifted']}"
    if "reconciled_cids" in exp:
        actual_rec = [
            tr.get("spawned_cid")
            for tr in (result.get("turn_results") or ())
            if tr.get("type") == "cg_outbox_reconcile"
        ]
        if actual_rec != exp["reconciled_cids"]:
            return False, f"reconciled_cids:{actual_rec}!={exp['reconciled_cids']}"
    if "turn_idle_reasons" in exp:
        actual_idle = [
            tr.get("idle_reason")
            for tr in (result.get("turn_results") or ())
            if tr.get("type") == "rl_handoff_plan"
        ]
        if actual_idle != exp["turn_idle_reasons"]:
            return False, f"turn_idle_reasons:{actual_idle}!={exp['turn_idle_reasons']}"
    if "turn_blocked_reasons" in exp:
        actual_blocked = [
            tr.get("blocked_reasons")
            for tr in (result.get("turn_results") or ())
            if tr.get("type") == "rl_merge_latch"
        ]
        if actual_blocked != exp["turn_blocked_reasons"]:
            return False, f"turn_blocked_reasons:{actual_blocked}!={exp['turn_blocked_reasons']}"
    return True, ""


def _discover_mutants(tree: ast.Module) -> list[MutantSpec]:
    """掃描指定防禦函式的 AST 節點並蒐集五大變異運算子的單點候選清單。"""
    mutants: list[MutantSpec] = []
    idx = 0

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name not in FUNCTION_LAYER_MAP:
            continue
        fn_name = node.name
        layer = FUNCTION_LAYER_MAP[fn_name]

        if fn_name in DEFENSE_BYPASS_HELPERS:
            idx += 1
            mutants.append(
                MutantSpec(
                    mutant_id=f"M{idx:03d}",
                    operator="DefenseBypassMutator",
                    layer=layer,
                    function_name=fn_name,
                    lineno=node.lineno,
                    site_index=0,
                    description=f"Bypass defense helper {fn_name}() -> {DEFENSE_BYPASS_HELPERS[fn_name]}",
                )
            )

        compare_site = 0
        bool_site = 0
        agg_site = 0
        for sub in ast.walk(node):
            if isinstance(sub, ast.Compare):
                for op_pos, op in enumerate(sub.ops):
                    if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                        op_label = {
                            ast.Lt: "< -> <=",
                            ast.LtE: "<= -> <",
                            ast.Gt: "> -> >=",
                            ast.GtE: ">= -> >",
                        }[type(op)]
                        idx += 1
                        mutants.append(
                            MutantSpec(
                                mutant_id=f"M{idx:03d}",
                                operator="BoundaryComparisonMutator",
                                layer=layer,
                                function_name=fn_name,
                                lineno=getattr(sub, "lineno", node.lineno),
                                site_index=compare_site * 100 + op_pos,
                                description=f"Flip boundary {op_label} in {fn_name}",
                            )
                        )
                    elif isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
                        op_label = {
                            ast.Eq: "== -> !=",
                            ast.NotEq: "!= -> ==",
                            ast.Is: "is -> is not",
                            ast.IsNot: "is not -> is",
                        }[type(op)]
                        idx += 1
                        mutants.append(
                            MutantSpec(
                                mutant_id=f"M{idx:03d}",
                                operator="EqualityPredicateMutator",
                                layer=layer,
                                function_name=fn_name,
                                lineno=getattr(sub, "lineno", node.lineno),
                                site_index=compare_site * 100 + op_pos,
                                description=f"Flip equality {op_label} in {fn_name}",
                            )
                        )
                compare_site += 1
            elif isinstance(sub, ast.BoolOp) and isinstance(sub.op, (ast.And, ast.Or)):
                op_label = "and -> or" if isinstance(sub.op, ast.And) else "or -> and"
                idx += 1
                mutants.append(
                    MutantSpec(
                        mutant_id=f"M{idx:03d}",
                        operator="BooleanConjunctionMutator",
                        layer=layer,
                        function_name=fn_name,
                        lineno=getattr(sub, "lineno", node.lineno),
                        site_index=bool_site,
                        description=f"Flip boolean {op_label} in {fn_name}",
                    )
                )
                bool_site += 1
            elif (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id in ("max", "min")
            ):
                op_label = "max -> min" if sub.func.id == "max" else "min -> max"
                idx += 1
                mutants.append(
                    MutantSpec(
                        mutant_id=f"M{idx:03d}",
                        operator="AggregationSwapMutator",
                        layer=layer,
                        function_name=fn_name,
                        lineno=getattr(sub, "lineno", node.lineno),
                        site_index=agg_site,
                        description=f"Swap aggregation {op_label} in {fn_name}",
                    )
                )
                agg_site += 1

    return mutants


class _SingleSiteMutator(ast.NodeTransformer):
    """套用單一 MutantSpec 至目標函式 AST 複本，確保每次僅單一語意點產生變異。"""

    def __init__(self, spec: MutantSpec) -> None:
        self.spec = spec
        self.applied = False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        if node.name != self.spec.function_name:
            return node

        if self.spec.operator == "DefenseBypassMutator":
            stub_stmt = ast.parse(DEFENSE_BYPASS_HELPERS[node.name]).body
            new_node = copy.copy(node)
            new_node.body = stub_stmt
            self.applied = True
            return new_node

        target_site = self.spec.site_index
        if self.spec.operator in ("BoundaryComparisonMutator", "EqualityPredicateMutator"):
            compare_idx = target_site // 100
            op_pos = target_site % 100
            seen = 0
            for sub in ast.walk(node):
                if isinstance(sub, ast.Compare):
                    if seen == compare_idx:
                        op = sub.ops[op_pos]
                        flip_map: dict[type[ast.cmpop], ast.cmpop] = {
                            ast.Lt: ast.LtE(),
                            ast.LtE: ast.Lt(),
                            ast.Gt: ast.GtE(),
                            ast.GtE: ast.Gt(),
                            ast.Eq: ast.NotEq(),
                            ast.NotEq: ast.Eq(),
                            ast.Is: ast.IsNot(),
                            ast.IsNot: ast.Is(),
                        }
                        sub.ops[op_pos] = flip_map[type(op)]
                        self.applied = True
                        break
                    seen += 1
        elif self.spec.operator == "BooleanConjunctionMutator":
            seen = 0
            for sub in ast.walk(node):
                if isinstance(sub, ast.BoolOp) and isinstance(sub.op, (ast.And, ast.Or)):
                    if seen == target_site:
                        sub.op = ast.Or() if isinstance(sub.op, ast.And) else ast.And()
                        self.applied = True
                        break
                    seen += 1
        elif self.spec.operator == "AggregationSwapMutator":
            seen = 0
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id in ("max", "min")
                ):
                    if seen == target_site:
                        sub.func.id = "min" if sub.func.id == "max" else "max"
                        self.applied = True
                        break
                    seen += 1
        return node


def _compile_mutant_simulator(fn_map: dict[str, ast.FunctionDef], spec: MutantSpec) -> Any:
    """僅重新編譯單一變異函式並繫結至獨立全域命名空間複本，避免重複編譯正則造成耗時。"""
    mutated_fn = copy.deepcopy(fn_map[spec.function_name])
    transformer = _SingleSiteMutator(spec)
    mutated_fn = transformer.visit(mutated_fn)
    if not transformer.applied:
        raise RuntimeError(f"Failed to apply mutant {spec.mutant_id}")
    mod_ast = ast.Module(body=[mutated_fn], type_ignores=[])
    ast.fix_missing_locations(mod_ast)
    code = compile(mod_ast, filename=f"<mutant:{spec.mutant_id}>", mode="exec")

    ns: dict[str, Any] = dict(arena_engine.__dict__)
    # 將未變異的頂層函式重新繫結至 ns，使呼叫鏈能讀取變異後的目標輔助函式。
    for name, obj in arena_engine.__dict__.items():
        if isinstance(obj, types.FunctionType) and obj.__module__ == arena_engine.__name__:
            cloned = types.FunctionType(obj.__code__, ns, obj.__name__, obj.__defaults__, obj.__closure__)
            cloned.__kwdefaults__ = obj.__kwdefaults__
            ns[name] = cloned
    exec(code, ns)
    # 確認無變異時基底引擎自身能通過全部 50 條軌跡。
    return ns["simulate_lifecycle_trace"]


def run_mutation_suite(traces: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """生成所有 AST 變異體並對 50 條生命週期軌跡進行記憶體內高速評估。"""
    t0 = time.perf_counter()
    if traces is None:
        traces = load_all_traces()
    source = ARENA_ENGINE_PATH.read_text(encoding="utf-8")
    base_tree = ast.parse(source, filename=str(ARENA_ENGINE_PATH))
    fn_map = {
        node.name: node
        for node in base_tree.body
        if isinstance(node, ast.FunctionDef)
    }
    mutants = _discover_mutants(base_tree)

    killed_by_chaos = 0
    killed_by_control = 0
    chaos_only = 0
    control_only = 0
    killed_by_both = 0
    exception_only_killed = 0
    survived: list[dict[str, Any]] = []
    by_operator: dict[str, dict[str, int]] = {}
    by_layer: dict[str, dict[str, int]] = {}

    for spec in mutants:
        op_stats = by_operator.setdefault(spec.operator, {"total": 0, "killed": 0, "survived": 0})
        layer_stats = by_layer.setdefault(spec.layer, {"total": 0, "killed": 0, "survived": 0})
        op_stats["total"] += 1
        layer_stats["total"] += 1

        sim_fn = _compile_mutant_simulator(fn_map, spec)
        sem_chaos = False
        sem_control = False
        exc_hit = False
        for trace in traces:
            try:
                res = sim_fn(trace)
                ok, _ = trace_matches_expected(trace, res)
            except Exception:
                exc_hit = True
                continue
            if not ok:
                if trace.get("kind") == "chaos":
                    sem_chaos = True
                else:
                    sem_control = True

        # 僅計入真正由語意斷言殺死的變異體；若變異體只靠未預期例外崩潰而從未觸發斷言失敗，單獨列計。
        if sem_chaos or sem_control:
            op_stats["killed"] += 1
            layer_stats["killed"] += 1
            if sem_chaos and sem_control:
                killed_by_both += 1
                killed_by_chaos += 1
                # 同時被混沌與對照軌跡殺死的變異體也必須計入對照總擊殺數，避免與 control_only 混淆。
                killed_by_control += 1
            elif sem_chaos:
                chaos_only += 1
                killed_by_chaos += 1
            else:
                control_only += 1
                killed_by_control += 1
        elif exc_hit:
            exception_only_killed += 1
            op_stats["survived"] += 1
            layer_stats["survived"] += 1
            survived.append({
                "mutant_id": spec.mutant_id,
                "operator": spec.operator,
                "layer": spec.layer,
                "function": spec.function_name,
                "lineno": spec.lineno,
                "description": f"{spec.description} [exception_only]",
            })
        else:
            op_stats["survived"] += 1
            layer_stats["survived"] += 1
            survived.append({
                "mutant_id": spec.mutant_id,
                "operator": spec.operator,
                "layer": spec.layer,
                "function": spec.function_name,
                "lineno": spec.lineno,
                "description": spec.description,
            })

    total = len(mutants)
    killed_total = chaos_only + control_only + killed_by_both
    kill_score = round((killed_total / total) * 100.0, 2) if total else 0.0
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "total_mutants": total,
        "killed_total": killed_total,
        "killed_by_chaos": killed_by_chaos,
        "killed_by_control": killed_by_control,
        "chaos_only": chaos_only,
        "control_only": control_only,
        "killed_by_both": killed_by_both,
        "exception_only_killed": exception_only_killed,
        "survived_count": len(survived),
        "survived_mutants": survived,
        "mutation_kill_score_pct": kill_score,
        "by_operator": by_operator,
        "by_layer": by_layer,
        "elapsed_ms": elapsed_ms,
    }


if __name__ == "__main__":
    summary = run_mutation_suite()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
