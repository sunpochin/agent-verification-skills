"""檔案用途：匯出 live-eval 離線合約驗證套件的公開介面。所在層：評測套件入口。主要關聯：schema.py、evaluator.py、compare.py。"""
from __future__ import annotations

try:
    from .compare import (
        DEFAULT_MIN_SAMPLE_SIZE,
        mcnemar_exact_pvalue,
        paired_bootstrap_ci,
        percentile,
        render_markdown_summary,
        summarize_ab,
        wilson_interval,
    )
    from .evaluator import EvaluationResult, evaluate_trajectory
    from .schema import (
        SCHEMA_VERSION,
        SchemaValidationError,
        assert_valid_trajectory,
        load_trajectory_file,
        loads_strict_json,
        parse_utc_timestamp,
        validate_trajectory,
    )
except ImportError:
    from compare import (  # type: ignore[no-redef]
        DEFAULT_MIN_SAMPLE_SIZE,
        mcnemar_exact_pvalue,
        paired_bootstrap_ci,
        percentile,
        render_markdown_summary,
        summarize_ab,
        wilson_interval,
    )
    from evaluator import EvaluationResult, evaluate_trajectory  # type: ignore[no-redef]
    from schema import (  # type: ignore[no-redef]
        SCHEMA_VERSION,
        SchemaValidationError,
        assert_valid_trajectory,
        load_trajectory_file,
        loads_strict_json,
        parse_utc_timestamp,
        validate_trajectory,
    )

__all__ = [
    "DEFAULT_MIN_SAMPLE_SIZE",
    "EvaluationResult",
    "SCHEMA_VERSION",
    "SchemaValidationError",
    "assert_valid_trajectory",
    "evaluate_trajectory",
    "load_trajectory_file",
    "loads_strict_json",
    "mcnemar_exact_pvalue",
    "paired_bootstrap_ci",
    "parse_utc_timestamp",
    "percentile",
    "render_markdown_summary",
    "summarize_ab",
    "validate_trajectory",
    "wilson_interval",
]
