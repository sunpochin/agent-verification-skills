---
name: "awm-task-routing"
description: "Route coding tasks across deterministic local scripts, verified lightweight models, and flagship reasoning models using positive evidence and fail-closed redlines."
license: "MIT"
---
<!-- 檔案用途：以正向證據與 fail-closed 紅線分流決定論腳本與不同等級模型的方法。所在層：可獨立採用的 skill。主要關聯：references/guide.md。 -->
# Evidence-led task routing

Route every task by positive evidence rather than surface wording or estimated line count. Default to the highest-assurance tier whenever evidence is missing, incomplete, or ambiguous.

## Three execution tiers

1. **Tier 0 — Deterministic Script (0 LLM tokens):** Run a local, repeatable script before invoking any model whenever the task is purely mechanical (key parity, checksums, JSON schema validation, AST/regex linting, diff-stat parsing, relative-link checks, or log counting).
2. **Tier 1 — Lightweight Model + Mandatory Tier-0 Verifier:** Downgrade to a fast, lower-cost model **only** when all positive-evidence gates hold:
   - Task metadata (`prompt` and `touched_paths`) is complete and `failed_retries < 2`.
   - The change is read-only **or** has a parseable diff surface with zero diff-surface sink or guard-removal signals.
   - Zero escalation redlines match after stripping invisible Unicode format characters (`Cf`) and normalizing with `NFKC`.
   - Every mutated path belongs to a non-code allowlist (documentation, styles, locale tables, snapshots, static fixtures) **or** is paired with a behavior-preserving Tier-0 verifier (formatter-only check, AST-equivalence, reference-count conservation, or schema/parity check).
   - Never downgrade solely because no sensitive keyword appeared in the prompt.
3. **Tier 2 — Flagship Reasoning Model (+ Human Gate when required):** Mandatory for any task that fails a positive-evidence gate, touches unverified production code, crosses an escalation redline, requires deep root-cause/concurrency/architecture reasoning, or has `failed_retries >= 2`.

## Non-negotiable escalation redlines

Never route a task below Tier 2 when it involves:

- Security, authentication, authorization, access control, tenant isolation, CORS/CSP/CSRF/SSRF, or bypass analysis.
- Credentials, secrets, keys, tokens, signing, certificates, TLS verification, or constant-time comparisons.
- Database schema migrations, destructive storage operations, backfills, or irreversible rollbacks.
- Release, merge, publish, deployment, CI workflow, branch-protection, or check-waiver changes.
- Missing or incomplete task metadata, missing or unparseable diff surfaces, or repeated failed retries (`>= 2`).

Use [the guide](references/guide.md) for the routing decision tree, Tier-0 verifier pairings, Unicode normalization and semantic-bypass lessons, and explicit enforcement boundaries. Keep model selection, pricing, branch protection, and `CODEOWNERS` policies inside the adopting repository.
