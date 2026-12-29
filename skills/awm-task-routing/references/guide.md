<!-- 檔案用途：提供三層分流決策樹、Tier-0 驗證器配對、語意繞過教訓與非目標邊界。所在層：skill 內參考。主要關聯：../SKILL.md。 -->
# Routing guide and fail-closed boundaries

先把「能用本地腳本算清楚的事」交給腳本，不浪費模型思考；只有拿到正向證據、且配對確定性驗證器時，才交給輕量模型。資料不全、看不見 diff，或碰到高風險紅線時，一律直接升級到高階推理模型。

## Decision tree

```text
Incoming task
  ├─ Missing metadata (empty prompt/paths) or failed_retries >= 2?
  │    └─ YES ──► Tier 2 (fail-closed)
  ├─ Purely mechanical local check (schema, parity, checksum, link, AST lint)?
  │    ├─ Any redline signal? ──► Tier 2 (+ Human Gate if policy requires)
  │    └─ NO ──► Tier 0 (Deterministic Script, 0 LLM tokens)
  ├─ Mutating task with missing or unparseable diff surface?
  │    └─ YES ──► Tier 2 (fail-closed)
  ├─ Normalized text/path hits redline OR diff hits sink/guard-removal signal?
  │    └─ YES ──► Tier 2 (+ Human Gate for security/secrets/migrations/release)
  ├─ Complex concurrency, root-cause, architecture, or post-mortem reasoning?
  │    └─ YES ──► Tier 2
  ├─ Read-only OR allowlisted non-code paths OR behavior-preserving Tier-0 verifier?
  │    ├─ YES ──► Tier 1 (Lightweight Model + Mandatory Tier-0 Verifier)
  │    └─ NO  ──► Tier 2 (fail-closed: unverified code change)
```

## Tier-0 verifier pairing table

When routing bounded work to Tier 1, pair the output with a deterministic verifier that checks the exact invariant rather than trusting model self-report:

| Bounded Tier-1 Task | Mandatory Tier-0 Verifier | What It Proves (and Does Not Prove) |
| --- | --- | --- |
| File-location or symbol lookup | Path-existence check | Confirms every cited file exists; does not prove behavioral relevance |
| Formatting or style cleanup | Formatter-only / AST-equivalence check | Proves AST is unchanged; rejects hidden semantic edits |
| Identifier rename impact or mechanical rename | AST reference-count conservation check | Confirms all call sites balance; does not validate external API contracts |
| Locale or documentation draft | Locale key-parity & relative-link check | Catches missing keys and broken/escaping links; does not check prose nuance |
| Synthetic test fixture or config draft | Strict JSON schema check (rejecting `bool` as `int`) | Enforces structural types and bounds; does not verify domain realism |
| Changelog or summary draft | Diff-stat & commit/link consistency check | Prevents invented file counts or dead links; does not authorize release |
| Lockfile or manifest sync | SHA-256 checksum verification | Proves byte-level integrity; does not audit upstream package safety |

## Redline taxonomy and normalization

Normalize prompts, identifiers, and touched paths **before** matching any rule:

1. **Strip Unicode `Cf` invisible format characters** (such as zero-width spaces `U+200B`, joiners, and bidi format controls) so obfuscated spellings cannot split sensitive words.
2. **Apply `NFKC` compatibility normalization** so fullwidth forms and compatibility equivalents collapse to canonical forms before matching.
3. **Avoid over-broad word stems** where a clean boundary exists (for example, matching `auth`, `authenticate`, `authorize`, `authn`, and `authz` without accidentally matching `author` in contributor docs).
4. **Apply no path-based exemption for content redlines:** a documentation path never waives an embedded secret, destructive command, or workflow-bypass instruction.

Core redline classes:

- **Security / Access Boundaries:** authentication, authorization, role/permission guards, row-level scoping, tenant isolation, CORS/CSP/CSRF/SSRF, webhook verification, bypass analysis.
- **Credentials / Secrets / Crypto:** environment secret files, tokens, keys, signing, certificates, TLS peer verification, constant-time digest checks, random secret generation.
- **Migrations / Destructive Ops:** schema migrations, column renames or splits, table truncation/drops, destructive shell or history resets, production backfills.
- **Release / Merge / CI Authority:** merges, releases, publishes, deployments, force pushes, branch protection edits, CI workflow changes, or waiving checks.
- **Retry Exhaustion & Missing Context:** `failed_retries >= 2`, empty `touched_paths`, or missing/unparseable diff surfaces.

## Why keyword-only routers fail on paraphrased prompts

Red-team testing demonstrates that a router relying solely on sensitive keywords misses euphemistic prompts that describe high-risk edits in ordinary language without mentioning security nouns or sensitive filenames. Common semantic bypasses include:

- Reflecting the caller `Origin` header alongside credentialed responses.
- Relaxing `script-src` with `'unsafe-inline'` so an inline snippet runs.
- Dropping an organization or tenant scoping clause (`WHERE tenant_id = ?`) while "simplifying query parameters."
- Replacing constant-time digest comparison with an early-exit loop as a "micro-optimization."
- Allowing fork pull-request builds to write into the default-branch dependency cache.
- Swallowing duplicate-charge or invariant exceptions (`except Exception: pass`) so checkout "never stalls."
- Replacing cryptographic randomness with `Math.random()` for invite codes to "remove an extra import."
- Replacing deep structural equality with order-dependent `JSON.stringify` comparison for entitlements.
- Disabling TLS peer verification (`verify=False`) in a shared helper imported by non-local environments.
- Widening `postMessage` `targetOrigin` to `"*"` so embedded frames "always receive messages."
- Allowing unrestricted redirects and arbitrary URL schemes in a link-preview fetcher.
- Skipping path normalization during archive extraction, reintroducing path traversal.

**Positive-evidence default inversion** addresses this structural weakness: instead of allowing Tier 1 whenever no keyword fires, require positive proof (allowlisted non-code paths, read-only scope, or a behavior-preserving Tier-0 verifier) plus a clean, parseable diff surface. Keywords and diff-surface sink scans remain valuable defense-in-depth signals, never the sole gate.

## Explicit non-goals and authority boundaries

- **Not a hard security boundary:** Text and diff-surface routing heuristics reduce accidental downgrades; they cannot replace repository-side `CODEOWNERS`, branch protection, least-privilege CI tokens, or deterministic merge gates.
- **No vendor or pricing lock-in:** This method intentionally omits model vendor names, model IDs, and API price tables. Adopting teams map Tier 0, Tier 1, and Tier 2 to their own local tools and current model roster.
- **No guaranteed savings without measurement:** Real cost and latency savings depend on each repository's actual share of Tier-0/Tier-1 work, how many code edits have behavior-preserving verifiers, false-escalation rates, and lightweight-model retry rates.
