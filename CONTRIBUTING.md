<!-- 檔案用途：開源貢獻指南與 AI 輔助 PR 把關規範。所在層：維護規則。主要關聯：AGENTS.md、README.md、TECHNICAL.md、scripts/check.py。 -->
# Contributing to Agent Verification Skills

Thank you for helping keep portable agent playbooks crisp, self-contained, and trustworthy! All repository integrity checks run on the **Python 3.10+ standard library only** with zero external dependencies.

## Quick Start

1. Ensure Python 3.10 or later is installed.
2. Fork and clone the repository, then run:
   ```sh
   python3 scripts/check.py
   python3 -m unittest discover -s tests -v
   ```
3. Read [TECHNICAL.md](TECHNICAL.md) and [AGENTS.md](AGENTS.md) before modifying skills, docs, or validation scripts.

## Core Architecture Rules (Must Keep)

- **Self-contained skill directories**: Every directory under `skills/` must include `SKILL.md`, `references/guide.md`, `LICENSE`, and `NOTICE.md`, with zero symlinks and zero relative links escaping that skill directory.
- **No product or vendor lock-in**: Keep product-specific names, personal preferences, package managers, branch models, and reviewer vendor policies out of `skills/`.
- **Synthetic fixtures only**: Never commit personal home paths, real credentials, or private project snapshots. Tests must use `tempfile.TemporaryDirectory()` and synthetic data.
- **Why-not-what comments**: Human-maintained docs and scripts use concise Traditional Chinese file-purpose headers and comments explaining non-obvious decisions.

## AI-Assisted Contributions

**AI-assisted PRs must be disclosed, verified locally, and scoped to an agreed issue.**

- Disclose which AI tools or models were used in your PR description.
- Run `python3 scripts/check.py` and `python3 -m unittest discover -s tests -v` locally on your final commit and include the exact output.
- Keep changes tightly scoped to an agreed issue—avoid drive-by refactors, unrequested skill additions, or edits outside the issue's stated boundary.

## Pull Request Checklist

- [ ] Work on a feature branch off `main`.
- [ ] Run `python3 scripts/check.py` and `python3 -m unittest discover -s tests -v` after your final edit.
- [ ] Explain **why** in your PR description and summarize what checks ran.
- [ ] Disclose any AI assistance and confirm the PR is scoped to an agreed issue.
