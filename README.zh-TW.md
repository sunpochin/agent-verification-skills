<!-- 檔案用途：繁體中文公開入口，方便中文使用者選取與採用共用方法。所在層：公開入口。主要關聯：README.md、CONTRIBUTING.md、docs/ADOPTION.md、TECHNICAL.md、skills/。 -->
# Agent Verification Skills

[![CI](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml/badge.svg)](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**可獨立複製、以證據為核心的 AI Coding Agent 行為手冊。** 零執行期依賴、零專案綁定。

🌐 [English](README.md) · **繁體中文** · _歡迎協助翻譯：_ [日本語 / 한국어 / Español / 简体中文](#參與貢獻)

[採用說明](docs/ADOPTION.md) · [AI 工作流程](docs/AI_WORKFLOWS.md) · [工具評估](docs/TOOL_EVALUATION.md) · [技術架構](TECHNICAL.md) · [驗證與限制](docs/VALIDATION.md) · [貢獻指南](CONTRIBUTING.md)

![Agent Verification Skills 五套獨立驗證手冊與三層 Agent 可靠性套件架構圖](assets/hero-skills-flow.svg)

`skills/` 內每個資料夾皆可獨立複製（`SKILL.md`、`references/guide.md`、`LICENSE`、`NOTICE.md`），交代「何時用、看什麼證據、哪裡不能直接下結論」；分支、測試指令、語言與發布規則仍完全留在你的專案。

| Skill | 用途 / Purpose |
| --- | --- |
| [awm-onboarding](skills/awm-onboarding/SKILL.md) | 找到專案入口與檢查 / Repository orientation |
| [awm-debugging](skills/awm-debugging/SKILL.md) | 重現問題並排查根因 / Root-cause investigation |
| [awm-review-evidence](skills/awm-review-evidence/SKILL.md) | 審查證據對應確切版本 / Revision-pinned review evidence |
| [awm-frontend-review](skills/awm-frontend-review/SKILL.md) | 驗證真實操作與失敗恢復 / User-journey verification |
| [awm-skill-safety](skills/awm-skill-safety/SKILL.md) | 採用前檢查外部 skill 副作用 / External skill safety |

> `awm-*` ID 維持不變以相容下游 lockfile。若需 **fail-closed GitHub PR 門禁**，請搭配 [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch)。

## 開始使用

1. 從已審查的 commit 複製**整個 skill 資料夾**（`SKILL.md`、`references/`、`LICENSE`、`NOTICE.md`）。
2. 放到 agent 用戶端可發現的位置，或直接提供 `SKILL.md` 路徑。
3. 專案規則留在原專案；更新前先 diff 固定版本差異。

完整說明見 [採用說明](docs/ADOPTION.md)；格式遵循 [Agent Skills specification](https://agentskills.io/specification)（結構相容不代表已驗證所有用戶端整合）。

## 本地驗證

僅需 Python 3.10+ 標準函式庫（閱讀或複製 skill 不需要 Python）：

```sh
python3 scripts/check.py
python3 -m unittest discover -s tests -v
```

檢查打包完整性、相對連結、frontmatter 不變量與負面案例，不代表實測 Agent 行為或認證外部 skill 安全。詳見 [驗證與限制](docs/VALIDATION.md) 與 [工具評估與試用紀錄](docs/TOOL_EVALUATION.md)（Spec Kit Lean preset 試用）。

## 三層治理套件

**宿主外掛式、跨廠商、中低吞吐高防禦**治理層，不是另一套 Runtime 宿主或全自動軟體工廠。

| 層級 | 儲存庫 | 實際範圍與邊界 |
| --- | --- | --- |
| 1. 行為手冊 | [`agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | 五套純文字 `awm-*` 手冊與 `scripts/check.py`（本儲存庫）；不取代原生編譯器或 Lint |
| 2. 對話連續性 | [`antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | 外部工作階段探索與安全續跑，與單一長任務的 context anxiety 屬不同問題 |
| 3. 交付門禁 | [`reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed PR 合併門禁與 `audit-history`，不等於產品程式碼反 Slop 評估 |

> 外圈門禁無法取代**內圈執行期驗證**（執行真實 App、隱藏驗收測試或獨立 Evaluator），這類驗證位於靜態 `.md` 手冊之外。

## 已凍結的流程門禁基準

兩套離線純 Python 標準函式庫基準已**凍結**，僅為維持 `reviewlatch` 與 `antigravity-session-radar` 的跨儲存庫連結。兩者只驗證**決定論流程門禁複本**，不代表反 Slop 品質、真實 LLM 推論、token 成本或 IDE hook。退場條件見 [AGENTS.md](AGENTS.md) · [TECHNICAL.md](TECHNICAL.md)。

| 已凍結基準 | 範圍 | 基線 vs. 強化複本 | 報告 |
| --- | --- | --- | --- |
| [`synthetic-harness`](benchmarks/synthetic-harness/README.md) | 36 題單次驗證（`23` 地雷、`13` 對照） | `8.7%` 攔截 / `30.8%` 誤殺 vs. **`100.0%` 攔截 / `0.0%` 誤殺**（F1 `100.0%`） | [REPORT](benchmarks/synthetic-harness/REPORT.md) |
| [`lifecycle-mutation-arena`](benchmarks/lifecycle-mutation-arena/README.md) | 50 軌跡（`34` 混沌、`16` 對照）與 `195` AST 變異體 | `0.0%` 攔截 / `18.75%` 誤殺 vs. **`100.0%` 攔截 / `0.0%` 誤殺**（擊殺 `195/195`） | [REPORT](benchmarks/lifecycle-mutation-arena/REPORT.md) |

## 參與貢獻

歡迎各種貢獻，特別是：

- **多語系翻譯**：目前僅有 English 與繁體中文。歡迎開 PR 新增 `README.<lang>.md`（例如 日本語 `ja`、한국어 `ko`、Español `es`、简体中文 `zh-CN`、Français `fr`、Deutsch `de`）並加到上方語言列。
- **入門任務**：查看 [`good first issue`](https://github.com/sunpochin/agent-verification-skills/labels/good%20first%20issue) 議題。
- **文件與檢查**：精簡敘述、補充清晰範例與 `scripts/check.py` 迴歸測試。

開 PR 前請先閱讀 [CONTRIBUTING.md](CONTRIBUTING.md) 與 [AGENTS.md](AGENTS.md) 的反膨脹規範。

## 授權

[MIT](LICENSE) · 來源紀錄見 [NOTICE.md](NOTICE.md)、[provenance.json](provenance.json)。
