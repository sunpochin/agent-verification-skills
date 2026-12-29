<!-- 檔案用途：繁體中文公開入口，方便中文使用者選取與採用共用方法。所在層：公開入口。主要關聯：README.md、CONTRIBUTING.md、docs/ADOPTION.md、TECHNICAL.md、skills/。 -->
# Agent Verification Skills

[![CI](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml/badge.svg)](https://github.com/sunpochin/agent-verification-skills/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) · [採用說明](docs/ADOPTION.md) · [AI 工作流程](docs/AI_WORKFLOWS.md) · [技術架構](TECHNICAL.md) · [驗證與限制](docs/VALIDATION.md) · [貢獻指南](CONTRIBUTING.md)

![Agent Verification Skills 五套獨立驗證手冊與三層 Agent 可靠性套件架構圖](assets/hero-skills-flow.svg)

把接手專案、找 bug、審查和檢查介面的方法，裝成可以各自取用的小工具箱。選一個需要的 skill，連同整個資料夾放進你的工具支援的位置；它先看你的專案規則，再協助完成工作。

每個方法都交代「什麼時候用、要看什麼證據、哪裡不能直接下結論」。你的分支、測試命令、語言、產品與發布規則仍由自己的專案決定。

| Skill | 用途 / Purpose |
| --- | --- |
| [awm-onboarding](skills/awm-onboarding/SKILL.md) | 找到入口與檢查 / Repository orientation |
| [awm-debugging](skills/awm-debugging/SKILL.md) | 重現問題並檢查根因 / Root-cause investigation |
| [awm-review-evidence](skills/awm-review-evidence/SKILL.md) | 審查與證據對應版本（可攜行為手冊） / Portable review-evidence playbook |
| [awm-frontend-review](skills/awm-frontend-review/SKILL.md) | 實際操作與失敗恢復 / User-journey verification |
| [awm-skill-safety](skills/awm-skill-safety/SKILL.md) | 外部 skill 的完整影響 / External skill inspection |

> **相容性與邊界提醒**：為保持下游 lockfile 與固定引用相容，五個 `skills/awm-*` 資料夾名稱與 skill ID 維持不變。`awm-review-evidence` 是**可攜行為手冊**（指導如何將審查結論與驗證對應到正確版本）；若需要**確定性、失敗即阻斷（fail-closed）的 GitHub PR 門禁與已合併歷史稽核**，請搭配使用 [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch)。

## 開始使用

1. 取得本 repo 的已審查 commit 或版本，閱讀需要的 skill。
2. 複製**整個 skill 資料夾**，包含 `SKILL.md`、`references/`、`LICENSE` 與 `NOTICE.md`。
3. 按所用 agent 的文件放到可發現的位置，或直接提供 `SKILL.md` 路徑要求使用。第一次確認工具實際讀到了它；本 repo 不自動更改工具設定。
4. 專案規則留在專案。更新時先查看差異，再以固定版本更新。

完整步驟見 [採用說明](docs/ADOPTION.md)。不需套件安裝、帳號、付費服務或另一個產品的 checkout；使用文字方法需要能讀檔的 agent，自動發現能力依所用工具而定。格式遵循 [Agent Skills specification](https://agentskills.io/specification)；結構相容不代表已驗證所有用戶端整合。

## 後續選型研究

固定版本比較後，先以 **Spec Kit v1.2.6 的官方 Lean preset** 做了 Dance Stamp 小任務試用。局部設定與顯式載入可用，但額外文件成本高，尚無更快或更省的證據；這類小修正建議維持原生流程，大型任務尚屬未實測候選。見 [比較、試用結果與限制](docs/TOOL_EVALUATION.md) 與 [AI 工作流程與框架清單](docs/AI_WORKFLOWS.md)。未正式擴大採用，jia-jian-log 尚未試用；獨立 clone＋submodule 的合成證據不代表候選相容。不新增 AWM 流程或 Adapter、不遷移產品副本；既有五個 skills 不受影響。

## 維護與驗證

Python 3.10 或以上版本即可執行 repo 檢查，無須任何額外套件；若只是閱讀或複製單一 skill，完全不需要 Python。

```sh
python3 scripts/check.py
python3 -m unittest discover -s tests -v
```

`bun run check` 為維護者選用捷徑，執行相同指令。檢查項目驗證打包完整性與代表性失敗案例，但不衡量 Agent 品質或替任何 skill 做安全認證。

## 相關生態系（三層 Agent 可靠性套件）

| 層級 | 儲存庫 | 定位 |
| --- | --- | --- |
| 1. 行為方法論 | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | 五套可攜驗證手冊（`awm-*`），涵蓋接手、除錯、審查證據、前端檢查與 skill 安全（本儲存庫） |
| 2. 對話連續性 | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | 亞秒級對話探索、安全閘門平行續跑與 `O(1)` 自動封存 |
| 3. 交付門禁 | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR 門禁、唯讀 `audit-history`、merge-head 鎖定與跨模型審查單一真相來源 |

## 離線基準測試套件（三層可靠性套件）

本儲存庫在 `benchmarks/` 維護兩套**彼此獨立**的離線、決定論、零金鑰純 Python 標準函式庫基準測試，評估三層自建套件（**Agent Verification Skills** × **Antigravity Session Radar** × **ReviewLatch**）的純 Python 複本；第三方 [Compaction Guard](https://github.com/Riho-He/antigravity-compaction-guard) 明確區隔為**選用外部互通層**。

### 1. `synthetic-harness` — 36 題單次驗證基準測試

比較單次啟發式 Bare Agent 與 3-Piece 驗證不變量（`23` 個地雷＋`13` 個良性對照組；ReviewLatch + Session Radar + 選用 Compaction Guard 互通）：

| 系統 | 地雷攔截率 | 良性誤殺率 | F1 | 中位數整組延遲 |
| --- | ---: | ---: | ---: | ---: |
| Bare Agent（啟發式基線） | 2/23 (8.7%) | 4/13 (30.8%) | 13.8% | 0.0356 ms |
| **3-Piece Harness** | **23/23 (100.0%)** | **0/13 (0.0%)** | **100.0%** | **0.4995 ms** |

詳見[說明文件](benchmarks/synthetic-harness/README.md)與[可重現報告](benchmarks/synthetic-harness/REPORT.md)。

### 2. `lifecycle-mutation-arena` — 50 軌跡／195 變異體競技場

評估多回合生命週期軌跡（`34` 混沌＋`16` 良性對照）與 5 種運算子的 AST 變異體（涵蓋三層自建套件＋選用外部 Compaction Guard 互通）：

| 系統 | 混沌攔截率 | 對照誤殺率 | 行為不一致率 | 結構不一致率 | 重播漂移 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Naive Baseline | 0/34 (0.0%) | 3/16 (18.75%) | 2/16 (12.5%) | 0/16 (0.0%) | — |
| **Hardened 3-Layer Stack** | **34/34 (100.0%)** | **0/16 (0.0%)** | **0/16 (0.0%)** | **0/16 (0.0%)** | **0** |

- **AST 變異擊殺分數**：**195/195 (100.0%)** 語意變異體（`chaos_only=90`、`killed_by_both=62`、`control_only=43`；含共同擊殺總計：`killed_by_chaos=152`、`killed_by_control=105`；`0` 僅例外崩潰、`0` 存活）。
- **AST 分層歸因**：Layer 1 AVS `25/25`、選用外部互通（Compaction Guard）`34/34`、Layer 2 Session Radar `43/43`、Layer 3 ReviewLatch `93/93`。

詳見[競技場說明](benchmarks/lifecycle-mutation-arena/README.md)與[可重現報告](benchmarks/lifecycle-mutation-arena/REPORT.md)。

以上數據僅量測純本地決定論驗證邏輯，不含真實 LLM 推論、token 成本、GitHub 實際合併或 IDE hook 執行。

### 3. `token-tax` — 唯讀 Token 稅分析器與層級化基準測試

`scripts/token_tax_audit.py` 提供純標準函式庫、唯讀且零路徑外洩的 `AGENTS.md` 與 `SKILL.md` 分析工具，可檢查 YAML 多行純量、UTF-8 CJK 位元組差異、符號連結略過與宿主單次讀取上限截斷風險；`benchmarks/token-tax/` 則以 100% 合成資料比較單體載入與三種分層策略（含義務導向路由）：

| 指標 | 單體載入 | 義務導向分層路由 |
| --- | ---: | ---: |
| 1 回合（`1` 次按需載入） | 26,283 B（`6,080` 估算 tok） | 5,308 B（`-79.8%`） |
| 10 回合保守重送（`3` 次載入） | 262,830 B（`60,798` 估算 tok） | 79,119 B（`-69.9%`） |
| 30 回合保守重送（`6` 次載入） | 788,490 B（`182,393` 估算 tok） | 411,618 B（`-47.8%`；單次注入 `-92.0%`） |
| 核心與對抗紅線保留 | — | **12/12**（`0` 靜默遺漏） |
| 跨切面語意義務路由 | — | **4/4**（對照純表面路由 `0/4`） |
| 單點故障注入攔截 | — | **6/6**（`100.0%`） |

詳見[說明文件](benchmarks/token-tax/README.md)與[基準報告](benchmarks/token-tax/REPORT.md)。以上 token 與視窗占比為模型估算值（`chars/4`、`bytes/4` 與 CJK 加權），非真實 BPE tokenizer 或線上 LLM 實測。

## 參與貢獻與授權

歡迎閱讀 [貢獻指南（CONTRIBUTING.md）](CONTRIBUTING.md) 並從 `good first issue` 入手。授權為 [MIT](LICENSE)，來源紀錄見 [NOTICE.md](NOTICE.md) 與 [provenance.json](provenance.json)。
