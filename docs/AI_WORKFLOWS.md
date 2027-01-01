<!-- 檔案用途：記錄本集合評估或參考過的 AI 工作流程、Skills 與框架；明確區分共用方法與採納方個別專案規則。所在層：參考與選型紀錄。主要關聯：../README.md、../TECHNICAL.md、TOOL_EVALUATION.md、ADOPTION.md。 -->
# AI 工作流程、Skills 與框架紀錄 (AI Workflows, Skills & Frameworks Registry)

本文件整理與 **Agent Verification Skills**（原 `agent-work-methods`，保留 `skills/awm-*` 資料夾名稱）一同評估、試用或參考借鑑的各類 AI 工作流程（Workflows）、技能組（Skills）與輔助框架（Frameworks）。

---

## 1. 核心哲學與採用原則 (Philosophy & Principles)

在 AI 輔助軟體開發中，本集合維持「**採納方規則優先、證據驅動與極簡獨立（Local Rules First, Verification-First & Zero Lock-In）**」原則：

1. **採納方主權優先**：`skills/awm-*` 只是可攜工作方法，不凌駕採納方專案既有的分支規範、語言、測試流程、套件管理、審查廠商或發布授權。
2. **拿證據說話（Verification-First）**：拒絕僅依型別檢查或靜態文本就宣稱完成的猜測交付，所有結論必須對應可觀察的執行／版本證據。
3. **避免過度工程化（No Premature Abstraction）**：小型修復維持輕量原生流程；只有當現成設定無法解決且帶來反覆痛點時，才由採納方在自己專案內評估是否引入額外適配層。
4. **宿主外掛定位與腳手架衰減（Host-Attached Scope & Scaffold Decay）**：本集合屬於寄生於宿主 CLI／IDE 之上的**跨廠商治理與方法層**，不重造 OS 沙盒、推論迴圈或原生壓縮等宿主職責；所有非 skill 腳本或基準測試都須在 `TECHNICAL.md` 明訂退場條件，一旦宿主或模型原生能力涵蓋便主動拆除。

---

## 2. 工具與框架總覽矩陣 (Frameworks & Workflows Matrix)

| 類別 / 框架 | 來源與代表 | 核心機制與特點 | 採用狀態 | 適用場景與限制 |
|---|---|---|---|---|
| **自研通用技能庫 (AWM)** | `skills/awm-*` (5 Skills) | 遵循 Agent Skills Specification；純文字 Markdown、自足無外部執行期依賴 | **核心發布 (v0.1.0)** | 接手專案、問題重現、客觀審查、介面驗收與安全性檢查 |
| **規格驅動開發 (Spec-Driven)** | **GitHub Spec Kit** (`spec-kit`) | 依序產出 `spec.md` → `plan.md` → `tasks.md`；官方 Lean preset | **已完成小任務試用 (Dance Stamp #249)** | 小型任務額外文件開銷過大，建議維持原生流程；大型跨團隊任務尚屬未實測候選，須另行授權評估 |
| **工程 Playbook 與反 Slop** | **pstack** (Lauren Tan / poteto) | `/poteto-mode` 路由、20+ Playbooks、24 項工程原則、真實環境驗證 | **概念參考（無外部相依）** | 借鑑其 "Go Deep First, Then Fast"、最小修改範圍與真實驗證精神 |
| **虛擬團隊流程體系** | **gstack** (Garry Tan / YC) | 7 大工程生命週期（Think→Plan→Build→Review→Test→Ship→Reflect）、20+ 角色指令 | **概念參考（無外部相依）** | 參考創辦人、主管、資安長等多視角審查概念；重型指令集不納入核心技能 |
| **持久記憶與調用圖譜** | **gbrain** (Garry Tan / YC) | 跨 Session 持久記憶、代碼符號調用鏈 (`code-callers`)、MCP 整合、Dream Cycle | **概念參考（無外部相依）** | 借鑑調用圖溯源概念；採納方各自以 Git/Markdown 管理紀錄，不強制資料庫守護行程 |
| **子 Agent 驅動規劃** | **Superpowers** (obra) | Subagent-driven、Git Worktree 隔離、Plan 循序執行 | **靜態評估完畢 / 暫緩優先試用** | 預設包含 `npm install` 與 `rm -rf`，與部分採納方套件管理及刪除邊界衝突，須逐一覆寫驗證 |
| **多角色全週期體系** | **BMad Method** (BMAD-METHOD) | BMM Skills (`bmad-build`)、多角色分工 (PM/Arch/Dev/QA)、`uv` 渲染 | **靜態評估完畢 / 暫緩優先試用** | 框架較龐重，設定與派工成本尚未證明高於效益 |
| **雙層 Agent 協作（產品範例）** | **Scoped Downstream Example** | 將架構／審查與探路／UI 原型切分的固定版本產品工作流 | **特定採納方範例（非共用規範）** | 僅屬個別專案規則範例（如特定固定版本下之分工與 PR 習慣），不適用於所有採納方 |
| **長對話無損接力與自動續跑** | **Compaction Guard** (`antigravity-compaction-guard`) | 260k/300k 水位預警、倉庫外 SHA-256 五段式交接錨點、授權範圍內 `--mode continue` 自動續跑 | **選用本機宿主外掛範例（非共用規範）** | 繞開長對話首字延遲斷崖與內建有損壓縮失憶；遇停損或人工核准閘門退回 `--mode idle` |
| **語意導航與代碼理解** | **Serena** (`oraios/serena`) | LSP 語意導航、代碼記憶體庫、符號精準定位 | **選用本機輔助工具** | 輔助代碼結構定位，非使用本技能庫之前提條件 |

---

## 3. 各框架與工作流詳細剖析 (Deep Dive)

### 3.1 GitHub Spec Kit (`spec-kit`)

- **來源與版本**：GitHub 官方開源工具 (`github/spec-kit`)，評估版本為 v1.2.6，使用官方 Lean preset v1.0.0。
- **核心流程**：
  1. `spec.md`：定義清晰的需求規格、使用者故事與驗收標準。
  2. `plan.md`：規劃架構影響、技術選型與檔案修改範圍。
  3. `tasks.md`：拆解為具體可勾選執行的原子任務清單。
  4. 循序實作、更新勾選並交付。
- **實務試用紀錄與結論**：
  - **試用案例**：於產品端 Dance Stamp #249 / PR #250 執行（修正 AWM 固定副本漂移提示）。
  - **成效與取捨**：Spec Kit 的局部設定與顯式載入能正常運作，順利完成修復並通過測試。但針對此類小型修正，產出與維護三份 Markdown 文件的成本顯著高於修改本身，且無數據證明能節省時間或代幣花費。
  - **處置**：產生的啟用檔案已移除；同類小型修復維持原生精簡流程。詳細評估與證據見 [TOOL_EVALUATION.md](TOOL_EVALUATION.md)。

---

### 3.2 pstack (Lauren Tan / poteto)

- **來源背景**：由前 SpaceX 首席工程師、React Core 成員、Cursor Staff Lauren Tan 開發的 Agent 工程框架與技能體系。
- **核心哲學**：
  - **"Go Deep First, Then Fast"（先深後快）**：傳統 Agent 容易在未理解整體上下文前急躁修改多個檔案，留下大量難以維護的「Slop Code」。pstack 要求 Agent 像嚴謹的資深工程師一樣，在動刀前深入探查根因與邊界。
  - **真機嚴格驗證（Rigorous Verification）**：不能只依賴靜態型別通過或單元測試假設，必須在真實執行的應用程式（Real, running application）中提供可觀察的證據。
- **主要組件與技能**：
  - **智慧路由入口 (`/poteto-mode`)**：使用者給定高層次目標，由 Agent 自行判斷任務型態並調用對應的 Playbook，自動編排並在交付時提供實質證據。
  - **任務手冊 (Playbooks, 20+)**：包含 Bug 修復、功能實作、效能最佳化、自主長期運行等標準化作業路徑。
  - **24 條工程原則 (Design Principles)**：
    - *Laziness Protocol（偷懶協議 / 最小修改原則）*：嚴禁順手重構或碰觸無關代碼，改動越少、越精確越好。
    - *Attack the Premise（質疑前提）*：動手前先挑戰需求假設與重現路徑，避免為錯誤的假設撰寫代碼。
    - *Prove It Works（拿證據說話）*：交付必須包含終端機日誌、測試輸出或真實互動截圖。
  - **獨立實用 Skills**：
    - `/how` / `/why`：唯讀調查指令，用於摸清不熟悉的子系統或回溯架構決策原因。
    - `/architect` / `/arena` / `/swarm`：多方案設計比較、多 Agent 平行探索與架構評審。
    - `/interrogate`：實作前的結構化多 Agent 代碼審查。
    - `/unslop` / `/deslop`：清除 AI 生成的冗餘註解、無效包裝層與死代碼。
- **在專案體系中的啟發與定位**：
  - 本專案的 `awm-debugging`（先重現與根因調查，再行最小修改）與 `awm-review-evidence`（用客觀收據對齊版本）深受 pstack 的「反 Slop、重視真實證據」理念啟發。
  - **倒金字塔驗證層級與反膨脹結論**：`pstack` 強調的可靠性順序為「`架構與 API 設計 → 專案專屬原生靜態檢查／Lint → 真實執行驗證 → .md 文字規則 → 人工審查`」。高殺傷力的不變量必須長在**單一採納專案自己的傷口與原生工具鏈**（`tsc`、ESLint、`pyright`、`import-linter`、`pytest`）裡，而非放進本共用技能庫做成通用的手寫掃描範本或過度打磨 `.md` 層。

---

### 3.3 Agent Verification Skills（`skills/awm-*`）通用技能組

- **規範相容**：遵循 [Agent Skills 規範](https://agentskills.io/specification)，各技能皆為獨立資料夾，內含 `SKILL.md`、`references/`、`LICENSE` 與 `NOTICE.md`（保留 `skills/awm-*` 資料夾與 ID 以維持下游 lockfile 相容）。
- **五大核心 Skills**：
  1. [`awm-onboarding`](../skills/awm-onboarding/SKILL.md)：新環境與新代碼庫快速定位，尋找入口與既有驗證命令。
  2. [`awm-debugging`](../skills/awm-debugging/SKILL.md)：重現問題並確認根因，嚴禁未經驗證的猜測修改。
  3. [`awm-review-evidence`](../skills/awm-review-evidence/SKILL.md)：審查標準與版本證據留存，以真實 Commit / CI 收據為準。
  4. [`awm-frontend-review`](../skills/awm-frontend-review/SKILL.md)：端到端使用者旅程檢查、介面驗收與失敗情境恢復。
  5. [`awm-skill-safety`](../skills/awm-skill-safety/SKILL.md)：第三方 Skill 與腳本之安全邊界審查，防止破壞性命令與機密外洩。
- **採用方式**：請參閱 [採用說明](ADOPTION.md)。各採納方依自身規則以固定版本複製與比對更新，確保獨立自足。

---

### 3.4 gstack 與 gbrain (Garry Tan / Y Combinator)

- **來源背景**：由 Y Combinator (YC) 總裁兼 CEO Garry Tan 所發起並開源的 AI Agent 開發體系與持久化記憶體生態（主要深度適配 Claude Code，亦支援 Cursor 與 Codex）。
- **核心架構與要素**：
  1. **gstack（虛擬軟體工程團隊流程）**：
     - **完整生命週期分期**：將任務嚴格劃分為 7 大階段：`Think`（思考構想）→ `Plan`（規劃架構）→ `Build`（編寫代碼）→ `Review`（代碼審查）→ `Test`（驗證測試）→ `Ship`（交付上線）→ `Reflect`（反思總結）。
     - **角色化指令 (Role-Specialized Commands, 20+)**：
       - `/plan-ceo-review`：模擬科技公司創辦人/CEO 視角，在動手前強力質疑需求痛點、商業價值與技術假設（審查動機與前提）。
       - `/plan-eng-review`：工程主管模式，核查技術選型、相容性與架構邊界。
       - `/cso`：資安長模式，依據 OWASP Top 10 與 STRIDE 框架進行自動化威脅建模審查。
       - `/document-release` / `/document-generate`：遵循 Diataxis 技術文件四元框架（Tutorials, How-to, Reference, Explanation）自動維護文件。
       - `/retro` / `/learn`：迭代結束時的覆盤總結，將經驗沈澱入知識庫。
  2. **gbrain（跨 Session 記憶體與代碼調用圖譜）**：
     - **解決 Agent 失憶問題 (Agent Amnesia)**：傳統 Agent 每開新會話便丟失上下文與踩坑教訓；`gbrain` 透過本機資料庫（PGLite / SQLite）或遠端 PostgreSQL（Supabase）持久儲存歷史決策與回顧紀錄。
     - **符號級調用圖譜 (Call Graph Navigation)**：提供符號級代碼索引與導航能力（`code-def`, `code-refs`, `code-callers`, `code-callees`），使 Agent 能沿著調用鏈精準溯源，而非盲目依賴全文檢索（`grep`）。
     - **持續學習與反思迴路 (Dream Cycle)**：透過 MCP (Model Context Protocol) 伺服器整合，讓 Agent 在背景整理學習記憶，隨著開發時間累積越來越了解代碼庫。
- **與本集合的比較與借鑑取捨**：
  - **理念共通**：皆追求「避免盲改」、「重視審查與安全檢查」。
  - **架構取捨**：
    - `gstack` + `gbrain` 是高度整合的完整生態系，需要配置專屬 MCP 伺服器、本機或雲端資料庫儲存，並導入超過 20 個特定 slash commands，偏向「重裝備」方案。
    - 本集合堅持「極簡純文字、零外部相依、單一資料夾自足」路線，不要求額外資料庫守護行程（Daemon）或特定 CLI，讓採納方以既有的 Git 歷史與文件作為紀錄載體。
    - **借鑑結論**：只吸收多視角審查與沿調用鏈排查根因的方法論概念，不綁定其資料庫與專用指令。

---

### 3.5 Superpowers & BMad Method (評估與借鑑)

- **Superpowers (obra, v7.0.1)**：
  - 核心特點：子 Agent 驅動規劃、利用 Git Worktree 進行空間隔離 (`using-git-worktrees`)、Plan 循序執行 (`executing-plans`)。
  - 取捨與限制：其預設行為包含在暫存工作區執行 `npm install`，並在收尾時直接 `rm -rf <workspace>`；對未使用 npm 或禁止未授權刪除目錄的專案，需先逐一覆寫驗證，故暫緩直接引入。
- **BMad Method (bmad-code-org, v6.12.4)**：
  - 核心特點：完整的敏捷角色拆分（PM、架構師、開發者、QA），使用 `uv` 載入工作流。
  - 取捨與限制：流程架構龐重，且包含預設 oneshot/no-push 假設；需維護較多覆寫設定而尚無實證效益，故維持現狀。

---

### 3.6 採納方專案範例：雙層 Agent 分工（Scoped Downstream Example，非共用規範）

> **邊界說明**：本節僅記錄某採納方產品體系在特定階段（2026-11 固定快照）之內部專案規則範例，**不屬於**本共用技能庫的政策、不強制所有採納方採用，也不授權自動推送、自動開立 PR 或指定特定模型／廠商。各專案應以自身的 `AGENTS.md` 為準。

該採納方範例將角色與交付邊界切分如下（僅作對照參考）：

1. **高風險變更與架構負責角色**：負責架構決策、生產環境代碼、資料庫遷移、安全政策與最終審查。
2. **輔助實作與驗證角色**：負責實作草案、介面原型、瀏覽器操作驗證與進度紀錄。
3. **該範例專案內部約定之交付步驟**：包含淺白摘要、說明原因的程式碼註解、更新設計文件，以及依該專案分支規範推送與開立 PR，並搭配高風險命令防護。

---

### 3.7 宿主外掛範例：長對話無損接力與授權內自動續跑 (Compaction Guard，非共用規範)

<!-- 說明為何記錄於工作流清單而非新增第 6 個 awm-* Skill：handoff_session.py 綁定特定桌面宿主 RPC，不屬於 Claude/Codex/Cursor 通用的跨工具純文字方法；在此對照內建壓縮與 gbrain 的取捨，保留 AWM 五大核心 Skills 的廠商中立性與鎖定指紋穩定。 -->
- **痛點與對照（內建壓縮 vs. `gbrain` vs. 固定版本外部錨點）**：
  - **內建上下文壓縮（Lossy Compaction）**：長對話超過 `260k`–`300k` tokens 後首字延遲（TTFT）顯著上升；一旦觸發內建摘要壓縮，常遺失精確檔案路徑、已排除方案與審查輪次，迫使 Agent 重複讀取十多個檔案。
  - **`gbrain` 外部資料庫記憶**：適合跨週期知識檢索，但需額外維運資料庫與 MCP 服務。
  - **`Compaction Guard` 無損接力（Zero-DB Pinned Handoff）**：以純 Python 標準庫 Hook 在水位門檻前預警，將五段式狀態（目標與限制、變更檔案、未解檢查、已排除方案、下一步）以 SHA-256 指紋寫入倉庫外私有目錄（`~/.antigravity-anchors`，於 POSIX 採 `0700`/`0600` 權限），不污染 Git 工作區。
- **預設自動續跑與 Fail-Closed 安全閘門雙軌策略（選用本機宿主設定，不強加於共用技能）**：
  1. **本機顯式開啟權限**：外掛預設 `auto_relay` 為 `true`（允許授權任務自動建立閒置交接），而 `auto_continue` 預設為 `false`（確保未開啟者維持保守預設）；需於 `~/.antigravity-anchors/policy.json` 顯式設定 `{"auto_continue": true, "auto_relay": true}` 才解鎖自動續跑能力（若 `policy.json` 損毀或不安全，則 fail-closed 兩者皆停用）。
  2. **未完成任務自動續跑（`--mode continue`）**：當使用者已授權的任務尚未完成而觸發上下文交接時，該宿主配置可執行 `handoff_session.py relay --automatic --mode continue`（搭配寫檔後的 `--anchor-file` 與 `--continue-prompt-file`），建立乾淨新會話並帶入錨點指紋與剩餘步驟自動繼續執行，消除停在空白新視窗等待手動輸入 `continue` 的中斷點。
  3. **抵達安全閘門退回閒置交接（`--mode idle`）**：若任務已 100% 交付，或剛好抵達需人類明確裁決的邊界（例如：ReviewLatch 達 3 輪阻塞性意見 `P0`/`P1`/`impact-class` 停損、爭議審查意見、未授權資料庫遷移／破壞性指令、或正式分支發布核准），則由呼叫端／外掛適配層（如 `reviewlatch handoff-plan`）切換回 `--mode idle`（`handoff_session.py` 本身亦以 `idle` 為預設並檢查 `auto_continue`），絕不因跨會話接力而重置停損計數或自動升權。
- **架構邊界取捨**：此機制依賴 Antigravity 宿主本機 `ConversationService`，因此僅記錄為宿主外掛與 ReviewLatch 外掛適配層的實作邊界參考，**不納入 `skills/awm-*` 五大跨工具核心技能**，也不要求非 Antigravity 採納方使用，確保 Claude Code、Codex CLI 等環境採用 AWM 時維持零廠商綁定。

---

### 3.8 跨廠商通用原則：計時器喚醒與 Token 損益平衡 (Timer Wakeup Token Break-Even Hygiene)

<!-- 說明為何收錄為跨廠商共用方法 SSOT：屬通用對話成本紀律，無需綁定特定宿主工具或擴增第 6 個 awm-* skill；相鄰倉庫應連結本節而非重複抄寫理論。 -->
當 AI 編碼 Agent 使用背景計時器／排程等待（timer / scheduled wait）來等候 CI 完成、審查機器人或 API 速率限制重置時，**閒置睡眠本身耗費 `0` tokens，但每次喚醒都會將整個活躍對話歷史重送給模型**。本節為跨廠商單一真實來源（SSOT），採通用「壓縮／交接（compact / hand off）」與「排程等待」概念描述，不綁定任何特定宿主 RPC、私有路徑或外掛。

- **使用決策（先決策後算式）**：
  - **低上下文（例如 `< 150k`）且預期只需喚醒 `N = 1` 次**：留在原會話即可。排程**單次長間隔等待**，直接對齊預估 CI 完成時間或額度重置時間（避免每 5 分鐘短輪詢）；喚醒後僅執行**一次合併後的精簡狀態查詢**（只取決策欄位，禁止傾倒原始日誌或完整 JSON）。
  - **高上下文（例如 `≥ 150k`）且預期需喚醒 `N ≥ 2` 次**（如多輪 CI、持續衝突解圍或審查機器人小時級冷卻）：先壓縮或交接至新的低上下文會話，再排程等待，讓後續每次喚醒只支付低基底上下文成本。
- **損益平衡公式（模型推估 / Modeled）**：
  設目前活躍上下文為 $C_{\text{current}}$、交接後新會話起始上下文為 $C_{\text{fresh}}$（模型假設 `≈ 10k`）、單次壓縮／交接固定開銷為 $H$（模型假設 `≈ 5k–15k`，涵蓋撰寫精簡交接錨點與冷啟動新會話），預期剩餘喚醒次數為 $N$：
  $$H + N \cdot C_{\text{fresh}} < N \cdot C_{\text{current}}$$
  上述 `< 150k` / `≥ 150k` 門檻為**模型導引值（Modeled Guidance）**，採納方可依自身宿主、模型上限與快取計費特性調整。
- **實測觀察 vs. 模型推估（Observed vs. Modeled）**：
  - **實測觀察（Observed Context Scale）**：在公開案例（`sunpochin/dance-stamp` PR #310，約 34 個並行會話、連續 5 輪 `main` 合併衝突與約 10 次 CI／審查機器人冷卻輪詢）中，單一 PR 對話膨脹至約 **`200k–260k+` tokens**，導致喚醒後僅執行單行狀態檢查也必須重讀約 `260k` tokens。
  - **模型推估（Illustrative Modeled Example，非即時基準測試數據）**：以 `10` 次喚醒估算，`10 × 260k ≈ 2.6M` input tokens，對照先交接再等待 `10k + 10 × 10k = 110k` tokens（約 **95% 降幅**）。單次小等待則不必強行交接，以免白付固定開銷 $H$。

---

## 4. 決策指引：不同任務如何挑選方法？ (Decision Guide)

```
                            [新任務開始]
                                 │
                 ┌───────────────┴───────────────┐
                 ▼                               ▼
          【小型修復 / Patch】           【大型新功能 / 跨系統】
                 │                               │
        使用專案原生輕量流程                     │
        搭配 awm-debugging 根因調查              │
        堅持最小修改範圍與真實重現               │
                 │                               │
                 │                ┌──────────────┴──────────────┐
                 │                ▼                             ▼
                 │        【需另行授權評估規格流】      【需多架構比較】
                 │         先審視 Spec Kit 等工具        借鑑多視角審查與
                 │         （大型任務尚屬未實測）        系統性調用鏈探勘
                 │                │                             │
                 └────────────────┼─────────────────────────────┘
                                  ▼
                         【程式修改與實作】
                                  │
                 ┌────────────────┴────────────────┐
                 ▼                                 ▼
           【純邏輯 / 後端】                 【前端 / 互動畫面】
        依專案既有測試與檢查驗證             啟動 awm-frontend-review
                 │                        實機操作與失敗恢復佐證
                 └────────────────┬────────────────┘
                                  ▼
                     【依採納方專案規範完成審查與交付】
                  遵循專案 AGENTS.md 之分支、審查與授權邊界
```

- **小型修復與問題排查**：原生流程 + `awm-debugging`。先定位可重現根因，落實最小修改，不產出額外的冗長文件。
- **涉及使用者互動之前端變更**：必備 `awm-frontend-review`，堅持真實操作與錯誤／取消／重試路徑檢驗。
- **外部資源與第三方工具引入**：必備 `awm-skill-safety`，確認完整邊界、相依與潛在副作用。
- **大型跨系統規劃**：目前尚無大型任務實測證據；若採納方考慮評估 Spec Kit 等正式規格流，應另行授權試用並量測額外文件成本，而非假定已驗證適用。
- **等待 CI / 額度重置之排程喚醒**：依 §3.8 損益平衡原則（模型導引值），低上下文（`< 150k`）且 `N = 1` 時留在原會話並採單次長間隔等待與單次精簡查詢；高上下文（`≥ 150k`）且 `N ≥ 2` 時先壓縮或交接至低上下文會話再排程等待。
