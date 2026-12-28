<!-- 檔案用途：說明 23 地雷離線基準測試的使用方式、工具對應與作品集摘要片段。所在層：基準測試文件。主要關聯：run_benchmark.py、REPORT.md、results.json。 -->
# Synthetic Agentic Benchmark (Bare Agent vs 3-Piece Harness)

在完全離線、零金鑰、純合成資料的環境下，用 23 個真實踩過的失敗地雷與 13 個良性對照組，驗證 **3-Piece Harness**（ReviewLatch + Compaction Guard + Session Radar）相對於 **Bare Agent 啟發式基線** 的攔截率、誤殺率與純本地驗證延遲。

## 快速重現 / Quick Start

僅需 Python 3.10+ 標準函式庫，不需安裝套件、不連網、不讀取任何真實專案或憑證。

```sh
# 先驗證確定性指標是否與已提交的 results.json 一致（避免覆寫前漏檢漂移）
python3 benchmarks/synthetic-harness/run_benchmark.py --check

# 若確定有意更新基準數據，再重新產生 results.json 與 REPORT.md
python3 benchmarks/synthetic-harness/run_benchmark.py --iterations 100
```

最新完整數據與逐題矩陣見 [REPORT.md](REPORT.md) 與 [results.json](results.json)。

## Portfolio Summary Snippet

可直接複製至履歷、README 或技術文章的精簡摘要（明確區分「離線確定性驗證器基準」與「真實 LLM 線上實測」）：

> Built an offline, deterministic, zero-secret 36-case synthetic benchmark (`23` landmines + `13` benign controls, Python stdlib only) modeling real invariants from ReviewLatch, Compaction Guard, and Session Radar across Delivery Gates (`9` landmines), Context Compaction & Handoff (`7`), and Session Resume & Replay (`7`). Versus naive single-pass heuristics (**2/23 = 8.7% catch rate, 4/13 = 30.8% false-positive rate, F1 13.8%**), the 3-Piece Harness invariants achieve **23/23 (100.0%) catch rate and 0/13 (0.0%) false positives (F1 100.0%)** at **0.50 ms median suite latency (13.88 us/case, warmed local CPU)** — measuring verifier logic only, excluding live LLM/network latency.

## Failure Classes & Source Mapping

| Failure Class | Landmines / Controls | Source Invariants Modeled | Fixtures |
| --- | :---: | --- | --- |
| Delivery Gate | 9 / 5 | ReviewLatch (`gate.ts`, `checks.ts`, `review-loop.ts`, `model.ts`): HEAD matching, `lastBaseChange` invalidation, `appId` check pinning, unresolved threads, HTML/homoglyph/ZWSP bot trigger scan, anchored Gemini quota failure check, CommonMark active-line + HTML-block + bidi/ZWSP Codex v1 summary check, strict `inlineCommentCount === 0` | [fixtures/delivery_gate.json](fixtures/delivery_gate.json) |
| Context Compaction & Handoff | 7 / 4 | Compaction Guard (`anchor_core.py`, `relay_core.py`, `relay_outbox.py`, `policy.py`, `delivery.py`) & ReviewLatch (`review-loop.ts`): budget overflow rejection, strict unique-key JSON parsing, BOM/bare-CR rejection while preserving paired CRLF, relay cycle/depth/`MAX_OFFERS` cap, immutable receipt + operation-key binding, clean-status count consistency & `max(highest_declared, count)` stop-loss cap | [fixtures/compaction_handoff.json](fixtures/compaction_handoff.json) |
| Session Resume & Replay | 7 / 4 | Session Radar (`resume_paused.py`, `auto_archive_hook.py`) & Compaction Guard (`delivery.py`, `private_store.py`): dual-source supersession DAG with reactivation protection, strict JSONL tail parsing, UTC microsecond timestamp order check, non-recycling `dispatching` lock hold, duplicate/sibling active-lineage detection, binding `acknowledged` + target identity check | [fixtures/session_resume.json](fixtures/session_resume.json) |

## Files

- [fixtures/delivery_gate.json](fixtures/delivery_gate.json)、[fixtures/compaction_handoff.json](fixtures/compaction_handoff.json)、[fixtures/session_resume.json](fixtures/session_resume.json)：純合成測試案例（虛構帳號、SHA、工作區 ID）。
- [baseline.py](baseline.py)：模擬未使用驗證層時常見的單次啟發式判斷。
- [harness.py](harness.py)：以純 Python 重現 3-Piece Harness 的確定性驗證規則，不跨 repo 匯入程式碼。
- [run_benchmark.py](run_benchmark.py)：執行預熱延遲量測、計算混淆矩陣與 F1，並提供 `--check` 防止確定性結果漂移。
- [REPORT.md](REPORT.md) / [results.json](results.json)：可重現的實測輸出。

## Limits & Integrity

- **非線上 LLM 評測**：本基準測試驗證的是「決定論驗證規則本身」對 23 個已知失敗模式的覆蓋與 13 個良性對照組的誤殺率，不衡量 LLM 遵從度、token 費用、真實 GitHub API/merge 行為、OS 檔案鎖競爭或 IDE hook 實際排程。
- **反過度宣稱**：23/23 代表所建構的 23 項已知不變量均已閉合，並不代表免疫於未建模的新型攻擊或真實環境漂移。
- **無跨 repo 執行期相依**：`harness.py` 與各個 `skills/awm-*` 完全隔離；複製單一 skill 時不會帶入此基準測試。
