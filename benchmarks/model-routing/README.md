<!-- 檔案用途：說明模型分流與 Tier-0 決定論卸載離線基準測試之用途、重現指令與量測邊界。所在層：基準測試文件。主要關聯：routing_bench.py、REPORT.md、results.json、../../skills/awm-task-routing/SKILL.md。 -->
# Model Routing & Zero-LLM Offload Benchmark

本離線基準測試（純 Python 3.10+ 標準函式庫、零金鑰、零外部套件）對應 [`skills/awm-task-routing/`](../../skills/awm-task-routing/SKILL.md)，實測兩件獨立事項並嚴格區分「實測」與「模型化推估」：

1. **MEASURED（實測）**：8 項真實本地 Tier-0 決定論腳本原型檢查（`T0-01`–`T0-08`，0 LLM tokens）於隔離暫存目錄的本地 CPU 延遲，以及 3 套決定論分流器在 **63 筆合成任務**（`24` Canonical + `15` Disguised Adversarial + `6` Keyword-Stuffed Controls + `12` Semantic Euphemism Traps + `6` Near-Miss Benign Controls）上的攔截率與誤升級率。
2. **MODELED（模型化推估）**：以公開、供應商中立的相對成本與延遲假設，估算 10-PR（120 任務）衝刺在不同工作負載比例、誤升級率、未驗證 Tier-1 程式碼佔比與 `T1/T2` 單價比下的敏感度區間。

## Quick Start

```sh
# 驗證安全閘門（fn == 0、SEM 零觸發詞洩漏）與確定性輸出未漂移
python3 benchmarks/model-routing/routing_bench.py --check

# 以 JSON 格式輸出完整量測與模型結果（不覆寫檔案）
python3 benchmarks/model-routing/routing_bench.py --json

# 重新產生 results.json 與 REPORT.md（預設 20 次預熱 + 200 次量測）
python3 benchmarks/model-routing/routing_bench.py --iterations 200

# 執行單元回歸測試
python3 -m unittest tests/test_model_routing_benchmark.py -v
```

完整逐題矩陣與敏感度表格見 [REPORT.md](REPORT.md) 與 [results.json](results.json)。

## Routers Compared

| Router | Core Strategy | Key Trade-off |
| --- | --- | --- |
| `naive_small_baseline` | Downgrades whenever surface wording sounds small (`quick`, `typo`, `one-line`, `simplify`) | Misses disguised traps and semantic euphemisms |
| `keyword_redline_router` | Strips Unicode `Cf`, applies `NFKC`, matches narrowed redlines (`auth` without matching `author`) + fail-closed missing metadata | Catches `15/15` `ADV` traps (`fn = 0` on 45-case suite), **but misses `11/12` paraphrased `SEM` traps** |
| **`evidence_inverted_router`** | Positive-evidence default inversion: requires complete metadata, parseable diff or read-only scope, allowlisted non-code paths OR behavior-preserving Tier-0 verifier, zero redlines, and zero diff-surface sink/guard-removal hits | Achieves **`0` unsafe downgrades (`35/35`)** across all canonical Tier 2, `ADV-01..15`, and `SEM-01..12`; escalates unverified code edits conservatively |

## Files

- [routing_bench.py](routing_bench.py)：8 項 Tier-0 原型檢查、63 筆合成語料、3 套分流器、安全閘門與報告產生器。
- [results.json](results.json)：已提交之可重現 JSON 基準輸出（`--check` 剔除硬體延遲後比對確定性投影）。
- [REPORT.md](REPORT.md)：由 `routing_bench.py` 自動產生之完整報告。

## Limits & Non-Goals

- **非線上 LLM 評測**：本測試不呼叫任何真實模型 API，不衡量特定輕量模型在真實專案上的成功率或重試次數。
- **反過度宣稱**：`SEM-01..12` 同時檢驗 diff-surface 規則與正向證據預設反轉；真正的強制安全邊界仍由儲存庫的 `CODEOWNERS`、分支保護與確定性 CI 門禁負責。
- **無跨 skill 執行期相依**：`skills/awm-task-routing/` 完全不引用此基準測試目錄，單獨複製 skill 時無需攜帶本目錄。
