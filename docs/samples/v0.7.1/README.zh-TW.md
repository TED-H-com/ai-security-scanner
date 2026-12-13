# 標準報告範例 · v0.7.1（預備版本，尚未發布）

[English](README.md) · [在網站閱讀](https://ted-h-com.github.io/ai-security-scanner/sample-reports.html?lang=zh-TW)

預備快照：**2026 年 12 月 13 日**，對應產品 **v0.7.1**。**v0.7.1 尚未發布。** 這些範例由 v0.7.1 發布準備原始碼產生，與維持原樣的 [v0.4.0 範例](../v0.4.0/README.zh-TW.md) 並存。提供兩種揭露程度，各有英文與繁體中文。皆為獨立 HTML，可在瀏覽器閱讀、儲存或列印。以下網站與下載連結需在此快照合併並部署網站後才能開啟。

| 版本 | 繁體中文 | English |
| --- | --- | --- |
| 遮蔽版 | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-redacted-zh-TW.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-redacted-zh-TW.html) | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-redacted-en.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-redacted-en.html) |
| 完整揭露版 | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-full-zh-TW.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-full-zh-TW.html) | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-full-en.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-full-en.html) |

全部 **25 個 adapter** 都有可見結果：**62 筆原始發現及 42 筆盤點觀察**。標準報告將相關發現整理為 54 張問題卡。CloudQuery、Steampipe、Naabu、httpx、Syft 與 Agentic Radar 僅提供盤點。範例也包含未完整完成的檢查，保留其他已完成結果，不把盤點當成漏洞，也不宣稱全部通過。

情境與身分資料均為模擬。輸入採用 adapter 實際支援的上游結構：JSON、JSONL／NDJSON 及 Greenbone XML。部分是縮減的代表性資料，部分來自受控原生執行。ScubaGear 與 Maester 使用整合層包裝的原生判定；MCP Armor 與 Agentic Radar 採用已記錄的輸出修改。這**不代表 25 個即時掃描器曾對真實組織執行**。產生報告時未使用客戶資料或憑證，也未連接即時目標。

遮蔽版使用產品的 `standard` 遮蔽設定；完整揭露版使用 `none`，保留虛構資產名稱、端點與帳號背景。兩版都保留 adapter 原有的機密值隱藏機制，不包含原始紀錄；發現、優先順序、來源與涵蓋範圍相同。完整揭露不會還原匯出前已過濾的機密資料。

## 與 v0.4.0 的差異

- **數量與 adapter。** 同樣 25 個 adapter（版本皆為 0.2.6）產生同樣 62 筆原始發現與 42 筆盤點觀察，各掃描器筆數也相同。標準報告現在整理為 **54 張問題卡（v0.4.0：56 張）**；摘要顯示 5 項未測試（v0.4.0：6 項），以及 6 項未完成的檢查與待判讀結果（v0.4.0：7 項涵蓋缺口與未回傳判定的檢查）。已完成 27 項、部分完成 1 項，與先前相同。
- **輸入。** 每份輸入範例與 v0.4.0 快照逐位元組相同（路徑與 SHA-256 皆相同），並未以較新的引擎版本重新擷取。上述數量差異來自 v0.7.1 原始碼中的報告層與驗證情境，不是新的輸入。
- **目錄記錄的引擎版本。** 17 個引擎版本更新：CloudQuery 2.0.31 → 3.5.3（AWS 外掛 9.2.0 與檔案輸出 1.0.4 不變）、Steampipe 2.4.5 → 2.4.9、Prowler 5.39.1 → 5.47.0、ScubaGear 1.8.0 → 2.0.0、Maester 2.0.0 → 2.3.0、Naabu 2.6.1 → 2.7.0、httpx 1.10.0 → 1.12.0、Greenbone 23.50.24 → 23.52.9、Semgrep 原始碼 a0c13f3 → ac37d1f、TruffleHog 原始碼 3ab759f → ea68ca0、Checkov 3.3.13 → 3.4.3、KICS 2.1.20 → 2.2.0、Trivy 0.74.0 → 0.76.2、Grype 0.117.0 → 0.121.2、Syft 1.51.0 → 1.57.0、Kubescape 4.0.12 → 4.0.19、garak 0.17.0 → 0.17.1。Nuclei（映像 3.11.1-7 → 3.11.1-9）與 kube-bench（映像 0.16.0-4 → 0.16.0-6）引擎版本不變、映像重新建置。ScoutSuite、Cloudsplaining、ZAP、Gitleaks、Agentic Radar 與 MCP Armor 沒有變更。
- **輸出格式。** 目錄現在只列出 adapter 實際讀取的格式，因此格式欄位中 Checkov、KICS、Semgrep、Trivy 與 Grype 只顯示 JSON，Nuclei 只顯示 JSONL，Syft 只顯示 SYFT-JSON。輸入範例本身的格式不變。
- **報告本文。** v0.7.1 標準報告在「實際測試的內容」中顯示各檢查的版本與目錄日期。範例標記與來源附錄和 v0.4.0 相同。

## 產製方式

1. [全引擎驗證](../../../src-tauri/tests/all_engine_report_audit.rs) 透過模擬執行層提供上游格式輸入，實際使用正式 adapter、範圍規劃、協調、儲存與結束狀態報告模型。合成資產／授權 ID 及保留範例主機名稱，將輸入資料綁定到範例情境。
2. [公開範例產生器](../../../src-tauri/tests/support/public_sample_reports.rs) 將儲存案件標記為 demo、設定虛構組織，並呼叫 `CaseService.export_case` 產生兩種遮蔽設定與兩種語言。每個可派送 adapter 都必須有發現或盤點觀察，也檢查識別欄位遮蔽與機密值隱藏。
3. [網站產製程式](../../../scripts/build-public-showcase.mjs) 加入可見的範例標記及掃描器來源／用途附錄。**標準報告本文維持逐位元組相同。** `standardExportSha256` 是原始匯出雜湊，`sha256` 是下載版雜湊。移除三個 `public-sample` 註解界定的附加區塊，即可還原原始雜湊。範例專用附錄不宣稱是 v0.7.1 匯出器的功能。
4. [manifest.json](manifest.json) 記錄各掃描器結果數、輸入範例路徑與雜湊、版本及各檔案雜湊，並標示產品尚未發布（`productReleased: false`）。[SHA256SUMS.txt](SHA256SUMS.txt) 用於驗證四份下載。輸入範例雜湊對應情境替換前的範本，報告內證據雜湊對應替換後的實際輸入位元組。範例中的執行時間與環境紀錄為模擬（記錄的是產生時間），不是即時掃描證據。

報告實作與引擎目錄來自 [v0.7.1 發布準備原始碼](https://github.com/TED-H-com/ai-security-scanner/tree/e3c1c03f741d2ad06d8650ca49d98cb10d2d5e2a)。此快照的各掃描器來源紀錄為 [`docs/samples/v0.7.1.sources.json`](../v0.7.1.sources.json)：版本、映像、規則、資料與目錄日期取自該原始碼的 `engines/catalog.json`；來源日期是固定上游提交的 committer 日期；README 雜湊是該提交中 `README.md` 的雜湊。同樣的推導方式能逐位元組重現 `docs/scanner-guide.sources.json` 中的 v0.4.0 紀錄。附錄連到現有的[掃描器指南](../../scanner-guide.zh-TW.md)，該指南仍描述 v0.4.0；此處沿用其用途說明，但啟用功能與 SWOT 內容尚未針對 v0.7.1 重新檢視。

## 重現及更新

從儲存庫根目錄執行，選擇新的空白本機輸出目錄。不需要容器、帳號登入或網路掃描：

```bash
AI_SCANNER_PUBLIC_SAMPLE_DIR=/absolute/path/to/new-empty-directory \
  cargo test -j 4 -p ai-security-scanner --no-default-features --features cli \
  --test all_engine_report_audit public_sample_reports::generate_public_sample_reports \
  -- --ignored --exact --test-threads=4
node scripts/build-public-showcase.mjs --samples /absolute/path/to/new-empty-directory
node scripts/build-public-showcase.mjs --check
node --experimental-strip-types --test tests/frontend/publicShowcase.test.ts
```

`--samples` 會取代版本與產生的 `sample-generation.json` 相符的快照輸入，其他快照則從已提交檔案重建。新案件會有新的 ID 及時間，因此重新產生可重現相同語意，但不保證位元組相同。要從已提交輸入重建所有快照及指南，可執行不帶 `--samples` 的 `node scripts/build-public-showcase.mjs`；它會先驗證保留的標準匯出雜湊，再重新加入範例附加內容。

v0.7.1 發布前，若發布原始碼的目錄、adapter、輸入範例或報告層有變更，請重新產生此快照，並以相同推導方式更新 `v0.7.1.sources.json`。正式發布時，更新「尚未發布」字樣、來源提交與日期。v0.4.0 目錄維持不變。更新公開範例不代表核准發布新引擎映像或安裝程式。
