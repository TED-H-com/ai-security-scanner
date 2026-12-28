# 標準報告範例 · v0.9.1

[English](README.md) · [在網站閱讀](https://ted-h-com.github.io/ai-security-scanner/sample-reports.html?lang=zh-TW)

比較**遮蔽版**和**完整揭露版**，看看分享前可以隱藏哪些資訊。兩個版本都來自同一個虛構案件，將 62 筆原始發現整理成 54 個問題，另列 42 筆盤點紀錄。這些報告於 2026 年 12 月 27 日產生，25 個 adapter 都使用模擬資料，沒有連線至真實目標。

| 版本 | 繁體中文 | English |
| --- | --- | --- |
| 遮蔽版 | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-redacted-zh-TW.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-redacted-zh-TW.html) | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-redacted-en.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-redacted-en.html) |
| 完整揭露版 | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-full-zh-TW.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-full-zh-TW.html) | [閱讀](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-full-en.html) · [從 GitHub 下載](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-full-en.html) |

遮蔽版使用產品的 `standard` 遮蔽設定；完整揭露版使用 `none`，保留虛構資產名稱、端點與帳號背景。兩版都保留 adapter 原有的機密值隱藏機制，不包含原始紀錄；發現、優先順序、來源與涵蓋範圍相同。完整揭露不會還原匯出前已過濾的機密資料。

## 產製方式

1. [全引擎驗證](../../../src-tauri/tests/all_engine_report_audit.rs) 透過模擬執行層提供上游格式輸入，實際使用正式 adapter、範圍規劃、協調、儲存與結束狀態報告模型。合成資產／授權 ID 及保留範例主機名稱，將輸入資料綁定到範例情境。
2. [公開範例產生器](../../../src-tauri/tests/support/public_sample_reports.rs) 將儲存案件標記為 demo、設定虛構組織，並呼叫 `CaseService.export_case` 產生兩種遮蔽設定與兩種語言。每個可派送 adapter 都必須有發現或盤點觀察，也檢查識別欄位遮蔽與機密值隱藏。
3. [網站產製程式](../../../scripts/build-public-showcase.mjs) 加入可見的範例標記及掃描器來源／用途附錄。**標準報告本文維持逐位元組相同。** `standardExportSha256` 是原始匯出雜湊，`sha256` 是下載版雜湊。移除三個 `public-sample` 註解界定的附加區塊，即可還原原始雜湊。範例專用附錄不宣稱是 v0.9.1 匯出器的功能。
4. [manifest.json](manifest.json) 記錄各掃描器結果數、輸入範例路徑與雜湊、版本及各檔案雜湊，及發布原始碼提交。[SHA256SUMS.txt](SHA256SUMS.txt) 用於驗證四份下載。輸入範例雜湊對應情境替換前的範本，報告內證據雜湊對應替換後的實際輸入位元組。範例中的執行時間與環境紀錄為模擬（記錄的是產生時間），不是即時掃描證據。

本次產製範例的報告程式碼與引擎目錄和 [v0.9.1 發布版本](https://github.com/TED-H-com/ai-security-scanner/tree/e9860df923681bbfdf807a4a556503f0f3a3e458) 相同。[來源紀錄](../v0.9.1.sources.json) 保留 [v0.8.1](../v0.8.1/README.zh-TW.md) 各工具的上游查核日期。引擎目錄與全部 25 份輸入的雜湊都和該版一致。也可以查看 [v0.4.0 範例](../v0.4.0/README.zh-TW.md)。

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

舊版範例保留在 v0.4.0、v0.7.1 和 v0.8.1 目錄中。
