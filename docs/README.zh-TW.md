# 文件

[專案網站](https://ted-h-com.github.io/ai-security-scanner/?lang=zh-TW) · [English](README.md)

**第一次掃描請使用 v0.8.0 桌面正式版，支援 Linux、macOS 與 Windows。** 在 Linux x86_64 或 Windows x64 上，也可透過 Codex 或 Claude Code 使用[技能預覽版 2](release/skill-v0.8.0-preview.2.md)，由 Gitleaks 檢查你核准的本機資料夾是否含有密鑰。macOS 和其他檢查請使用桌面版。

## 從這裡開始

- [下載 v0.8.0 桌面版](https://github.com/TED-H-com/ai-security-scanner/releases/tag/v0.8.0)：Windows、macOS 與 Linux 安裝檔的發布頁面。
- [開始使用](getting-started.zh-TW.md)：安裝 Linux、macOS 或 Windows 的 v0.8.0 桌面版並完成第一次掃描。
- [v0.8.0 發布說明](release/v0.8.0.md#繁體中文)：桌面版更新與平台限制。

## 使用產品

- [掃描範圍](scanning-scope.zh-TW.md)：精確目標界線、掃描設定與引擎行為。
- [結果與匯出](results-and-exports.zh-TW.md)：解讀優先順序、涵蓋範圍、證據與已保存的報告。
- [Agent Skills](getting-started.zh-TW.md#透過-agent-skill-使用)：在同一台電腦上透過 Claude Code 或 Codex 確認能否掃描、引導在應用程式中掃描，並保存最終報告。
- [標準報告範例](samples/v0.7.1/README.zh-TW.md)：遮蔽／完整揭露版，中英皆有；25 個 adapter、真實格式、模擬資料。
- [修正後再檢查一次](demos/check-fixes/README.zh-TW.md)：一個小型示範專案修正前後的兩次真實掃描，中英皆有。
- [全部掃描器指南](scanner-guide.zh-TW.md)：詳細 SWOT、選用原因、情境、啟用功能與 2026-10-04 版本快照。

## AI 助手預覽版

- [技能預覽版 2](release/skill-v0.8.0-preview.2.md)：在 Linux x86_64 或 Windows x64（Windows 為早期預覽版）上，透過 Codex 或 Claude Code 以固定的 v0.8.0 核心執行 Gitleaks，檢查你核准的本機資料夾是否含有密鑰（英文）。
- [固定來源 bootstrap](skill-bootstrap.md)：預覽版的 `--require-prebuilt` 指令、先決條件與快取規則（英文）。
- [公開內容與發布版本定義](release-model.zh-TW.md)：桌面正式版、可選用的技能預覽版與開發中的功能。

## 理解產品

- [產品規格](product-spec.md)：產品行為與驗收的唯一依據。
- [Skill 主入口與 Cloudflare 遷移規格](plans/skill-first-cloudflare-migration.md)：已採納的下一階段方向、現況缺口、分批實作順序與待完成驗收。
- [報告保真與封存契約](specs/report-fidelity-and-archive.md)：凍結的報告輸入、服務商紀錄、離線重播、可攜式還原與可追蹤驗收。
- [架構](architecture.md)：元件、信任邊界、資料模型、執行與報告流程。
- [引擎目錄](engine-catalog.md)：已整合的上游掃描器與能力用語。
- [受管理執行環境](managed-runtime.md)：生命週期、隔離、修復與清理。
- [服務商授權](provider-authorization.md)：雲端授權與隔離 bootstrap。

## 開發與維護

- [API 參考](api-reference.md)：核心模組、使用範例與前後端互動的 API 規格（英文）。
- [目前開發狀態](development-status.zh-TW.md)：目前實作、已記錄的驗證與剩餘工作。
- [參與開發](../CONTRIBUTING.md)：產品優先順序、實作規則與驗證方式。
- [引擎維護](engine-maintenance.md)：上游更新、adapter 邊界與 patch 例外。
- [引擎參考](engines/README.zh-TW.md)：每個引擎與啟動器各一頁：執行方式、adapter 保留內容、更新方式與實測經驗。
- [威脅模型](threat-model.md)：保護資產、威脅與必要控制。
- [安全政策](../SECURITY.md)：非公開弱點回報與操作規則。
- [第三方清單](../THIRD_PARTY.md)：授權、notice 與散布紀錄。
- [發布流程](releasing.zh-TW.md)：候選版本、平台驗證與正式發布。([English](releasing.md))

## 開發中的新功能

以下功能已包含於 v0.8.0 核心，完整 skill 主入口仍在開發中。

- [Skill 優先的執行方式](skill-bootstrap.md)：固定來源 bootstrap 與所選掃描引擎的準備。
- [前景掃描與復原](foreground-scans.md)：執行已核准的檢查、讀取保存狀態並復原已擷取的結果。
- [Cloudflare 原始碼稽核](cloudflare-provider.md)：在你的電腦上準備稽核，以檢查點記錄每項派工與輸出，驗證並定稿完成的稽核，再納入案件與共用報告；不再繼續的稽核會明確標示為終止。
- [未完成稽核檢查](results-and-exports.zh-TW.md#未開始或未完成的原始碼稽核)：準備受阻與已終止的稽核，會在案件、桌面版的「掃描結果」與共用報告中列為未開始或失敗的檢查。
- [報告保存與離線重播](report-snapshots.md)：保存報告、取回原始檔案，並使用完全相容的報告產生器重播。
- [完整私密案件封存](case-archives.md)：建立、驗證並將案件、證據、保存報告與已記錄稽核歷史還原至新工作區；還原的稽核維持唯讀。

預設的 AI 助手 skill 仍透過已發布的桌面版運作；由 skill 直接執行掃描目前只限 Gitleaks 預覽版。開發驗收、受管理執行環境的下載與各平台待驗證項目見[開發狀態](development-status.zh-TW.md)。

## 歷史與研究

- [發布紀錄](release/README.zh-TW.md)：各版本的已發布事實與證據格式。
- [2026 年 11 月 10 日的產品檢視](product-audit.md)：當時已完成的路徑與剩餘產品工作（英文）。
- [2026 年 9 月 17 日的引擎與報告層契約](engine-alignment-handover.zh-TW.md)：當時的引擎語意、資產路徑、報告行為與完成判準。
- [研究](research/)：已評估的整合與產品研究。
- [易用性研究](usability/)：研究流程與證據處理規則。

目前產品行為以產品規格為準；歷史紀錄只描述其註明的版本或 commit。
