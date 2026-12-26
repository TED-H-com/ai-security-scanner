# 發布流程

[English](releasing.md) · [文件](README.zh-TW.md)

產品負責人決定版本、發布管道、原始碼提交版本、支援的安裝檔與發布時間。自動化流程會建置並驗證指定的安裝檔，凍結檔案後再次核對，產生來源證明，再發布核准的檔案。

本頁說明**桌面安裝檔交付**。儲存庫技能、技能預覽版／正式版及原始碼公開的區別，見[發布定義](release-model.zh-TW.md)。Skill 發布不以本頁的安裝檔流程為前提。

## 目前發布版本

[v0.9.0](https://github.com/TED-H-com/ai-security-scanner/releases/tag/v0.9.0) 是目前 **Linux、macOS、Windows** 的 **stable／latest** 桌面版。本版加入 skill 工作流程與 Cloudflare 原始碼稽核，以及 Windows NSIS 復原。精確來源、發布檔案與驗證結果見[交付紀錄](release/v0.9.0.md#繁體中文)。

初學者請先使用 AI 助手 skill；桌面安裝檔是次要入口。Windows x64 提供 MSI 和 NSIS 安裝檔，兩者都未經程式碼簽章。macOS 通用版 DMG 內的應用程式未經公證。Linux x86_64 只提供 `.deb`，沒有 AppImage 或 RPM。新舊更新清單都指向 v0.9.0。macOS 和 Windows NSIS 版有經過簽章的更新檔。MSI 和 `.deb` 沒有對應的自動更新檔。

安裝檔驗證未涵蓋初學者實際操作的首次使用流程，也未另行驗證 Windows 的生命週期與資料保留。代管的 Mac 無法啟動受管理的執行環境；之後已在實體 Mac 上驗證實際掃描。

先前的[技能預覽版 2](release/skill-v0.8.0-preview.2.md)僅供 Linux x86_64 和 Windows x64 使用者透過 Gitleaks 檢查已核准的本機資料夾。之後已驗證使用下載的預建核心在 Windows 上掃描。歷史發布檔案與觀察紀錄維持原樣。

## 驗證 Windows NSIS 復原來源

使用與已安裝版本相符、來源可信的程式碼，將原始 Windows x64 NSIS 安裝檔與同名的 `.exe.sig` 簽章檔放在同一個目錄。準備好 Node.js 和 Rust 工具鏈後，在儲存庫根目錄執行下列指令，並換成實際目錄。

```sh
node scripts/release/verify-nsis-recovery.mjs ./recovery-files
```

工具會核對該版正式發布紀錄、NSIS 驗收結果、檔案大小與 SHA-256，再用桌面版設定內的更新公鑰驗證已核對內容的私有副本。缺少發布紀錄、只有 MSI 或版本不符時，驗證會失敗。成功時會顯示安裝檔雜湊，結果只適用於當次讀取的內容，不能用來核准日後執行相同路徑的檔案。

這個維護指令不會啟動安裝程式或變更已安裝的內容。更新簽章與 Windows Authenticode 是兩種不同的驗證。若需進行具冪等日誌的已驗證 NSIS 自動復原，請使用 `ai-security-scanner-cli runtime recover-nsis --source-dir ./recovery-files`（在 Windows 加上 `--execute` 會從私有已驗證副本執行限時行程外覆寫）或桌面版 `recover_from_verified_nsis_installer` 指令；MSI 仍不符合資格。正式版在發布紀錄產生之前就已建置，因此建置通常不會內嵌發布紀錄。未提供 `--release-record` 且沒有內嵌紀錄時，`runtime recover-nsis` 會以內嵌的更新公鑰驗證自身版本確切檔名的 Windows x64 NSIS 安裝檔及其更新簽章，並要求經簽署的 trusted comment 寫明該檔名與版本。`runtime nsis-recovery-status` 會回報復原是否就緒，以及使用哪一個信任依據。

## 版本身分

每個 `latest.json` 更新檔案 URL 都必須使用 `https://github.com/teddashh/ai-security-scanner/releases/download/v<version>/<file>`，以支援 0.5.1 和更早的版本。GitHub 會將此舊路徑重新導向目前的儲存庫。絕不可重新建立 `teddashh/ai-security-scanner`。

`package.json`、`package-lock.json`、`src-tauri/tauri.conf.json`、Rust 套件與隨版本發布的執行環境清單，都使用同一組數字版本號（`X.Y.Z`）。每個公開版本都要建立新的 `vX.Y.Z` 標籤，建立後不可更改。

`package.json` 另外記錄：

- `release.channel` 設為 `prerelease` 或 `stable`。
- `release.target` 是預定的正式版版本號。預覽版的版本號必須低於這個值，正式版則必須與它相同。

## 準備 main

1. 完成版本說明並更新文件。
2. 依變更範圍執行儲存庫驗證，以及前端、元件、Rust、建置、發布政策與發布證據測試。
3. 一併提交版本號與發布管道的變更。
4. 將候選版本對應的那筆提交推送到受保護的 `main` 分支。

## 建置與平台驗證（不公開發布）

產品負責人要求品質檢查（QC）時，請執行 **Release desktop installers**。

- 設定 `public_release_candidate: false`。流程只會儲存對應這次提交的測試檔案，不會公開發布。
- 只有負責人要求測試 Windows 從前一版（N-1）升級，以及執行環境狀態不明時的復原流程，才使用 `windows_data_preservation`。v0.3.0 紀錄沒有這些測試結果。

請查看該次執行的中繼資料，確認實際提供哪些安裝檔。工作流程會驗證下列四種組合，任一組合最後都可能標示為 `not-offered`（未提供）。

| 驗證平台 | 全新執行環境 | 安裝檔 |
| --- | --- | --- |
| Linux x86-64 | Ubuntu 24.04 | Debian 套件 |
| macOS Universal | macOS 15 Intel | DMG 應用程式 |
| Windows x86-64 | Windows Server 2025 | MSI |
| Windows x86-64 | Windows Server 2025 | NSIS installer |

請查看各平台的 JSON 驗證紀錄。紀錄會列出版本、原始碼提交版本、檔案雜湊值與實際觀察到的項目。項目包括安裝、應用程式與隨附工具的檔案配置、桌面版啟動、受管理的執行環境操作、執行環境與容器的驗證證據，以及測試後的清理。請另外核對執行環境是否啟動，以及 Windows 生命週期的測試結果。本版限制見上方說明。

工作流程摘要會列出執行編號、建置成品與原始碼提交版本。QC 定稿資料包含實際提供的檔案、驗證證據、檢查碼、執行環境清單、聲明、軟體物料清單（SBOM）與已知限制。定稿時不會公開發布。

Windows 建置流程會將備妥的執行環境打包成 `managed-runtime-windows-x86_64.tar.gz`，並用啟動腳本（bootstrap）的讀取器檢查。固定版本後，技能就能在未安裝桌面版的電腦上準備 Windows 掃描。定稿時，流程會把封存檔列入 Windows 執行環境的驗證證據。檔案遺失或與清單不符時，不提供 Windows 版。發布前會再次比對封存檔和清單。

建置流程會把該份原始碼的啟動腳本輸入雜湊值和建置方式名稱嵌入隨附的命令列工具（`ai-security-scanner-cli`）。若建置主機能執行該工具，就會執行 `--json build-identity`。雜湊值、建置方式、目標平台或功能有任何一項不符，就會停止建置。啟動腳本據此驗證指定版本的命令列工具，將它當作預建核心。

## 公開發布候選版本

公開發布須由產品負責人另外授權。取得授權後，從 `main` 執行 **Release desktop installers**，設定 `public_release_candidate: true`。接著將該次執行摘要中的下列五個值填入 **Promote frozen desktop release candidate**。

- 候選版本的工作流程執行編號（run ID）
- 該次執行的嘗試次數（run attempt）
- 候選成品識別碼（artifact ID）
- 候選成品的 SHA-256
- 確切的原始碼提交版本

若本版使用已驗收的 Windows 外部證據套件，四個證據欄位必須一起填寫。未使用時，四個欄位都留空。

發布流程會重新驗證候選版本鎖定檔與檢查碼，直接使用已建置的檔案組成發布內容。產生建置來源證明後，流程會在 `release-publication` 環境等待核准。核准後，這批檔案會發布到不可變更的版本標籤下。GitHub 會將正式版標為最新版本（Latest），預覽版則標為 prerelease。

## 確認發布內容

確認 GitHub Release 包含指定的安裝檔、`SHA256SUMS.txt`、發布索引、執行環境清單、軟體物料清單、聲明、版本說明和各平台驗證紀錄。核對發布標籤與原始碼提交版本，兩者都必須與凍結的候選版本摘要一致。

安裝版產品驗收需使用已發布的安裝檔，依[開始使用](getting-started.zh-TW.md)完成新手路徑。
