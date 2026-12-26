import { copyFile, lstat, mkdir, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  PROJECT_ROOT,
  assertSafeRelativePath,
  isSemver,
  parseArgs,
  readJson,
  requireString,
  runMain,
  sha256File,
  toPosix,
  writeJsonAtomic,
  writeTextAtomic,
} from "./lib.mjs";
import { verifyUpdaterSignatures } from "./verify-updater-signatures.mjs";
import { updaterLayoutsFor } from "./updater-layout.mjs";
import { verifyPlatformQualificationFile } from "./platform-qualification.mjs";
import { verifyBoundArtifactEvidenceFile } from "./artifact-evidence.mjs";
import { verifyWindowsNsisSupportingDataPreservationEvidence } from "./windows-data-preservation-evidence.mjs";
import { RELEASE_CANDIDATE_LOCK_FILE } from "./release-candidate-lock.mjs";
import {
  WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE,
  WINDOWS_UNSIGNED_SIGNING_OBSERVATION_FILE,
  verifyFinalizedWindowsExternalEvidenceOutcomes,
  verifyMaterializedWindowsExternalEvidence,
  externalEvidenceImporterFromArgs,
} from "./windows-external-evidence.mjs";
import {
  platformContract,
  provenanceForArtifact,
  validateReleaseMetadataV3,
} from "./release-metadata.mjs";
import { publishedReleaseAssetName } from "./release-asset-name.mjs";
import { UPDATER_DOWNLOAD_REPOSITORY } from "../publication-origins.mjs";
import { incidentScanPackForRelease } from "./incident-scan-pack.mjs";
import { runtimeArchiveName, verifyRuntimeArchive } from "./runtime-archive.mjs";

const PUBLICATION_MODES = new Set(["commit-bound-qc", "public-github-release"]);

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const RELEASE_COPY = new Map([
  [
    "0.1.8",
    {
      updaterNotes:
        "Keeps old or uncertain scan-tool workspaces untouched, prepares a fresh isolated workspace automatically, and gets the first useful local scan moving without a manual cleanup detour.",
      releaseNotes: [
        "> **Faster first scan, safer automatic recovery.** This build keeps internal runtime details",
        "> out of the beginner path and favors an isolated, reversible recovery when old state is unclear.",
        "",
        "On first launch, product-owned disposable state is reconciled automatically. Old state whose",
        "ownership is uncertain is left untouched while the app creates a uniquely named isolated",
        "workspace and continues. Nothing unfamiliar is deleted just to make the scanner start.",
        "",
        "The app opens the selected task immediately, keeps recovery in the background, and reports",
        "tested, not tested, failed, and incomplete coverage separately instead of turning one optional",
        "component failure into an all-or-nothing result.",
        "",
        "Existing local cases, cleanup obligations, evidence snapshots, and provenance remain intact.",
        "The app still waits for an explicit Start action before contacting a scan target.",
        "",
      ],
    },
  ],
  [
    "0.1.9",
    {
      updaterNotes:
        "Public testing update with safer runtime recovery, clearer partial-coverage reporting, bilingual finding guidance, and accessibility improvements. Existing local cases and historical provenance remain intact.",
      releaseNotes: [
        "> **A clearer, safer public testing build.** This prerelease improves automatic runtime",
        "> recovery, evidence-backed finding explanations, and honest incomplete-coverage reporting.",
        "",
        "Findings now retain the engine facts used to compose their summary, impact, priority, and",
        "next step. English and Traditional Chinese reports explain tested dimensions, limitations,",
        "warnings, control relationships, and verification outcomes without turning unknown or failed",
        "work into a clean result.",
        "",
        "Related observations from different engines are grouped reversibly, source attribution stays",
        "visible, and identifiers that could not be attributed are withheld from redacted exports.",
        "The interface also improves responsive layout, keyboard focus, readable text, and motion",
        "preferences.",
        "",
        "Verified product-owned runtime material can recover from its digest-anchored packaged cache.",
        "Ambiguous or unrelated state remains untouched, and optional engine failures remain scoped to",
        "their affected tasks. Existing projects, evidence, cleanup obligations, and signer history are",
        "preserved.",
        "",
        "For Windows installed-app testing, use the exact published installer bytes and follow the",
        "[external qualification plan](https://github.com/TED-H-com/ai-security-scanner/blob/v0.1.9/docs/release/windows-external-qualification-plan.md).",
        "",
      ],
    },
  ],
  [
    "0.1.10",
    {
      updaterNotes:
        "A focused IT-environment scan, direct progress states, terminal unified reports, and concise English and Traditional Chinese guidance.",
      releaseNotes: [
        "> **One scan. One report. Clear next actions.**",
        "",
        "ai-security-scanner 0.1.10 centers the desktop experience on three direct starting points:",
        "one IT environment, one website, or one project folder.",
        "",
        "An IT-environment scan can combine repositories, websites, and exact approved internal",
        "systems. Applicable upstream scanners receive only their assigned assets, while completed",
        "sibling outcomes stay together in one terminal report.",
        "",
        "Progress now presents current work, confirmed problem counts, completed checks, remaining",
        "checks, and attention-needed assets. Results lead with affected assets, priority, impact,",
        "next actions, verification guidance, and per-asset coverage. Technical evidence remains",
        "available on demand, and readable HTML follows the same report order.",
        "",
        "The English and Traditional Chinese documentation now follows the complete path from",
        "installation and target selection through scanning, results, export, and release operations.",
        "",
      ],
    },
  ],
  [
    "0.2.0",
    {
      updaterNotes:
        "Clearer honest reports, client-controlled upstream refresh proposals, hash-gated engine inputs, and new MCP Armor, agentic radar, and garak coverage.",
      releaseNotes: [
        "> **More honest reports, controlled refreshes, and broader evidence.**",
        "",
        "ai-security-scanner 0.2.0 rewrites the report layer for honesty and readability. Every",
        "severity stays visible, including zeros, while zero and unmeasured values remain distinct.",
        "A check without a verdict is no longer called untested, and a connection test is named as",
        "not a scan in both languages.",
        "",
        "Tables are captioned and each header says what it heads. Evidence records carry what the",
        "scanner actually reported, and the Chinese report uses complete Chinese sentences rather",
        "than translated fragments.",
        "",
        "The product can now propose upstream adapter refreshes. The client decides whether a",
        "refresh becomes a pull request back to main, and a refresh never claims more than was",
        "actually checked. Every engine build input is gated on a recorded hash.",
        "",
        "New coverage includes MCP Armor static configuration results, agentic radar workflow",
        "inventory, and garak probe results read without inventing a severity.",
        "",
      ],
    },
  ],
  [
    "0.3.0",
    {
      updaterNotes:
        "Public test build for Windows, macOS, and Linux with refreshed website and internal-system scanners. Existing local cases and historical provenance remain intact.",
      releaseNotes: [
        "> **A public test build for Windows, macOS, and Linux.**",
        "",
        "ai-security-scanner 0.3.0 is a pre-release for trying the whole path on your own computer:",
        "choose project folders, websites, and approved internal systems, start one scan, and read",
        "one report organized by asset.",
        "",
        "Website and internal-system checks run on refreshed Nuclei, httpx, and naabu images. The",
        "managed egress gateway now waits instead of refusing a connection over the rate limit,",
        "answers a denied destination instead of closing silently, and records what it refused, so",
        "the report names a check it cut short.",
        "",
        "Internal-system checks now finish: Greenbone gets the processor time its scanner needs,",
        "no longer stalls on a service that closes its connection, and reports a host where it",
        "identified no service on the approved ports as not tested, with the next step.",
        "",
        "The installers are not signed by Microsoft or Apple. On Windows, SmartScreen may warn",
        "before the installer starts. On macOS, drag the app to Applications, then run this once in",
        "Terminal before opening it; without it, macOS reports the app as damaged or from an",
        "unidentified developer:",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.3.1",
    {
      updaterNotes:
        "Clearer cloud findings, grouped actions, reconnect-and-rescan, 1,497 Semgrep rules, and explicit incomplete scan coverage. 雲端結果更清楚、相同修正合併呈現、重新連接後再掃描、1,497 條 Semgrep 規則，並標示未完成的檢查範圍。",
      releaseNotes: [
        "> **One scan, clearer findings, and practical next steps. / 一次掃描，清楚結果與下一步。**",
        "",
        "ai-security-scanner 0.3.1 is the stable-channel desktop release for Linux, macOS, and Windows.",
        "Choose approved project folders, websites, and internal systems, then read one report organized by asset.",
        "",
        "- Prowler headlines now describe the condition that actually failed. Related AWS findings share an action card while their original identifiers, evidence, severity, and remediation stay available.",
        "- An expired read-only connection leads directly to reconnecting and scanning again. Blocked continuation actions and Markdown presentation are corrected.",
        "- Semgrep uses a pinned pack of 1,493 legacy upstream rules plus four product rules. Published source, notices, image digests, and build/update notes are retained.",
        "- kube-bench manual checks and KICS scan failures now appear as incomplete coverage, while completed sibling findings remain in the report.",
        "- Microsoft 365 setup includes the four approved PIM read permissions and pinned ScubaGear/Maester images. A fresh owner-signed-in live rerun is still pending; this release does not claim that rerun passed.",
        "",
        "### 繁體中文",
        "",
        "0.3.1 為 Linux、macOS 與 Windows 的正式發布版本。選擇已授權的專案資料夾、網站與內部系統，即可閱讀依資產整理的同一份報告。",
        "",
        "- Prowler 標題改為實際失敗的原因；需要相同修正的 AWS 發現合併呈現，原始識別碼、證據、嚴重度與修正建議完整保留。",
        "- 唯讀連線過期後，可直接重新連接再掃描；受阻的繼續操作與 Markdown 顯示也已修正。",
        "- Semgrep 固定使用 1,493 條舊版上游規則加上四條產品規則，並提供來源、授權聲明、映像檔摘要與更新筆記。",
        "- kube-bench 的人工檢查與 KICS 的掃描失敗會標示檢查範圍未完成，已完成的其他發現仍保留。",
        "- Microsoft 365 已更新四項核准的 PIM 讀取權限及 ScubaGear／Maester 映像檔；仍待擁有者登入後重新實測，本版不宣稱該次複驗已通過。",
        "",
        "Windows installers are unsigned. macOS is not notarized. The artifact-specific qualification record below states what was observed and what remains unobserved.",
        "Windows 安裝檔未簽章，macOS 尚未公證；下方依安裝檔列出實際驗證與尚未觀察的項目。",
        "",
        "On macOS, drag the app to Applications, then remove quarantine from this app if macOS blocks it:",
        "macOS 請先將程式拖入 Applications；若系統阻擋開啟，再針對此程式移除隔離標記：",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.4.0",
    {
      updaterNotes:
        "Optional ZAP passive website checks, offline Agentic Radar workflow inventory, bounded Garak model checks, and more reliable reports. 新增可選的 ZAP 被動網站檢查、Agentic Radar 離線工作流程盤點、受限的 Garak 模型檢查，並改善報告完整性。",
      releaseNotes: [
        "ai-security-scanner 0.4.0 is the stable desktop release for Linux, macOS, and Windows, integrating 25 upstream projects.",
        "",
        "- ZAP: optionally crawl one approved website origin and retain upstream passive findings, evidence and remediation. No login, form submission or active attack jobs.",
        "- Agentic Radar: optionally inventory one saved repository using LangGraph, CrewAI, n8n, OpenAI Agents or AutoGen. No workflow execution or model contact; inventory is distinct from security findings.",
        "- Garak: explicitly check one approved OpenAI-compatible HTTPS chat API and model with 54 native DAN/ANSI prompts. One-shot local API keys, TLS verification, no redirects, 1 request/second, 64 attempts including retries, and 150 requested output tokens per attempt. Provider charges apply.",
        "- Reports preserve completed sibling results, identify malformed or unevaluated Kubescape output, and stream large evidence within the retained evidence budget. Greenbone tasks and resume state bind to each exact grant.",
        "- HTML reports fit desktop, tablet and mobile widths. Microsoft 365 adapter platform matching is corrected; a fresh owner-signed-in live rerun remains unobserved.",
        "- Gitleaks 8.30.1-2 and the new managed images retain immutable source/build evidence. Build and update notes cover all 25 engine records and the egress gateway.",
        "",
        "### 繁體中文",
        "",
        "0.4.0 為 Linux、macOS 與 Windows 的正式版，整合 25 個上游專案。",
        "",
        "- ZAP：可選擇爬取一個核准的網站來源，保留上游被動發現、證據與修正建議；不登入、不送出表單、不執行主動攻擊。",
        "- Agentic Radar：離線盤點保存儲存庫中的 LangGraph、CrewAI、n8n、OpenAI Agents 或 AutoGen 工作流程；不執行流程、不連線模型，盤點與安全發現分開呈現。",
        "- Garak：明確核准一個 OpenAI 相容 HTTPS 聊天 API 與模型後，送出 54 個原生 DAN／ANSI 提示。金鑰在本機短暫保留、派送時使用一次，不寫入案件；驗證 TLS、不跟隨重新導向、每秒一次、含重試最多 64 次，每次要求最多 150 個輸出 token；服務商費用適用。",
        "- 報告保留其他已完成結果；Kubescape 無效或未評估輸出會標示未完成。大型證據以串流方式處理，Greenbone 工作與復原狀態綁定精確授權。",
        "- HTML 報告改善桌面、平板與手機版面；M365 平台辨識已修正，仍待擁有者登入後的最新實測。",
        "- Gitleaks 8.30.1-2 與新增映像保留固定來源與建置證據；25 個引擎與閘道器都有建置、例外與更新筆記。",
        "",
        "Windows installers are unsigned; macOS is not notarized. / Windows 安裝檔未簽章，macOS 尚未公證。",
        "",
        "On macOS, drag the app to Applications, then remove quarantine from this app if macOS blocks it:",
        "macOS 請先將程式拖入 Applications；若系統阻擋開啟，再針對此程式移除隔離標記：",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.4.1",
    {
      updaterNotes:
        "Attach original scanner reports to English or Traditional Chinese HTML reports, with clearer results and safer temporary credential cleanup. 中英文 HTML 報告可附上原始掃描報告，並改善結果說明與臨時憑證清理。",
      releaseNotes: [
        "ai-security-scanner 0.4.1 is the stable desktop release for Linux, macOS, and Windows.",
        "",
        "- HTML exports can include original scanner reports and supporting files as downloadable ZIP attachments at the end of the document. Files retain their exact bytes and folder structure, with a SHA-256 manifest for each scanner run.",
        "- English and Traditional Chinese exports support full, unredacted reports. Attachments are optional and require unredacted export; only the selected scan is included. Embedded attachments remain in the HTML file and are not carried into printed PDFs.",
        "- Results, public sample reports and scanner guides use clearer descriptions of findings, incomplete checks and next steps.",
        "- Temporary credential files are covered by cleanup immediately after creation, including later validation failures. Existing files are preserved.",
        "- AWS and Microsoft 365 setup helpers can record temporary access and use companion cleanup scripts to wait for a selected scan, save its report, and revoke recorded access. These are explicitly started helper workflows, not automatic desktop cleanup. New full live-cloud and Windows PowerShell 5.1 flows remain unobserved.",
        "",
        "### 繁體中文",
        "",
        "0.4.1 為 Linux、macOS 與 Windows 的正式版。",
        "",
        "- HTML 報告最後可附上原始掃描報告與支援檔案，以 ZIP 下載；保留原始位元組與資料夾結構，每個掃描工具都有 SHA-256 檔案清單。",
        "- 支援英文與繁體中文的未遮蔽完整報告。附件預設關閉，僅在未遮蔽匯出時提供，且只包含選定掃描；附件保留在 HTML 中，列印成 PDF 不會攜帶附件。",
        "- 結果、公開範例報告與工具指南改用更清楚的發現、未完成檢查及下一步說明。",
        "- 臨時憑證檔建立後立即納入清理保護，後續驗證失敗也會清理；既有檔案保留。",
        "- AWS 與 Microsoft 365 設定輔助程式可記錄臨時存取，搭配清理程式等待指定掃描、保存報告與撤除記錄中的權限；需明確啟動，尚非桌面預設收尾。新版完整真實雲端流程與 Windows PowerShell 5.1 實測仍未觀察。",
        "",
        "Windows installers are unsigned; macOS is not notarized. / Windows 安裝檔未簽章，macOS 尚未公證。",
        "",
        "On macOS, drag the app to Applications, then remove quarantine from this app if macOS blocks it:",
        "macOS 請先將程式拖入 Applications；若系統阻擋開啟，再針對此程式移除隔離標記：",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.5.0",
    {
      updaterNotes:
        "Clearer problem cards, reliable Check fixes comparisons, local-folder reselection, and scanner version details. 問題卡合併、修復後重掃比對、重新選取本機資料夾與工具版本資訊全面整合。",
      releaseNotes: [
        "ai-security-scanner 0.5.0 brings together the desktop and report updates since 0.4.1 for Linux, macOS, and Windows.",
        "",
        "- Results group the same vulnerable package, exposed secret, or same-line code issue into one problem card, while retaining original findings, scanner evidence and provenance.",
        "- Check fixes compares problem cards, keeps their representative when a code line moves, and shows how many original findings remain in a partly fixed problem. The app and HTML report use the same problem order.",
        "- Reselect a local project folder before checking fixes; the scan uses a fresh read-only snapshot within the approved scope. My scans shows the latest finished scan's problem count.",
        "- Cloud configuration and identity findings have fitting labels and next steps. Reports distinguish upstream severity, benchmark classifications and the product's priority order, and explain whether grouped next steps share one fix.",
        "- Progress clearly distinguishes partial completion and failure. Scanner details show versions and update dates, and inventory checks no longer request irrelevant vulnerability-data updates.",
        "- The bilingual real scan example includes before/after reports and refreshed screenshots. Animated guides explain scans, routing, trust, rechecks, reports and model-check limits; scanner guides explain each tool's purpose and boundaries.",
        "- Security dependencies update to rustls 0.23.45 and source-map-js 1.2.2. The Linux runtime builder uses available, fixed zlib and libseccomp package revisions.",
        "",
        "### 繁體中文",
        "",
        "0.5.0 整合 v0.4.1 之後的桌面與報告更新，提供 Linux、macOS 與 Windows 安裝包。",
        "",
        "- 相同弱點套件、相同外洩秘密，以及同一行且同一 CWE 的程式碼問題合併成一張問題卡，保留原始發現、工具證據與來源。",
        "- 修復後重掃以問題卡比對，程式碼行號移動時保留代表發現；部分修復會顯示尚存的原始發現數。介面與 HTML 報告採用一致的問題排序。",
        "- 重掃前可重新選取本機專案資料夾，以核准範圍內的新唯讀快照檢查；我的掃描顯示最近完成掃描的問題數。",
        "- 雲端設定與身分發現採用合適的標籤和下一步；區分上游嚴重度、基準分類與產品處理順序，說明合併建議是否共用一項修正。",
        "- 進度清楚區分部分完成與失敗；工具詳細資訊顯示版本和更新日期，盤點工具不再要求不適用的弱點資料更新。",
        "- 中英文真實掃描範例更新前後報告與截圖；動畫圖解說明掃描、派送、信任邊界、重掃、報告與模型檢查限制，工具指南補齊各工具用途與範圍。",
        "- 安全依賴更新至 rustls 0.23.45 與 source-map-js 1.2.2；Linux runtime 建置改用可取得的固定 zlib 與 libseccomp 套件版本。",
        "",
        "Windows installers are unsigned; macOS is not notarized. / Windows 安裝檔未簽章，macOS 尚未公證。",
        "",
        "On macOS, drag the app to Applications, then remove quarantine from this app if macOS blocks it:",
        "macOS 請先將程式拖入 Applications；若系統阻擋開啟，再針對此程式移除隔離標記：",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.5.1",
    {
      updaterNotes:
        "Japanese UI is now available in Settings → 日本語, with a Japanese README and website. 日文介面、README 與網站正式推出。設定から日本語を選べるようになりました。日本語の README と Web サイトも公開しています。",
      releaseNotes: [
        "ai-security-scanner 0.5.1 adds Japanese UI support to the Linux, macOS, and Windows desktop installers.",
        "",
        "- Choose **Settings → 日本語**. The app remembers your language across restarts.",
        "- Japanese translations cover navigation, scan setup, results, settings, and the runtime setup assistant. Missing explanations fall back to English; HTML reports exported from the Japanese UI currently use English.",
        "- A Japanese README and website include all 25 scanner introductions, search, language switching, and links to existing English sample reports.",
        "- Thanks to [@kieiken](https://github.com/kieiken) for the Japanese UI contribution in [#69](https://github.com/TED-H-com/ai-security-scanner/pull/69). This release also fills gaps in onboarding and runtime setup translations.",
        "",
        "### 日本語",
        "",
        "0.5.1 では、Linux・macOS・Windows のデスクトップアプリで日本語を選べるようになりました。",
        "",
        "- **Settings → 日本語** で切り替えられます。選択した言語は再起動後も保存されます。",
        "- ナビゲーション、スキャンの設定、結果、設定画面、スキャン環境の準備を日本語で表示します。未翻訳の説明は英語で表示され、日本語 UI からエクスポートする HTML レポートも現時点では英語です。",
        "- 日本語の README と Web サイトを追加しました。全 25 スキャナーの紹介、検索、言語切り替えに対応し、既存の英語のサンプルレポートを参照できます。",
        "- [@kieiken](https://github.com/kieiken) さんの [#69](https://github.com/TED-H-com/ai-security-scanner/pull/69) の翻訳を取り込み、初期設定とスキャン環境の準備に残っていた未翻訳箇所も補いました。",
        "",
        "### 繁體中文",
        "",
        "- Windows、macOS 與 Linux 安裝版加入日文介面，可從 **設定 → 日本語** 切換，重新啟動後仍會保留。",
        "- 補齊首頁、掃描設定與 runtime 準備流程的日文，新增日文 README 與網站，涵蓋全部 25 個掃描工具介紹。",
        "- 感謝 @kieiken 的 #69 翻譯貢獻。尚未翻譯的動態說明沿用英文；日文介面匯出的 HTML 報告目前使用英文。",
        "",
        "Windows installers are unsigned; macOS is not notarized. / Windows 安裝檔未簽章，macOS 尚未公證。 / Windows インストーラーは未署名、macOS アプリは未公証です。",
        "",
        "On macOS, drag the app to Applications. If macOS blocks it, remove quarantine from this app:",
        "macOS ではアプリを Applications に移動し、起動がブロックされる場合は次のコマンドを実行してください。",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.5.2",
    {
      updaterNotes:
        "Updates ten scanning engines and offline vulnerability/policy data. Japanese UI remains available. 更新十個掃描引擎與離線弱點、政策資料，保留日文介面。10 個のスキャンエンジンとオフラインの脆弱性・ポリシーデータを更新しました。日本語 UI も引き続き利用できます。",
      releaseNotes: [
        "ai-security-scanner 0.5.2 updates the scanning tools available in the Windows, macOS and Linux desktop app.",
        "",
        "- Updates Steampipe to 2.4.7, Prowler to 5.44.0, httpx to 1.12.0, Semgrep to 1.181.0, TruffleHog to 3.99.2, Checkov to 3.3.29, Trivy to 0.76.0, Grype to 0.120.1, Syft to 1.54.1 and Kubescape to 4.0.16.",
        "- Refreshes the embedded Trivy and Grype vulnerability databases and Kubescape policies. Steampipe also updates its AWS plugin and FDW. kube-bench receives the shared launcher update.",
        "- Aligns Checkov runtime dependencies with the upstream release requirements and verifies their consistency during image builds.",
        "- Fixes the Grype database size check for the new snapshot and checks database fingerprints against the image recipe.",
        "- Preserves the reviewed Semgrep rules, scanner scope boundaries, native finding identifiers and Japanese UI support.",
        "- Installer download links use the current TED-H-com repository. Updater downloads retain the original URLs and follow GitHub's repository redirect.",
        "",
        "### 日本語",
        "",
        "- 10 個のスキャンエンジンを更新し、Trivy・Grype の脆弱性データベースと Kubescape のポリシーを刷新しました。Steampipe の AWS プラグインと FDW、および kube-bench の共通ランチャーも更新しています。",
        "- Checkov の依存パッケージを上流リリースの要件に合わせ、イメージの構築時に依存関係の整合性を確認します。",
        "- 新しい Grype データベースの容量に対応し、組み込みデータの整合性確認を修正しました。",
        "- 確認済みの Semgrep ルール、スキャン対象の制限、検出結果の識別子、日本語 UI を引き続き利用できます。",
        "- インストーラーのダウンロード先は現在の TED-H-com リポジトリです。アプリ内更新のダウンロード URL は従来のものを維持し、GitHub のリダイレクトを利用します。",
        "",
        "### 繁體中文",
        "",
        "- 更新十個掃描引擎，刷新 Trivy、Grype 離線弱點資料與 Kubescape 政策；同步更新 Steampipe AWS 外掛、FDW 與 kube-bench 共用啟動器。",
        "- 修正 Checkov 執行環境的相依套件版本，並在映像建置時確認套件相容性。",
        "- 修正新版 Grype 資料庫超出原大小限制的問題，並核對內建資料的雜湊。",
        "- 保留已驗證的 Semgrep 規則、掃描範圍限制、原始發現識別碼與日文介面。",
        "- 安裝檔下載連結使用目前的 TED-H-com 儲存庫；應用程式更新保留原有網址，透過 GitHub 儲存庫轉址下載。",
        "",
        "Windows installers are unsigned; macOS is not notarized. / Windows 安裝檔未簽章，macOS 尚未公證。 / Windows インストーラーは未署名、macOS アプリは未公証です。",
        "",
        "On macOS, drag the app to Applications. If macOS blocks it, remove quarantine from this app:",
        "macOS ではアプリを Applications に移動し、起動がブロックされる場合は次のコマンドを実行してください。",
        "",
        "    xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app",
        "",
      ],
    },
  ],
  [
    "0.5.3",
    {
      updaterNotes: "October 21 incident scan pack: standard and focused package checks share one report with ISO / NIST references. 10/21 事件掃描包：一般掃描與事件套件檢查共用一份含 ISO／NIST 對照的報告。",
      releaseNotes: [
        "October 21 incident scan pack for the Windows, macOS and Linux desktop app.",
        "",
        "- Keep the standard scan, or select October 21–22 incident triage for applicable local Trivy package checks.",
        "- Both modes use the same asset-first HTML / JSON report, with evidence-bound ISO/IEC 27001:2022, NIST CSF 2.0, AIDEFEND, OWASP and CIS references.",
        "- Incident matches retain upstream findings; unverified checks, account investigations and pending advisories remain distinct.",
        "- Import supported external scanner results and combine saved results while retaining their sources and coverage.",
        "- The attached incident-scan-pack.json binds the campaign, its SHA-256 and report contract to this exact source commit.",
        "",
        "[Downloads and instructions](https://ted-h-com.github.io/ai-security-scanner/incident-october-21.html)",
        "",
        "### 繁體中文",
        "",
        "10/21 事件掃描包保留一般掃描，並加入適用本機副本的事件套件檢查。Mac、Windows、Linux 共用 HTML／JSON 報告與 ISO、NIST 等框架對照。特定漏洞未測試、需調查與公告待確認的狀態分別保留。",
        "",
        "Framework relationships support review; they are not certification or compliance determinations.",
      ],
    },
  ],
  [
    "0.6.0",
    {
      updaterNotes: "Updated security engines, November vulnerability data, and the private scan runtime. 掃描引擎、11 月漏洞資料與專用執行環境同步更新。",
      releaseNotes: [
        "Refresh the desktop scanner's upstream engines and private runtime while keeping one guided scan and one combined report.",
        "",
        "- Update Checkov, CloudQuery's compatible CLI, Garak, Greenbone, Grype, KICS, Kubescape, Maester, Naabu, Prowler, ScubaGear, Semgrep, Steampipe, Syft, Trivy and TruffleHog.",
        "- Refresh Nuclei's safe HTTP templates, signed Greenbone feeds and offline vulnerability databases. Preserve upstream identifiers, evidence and remediation.",
        "- Update the private runtime to Podman 5.8.9 and machine OS 5.8.9-1, with QEMU 11.1.3, gvproxy 0.9.0 and vfkit 0.6.4. Retain support for the existing desktop platforms.",
        "- Update application dependencies and the ZIP report library, including fixes for upstream ZIP security advisories.",
        "- Preserve existing local cases and historical report provenance. Provider permissions and scan authorization boundaries remain explicit.",
        "",
        "### 繁體中文",
        "",
        "同步更新掃描引擎、規則、離線漏洞資料與專用執行環境，保留原有引導式掃描及整合報告。Microsoft 365 檢查使用新版 Maester、ScubaGear 與 PowerShell；網站檢查採用新版安全 HTTP 模板。既有案件與歷史報告來源資訊完整保留。",
      ],
    },
  ],
  [
    "0.6.1",
    {
      updaterNotes: "Security update for local project scans on macOS and Linux. 安全性更新：修正 macOS 與 Linux 的本機專案掃描。",
      releaseNotes: [
        "Security update for the Windows, macOS and Linux desktop app.",
        "",
        "- On macOS and Linux, the Git check that lists a scanned project's tracked files now runs with every Git transport disabled and without on-demand object fetching. Settings inside a scanned repository can no longer make that check start another program or connect to a network. Windows does not run this check.",
        "- Update before scanning a repository you did not create. Details: [GHSA-6w49-gw8c-q7wp](https://github.com/TED-H-com/ai-security-scanner/security/advisories/GHSA-6w49-gw8c-q7wp).",
        "- The Linux runtime builder uses the available Alpine glib 2.86.5 and zlib 1.4 packages; the previous versions were removed from the package index.",
        "- Nothing else changes: scanning tools, existing cases, reports and settings stay as in v0.6.0.",
        "",
        "### 繁體中文",
        "",
        "安全性更新。在 macOS 與 Linux 上，列出受掃描專案追蹤檔案的 Git 檢查，現在會停用所有 Git 傳輸方式，也不再依需求下載缺少的物件；受掃描儲存庫裡的設定不能再讓這項檢查啟動其他程式或連線網路。Windows 不執行這項檢查。掃描不是自己建立的儲存庫之前，請先更新。Linux runtime 建置改用 Alpine 目前提供的 glib 2.86.5 與 zlib 1.4 套件，舊版本已從套件索引移除。其他內容與 v0.6.0 相同，掃描工具、既有案件、報告與設定都不變。",
      ],
    },
  ],
  [
    "0.6.2",
    {
      updaterNotes: "Fix for website scans on Windows. 修正 Windows 上的網站掃描。",
      releaseNotes: [
        "Fix for website scans in the Windows desktop app.",
        "",
        "- On Windows, the app no longer refuses to start page response checks (ZAP). Since v0.4.0 it stopped this check before contacting the website and showed \"the ZAP report directory must be an absolute path\".",
        "- The check uses the same website limits, request rate and timeouts as on macOS and Linux.",
        "- Nothing else changes: macOS and Linux behave as in v0.6.1, and scanning tools, existing cases, reports and settings stay the same.",
        "",
        "### 繁體中文",
        "",
        "修正 Windows 桌面版的網站掃描。在 Windows 上，程式不再拒絕啟動「頁面回應檢查（ZAP）」；從 v0.4.0 起，這項檢查會在連線網站之前就停止，並顯示「the ZAP report directory must be an absolute path」。檢查使用與 macOS、Linux 相同的網站範圍、請求速率與逾時設定。其他內容與 v0.6.1 相同：macOS 與 Linux 不受影響，掃描工具、既有案件、報告與設定都不變。",
      ],
    },
  ],
  [
    "0.7.0",
    {
      updaterNotes: "Saved report snapshots, complete case archives and foreground scan support. 新增報告快照、完整案件封存與前景掃描支援。",
      releaseNotes: [
        "Saved reports, portable cases and foreground execution for the existing scanner core.",
        "",
        "- Save report snapshots, retrieve their original files offline and replay them with a compatible renderer.",
        "- Create, verify and restore complete private case archives, including evidence, saved reports and recorded source-audit history, into a new workspace. Existing desktop cases remain compatible.",
        "- Run approved scans in the foreground, recover captured results and prepare only the selected scanners through the development CLI and pinned bootstrap.",
        "- Record host-led Cloudflare source audits in the shared report, including unfinished checks and items that still need validation. Improve report wording and Japanese desktop explanations.",
        "- Release companion CLIs carry the identity needed for a later prebuilt-core pin. A standalone Windows scan-runtime archive supports a later bootstrap pin; publication alone does not change the skill entry.",
        "- Includes the v0.6.1 repository-scan security update and the v0.6.2 Windows website-scan fix.",
        "",
        "The desktop remains the default beginner entry. The complete skill-first journey is still in development; real-host acceptance has covered one Linux host, while a second host, mixed assets and macOS/Windows journeys remain. Installer qualification and signing limits are recorded per artifact below.",
        "",
        "### 繁體中文",
        "",
        "新增可離線取回與重播的報告快照，以及可驗證、還原到新工作區的完整私人案件封存，保留證據、報告與已記錄的原始碼稽核歷史，並相容既有桌面案件。開發中的 CLI 與釘選 bootstrap 支援前景掃描、結果復原及所選掃描器的準備；Cloudflare 宿主稽核可進入共用報告，包含未完成檢查與待驗證項目。改善報告用詞與日文桌面說明。",
        "",
        "各平台 CLI 已帶入後續釘選預建核心所需的識別，Windows 另附獨立掃描執行環境封存；仍需發布後的釘選提交才會啟用下載。桌面版仍是初學者預設入口，完整 skill-first 旅程仍在開發中：目前只有一台 Linux 主機完成實機驗收，第二宿主、多資產及 macOS／Windows 旅程尚待驗證。本版包含 v0.6.1 安全性更新與 v0.6.2 Windows 網站掃描修正。各安裝檔的驗證與簽章狀態列於下方。",
      ],
    },
  ],
  [
    "0.7.1",
    {
      updaterNotes: "Safer scan-target checks, a Windows scan-result fix and dependency updates. 更安全的掃描目標檢查、Windows 掃描結果修正與相依套件更新。",
      releaseNotes: [
        "Safer scan targets, a Windows scan-result fix and dependency updates.",
        "",
        "- Refuse scan targets that system resolvers would read as a different address: hostnames whose last label is a number, and IPv4 addresses or networks with leading-zero octets.",
        "- Fix Windows scans that were marked partial and lost their findings when the app's data folder path was long.",
        "- Update the Tauri opener plugin, the SQLite binding, zip and other dependencies.",
        "- The Linux runtime builder uses the available Alpine libffi 3.8.3, py3-pip 25.1.1-r2 and libseccomp 2.6.2 packages; the previous versions were removed from the package index.",
        "- GitHub's hosted runners now repeat real scans every week: on Linux, one case with three owned assets through Gitleaks, Semgrep, report, archive and restore; on Windows, the managed runtime from the pinned archive runs a Gitleaks scan. GitHub's macOS runners cannot start the managed runtime, so scanning on a real Mac remains untested.",
        "",
        "The desktop remains the default beginner entry. This delivery does not switch the skill default. Installer qualification and signing limits are recorded per artifact below.",
        "",
        "### 繁體中文",
        "",
        "拒絕會被系統解析成其他位址的掃描目標：最後一段為數字的主機名稱，以及含前導零的 IPv4 位址或網段。修正 Windows 在資料資料夾路徑較長時，掃描被標為部分完成並遺失發現的問題。更新 Tauri opener 外掛、SQLite 綁定、zip 及其他相依套件。Linux runtime 建置改用 Alpine 目前提供的 libffi 3.8.3、py3-pip 25.1.1-r2 與 libseccomp 2.6.2 套件，舊版本已從套件索引移除。",
        "",
        "GitHub 代管執行機現在每週重跑實際掃描：Linux 上同一案件含三個自有資產，完成 Gitleaks、Semgrep、報告、封存與還原；Windows 上以固定封存的受管理執行環境完成 Gitleaks 掃描。GitHub 的 macOS 執行機無法啟動受管理執行環境，實體 Mac 上的掃描仍未驗證。桌面版仍是初學者預設入口；各安裝檔的驗證與簽章狀態列於下方。",
      ],
    },
  ],
  [
    "0.8.0",
    {
      updaterNotes: "Faster start, steadier scan status, safer Windows process handling and dependency updates. 開啟更快、掃描狀態更穩定、Windows 程序管理更安全，並更新相依套件。",
      releaseNotes: [
        "Faster desktop start, one final outcome per scan, safer Windows process handling and a verified core for the assistant preview.",
        "",
        "- Open faster: secondary pages load on demand, so the first screen loads 1.01 MB of script instead of 1.79 MB. A page that fails to load no longer blocks navigation, and reloading restores it.",
        "- Show one final outcome per scan: the case view, recovery, saved reports, archives and exports now decide mixed, cancelled and failed runs the same way.",
        "- Keep live status from hanging: the app reports a status listener that does not start within 30 seconds, releases every listener when it closes, and shares overlapping scanner-list reads.",
        "- Redact more in diagnostics: quoted and cut-off secret values are hidden in status, export and verification details.",
        "- Windows: each container-runtime command joins its process job before it runs, so a timeout or cancellation stops the whole process tree.",
        "- Update SSH key handling and remove the optional RSA dependency named in a GitHub advisory. Update windows-sys, nix, zip, the Tauri CLI with its reviewed Windows installer template, and frontend packages.",
        "- Assistant preview: the bootstrap can require a verified prebuilt core with `--require-prebuilt`, bounds downloads and tool probes, and refuses linked, replaced or oversized cache files. On Linux, verifying the core peaked at 54 MiB of memory instead of 146 MiB, and checking 287 build inputs took 2.23 s instead of 2.85 s (medians of seven runs).",
        "",
        "The desktop remains the default beginner entry. The assistant skill remains a preview for Linux x86_64 and Windows x64. As in v0.7.1, the Windows installers are unsigned and the macOS app is not notarized. GitHub's macOS runners cannot start the managed runtime, so scanning on a real Mac remains untested. Installer qualification is recorded per artifact below.",
        "",
        "### 繁體中文",
        "",
        "桌面版開啟更快：次要頁面改為需要時才載入，首頁載入的程式由 1.79 MB 降到 1.01 MB；單一頁面載入失敗不再卡住導覽，重新載入即可恢復。案件、復原、已保存報告、封存與匯出改用同一套判定顯示掃描的最終結果。即時狀態的監聽若 30 秒內未啟動會明確回報，關閉時會釋放所有監聽。狀態、匯出與驗證頁的技術明細會遮蔽帶引號或被截斷的機密值。",
        "",
        "Windows 上每個容器執行環境指令都先加入程序工作（Job）才開始執行，逾時或取消時會停止整個程序樹。更新 SSH 金鑰處理，並移除 GitHub 安全公告指出的選用 RSA 相依套件；更新 windows-sys、nix、zip、Tauri CLI（含已審查的 Windows 安裝程式範本）與前端套件。",
        "",
        "AI 助手預覽：bootstrap 可用 `--require-prebuilt` 要求已驗證的預建核心，下載與工具探測都有上限，並拒絕被連結、被替換或超過大小的快取檔。桌面版仍是初學者預設入口，AI 助手 skill 仍是 Linux x86_64 與 Windows x64 的預覽。與 v0.7.1 相同，Windows 安裝檔未簽章、macOS 應用程式未公證；GitHub 的 macOS 執行機無法啟動受管理執行環境，實體 Mac 上的掃描仍未驗證。各安裝檔的驗證狀態列於下方。",
      ],
    },
  ],
  [
    "0.8.1",
    {
      updaterNotes: "Windows cancellation fix and clear Preview labels. Windows 取消流程修正，預覽功能標示更清楚。",
      releaseNotes: [
        "Cancelling on Windows is more reliable, and Preview features are now clearly marked.",
        "",
        "- Windows: if you cancel a scan or setup step while a command is starting, the app now checks once more right before the command runs and stops it there. Before, a cancelled command could run briefly first.",
        "- Preview features are marked: everything that comes from a Cloudflare source audit shows a Preview badge in My scans, Scan progress, Results and Share results, and the command-line help marks Preview commands. The release model lists every Preview feature and how it stays separate from the stable desktop workflow.",
        "- Command-line help now describes every command and option.",
        "- The threat model now says plainly that installer-based recovery is not implemented. The Traditional Chinese and Japanese scanner introductions read more naturally.",
        "",
        "The desktop remains the default beginner entry, and existing cases, reports and archives stay compatible. Skill preview 2 keeps its pinned v0.8.0 core. As in v0.8.0, the Windows installers are unsigned and the macOS app is not notarized. GitHub's macOS runners cannot start the managed runtime, so scanning on a real Mac remains untested. Installer qualification is recorded per artifact below.",
        "",
        "### 繁體中文",
        "",
        "Windows 上的取消更可靠，預覽功能也有明確標示。",
        "",
        "Windows：在指令啟動過程中取消掃描或設定步驟，程式現在會在指令開始執行前再檢查一次並停止它；以前已取消的指令可能先短暫執行。來自 Cloudflare 原始碼稽核的內容在「我的掃描」、「掃描進度」、「掃描結果」與「分享結果」都會顯示「預覽」標籤，命令列說明也會標示預覽指令；發布模式文件列出所有預覽功能，以及它們如何與穩定的桌面流程分開。命令列說明現在涵蓋每個指令與選項。威脅模型明確寫出尚未實作以安裝程式復原；繁體中文與日文的掃描器介紹改寫得更自然。",
        "",
        "桌面版仍是初學者預設入口，既有案件、報告與封存都相容。技能預覽版 2 仍使用釘選的 v0.8.0 核心。與 v0.8.0 相同，Windows 安裝檔未簽章、macOS 應用程式未公證；GitHub 的 macOS 執行機無法啟動受管理執行環境，實體 Mac 上的掃描仍未驗證。各安裝檔的驗證狀態列於下方。",
      ],
    },
  ],
  [
    "0.9.0",
    {
      updaterNotes: "Skill workflow with Cloudflare source audits, safer Windows process start and verified NSIS installer recovery. 技能流程整合 Cloudflare 原始碼稽核、Windows 程序啟動更安全，並支援經驗證的 NSIS 安裝檔復原。",
      releaseNotes: [
        "The assistant skill can run the scanner and Cloudflare source audits together, Windows commands now start inside their process job, and a damaged Windows installation can be repaired from a verified NSIS installer.",
        "",
        "- Assistant skill: one request can run the existing scans and a budgeted Cloudflare source audit, admit the sealed audit into the case, and deliver the shared combined report. The bootstrap downloads and verifies the managed runtime bundle automatically when no Docker, Podman or desktop runtime is available. Complete archives keep the audit history, and a new workspace can restore and verify them offline.",
        "- Windows: runtime commands are created inside their process job with CreateProcessW and PROC_THREAD_ATTRIBUTE_JOB_LIST, which closes the short window between starting a command and attaching it to the job. Bare program names are resolved against the child process PATH first, as the standard library does.",
        "- Windows NSIS recovery: the desktop and the command line can verify the published NSIS installer and its updater signature against the release record embedded in the build, then replace the installation out of process with an idempotent journal. MSI packages remain ineligible.",
        "- Companion CLIs carry the bootstrap build identity. A separate post-publication pin is required before the skill bootstrap downloads this version as a prebuilt core.",
        "",
        "Until that pin and the documentation switch land, the desktop remains the default beginner entry, and skill preview 2 keeps its pinned v0.8.0 core. Existing cases, reports and archives stay compatible. As in v0.8.1, the Windows installers are unsigned and the macOS app is not notarized. Installer qualification is recorded per artifact below.",
        "",
        "### 繁體中文",
        "",
        "AI 助手 skill 可以一起執行掃描與 Cloudflare 原始碼稽核；Windows 指令現在會直接在程序工作（Job）內啟動；損壞的 Windows 安裝可以用經驗證的 NSIS 安裝檔修復。",
        "",
        "AI 助手 skill：一個請求可以執行既有掃描與有預算限制的 Cloudflare 原始碼稽核，將定稿的稽核結果納入案件，並交付共用的整合報告。沒有 Docker、Podman 或桌面版執行環境時，bootstrap 會自動下載並驗證受管理執行環境套件。完整封存會保存稽核歷史，新的工作區可以離線還原並驗證。",
        "",
        "Windows：執行環境指令改用 CreateProcessW 與 PROC_THREAD_ATTRIBUTE_JOB_LIST 直接在程序工作內建立，消除指令啟動與加入程序工作之間的短暫空窗。裸程式名會和標準函式庫一樣，先依子程序的 PATH 解析。",
        "",
        "Windows NSIS 復原：桌面版與命令列可以依建置時內嵌的發布紀錄，驗證已發布的 NSIS 安裝檔及其更新簽章，再以程序外方式替換安裝，並以可重複執行的復原日誌追蹤。MSI 安裝檔仍不適用。",
        "",
        "各平台 CLI 帶有 bootstrap 建置識別；仍需發布後的釘選提交，skill bootstrap 才會下載本版作為預建核心。在釘選與文件切換完成前，桌面版仍是初學者預設入口，技能預覽版 2 仍使用釘選的 v0.8.0 核心。既有案件、報告與封存都相容。與 v0.8.1 相同，Windows 安裝檔未簽章、macOS 應用程式未公證。各安裝檔的驗證狀態列於下方。",
      ],
    },
  ],
  [
    "0.9.1",
    {
      updaterNotes: "Out-of-the-box verified NSIS installer recovery and an accurate Windows process-start scope. 開箱即可使用的經驗證 NSIS 安裝檔復原，並如實說明 Windows 程序啟動的範圍。",
      releaseNotes: [
        "A damaged Windows installation can be repaired from the verified NSIS installer without supplying a publication record, and the Windows process-start scope is stated exactly.",
        "",
        "- Windows NSIS recovery: v0.9.0 was built before its publication record existed, so it embedded no record and refused automatic recovery unless a record file was supplied. v0.9.1 verifies the exact Windows x64 NSIS installer file name for this version and its updater signature with the embedded updater public key, and requires the signed trusted comment to name that file and version. A supplied or embedded publication record is still enforced exactly. MSI packages remain ineligible.",
        "- Windows process start: bounded container commands are created inside their process job with CreateProcessW and PROC_THREAD_ATTRIBUTE_JOB_LIST. Managed runtime lifecycle commands are created suspended with Command::spawn and attached with AssignProcessToJobObject before they resume, as in v0.8.1, to keep the Podman WSL keepalive alive across idle periods.",
        "",
        "The assistant skill remains the default entry and keeps running the published v0.9.0 core until a post-publication pin for this version lands. Existing cases, reports and archives stay compatible. As in v0.9.0, the Windows installers are unsigned and the macOS app is not notarized.",
        "",
        "### 繁體中文",
        "",
        "損壞的 Windows 安裝可以不必提供發布紀錄，直接用經驗證的 NSIS 安裝檔修復；Windows 程序啟動的範圍也如實說明。",
        "",
        "Windows NSIS 復原：v0.9.0 在發布紀錄產生前就已建置，因此沒有內嵌紀錄，除非另外提供紀錄檔，否則會拒絕自動復原。v0.9.1 以內嵌的更新公鑰驗證本版確切檔名的 Windows x64 NSIS 安裝檔及其更新簽章，並要求經簽署的 trusted comment 寫明該檔名與版本。另外提供或已內嵌的發布紀錄仍會嚴格核對。MSI 安裝檔仍不適用。",
        "",
        "Windows 程序啟動：有時間限制的容器指令使用 CreateProcessW 與 PROC_THREAD_ATTRIBUTE_JOB_LIST 直接在程序工作內建立。受管理執行環境的生命週期指令沿用 v0.8.1 的方式，以 Command::spawn 暫停建立，並在恢復執行前以 AssignProcessToJobObject 加入程序工作，以維持 Podman WSL 在閒置期間的存活。",
        "",
        "AI 助手 skill 仍是預設入口，在本版的發布後釘選完成前，繼續執行已發布的 v0.9.0 核心。既有案件、報告與封存都相容。與 v0.9.0 相同，Windows 安裝檔未簽章、macOS 應用程式未公證。",
      ],
    },
  ],
  [
    "1.0.0",
    {
      updaterNotes:
        "Windows and macOS installers are now offered alongside Linux, with each artifact's signing and testing state stated in the release record.",
      releaseNotes: [
        "> **Windows, macOS, and Linux installers, offered as what they are.**",
        "",
        "ai-security-scanner 1.0.0 offers installers for all three desktop platforms.",
        "",
        "Version 0.2.0 built Windows and macOS installers and shipped neither. The Windows",
        "installers passed qualification on a fresh runner and were then withheld, because the",
        "release tooling required signing evidence this product does not produce. The macOS",
        "qualification was refused outright, because the tooling accepted hosted-runner",
        "evidence only on a pre-release. Both rules preferred refusing to disclosing.",
        "",
        "Those refusals are gone and every honesty rule beneath them remains. An unsigned",
        "installer still cannot claim to be signed, still carries a stated reason, and still",
        "reports what was not tested. The release record states these facts instead of",
        "treating them as grounds to publish nothing.",
        "",
        "This release also reports an engine result with no detection quality as unknown",
        "confidence rather than rating it medium, refreshes Greenbone to 23.50.24 with its",
        "feed, and binds every engine's adapter contract version to one shared constant.",
      ],
    },
  ],
]);

function releaseCopyFor(version) {
  return RELEASE_COPY.get(version) ?? {
    updaterNotes:
      "Signed ai-security-scanner application update. Existing local cases and historical provenance remain intact.",
    releaseNotes: [],
  };
}

async function regularFiles(directory, root = directory) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const candidate = path.join(directory, entry.name);
    const metadata = await lstat(candidate);
    if (metadata.isSymbolicLink()) {
      throw new Error(`release artifacts contain a symlink: ${candidate}`);
    }
    if (metadata.isDirectory()) {
      files.push(...(await regularFiles(candidate, root)));
    } else if (metadata.isFile()) {
      files.push({
        absolute: candidate,
        relative: toPosix(path.relative(root, candidate)),
        bytes: metadata.size,
      });
    } else {
      throw new Error(`release artifacts contain a special file: ${candidate}`);
    }
  }
  return files;
}

const RUNTIME_EVIDENCE_SUFFIXES = ["manifest.json", "cyclonedx.json", "spdx.json", "NOTICES.txt"];

function runtimeReleaseFiles(platform) {
  const files = RUNTIME_EVIDENCE_SUFFIXES.map((suffix) => `managed-runtime-${platform}.${suffix}`);
  if (platform === "windows-x86_64") {
    files.push(runtimeArchiveName(platform));
  }
  return files;
}

async function verifyRuntimeEvidence(directory, platform) {
  const prefix = `managed-runtime-${platform}`;
  const manifestPath = path.join(directory, `${prefix}.manifest.json`);
  const manifest = await readJson(manifestPath);
  const manifestSha256 = await sha256File(manifestPath);
  const cyclonedx = await readJson(path.join(directory, `${prefix}.cyclonedx.json`));
  const spdx = await readJson(path.join(directory, `${prefix}.spdx.json`));
  const notices = await readFile(path.join(directory, `${prefix}.NOTICES.txt`), "utf8");
  assert(manifest.schema_version === "3", `${prefix} has an unsupported manifest schema`);
  assert(
    manifest.management_contract_revision === "2026-08-29.1",
    `${prefix} has the wrong management contract revision`,
  );
  assert(Array.isArray(manifest.files) && manifest.files.length > 0, `${prefix} has no file inventory`);
  assert(Array.isArray(manifest.targets) && manifest.targets.length > 0, `${prefix} has no target inventory`);
  assert(Array.isArray(manifest.components) && manifest.components.length > 0, `${prefix} has no components`);
  const coveredFiles = new Set();
  const coveredDownloads = new Set();
  for (const component of manifest.components) {
    assert(component.id && component.version && component.source_revision, `${prefix} component identity is incomplete`);
    assert(component.license_spdx && component.repository_url, `${prefix} component license/source is incomplete`);
    assert(notices.includes(component.name) && notices.includes(component.license_spdx), `${prefix} notices omit ${component.id}`);
    if (/GPL-/u.test(component.license_spdx)) {
      assert(
        component.source_archive?.url && component.source_archive?.sha256 && component.source_archive?.size_bytes,
        `${prefix} GPL component ${component.id} has no exact corresponding-source archive`,
      );
    }
    for (const artifact of component.artifacts ?? []) {
      if (artifact.delivery === "bundled_file") coveredFiles.add(artifact.locator);
      if (artifact.delivery === "runtime_download") coveredDownloads.add(artifact.locator);
    }
  }
  assert(manifest.files.every((file) => coveredFiles.has(file.path)), `${prefix} leaves a bundled file unattributed`);
  assert(manifest.targets.every((target) => coveredDownloads.has(target.machine_image.url)), `${prefix} leaves a runtime download unattributed`);
  assert(
    cyclonedx.bomFormat === "CycloneDX" && cyclonedx.components?.length === manifest.components.length,
    `${prefix} CycloneDX inventory does not match its manifest`,
  );
  const runtimeProperties = new Map(
    (cyclonedx.metadata?.properties ?? []).map((property) => [
      property.name,
      property.value,
    ]),
  );
  assert(
    runtimeProperties.get("ai-security-scanner:manifest-sha256") === manifestSha256 &&
      runtimeProperties.get("ai-security-scanner:management-contract-revision") ===
        manifest.management_contract_revision,
    `${prefix} CycloneDX metadata does not bind its manifest and management contract`,
  );
  assert(
    spdx.spdxVersion === "SPDX-2.3" && spdx.packages?.length === manifest.components.length,
    `${prefix} SPDX inventory does not match its manifest`,
  );
  assert(
    spdx.documentNamespace?.endsWith(`/${manifestSha256}`) &&
      notices.includes(`Manifest SHA-256: ${manifestSha256}`) &&
      notices.includes(
        `Management contract revision: ${manifest.management_contract_revision}`,
      ),
    `${prefix} release provenance does not bind its exact manifest identity`,
  );
  if (platform === "windows-x86_64") {
    const archivePath = path.join(directory, runtimeArchiveName(platform));
    const archiveMetadata = await regularFileIfPresent(archivePath);
    assert(archiveMetadata && archiveMetadata.size > 0, `${prefix} has no runtime archive`);
    await verifyRuntimeArchive({ archive: archivePath, manifestSha256 });
  }
  return manifest.components.map((component) => ({ ...component, platform }));
}

function enrichSboms(cyclonedx, spdx, sidecars, runtimeComponents, version) {
  assert(Array.isArray(cyclonedx.components), "CycloneDX SBOM has no components array");
  assert(Array.isArray(spdx.packages), "SPDX SBOM has no packages array");
  if (!Array.isArray(spdx.relationships)) {
    spdx.relationships = [];
  }
  for (const sidecar of sidecars) {
    const purl = `pkg:cargo/ai-security-scanner@${version}?binary=${sidecar.binaryName}&platform=${sidecar.platform}`;
    cyclonedx.components.push({
      type: "application",
      "bom-ref": purl,
      name: sidecar.binaryName,
      version,
      hashes: [{ alg: "SHA-256", content: sidecar.sha256 }],
      licenses: [{ license: { id: "Apache-2.0" } }],
      properties: [
        { name: "ai-security-scanner:platform", value: sidecar.platform },
        { name: "ai-security-scanner:release-file", value: sidecar.releaseFile },
        { name: "ai-security-scanner:installed-sibling-name", value: sidecar.installedSiblingName },
        { name: "ai-security-scanner:sidecar-role", value: sidecar.role },
      ],
    });
    const spdxId = `SPDXRef-Package-${sidecar.binaryName}-${sidecar.platform}`;
    spdx.packages.push({
      SPDXID: spdxId,
      name: `${sidecar.binaryName}-${sidecar.platform}`,
      versionInfo: version,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      checksums: [{ algorithm: "SHA256", checksumValue: sidecar.sha256 }],
      licenseConcluded: "Apache-2.0",
      licenseDeclared: "Apache-2.0",
      copyrightText: "Copyright 2026 Ted Huang and ai-security-scanner contributors",
      primaryPackagePurpose: "APPLICATION",
      externalRefs: [
        {
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: purl,
        },
      ],
      summary: `First-party ${sidecar.role} installed beside the desktop executable for ${sidecar.platform}.`,
    });
    spdx.relationships.push({
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: spdxId,
    });
  }
  for (const component of runtimeComponents) {
    const purl = `pkg:generic/${encodeURIComponent(component.id)}@${encodeURIComponent(component.version)}?platform=${encodeURIComponent(component.platform)}`;
    cyclonedx.components.push({
      type: "application",
      "bom-ref": purl,
      name: component.name,
      version: component.version,
      licenses: [{ expression: component.license_spdx }],
      externalReferences: [{ type: "vcs", url: `${component.repository_url}/tree/${component.source_revision}` }],
      properties: [
        { name: "ai-security-scanner:platform", value: component.platform },
        { name: "ai-security-scanner:relationship", value: component.relationship },
        ...component.artifacts.map((artifact) => ({
          name: `ai-security-scanner:runtime-artifact:${artifact.delivery}:${artifact.locator}`,
          value: `sha256:${artifact.sha256};bytes:${artifact.size_bytes}`,
        })),
      ],
    });
    const spdxId = `SPDXRef-Runtime-${component.id}-${component.platform}`.replace(/[^A-Za-z0-9.-]/gu, "-");
    spdx.packages.push({
      SPDXID: spdxId,
      name: `${component.name}-${component.platform}`,
      versionInfo: component.version,
      downloadLocation: `${component.repository_url}/tree/${component.source_revision}`,
      filesAnalyzed: false,
      licenseConcluded: component.license_spdx,
      licenseDeclared: component.license_spdx,
      copyrightText: "NOASSERTION",
      primaryPackagePurpose: "APPLICATION",
      externalRefs: [{
        referenceCategory: "PACKAGE-MANAGER",
        referenceType: "purl",
        referenceLocator: purl,
      }],
      summary: `${component.relationship}; exact artifacts are recorded in the platform runtime manifest.`,
    });
    spdx.relationships.push({
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: spdxId,
    });
  }
}

async function regularFileIfPresent(file) {
  try {
    const metadata = await lstat(file);
    return metadata.isFile() && !metadata.isSymbolicLink() ? metadata : null;
  } catch (error) {
    if (error && typeof error === "object" && error.code === "ENOENT") return null;
    throw error;
  }
}

function isFlatReleaseName(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    !/[\0\r\n]/u.test(value) &&
    value !== "." &&
    value !== ".." &&
    path.posix.basename(value) === value &&
    path.win32.basename(value) === value
  );
}

async function readCandidatePlatformManifest(input, platform, version, tag, commit) {
  const name = `installers-${platform}.json`;
  if (!(await regularFileIfPresent(path.join(input, name)))) return null;
  const manifest = await readJson(path.join(input, name));
  assert(manifest.schemaVersion === 2, `${name} has the wrong schema version`);
  assert(manifest.product === "ai-security-scanner", `${name} has the wrong product`);
  assert(manifest.version === version && manifest.tag === tag, `${name} version/tag mismatch`);
  assert(manifest.sourceCommit === commit && manifest.platform === platform, `${name} release identity mismatch`);
  assert(Array.isArray(manifest.installers), `${name} has no installer records`);
  assert(Array.isArray(manifest.auxiliaryExecutables), `${name} has no companion records`);
  assert(Array.isArray(manifest.updaters), `${name} has no updater records array`);
  assert(Array.isArray(manifest.updaterFailures), `${name} has no optional-updater failure records array`);
  const releasedInstallerTypes = platformContract(platform).installerTypes;
  assert(
    Array.isArray(manifest.requestedBundleTypes) &&
      JSON.stringify([...manifest.requestedBundleTypes].sort()) ===
        JSON.stringify([...releasedInstallerTypes].sort()),
    `${name} requested installer matrix is invalid`,
  );
  assert(
    Array.isArray(manifest.availableBundleTypes) && manifest.availableBundleTypes.length > 0 &&
      new Set(manifest.availableBundleTypes).size === manifest.availableBundleTypes.length &&
      manifest.availableBundleTypes.every((installerType) => releasedInstallerTypes.includes(installerType)),
    `${name} available installer matrix is invalid`,
  );
  return manifest;
}

async function verifyCompanionEvidence(input, platform, manifest) {
  const expected = [
    ["managed-egress-gateway", "ai-security-scanner-egress-gateway"],
    ["isolated-bootstrap-broker", "ai-security-scanner-bootstrap-broker"],
    ["local-casework-cli", "ai-security-scanner-cli"],
  ];
  assert(manifest.auxiliaryExecutables.length === expected.length, `${platform} companion evidence is incomplete`);
  for (const [index, sidecar] of manifest.auxiliaryExecutables.entries()) {
    const [role, binaryName] = expected[index];
    assert(sidecar.role === role && sidecar.binaryName === binaryName, `${platform} companion identity is invalid`);
    assert(isFlatReleaseName(sidecar.releaseFile), `${platform} companion filename is invalid`);
    const metadata = await regularFileIfPresent(path.join(input, sidecar.releaseFile));
    assert(metadata && metadata.size === sidecar.bytes, `${platform}/${sidecar.releaseFile} companion bytes are invalid`);
    assert((await sha256File(path.join(input, sidecar.releaseFile))) === sidecar.sha256, `${platform}/${sidecar.releaseFile} companion digest is invalid`);
  }
  return manifest.auxiliaryExecutables.map((sidecar) => ({ ...sidecar, platform }));
}

async function verifyUpdaterForInstaller(input, platform, installerType, manifest, updaterPublicKey) {
  try {
    const updaterType = platform === "macos-universal" && installerType === "dmg" ? "app" : installerType;
    const layout = updaterLayoutsFor(platform).find(({ bundleType }) => bundleType === updaterType);
    if (!layout) return null;
    if (typeof updaterPublicKey !== "string" || updaterPublicKey.length < 64) return null;
    const matches = manifest.updaters.filter((record) =>
      record && typeof record === "object" && !Array.isArray(record) && record.bundleType === updaterType,
    );
    if (matches.length !== 1) return null;
    const updater = matches[0];
    if (JSON.stringify(updater.targetKeys) !== JSON.stringify(layout.targetKeys)) return null;
    for (const field of ["payloadFile", "signatureFile"]) {
      if (!isFlatReleaseName(updater[field])) return null;
    }
    if (
      !Number.isSafeInteger(updater.payloadBytes) || updater.payloadBytes <= 0 ||
      !Number.isSafeInteger(updater.signatureBytes) || updater.signatureBytes <= 0 ||
      !/^[0-9a-f]{64}$/u.test(updater.payloadSha256) ||
      !/^[0-9a-f]{64}$/u.test(updater.signatureSha256) ||
      typeof updater.signature !== "string"
    ) return null;
    const payloadMetadata = await regularFileIfPresent(path.join(input, updater.payloadFile));
    const signatureMetadata = await regularFileIfPresent(path.join(input, updater.signatureFile));
    if (
      !payloadMetadata || payloadMetadata.size !== updater.payloadBytes ||
      !signatureMetadata || signatureMetadata.size !== updater.signatureBytes ||
      (await sha256File(path.join(input, updater.payloadFile))) !== updater.payloadSha256 ||
      (await sha256File(path.join(input, updater.signatureFile))) !== updater.signatureSha256
    ) return null;
    const signature = (await readFile(path.join(input, updater.signatureFile), "utf8")).trim();
    if (signature !== updater.signature) return null;
    verifyUpdaterSignatures(updaterPublicKey, [{
      payload: path.join(input, updater.payloadFile),
      signature: path.join(input, updater.signatureFile),
    }]);
    return updater;
  } catch {
    return null;
  }
}

function unavailable(installer, reason) {
  installer.availability = "not-offered";
  installer.reason = reason;
  installer.artifact = null;
}

export function finalizedUpdaterPlatforms(selections, tag) {
  const platforms = {};
  for (const { updater } of selections.filter(({ updater }) => updater)) {
    const url = `https://github.com/${UPDATER_DOWNLOAD_REPOSITORY}/releases/download/${tag}/${encodeURIComponent(updater.payloadFile)}`;
    for (const target of updater.targetKeys) {
      assert(!platforms[target], `duplicate updater target key: ${target}`);
      platforms[target] = { url, signature: updater.signature };
    }
  }
  return platforms;
}

async function scopedFinalizeMain() {
  const args = parseArgs(process.argv.slice(2));
  const input = path.resolve(requireString(args, "input"));
  const output = path.resolve(requireString(args, "out"));
  assert(input !== output, "--input and --out must be different directories");
  const version = requireString(args, "version");
  const tag = requireString(args, "tag");
  const commit = requireString(args, "commit");
  const publicationMode = requireString(args, "publication-mode");
  assert(isSemver(version) && tag === `v${version}` && /^[0-9a-f]{40}$/u.test(commit), "release identity is malformed or inconsistent");
  assert(PUBLICATION_MODES.has(publicationMode), "publication mode must be commit-bound-qc or public-github-release");
  const outputMetadata = await regularFileIfPresent(output);
  assert(!outputMetadata, "release output must be a directory, not a file");
  try {
    assert((await readdir(output)).length === 0, "release output directory must start empty");
  } catch (error) {
    if (!error || typeof error !== "object" || error.code !== "ENOENT") throw error;
  }

  const metadata = await readJson(path.join(input, "release-metadata.json"));
  validateReleaseMetadataV3(metadata, {
    releaseState: "prepared",
    version,
    tag,
    sourceCommit: commit,
    publicationMode,
  });
  const packageJson = await readJson(
    path.resolve(args.get("package-json") ?? path.join(PROJECT_ROOT, "package.json")),
  );
  assert(
    metadata.releaseChannel === packageJson.release?.channel &&
      metadata.stableTarget === packageJson.release?.target,
    "release metadata publication channel does not match the source package",
  );
  const tauriConfigPath = path.resolve(args.get("tauri-config") ?? path.join(PROJECT_ROOT, "src-tauri", "tauri.conf.json"));
  const tauriConfig = await readJson(tauriConfigPath);
  const updaterPublicKey = tauriConfig.plugins?.updater?.pubkey;

  let externalEvidence = null;
  const hasExternalEvidenceReceipt = Boolean(
    await regularFileIfPresent(path.join(input, WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE)),
  );
  const expectedExternalImporter = externalEvidenceImporterFromArgs(args, hasExternalEvidenceReceipt);
  if (hasExternalEvidenceReceipt) {
    externalEvidence = await verifyMaterializedWindowsExternalEvidence({
      directory: input,
      expectedImporter: expectedExternalImporter,
    });
    assert(
      externalEvidence.receipt.releaseIdentity.version === version &&
        externalEvidence.receipt.releaseIdentity.tag === tag &&
        externalEvidence.receipt.releaseIdentity.sourceCommit === commit &&
        externalEvidence.receipt.releaseIdentity.releaseChannel === metadata.releaseChannel &&
        externalEvidence.receipt.releaseIdentity.publicationMode === publicationMode,
      "protected external evidence belongs to a different release identity",
    );
  }

  const finalized = structuredClone(metadata);
  finalized.releaseState = "finalized";
  const selections = [];
  const rejectionMessages = [];
  for (const platformRecord of finalized.distribution.platforms) {
    if (platformRecord.availability === "not-offered") continue;
    let manifest;
    try {
      manifest = await readCandidatePlatformManifest(input, platformRecord.platform, version, tag, commit);
    } catch (error) {
      manifest = null;
      rejectionMessages.push(`${platformRecord.platform}: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!manifest) {
      platformRecord.availability = "not-offered";
      platformRecord.reason = "platform-build-unavailable-or-invalid";
      for (const installer of platformRecord.installers) unavailable(installer, "platform-build-unavailable-or-invalid");
      continue;
    }
    let shared;
    try {
      shared = {
        sidecars: await verifyCompanionEvidence(input, platformRecord.platform, manifest),
        runtimeComponents: await verifyRuntimeEvidence(input, platformRecord.platform),
      };
    } catch (error) {
      rejectionMessages.push(`${platformRecord.platform}: ${error instanceof Error ? error.message : String(error)}`);
      platformRecord.availability = "not-offered";
      platformRecord.reason = "platform-shared-evidence-invalid";
      for (const installer of platformRecord.installers) unavailable(installer, "platform-shared-evidence-invalid");
      continue;
    }
    for (const installerSupport of platformRecord.installers) {
      const qualificationName = `platform-qualification-${platformRecord.platform}-${installerSupport.installerType}.json`;
      if (!(await regularFileIfPresent(path.join(input, qualificationName)))) {
        unavailable(installerSupport, "technical-qualification-not-observed");
        continue;
      }
      const installers = manifest.installers.filter((record) =>
        record && typeof record === "object" && !Array.isArray(record) &&
          record.bundleType === installerSupport.installerType,
      );
      if (installers.length !== 1) {
        unavailable(installerSupport, "qualified-installer-artifact-missing-or-ambiguous");
        continue;
      }
      const installer = installers[0];
      if (
        !isFlatReleaseName(installer.file) ||
        !Number.isSafeInteger(installer.bytes) || installer.bytes <= 0 ||
        !/^[0-9a-f]{64}$/u.test(installer.sha256)
      ) {
        unavailable(installerSupport, "qualified-installer-filename-invalid");
        rejectionMessages.push(
          `${platformRecord.platform}/${installerSupport.installerType}: qualified installer record is invalid`,
        );
        continue;
      }
      let installerBytesValid = false;
      try {
        const installerMetadata = await regularFileIfPresent(path.join(input, installer.file));
        installerBytesValid = Boolean(
          installerMetadata && installerMetadata.size === installer.bytes &&
            (await sha256File(path.join(input, installer.file))) === installer.sha256,
        );
      } catch (error) {
        rejectionMessages.push(
          `${platformRecord.platform}/${installerSupport.installerType}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      if (!installerBytesValid) {
        unavailable(installerSupport, "qualified-installer-bytes-invalid");
        rejectionMessages.push(
          `${platformRecord.platform}/${installerSupport.installerType}: qualified installer bytes are invalid`,
        );
        continue;
      }
      let qualification;
      try {
        qualification = await verifyPlatformQualificationFile(path.join(input, qualificationName), {
          platform: platformRecord.platform,
          installerType: installerSupport.installerType,
          version,
          tag,
          commit,
          releaseChannel: metadata.releaseChannel,
          releaseDirectory: input,
        });
      } catch (error) {
        rejectionMessages.push(`${platformRecord.platform}/${installerSupport.installerType}: ${error instanceof Error ? error.message : String(error)}`);
        unavailable(installerSupport, "technical-qualification-invalid");
        continue;
      }
      const identity = {
        platform: platformRecord.platform,
        installerType: installerSupport.installerType,
        version,
        tag,
        commit,
      };
      let dataPreservationEvidence = null;
      const acceptedExternalEvidence =
        externalEvidence &&
          platformRecord.platform === "windows-x86_64" &&
          installerSupport.installerType === "nsis" &&
          JSON.stringify(externalEvidence.receipt.artifact) === JSON.stringify({
            file: installer.file,
            bytes: installer.bytes,
            sha256: installer.sha256,
          })
          ? externalEvidence.receipt
          : null;
      const installedAppLifecycleEvidence = acceptedExternalEvidence?.windowsLifecycle ?? null;
      const acceptedExternalEvidenceReceiptFile = acceptedExternalEvidence
        ? {
            path: WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE,
            bytes: (await regularFileIfPresent(path.join(input, WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE))).size,
            sha256: await sha256File(path.join(input, WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE)),
          }
        : null;
      if (
        platformRecord.platform === "windows-x86_64" &&
        installerSupport.installerType === "nsis"
      ) {
        try {
          dataPreservationEvidence = await verifyWindowsNsisSupportingDataPreservationEvidence({
            root: input,
            artifactDirectory: input,
            version,
            tag,
            commit,
          });
        } catch (error) {
          rejectionMessages.push(
            `${platformRecord.platform}/${installerSupport.installerType} data preservation: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
      }
      const humanName = `human-path-qualification-${platformRecord.platform}-${installerSupport.installerType}.json`;
      let humanEvidence = null;
      try {
        if (acceptedExternalEvidence?.humanPath?.path === humanName) {
          humanEvidence = await verifyBoundArtifactEvidenceFile(path.join(input, humanName), {
            ...identity,
            artifact: installer,
            evidenceType: "beginner-human-path",
            label: humanName,
          });
        } else if (await regularFileIfPresent(path.join(input, humanName))) {
          rejectionMessages.push(`${humanName}: ignored because it has no matching protected import receipt`);
        }
      } catch (error) {
        rejectionMessages.push(`${humanName}: ${error instanceof Error ? error.message : String(error)}`);
      }
      const signingName = `os-signing-${platformRecord.platform}-${installerSupport.installerType}.json`;
      // A generic external import may retain an exact NotSigned observation, but
      // only a separately reviewed protected signing producer/publisher policy
      // may create OS-signing promotion evidence. No such policy is configured.
      const signingEvidence = null;
      const notarizationName = `notarization-${platformRecord.platform}-${installerSupport.installerType}.json`;
      let notarizationEvidence = null;
      if (
        platformRecord.platform === "macos-universal" &&
        await regularFileIfPresent(path.join(input, notarizationName))
      ) {
        try {
          notarizationEvidence = await verifyBoundArtifactEvidenceFile(path.join(input, notarizationName), {
            ...identity,
            artifact: installer,
            evidenceType: "apple-notarization",
            label: notarizationName,
          });
        } catch (error) {
          rejectionMessages.push(`${notarizationName}: ${error instanceof Error ? error.message : String(error)}`);
        }
      }
      const updater = await verifyUpdaterForInstaller(
        input,
        platformRecord.platform,
        installerSupport.installerType,
        manifest,
        updaterPublicKey,
      );
      const limitations = [];
      if (!humanEvidence) limitations.push("beginner-human-path-not-observed");
      if (!signingEvidence) limitations.push("operating-system-signing-not-configured");
      if (platformRecord.platform === "windows-x86_64") {
        if (installedAppLifecycleEvidence?.summary?.state === "partial") {
          limitations.push("windows-lifecycle-partial");
        } else if (installedAppLifecycleEvidence?.summary?.state === "failed") {
          limitations.push("windows-lifecycle-failed");
        } else if (installedAppLifecycleEvidence?.summary?.state !== "verified") {
          limitations.push("windows-lifecycle-not-observed");
        }
        if (installerSupport.installerType === "nsis" && dataPreservationEvidence) {
          limitations.push("windows-data-preservation-fixtures-only");
        } else {
          limitations.push("windows-data-preservation-not-observed");
        }
      }
      if (platformRecord.platform === "macos-universal" && !notarizationEvidence) {
        limitations.push("apple-notarization-not-configured");
      }
      if (!updater) limitations.push("updater-not-offered-for-this-artifact");
      if (qualification.qualificationState === "installer_passed_runtime_not_observed") {
        limitations.push("managed-runtime-not-observed-on-qualification-host");
      }
      installerSupport.availability = "offered";
      installerSupport.reason = null;
      installerSupport.artifact = {
        file: installer.file,
        bytes: installer.bytes,
        sha256: installer.sha256,
        technicalQualification: {
          state: qualification.qualificationState === "passed"
            ? "passed"
            : "installer-passed-runtime-not-observed",
          evidenceFile: qualificationName,
          reason: null,
        },
        humanPath: humanEvidence
          ? { state: "verified", evidenceFile: humanName, reason: null }
          : { state: "not-observed", evidenceFile: null, reason: "exact-candidate-beginner-path-not-observed" },
        operatingSystemSigning: signingEvidence
          ? { state: "verified", evidenceFile: signingName, reason: null }
          : { state: "not-configured", evidenceFile: null, reason: "artifact-has-no-verified-operating-system-signature" },
        notarization: platformRecord.platform === "macos-universal"
          ? notarizationEvidence
            ? { state: "verified", evidenceFile: notarizationName, reason: null }
            : { state: "not-configured", evidenceFile: null, reason: "artifact-has-no-verified-apple-notarization" }
          : { state: "not-applicable", evidenceFile: null, reason: "apple-notarization-does-not-apply" },
        windowsLifecycle: platformRecord.platform !== "windows-x86_64"
          ? { state: "not-applicable", evidenceFiles: [], reason: "Windows lifecycle does not apply" }
          : installedAppLifecycleEvidence &&
              installedAppLifecycleEvidence.summary.state !== "not-observed" &&
              installedAppLifecycleEvidence.records.length > 0
            ? {
                state: installedAppLifecycleEvidence.summary.state,
                evidenceFiles: [
                  acceptedExternalEvidenceReceiptFile,
                  ...installedAppLifecycleEvidence.records.map(({ path: evidencePath, bytes, sha256 }) => ({
                    path: evidencePath,
                    bytes,
                    sha256,
                  })),
                ],
                reason: installedAppLifecycleEvidence.summary.state === "verified"
                  ? null
                  : `external-installed-app-lifecycle-${installedAppLifecycleEvidence.summary.state}`,
              }
            : {
              state: "not-observed",
              evidenceFiles: [],
              reason: installerSupport.installerType === "msi"
                ? "equivalent-msi-lifecycle-not-observed"
                : "real-installed-app-localhost-lifecycle-not-observed",
            },
        windowsDataPreservation: platformRecord.platform !== "windows-x86_64"
          ? { state: "not-applicable", evidenceFiles: [], reason: "Windows data preservation does not apply" }
          : installerSupport.installerType === "nsis" && dataPreservationEvidence
            ? dataPreservationEvidence
            : {
                state: "not-observed",
                evidenceFiles: [],
                reason: installerSupport.installerType === "msi"
                  ? "equivalent-msi-data-preservation-not-observed"
                  : "exact-current-candidate-nsis-data-preservation-not-observed",
              },
        updater: updater
          ? {
              state: "signed",
              payloadFile: updater.payloadFile,
              signatureFile: updater.signatureFile,
              targetKeys: [...updater.targetKeys],
              reason: null,
            }
          : {
              state: "not-offered",
              payloadFile: null,
              signatureFile: null,
              targetKeys: [],
              reason: "no-valid-artifact-scoped-updater",
            },
        provenanceAttestation: provenanceForArtifact(publicationMode),
        knownLimitations: limitations,
      };
      if (acceptedExternalEvidence) {
        verifyFinalizedWindowsExternalEvidenceOutcomes({
          receipt: acceptedExternalEvidence,
          receiptFile: acceptedExternalEvidenceReceiptFile,
          humanPath: installerSupport.artifact.humanPath,
          windowsLifecycle: installerSupport.artifact.windowsLifecycle,
        });
      }
      selections.push({
        platform: platformRecord.platform,
        installerType: installerSupport.installerType,
        installer,
        qualificationName,
        humanName: humanEvidence ? humanName : null,
        signingName: signingEvidence ? signingName : null,
        notarizationName: notarizationEvidence ? notarizationName : null,
        dataPreservationFiles: dataPreservationEvidence?.evidenceFiles ?? [],
        externalEvidenceFiles: acceptedExternalEvidence
          ? [
              RELEASE_CANDIDATE_LOCK_FILE,
              WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE,
              ...(acceptedExternalEvidence.unsignedSigningObservation
                ? [WINDOWS_UNSIGNED_SIGNING_OBSERVATION_FILE]
                : []),
              ...acceptedExternalEvidence.windowsLifecycle.records.map(({ path: evidencePath }) => evidencePath),
            ]
          : [],
        updater,
        manifest,
        shared,
      });
    }
    const offered = platformRecord.installers.filter(({ availability }) => availability === "offered");
    platformRecord.availability = offered.length > 0 ? "offered" : "not-offered";
    platformRecord.reason = offered.length > 0 ? null : "no-qualified-installer-artifact";
  }
  assert(selections.length > 0, `no releasable installer artifact remains (${rejectionMessages.join(" | ")})`);
  assert(
    !externalEvidence || selections.some(({ externalEvidenceFiles }) =>
      externalEvidenceFiles.includes(WINDOWS_EXTERNAL_EVIDENCE_RECEIPT_FILE)),
    "protected external evidence was not bound to an offered Windows NSIS artifact",
  );
  validateReleaseMetadataV3(finalized, { releaseState: "finalized" });

  await mkdir(output, { recursive: true });
  const copied = new Map();
  const copySelected = async (name) => {
    assert(typeof name === "string" && name === toPosix(name), `release file path is not canonical POSIX: ${String(name)}`);
    assertSafeRelativePath(name);
    const source = path.join(input, name);
    const metadata_ = await regularFileIfPresent(source);
    assert(metadata_ && metadata_.size > 0, `selected release file is missing: ${name}`);
    const digest = await sha256File(source);
    if (copied.has(name)) {
      assert(copied.get(name) === digest, `selected release filename collision: ${name}`);
      return;
    }
    const destination = path.join(output, name);
    await mkdir(path.dirname(destination), { recursive: true });
    await copyFile(source, destination);
    copied.set(name, digest);
  };
  const cyclonedxName = `ai-security-scanner-${version}.cyclonedx.json`;
  const spdxName = `ai-security-scanner-${version}.spdx.json`;
  for (const name of [
    "THIRD_PARTY_NOTICES.txt",
    "ENGINE_NOTICES.md",
    "ENGINE_NOTICES.json",
    "LICENSE.txt",
    cyclonedxName,
    spdxName,
  ]) await copySelected(name);

  const expectedScanPack = await incidentScanPackForRelease(version, commit);
  if (expectedScanPack) {
    const pack = await readJson(path.join(input, "incident-scan-pack.json"));
    assert(pack.release_tag === tag && JSON.stringify(pack) === JSON.stringify(expectedScanPack),
      "incident scan pack differs from the exact release source or report contract");
    await copySelected("incident-scan-pack.json");
    await copySelected("INCIDENT_SCAN_PACK.md");
  }

  const includedPlatforms = new Map();
  for (const selection of selections) {
    const platform = includedPlatforms.get(selection.platform) ?? {
      installers: [], sidecars: selection.shared.sidecars, updaters: [], runtimeComponents: selection.shared.runtimeComponents,
    };
    platform.installers.push(selection.installer);
    if (selection.updater && !platform.updaters.some(({ bundleType }) => bundleType === selection.updater.bundleType)) {
      platform.updaters.push(selection.updater);
    }
    includedPlatforms.set(selection.platform, platform);
    await copySelected(selection.installer.file);
    await copySelected(selection.qualificationName);
    for (const name of [selection.humanName, selection.signingName, selection.notarizationName].filter(Boolean)) {
      await copySelected(name);
    }
    for (const name of selection.externalEvidenceFiles) await copySelected(name);
    for (const dataPreservationFile of selection.dataPreservationFiles) {
      assert(
        (await sha256File(path.join(input, dataPreservationFile.path))) === dataPreservationFile.sha256,
        `data-preservation evidence changed before copy: ${dataPreservationFile.path}`,
      );
      await copySelected(dataPreservationFile.path);
    }
    if (selection.updater) {
      await copySelected(selection.updater.payloadFile);
      await copySelected(selection.updater.signatureFile);
    }
  }
  for (const [platform, records] of includedPlatforms) {
    const runtimeFiles = runtimeReleaseFiles(platform);
    for (const sidecar of records.sidecars) await copySelected(sidecar.releaseFile);
    for (const name of runtimeFiles) await copySelected(name);
    const sourceManifestSha256 = await sha256File(path.join(input, `installers-${platform}.json`));
    const filteredManifestName = `installers-${platform}.json`;
    await writeJsonAtomic(path.join(output, filteredManifestName), {
      schemaVersion: 3,
      product: "ai-security-scanner",
      version,
      tag,
      sourceCommit: commit,
      platform,
      artifactScoped: true,
      sourceManifestSha256,
      installers: records.installers,
      auxiliaryExecutables: records.sidecars.map(({ platform: _platform, ...sidecar }) => sidecar),
      updaters: records.updaters,
    });
    copied.set(filteredManifestName, await sha256File(path.join(output, filteredManifestName)));
    const names = [...new Set([
      filteredManifestName,
      ...records.installers.map(({ file }) => file),
      ...records.sidecars.map(({ releaseFile }) => releaseFile),
      ...records.updaters.flatMap(({ payloadFile, signatureFile }) => [payloadFile, signatureFile]),
      ...runtimeFiles,
    ])].sort();
    const lines = [];
    for (const name of names) lines.push(`${await sha256File(path.join(output, name))}  ${name}`);
    await writeTextAtomic(path.join(output, `SHA256SUMS-${platform}.txt`), `${lines.join("\n")}\n`);
  }

  const cyclonedx = await readJson(path.join(output, cyclonedxName));
  const spdx = await readJson(path.join(output, spdxName));
  const sidecars = [...includedPlatforms.values()].flatMap(({ sidecars }) => sidecars);
  const runtimeComponents = [...includedPlatforms.values()].flatMap(({ runtimeComponents }) => runtimeComponents);
  enrichSboms(cyclonedx, spdx, sidecars, runtimeComponents, version);
  await writeJsonAtomic(path.join(output, cyclonedxName), cyclonedx);
  await writeJsonAtomic(path.join(output, spdxName), spdx);
  await writeJsonAtomic(path.join(output, "release-metadata.json"), finalized);

  await writeJsonAtomic(path.join(output, "latest.json"), {
    version,
    tag,
    notes: releaseCopyFor(version).updaterNotes,
    pub_date: metadata.sourceDate,
    platforms: finalizedUpdaterPlatforms(selections, tag),
  });

  const offeredLines = finalized.distribution.platforms.flatMap((platform) =>
    platform.installers
      .filter(({ availability }) => availability === "offered")
      .map(({ installerType, artifact }) =>
        `- ${platform.platform} / ${installerType}: ${artifact.file}; technical qualification ${artifact.technicalQualification.state}; beginner human path ${artifact.humanPath.state}.`),
  );
  const unavailableLines = finalized.distribution.platforms.flatMap((platform) =>
    platform.installers
      .filter(({ availability }) => availability === "not-offered")
      .map(({ installerType, reason }) => `- ${platform.platform} / ${installerType}: not offered (${reason}).`),
  );
  const distributionVerification = publicationMode === "public-github-release"
    ? "Verify the selected file against SHA256SUMS.txt and its artifact-specific public provenance before installing."
    : "These are commit-bound QC artifacts, not a public release; public provenance has not been created.";
  const offeredWindowsInstallers =
    publicationMode === "public-github-release" &&
    finalized.distribution.platforms
      .find(({ platform }) => platform === "windows-x86_64")
      ?.installers.filter(({ availability }) => availability === "offered");
  const windowsPackageRecord = offeredWindowsInstallers?.length > 0
    ? [
        "## Windows package record",
        "",
        metadata.releaseChannel === "prerelease"
          ? "This prerelease includes unsigned Windows installers for public testing. Windows may show an Unknown publisher warning."
          : "The Windows installers in this stable release are not code-signed. Windows may show an Unknown publisher warning, and Microsoft Defender SmartScreen may warn on first run.",
        "",
        ...offeredWindowsInstallers.map(({ installerType, artifact }) => {
          const limitations = [];
          if (artifact.operatingSystemSigning.state !== "verified") limitations.push("Authenticode not verified");
          if (artifact.humanPath.state !== "verified") limitations.push("exact-candidate beginner path not observed");
          if (artifact.windowsLifecycle.state === "partial") limitations.push("installed-app lifecycle partial");
          else if (artifact.windowsLifecycle.state === "failed") limitations.push("installed-app lifecycle failed");
          else if (artifact.windowsLifecycle.state !== "verified") limitations.push("installed-app lifecycle not observed");
          if (artifact.windowsDataPreservation.state === "not-observed") {
            limitations.push("data-preservation path not observed");
          } else if (artifact.windowsDataPreservation.state === "supporting-data-preservation-only") {
            limitations.push("data-preservation fixtures only");
          }
          return `- ${installerType.toUpperCase()}: ${limitations.join("; ")}.`;
        }),
        "",
      ]
    : [];
  await writeTextAtomic(path.join(output, "RELEASE_NOTES.md"), [
    `# ai-security-scanner ${version}`,
    "",
    `Source: \`${commit}\``,
    "",
    ...releaseCopyFor(version).releaseNotes,
    "Artifacts offered by this finalized set:",
    ...offeredLines,
    "",
    "Not offered in this finalized set:",
    ...unavailableLines,
    "",
    distributionVerification,
    "Qualification, human-path observation, OS signing, notarization, updater availability,",
    "provenance requirements, and known limitations are recorded independently for every offered artifact",
    "in release-metadata.json. An absent platform never implies that it passed.",
    "",
    ...windowsPackageRecord,
  ].join("\n"));

  const beforeIndex = (await regularFiles(output))
    .filter((file) => file.relative !== "SHA256SUMS.txt" && file.relative !== "release-assets.json")
    .sort((left, right) => left.relative.localeCompare(right.relative));
  const fileRecords = [];
  const indexedPublicationNames = new Set();
  for (const file of beforeIndex) {
    const publishedName = publishedReleaseAssetName(file.relative);
    const foldedPublishedName = publishedName.toLowerCase();
    assert(
      !indexedPublicationNames.has(foldedPublishedName),
      `release index publication filename collision: ${publishedName}`,
    );
    indexedPublicationNames.add(foldedPublishedName);
    fileRecords.push({
      path: file.relative,
      publishedName,
      bytes: file.bytes,
      sha256: await sha256File(file.absolute),
    });
  }
  await writeJsonAtomic(path.join(output, "release-assets.json"), {
    schemaVersion: 3,
    product: "ai-security-scanner",
    version,
    tag,
    sourceCommit: commit,
    publicationMode,
    indexSelfExcluded: true,
    files: fileRecords,
  });
  const finalFiles = (await regularFiles(output))
    .filter((file) => file.relative !== "SHA256SUMS.txt")
    .sort((left, right) => left.relative.localeCompare(right.relative));
  const checksums = [];
  const checksumPublicationNames = new Set();
  for (const file of finalFiles) {
    const publishedName = publishedReleaseAssetName(file.relative);
    const foldedPublishedName = publishedName.toLowerCase();
    assert(
      !checksumPublicationNames.has(foldedPublishedName),
      `release checksum publication filename collision: ${publishedName}`,
    );
    checksumPublicationNames.add(foldedPublishedName);
    checksums.push(`${await sha256File(file.absolute)}  ${publishedName}`);
  }
  await writeTextAtomic(path.join(output, "SHA256SUMS.txt"), `${checksums.join("\n")}\n`);
  for (const message of rejectionMessages) process.stderr.write(`release tooling: excluded candidate: ${message}\n`);
  process.stdout.write(
    `Finalized ${selections.length} independently qualified installer artifact(s) across ${includedPlatforms.size} platform(s); absent or unqualified siblings remain explicit in release-metadata.json.\n`,
  );
}

if (path.resolve(process.argv[1] ?? "") === path.resolve(fileURLToPath(import.meta.url))) {
  runMain(scopedFinalizeMain);
}
