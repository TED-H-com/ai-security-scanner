# 發布紀錄

[English](README.md) · [文件](../README.zh-TW.md)

目前的桌面正式版是 [v0.9.1](v0.9.1.md#繁體中文)，2026 年 12 月 27 日發布，支援 Windows、macOS 與 Linux。初學者的預設入口是 AI 助手 skill，它透過固定來源 bootstrap 執行已發布的 v0.9.1 核心；桌面安裝檔是次要入口。先前的 AI 助手預覽版[技能預覽版 2](skill-v0.8.0-preview.2.md)（在 Linux x86_64 與 Windows x64 上透過 Codex 或 Claude Code，以已發布的 v0.8.0 核心執行 Gitleaks，檢查你核准的本機資料夾）仍保留為歷史預覽版。[預覽版 1](skill-v0.8.0-preview.1.md) 已被取代。見[公開內容與發布版本定義](../release-model.zh-TW.md)。

本目錄收錄歷史發布紀錄、實際交付觀察、產物參照與 schema，不是產品路線圖，也不代表後續原始碼變更已經出貨。

## 版本紀錄

- [v0.9.1 開箱即可使用的 NSIS 復原，並如實說明 Windows 程序啟動範圍](v0.9.1.md#繁體中文)：目前的桌面正式版，2026-12-27（[發布紀錄 JSON](v0.9.1-publication.json)）
- [v0.9.0 skill 工作流程與 Cloudflare 稽核、更安全的 Windows 程序啟動與 NSIS 復原](v0.9.0.md#繁體中文)：前一個桌面正式版，2026-12-26（[發布紀錄 JSON](v0.9.0-publication.json)）
- [v0.8.1 Windows 取消更可靠，清楚標示預覽功能](v0.8.1.md#繁體中文)：2026-12-24（[發布紀錄 JSON](v0.8.1-publication.json)）
- [v0.8.0 更快啟動、每次掃描只有一個最終結果、更安全的 Windows 程序處理](v0.8.0.md#繁體中文)：2026-12-23（[發布紀錄 JSON](v0.8.0-publication.json)）
- [技能預覽版 2（skill-v0.8.0-preview.2）](skill-v0.8.0-preview.2.md)：先前的 AI 助手預覽版，2026-12-23；以固定的 v0.8.0 核心在 Linux x86_64 與 Windows x64 上用 Gitleaks 檢查核准的本機資料夾（英文）
- [技能預覽版 1（skill-v0.8.0-preview.1）](skill-v0.8.0-preview.1.md)：已被取代，2026-12-22；相同的 Gitleaks 預覽，使用 v0.7.1 核心（英文）
- [v0.7.1 更安全的掃描目標與 Windows 掃描修正](v0.7.1.md#繁體中文)：2026-12-18
- [v0.7.0 報告保存與案件移轉](v0.7.0.md#繁體中文)：報告快照、完整私人案件封存與核心的前景執行支援
- [v0.6.2 Windows 網站掃描修正](v0.6.2.md#繁體中文)
- [v0.6.1 安全性更新](v0.6.1.md#繁體中文)
- [v0.6.0 上游引擎與執行環境更新](v0.6.0.md#繁體中文)
- [v0.5.3 10/21 事件掃描包](v0.5.3.md#繁體中文)
- [v0.5.2 上游引擎更新](v0.5.2.zh-TW.md) · [日本語](v0.5.2.ja.md) · [English](v0.5.2.md)
- [v0.5.1 日文支援](v0.5.1.zh-TW.md) · [日本語](v0.5.1.ja.md) · [English](v0.5.1.md)
- [v0.5.0 整合正式版](v0.5.0.zh-TW.md) · [English](v0.5.0.md)：收納 v0.4.1 之後所有已完成更新、Linux 建置修正及兩項依賴安全更新
- [v0.4.1 發布紀錄](v0.4.1.zh-TW.md) · [English](v0.4.1.md)
- [v0.4.0 發布紀錄](v0.4.0.zh-TW.md) · [English](v0.4.0.md)
- [v0.3.1 發布紀錄](v0.3.1.zh-TW.md) · [English](v0.3.1.md)
- [完整歷史版本索引](README.md#version-records)

[v0.2.0 封存提案](v0.2.0-archived-proposal.md)保留為未出貨的產品提案（英文）。

## v0.1.9 交付紀錄

- [Concise-first UI／UX 歷史紀錄](v0.1.9-concise-first-ux-pass-2026-09-07.zh-TW.md)
- [專業精簡介面歷史紀錄](v0.1.9-professional-density-pass-2026-09-07.zh-TW.md)
- [Windows 原生 UI／UX E2E 歷史紀錄](v0.1.9-windows-native-ui-e2e-2026-09-07.zh-TW.md)
- [Windows 新手觀察歷史摘要](v0.1.9-windows-beginner-handoff.zh-TW.md)
- [Windows WL-13 歷史摘要](v0.1.9-windows-wl13-handoff.zh-TW.md)
- [v0.1.8 前景品質檢查交接](v0.1.8-foreground-qc-handover.md)（英文）

## 其他紀錄

- [2026-10-03 桌面版交付紀錄](desktop-readiness-2026-10-03.zh-TW.md)：負責人決策、候選版驗證、發布與後續待辦
- [發布流程](../releasing.zh-TW.md)
- [引擎映像檔供應鏈](engine-image-supply-chain.md)（英文）
- [歷史 Windows 證據術語](windows-external-qualification-plan.zh-TW.md)（[English](windows-external-qualification-plan.md)）
- JSON schema 定義發布工具讀取的紀錄格式。

每份紀錄只描述其註明的版本、commit、產物與觀察時間。版本號、發布時機、發布管道、支援的安裝檔、簽章與發布都由產品負責人決定；目前的產品行為以[產品規格](../product-spec.md)為準。
