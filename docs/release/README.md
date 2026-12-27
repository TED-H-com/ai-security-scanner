# Release records

[繁體中文](README.zh-TW.md) · [Documentation](../README.md)

The current stable desktop release is [v0.9.1](v0.9.1.md), published on December 27, 2026 for Windows, macOS and Linux. The default entry for beginners is the assistant skill, which runs the published v0.9.1 core through the pinned bootstrap; the desktop installers are a secondary entry. The earlier assistant preview, [skill preview 2](skill-v0.8.0-preview.2.md) (Gitleaks on an approved local folder from Codex or Claude Code on Linux x86_64 and Windows x64, using the published v0.8.0 core), remains a historical preview. [Preview 1](skill-v0.8.0-preview.1.md) is superseded. See [publication and release definitions](../release-model.md).

This directory contains historical release records, exact delivery observations, artifact references, and schemas. It is not the product roadmap. These records do not imply that newer source changes have shipped.

The product owner controls version numbers, release timing, channels, supported installers, signing, and publication. Current operations are documented in [Release operations](../releasing.md). The [2026-10-03 desktop delivery record](desktop-readiness-2026-10-03.md) records the owner decision, exact candidate verification, publication and remaining follow-ups.

## Version records

- [v0.9.1 out-of-the-box NSIS recovery and an accurate Windows process-start scope](v0.9.1.md): current stable desktop release, December 27, 2026 ([publication receipt](v0.9.1-publication.json))
- [v0.9.0 skill workflow with Cloudflare audits, safer Windows process start and NSIS recovery](v0.9.0.md): previous stable desktop release, December 26, 2026 ([publication receipt](v0.9.0-publication.json))
- [v0.8.1 more reliable cancel on Windows and clear Preview labels](v0.8.1.md): December 24, 2026 ([publication receipt](v0.8.1-publication.json))
- [v0.8.0 faster start, one final outcome per scan and safer Windows process handling](v0.8.0.md): December 23, 2026 ([publication receipt](v0.8.0-publication.json))
- [Skill preview 2 (skill-v0.8.0-preview.2)](skill-v0.8.0-preview.2.md): earlier assistant preview, December 23, 2026; Gitleaks on an approved local folder on Linux x86_64 and Windows x64 with the pinned v0.8.0 core
- [Skill preview 1 (skill-v0.8.0-preview.1)](skill-v0.8.0-preview.1.md): superseded, December 22, 2026; the same Gitleaks preview with the v0.7.1 core
- [v0.7.1 safer scan targets and a Windows scan fix](v0.7.1.md): December 18, 2026
- [v0.7.0 saved reports and portable cases](v0.7.0.md): report snapshots, complete private case archives and foreground execution in the core
- [v0.6.2 Windows website scan fix](v0.6.2.md)
- [v0.6.1 security update](v0.6.1.md)
- [v0.6.0 upstream engines and runtime refresh](v0.6.0.md)
- [v0.5.3 October 21 incident scan pack](v0.5.3.md)
- [v0.5.2 upstream engine updates](v0.5.2.md) ([日本語](v0.5.2.ja.md) · [繁體中文](v0.5.2.zh-TW.md))
- [v0.5.1 Japanese support](v0.5.1.md) ([日本語](v0.5.1.ja.md) · [繁體中文](v0.5.1.zh-TW.md))
- [v0.5.0 consolidated stable release](v0.5.0.md) ([繁體中文](v0.5.0.zh-TW.md)): all completed updates since v0.4.1, Linux build fixes and two dependency security updates
- [v0.4.1 stable](v0.4.1.md) ([繁體中文](v0.4.1.zh-TW.md))
- [v0.4.0 stable](v0.4.0.md) ([繁體中文](v0.4.0.zh-TW.md))
- [v0.3.1](v0.3.1.md) ([繁體中文](v0.3.1.zh-TW.md))
- [v0.2.0](v0.2.0.md)
- [v0.1.10](v0.1.10.md)
- [v0.1.9](v0.1.9.md)
- [v0.1.8](v0.1.8.md)
- [v0.1.7](v0.1.7.md)
- [v0.1.6](v0.1.6.md)
- [v0.1.5](v0.1.5.md)
- [v0.1.4](v0.1.4.md)
- [v0.1.3](v0.1.3.md)
- [v0.1.2](v0.1.2.md)
- [v0.1.1](v0.1.1.md)

The [v0.2.0 archived proposal](v0.2.0-archived-proposal.md) is retained as an unshipped product proposal.

## v0.1.9 delivery records

- [Concise first-UX pass](v0.1.9-concise-first-ux-pass-2026-09-07.zh-TW.md)
- [Professional-density pass](v0.1.9-professional-density-pass-2026-09-07.zh-TW.md)
- [Windows native UI E2E](v0.1.9-windows-native-ui-e2e-2026-09-07.zh-TW.md)
- [Windows beginner observation](v0.1.9-windows-beginner-handoff.zh-TW.md)
- [Windows WL-13 observation](v0.1.9-windows-wl13-handoff.zh-TW.md)
- [v0.1.8 foreground QC handover](v0.1.8-foreground-qc-handover.md)

## Technical records

- [Engine image supply chain](engine-image-supply-chain.md)
- [Historical Windows evidence glossary](windows-external-qualification-plan.md)
- [Historical Windows evidence glossary (zh-TW)](windows-external-qualification-plan.zh-TW.md)
- JSON schemas define record formats consumed by release tooling.

Each record describes its stated version, commit, artifact, and observation time. Current product behavior comes from the [product specification](../product-spec.md).
