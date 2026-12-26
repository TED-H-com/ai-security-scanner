# What is published, and what counts as a release?

[繁體中文](release-model.zh-TW.md) · [Documentation](README.md)

**Start with the assistant skill**, the default entry. In Codex or Claude Code, the `ai-security-scanner` skill runs the published v0.9.0 core through the pinned bootstrap, without a desktop installer. Desktop v0.9.0, the stable release for Linux, macOS and Windows, remains available as a secondary entry. The earlier [skill preview 2](release/skill-v0.8.0-preview.2.md) stays available as a historical preview.

## Available today

| Delivery | Availability | What users get |
| --- | --- | --- |
| Assistant skill (default entry) | Repository skill on `main`, pinned to the post-publication commit that pins the v0.9.0 core | Run scans and optional Cloudflare source audits from Codex or Claude Code, deliver the shared report and keep complete archives, without a desktop installer. |
| Desktop (secondary entry) | [v0.9.0 stable](https://github.com/TED-H-com/ai-security-scanner/releases/tag/v0.9.0), GitHub Latest since December 26, 2026 at 06:10 UTC | Windows x64 MSI and NSIS installers, universal macOS DMG and Linux x86_64 `.deb`. |
| Desktop operator route | The same repository skill, [secondary desktop route](https://github.com/TED-H-com/ai-security-scanner/blob/main/.codex/skills/ai-security-scanner/SKILL.md#desktop-route), with a matching Claude Code copy | Helps install and operate the desktop, inspect results and export reports. |
| Earlier skill preview | [v0.8.0 preview 2](release/skill-v0.8.0-preview.2.md), GitHub prerelease, December 23, 2026 | Run Gitleaks on an approved folder using the pinned v0.8.0 core and export the shared report. Superseded as an entry by the default skill. |
| Plugin directory listing | Not established by the repository publication | A separate distribution channel; do not describe the repository skill as a listed or reviewed plugin without a listing. |

See the [v0.9.0 delivery record](release/v0.9.0.md) for the exact source, files and verification. Windows installers are not code-signed. The macOS app is not notarized. AppImage and RPM are unavailable. The current and legacy update manifests both point to v0.9.0. Signed update files are available for macOS and Windows NSIS.

Preview 2 supersedes [preview 1](release/skill-v0.8.0-preview.1.md), released December 22, 2026 with the v0.7.1 core. Since then, a Windows scan with the downloaded prebuilt core and a real scan on a physical Mac have been verified. The [v0.8.0 delivery record](release/v0.8.0.md) and the [preview 2 record](release/skill-v0.8.0-preview.2.md#verification-scope) keep their original observations.

## Preview features

Desktop v0.9.0 is the stable desktop release. Preview routes run outside the desktop app and are labeled Preview in CLI help.

| Preview route | Where it runs | How it stays separate from the desktop |
| --- | --- | --- |
| [Skill preview 2](release/skill-v0.8.0-preview.2.md): Gitleaks on an approved local folder | Codex or Claude Code, through a separate scanner checkout and a CLI [foreground scan](foreground-scans.md) | Uses its own data directory. `scan run` takes a case ID and a check selection. It has no target, scope or credential option and uses only the case's approved scope. |
| [Cloudflare source audits](cloudflare-provider.md) | `provider cloudflare` commands, led by the assistant host through the pinned skill core | The desktop app has no command to prepare, run or admit an audit. An audit enters a case only through an explicit `provider cloudflare admit`. |
| Other CLI foreground scans, such as Semgrep and incident campaigns | `scan run` and `scan recover` in a development checkout | Same scope and credential rules as skill preview 2. |

While the desktop app has a data directory open, CLI scans and admissions on that directory are refused as busy.

Admission is refused while a scan in the case is unfinished. It saves the audit as its own run and never edits existing scanner runs, their findings or earlier admissions. In the desktop app, the audit appears in the **Source audit** section of **Results** and the **Selected source audits** row of **Share results**, both labeled Preview. Records the audit confirmed are listed with other findings in **Results** and are marked Preview wherever the desktop app shows them. The audit run is also marked Preview in **My scans** and **Scan progress**. Validation leads, untested units and continuation paths stay in the Source audit section and do not count as problems.

## Recommended terminology

Use two labels: **what is delivered** and **its maturity**.

| Term | Meaning for this product |
| --- | --- |
| Source / documentation published | Others can retrieve the stated source or pages. It says nothing by itself about a complete supported workflow. |
| Repository skill published | The skill instructions and their required resources are publicly retrievable at an identified revision. State whether they operate the desktop or the new core. |
| Skill preview release | Early users can opt in to a specific, downloadable skill and core. The entry point has been tested. The release states prerequisites, supported uses and known gaps. |
| Skill stable release | The advertised beginner workflow works from setup through a meaningful scan, the shared report and portable archive/restore on its declared hosts and platforms. |
| Desktop release | Installers and their updater delivery are published for the stated version and platforms. Desktop delivery can follow its own schedule. |
| Plugin publication | A separately distributed package or directory listing. Its status must be verified in that channel. |

**Publish** means making something available. A **release** identifies a version, its maturity and what it supports. A skill with a fixed source revision and setup script can be a release on its own. A GitHub Release can announce it without attaching binaries or desktop installers.

OpenAI distinguishes local/repository skill authoring from broader distribution
through plugins. A plugin can package skills, with optional connectors. This
product currently uses repository skills; no plugin packaging is introduced by
this recommendation. See [Build skills](https://learn.chatgpt.com/docs/build-skills)
and [Plugin architecture](https://developers.openai.com/plugins/concepts/plugins).

## Readiness of the new path

The v0.8.0 core can prepare selected scanner images, run checks in the foreground and recover saved work. It saves report snapshots, combines original attachments and can archive and restore existing cases. For Cloudflare source audits, the host coordinates preparation, sealing and admission into a case. The shared report and complete archive include admitted audits. See [Development status](development-status.md) for details and verification.

Before calling the complete new skill path stable:

1. Test the documented first run on each supported host and platform. Verify that setup obtains the managed runtime automatically where promised.
2. Verify the full Cloudflare workflow on those hosts. Check trusted source handling, host coordination, case and report integration, and preservation of evidence in a complete archive.
3. Test mixed assets and partial failures. Verify the shared report, offline retrieval, restoration into a new workspace and compatibility with desktop data.
4. Publish the exact verified source identity, entry instructions, support scope
   and change notes, then synchronize the canonical skill, both host copies,
   documentation and website before changing the default.

These outcomes guide readiness. There is no target test count. A narrower preview can ship before all platforms are ready. The owner selects the release scope, version and date. **Desktop v0.9.0 is stable, and the assistant skill is the default entry.** Older release tags and updater files retain their original identities.

## Recording the next delivery

Record the delivery type, channel, exact source revision, core identity,
verified host/platform scope, entry command, changes, limits and data
compatibility in one delivery note. Point README and website status at that
record. Do not reuse an old tag or silently move a pinned source reference.
Version numbering remains an owner decision; this recommendation leaves package
metadata and existing release automation unchanged.

[Desktop release operations](releasing.md) apply when publishing installers.
Historical release records and frozen sample reports keep their original dates,
versions and evidence.
