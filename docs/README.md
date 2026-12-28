# Documentation

[Project website](https://ted-h-com.github.io/ai-security-scanner/) · [繁體中文](README.zh-TW.md)

**Start with the assistant skill, the default entry.** In Codex or Claude Code, the `ai-security-scanner` skill runs the published v0.9.1 core through the pinned bootstrap, without a desktop installer. Desktop v0.9.1 for Linux, macOS and Windows remains available as a secondary entry.

## Start here

- [Assistant skill](getting-started.md#use-with-an-agent-skill): the default entry. Ask Claude Code or Codex on the same computer to scan, and save the final HTML report.
- [Getting started](getting-started.md): run the first scan with the skill, or install the v0.9.1 desktop app for Linux, macOS or Windows.
- [v0.9.1 release notes](release/v0.9.1.md): changes, publication evidence and platform limits.
- [Download desktop v0.9.1](https://github.com/TED-H-com/ai-security-scanner/releases/tag/v0.9.1): the secondary entry, with the Windows, macOS and Linux installers.

## Use the product

- [Scanning scope](scanning-scope.md): exact target boundaries, profiles, and scanner behavior.
- [Results and exports](results-and-exports.md): interpret priorities, coverage, evidence, and saved reports.
- [Agent Skills](getting-started.md#use-with-an-agent-skill): use Claude Code or Codex on the same computer to run scans through the skill, or to operate the desktop app, and save the final report.
- [v0.9.1 sample reports](samples/v0.9.1/README.md) use simulated data from 25 tools. Compare the redacted and full reports in English or Traditional Chinese.
- [Fix and check again](demos/check-fixes/README.md): two real scans of a small demo project, before and after a fix, in both languages.
- [All-scanner guide](scanner-guide.md): detailed SWOT, selection rationale, use cases, enabled features and the 2026-10-04 version snapshot.

## Skill entry and earlier preview

- [Pinned source bootstrap](skill-bootstrap.md): the skill's `--require-prebuilt` commands, prerequisites and cache rules.
- [Foreground scans](foreground-scans.md): run approved checks from the command line, read saved status and recover captured results.
- [Skill preview 2](release/skill-v0.8.0-preview.2.md): the earlier Gitleaks-only preview for an approved local folder on Linux x86_64 and Windows x64, using the pinned v0.8.0 core.
- [Publication and release definitions](release-model.md): the skill entry, the desktop release and earlier previews.

## Understand the product

- [Product specification](product-spec.md): canonical product behavior and acceptance.
- [Skill-first and Cloudflare migration specification](plans/skill-first-cloudflare-migration.md): accepted next-phase direction, current gaps, staged implementation and pending acceptance (Traditional Chinese).
- [Report fidelity and archive contract](specs/report-fidelity-and-archive.md): frozen report inputs, provider records, offline replay, portable restore and traceable acceptance (Traditional Chinese).
- [Architecture](architecture.md): components, trust boundaries, data model, orchestration, and report pipeline.
- [Engine catalog](engine-catalog.md): integrated upstream scanners and capability vocabulary.
- [Managed runtime](managed-runtime.md): runtime lifecycle, isolation, repair, and cleanup.
- [Provider authorization](provider-authorization.md): cloud authorization and isolated bootstrap.

## Build and maintain

- [API reference](api-reference.md): core modules, usage examples, and API specifications for backend-frontend interactions.
- [Development status](development-status.md): current implementation, recorded verification, and remaining work.
- [Contributing](../CONTRIBUTING.md): product priorities, implementation rules, and verification.
- [Engine maintenance](engine-maintenance.md): upstream updates, adapter boundaries, and patch exceptions.
- [Engine reference](engines/README.md): one page per engine and launcher: how it runs, what its adapter keeps, how to update it, and what real runs taught.
- [Threat model](threat-model.md): protected assets, threats, and required controls.
- [Security policy](../SECURITY.md): private vulnerability reporting and operating rules.
- [Third-party inventory](../THIRD_PARTY.md): licenses, notices, and distribution records.
- [Release operations](releasing.md): candidate preparation, platform qualification, and publication. ([繁體中文](releasing.zh-TW.md))

## New in development

The v0.9.1 core includes the following capabilities, which the skill entry uses.

- [Skill-first execution](skill-bootstrap.md): pinned source bootstrap and preparation of selected scanner engines.
- [Foreground scans and recovery](foreground-scans.md): run approved checks, read saved status and recover captured results.
- [Cloudflare source audits](cloudflare-provider.md): prepare an audit on your computer, record each assignment and its output with checkpoints, validate and seal the finished audit, then add it to a case and the shared report. An audit that will not continue is explicitly ended.
- [Unfinished audit checks](results-and-exports.md#source-audits-that-did-not-finish): blocked preparation and terminated audits appear as not-started or failed check rows in the case, desktop Results and shared report.
- [Saved reports and offline replay](report-snapshots.md): preserve reports, retrieve their original files and replay them with an exactly compatible renderer.
- [Complete private case archives](case-archives.md): create, verify and restore cases, evidence, saved reports and recorded audit history into a new workspace; restored audits remain read-only.

The default assistant skill still works through the released desktop app; running scans directly from the skill is limited to the Gitleaks preview. [Development status](development-status.md) records development checks, managed runtime downloads and the platform checks that remain.

## History and research

- [Release records](release/README.md): shipped-version facts and evidence formats for every version.
- [Product review of November 10, 2026](product-audit.md): implemented paths and remaining product work at that date.
- [Engine and report-layer contracts of September 17, 2026](engine-alignment-handover.zh-TW.md): engine semantics, asset paths, report behavior and completion criteria at that date (Traditional Chinese).
- [Research](research/): evaluated integrations and product studies.
- [Usability studies](usability/): study protocols and evidence-handling rules.

The product specification controls current behavior. Historical records describe their recorded version or commit.
