# Standard report examples · v0.7.1 (prepared, not yet released)

[繁體中文](README.zh-TW.md) · [View on the website](https://ted-h-com.github.io/ai-security-scanner/sample-reports.html)

Prepared snapshot: **December 13, 2026**, for product **v0.7.1**. **v0.7.1 has not been released.** These examples were generated from the v0.7.1 release-preparation source and are kept beside the unchanged [v0.4.0 examples](../v0.4.0/README.md). Two disclosure levels, each in English and Traditional Chinese. These are self-contained HTML files: open in a browser, save or print. The website and download links below resolve once this snapshot is merged and the site is deployed.

| Edition | English | 繁體中文 |
| --- | --- | --- |
| Redacted | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-redacted-en.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-redacted-en.html) | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-redacted-zh-TW.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-redacted-zh-TW.html) |
| Fully disclosed | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-full-en.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-full-en.html) | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.7.1/sample-report-full-zh-TW.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.7.1/sample-report-full-zh-TW.html) |

All **25 adapters** contribute visible results: **62 original findings and 42 inventory observations**. Related findings share 54 problem cards in the standard report. Six tools provide inventory only: CloudQuery, Steampipe, Naabu, httpx, Syft and Agentic Radar. The example includes incomplete checks and retains their completed sibling results. It does not turn inventory into vulnerabilities or claim every check passed.

The scenario and identities are simulated. Inputs use the actual adapter-supported upstream output structures: JSON, JSONL/NDJSON and Greenbone XML. Some are reduced representative fixtures, while others were captured from controlled native runs. ScubaGear and Maester use the integration’s envelopes around native verdicts; MCP Armor and Agentic Radar use documented output patches. This is **not a claim that 25 live scanners ran against a real organization**. No customer data, customer credentials or live target contact was used to generate these reports.

Redacted exports use the product’s `standard` redaction profile. Fully disclosed exports use `none`, retaining fictional asset names, endpoints and account context. Both preserve intrinsic adapter secret masking and exclude raw logs. Findings, priorities, sources and coverage are the same. Full disclosure does not undo secret filtering that happened before export.

## What changed since v0.4.0

- **Counts and adapters.** The same 25 adapters (adapter version 0.2.6 throughout) contribute the same 62 original findings and 42 inventory observations, with identical per-scanner counts. The standard report now groups them into **54 problem cards (v0.4.0: 56)**. Its summary shows 5 checks not tested (v0.4.0: 6) and 6 unfinished checks and results to review (v0.4.0: 7 coverage gaps and checks without verdicts). 27 checks completed and 1 partly completed, as before.
- **Inputs.** Every fixture is byte-identical to the v0.4.0 snapshot (same paths and SHA-256). The fixtures were not re-captured from the newer engine versions. These count differences come from the report layer and audit scenario in the v0.7.1 source, not from new inputs.
- **Engine versions recorded in the catalog.** 17 engines have a new version: CloudQuery 2.0.31 → 3.5.3 (same AWS plugin 9.2.0 and file destination 1.0.4), Steampipe 2.4.5 → 2.4.9, Prowler 5.39.1 → 5.47.0, ScubaGear 1.8.0 → 2.0.0, Maester 2.0.0 → 2.3.0, Naabu 2.6.1 → 2.7.0, httpx 1.10.0 → 1.12.0, Greenbone 23.50.24 → 23.52.9, Semgrep source a0c13f3 → ac37d1f, TruffleHog source 3ab759f → ea68ca0, Checkov 3.3.13 → 3.4.3, KICS 2.1.20 → 2.2.0, Trivy 0.74.0 → 0.76.2, Grype 0.117.0 → 0.121.2, Syft 1.51.0 → 1.57.0, Kubescape 4.0.12 → 4.0.19 and garak 0.17.0 → 0.17.1. Nuclei (image 3.11.1-7 → 3.11.1-9) and kube-bench (image 0.16.0-4 → 0.16.0-6) keep their engine version with a rebuilt image. ScoutSuite, Cloudsplaining, ZAP, Gitleaks, Agentic Radar and MCP Armor are unchanged.
- **Output formats.** The catalog now lists only the format each adapter ingests, so the format column shows JSON alone for Checkov, KICS, Semgrep, Trivy and Grype, JSONL alone for Nuclei and SYFT-JSON alone for Syft. The fixtures’ formats are unchanged.
- **Report body.** The v0.7.1 standard report shows each check’s version and catalog date in “What was actually tested”. The sample label and source appendix are the same additions as in v0.4.0.

## How the examples are produced

1. The [all-engine audit](../../../src-tauri/tests/all_engine_report_audit.rs) supplies upstream-format fixture output through a simulated execution transport. Real production adapters, scope planning, orchestration, persistence and the terminal report model run normally. Synthetic asset/grant IDs and reserved example hostnames bind fixture records to the scenario.
2. The [public sample generator](../../../src-tauri/tests/support/public_sample_reports.rs) marks the saved case as a demo, names the fictional organization and invokes `CaseService.export_case` for both disclosure profiles and languages. Every dispatchable adapter must contribute a finding or inventory observation. It checks identifying-field redaction and secret masking.
3. The [showcase publisher](../../../scripts/build-public-showcase.mjs) adds a visible sample label and a scanner source/purpose appendix. **The standard report body stays byte-for-byte unchanged.** `standardExportSha256` is the original export hash; `sha256` is the downloadable edition’s hash. Stripping the three `public-sample` comment-delimited additions reproduces the original hash. The sample-only appendix is not presented as a feature of the v0.7.1 exporter.
4. [manifest.json](manifest.json) records each scanner’s result count, input fixture path/hash, version and each file hash, and marks the product as not released (`productReleased: false`). [SHA256SUMS.txt](SHA256SUMS.txt) verifies the four downloads. Fixture hashes identify the template before scenario substitutions; evidence hashes inside the report identify the ingested bytes after substitution. Execution timestamps and runtime receipts in the sample are simulated (they record the generation time), not live-scan evidence.

The report implementation and engine catalog are from the [v0.7.1 release-preparation source](https://github.com/TED-H-com/ai-security-scanner/tree/e3c1c03f741d2ad06d8650ca49d98cb10d2d5e2a). The per-scanner source record for this snapshot is [`docs/samples/v0.7.1.sources.json`](../v0.7.1.sources.json): versions, images, rules, data and catalog dates come from that source’s `engines/catalog.json`; source dates are the committer dates of the pinned upstream commits; README hashes are of `README.md` at those commits. The same derivation reproduces the v0.4.0 record in `docs/scanner-guide.sources.json` byte-for-byte. The appendix links each scanner to the existing [scanner guide](../../scanner-guide.md), which still describes v0.4.0; its purpose text is reused here, but its enabled-feature and SWOT text has not been re-reviewed for v0.7.1.

## Reproduce and update

From the repository root, choose a new empty local output directory. No container, account login or network scan is required:

```bash
AI_SCANNER_PUBLIC_SAMPLE_DIR=/absolute/path/to/new-empty-directory \
  cargo test -j 4 -p ai-security-scanner --no-default-features --features cli \
  --test all_engine_report_audit public_sample_reports::generate_public_sample_reports \
  -- --ignored --exact --test-threads=4
node scripts/build-public-showcase.mjs --samples /absolute/path/to/new-empty-directory
node scripts/build-public-showcase.mjs --check
node --experimental-strip-types --test tests/frontend/publicShowcase.test.ts
```

`--samples` replaces the inputs of the snapshot whose version matches the generated `sample-generation.json`; every other snapshot is rebuilt from its checked-in files. A fresh case has new IDs and timestamps, so a new generation is semantically reproducible, not byte-identical. To rebuild the exact snapshots and guide from checked-in inputs, run `node scripts/build-public-showcase.mjs` without `--samples`; it validates the preserved standard export hashes before applying the sample additions again.

Before v0.7.1 is released, regenerate this snapshot if the catalog, adapters, fixtures or report layer change on the release source, and refresh `v0.7.1.sources.json` with the same derivation. When the release is published, update the “not yet released” wording, the source commit and the date. Keep the v0.4.0 directory unchanged. Updating a public sample does not authorize publishing new engine images or installers.
