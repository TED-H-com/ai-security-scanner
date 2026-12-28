# Standard report examples · v0.9.1

[繁體中文](README.zh-TW.md) · [View on the website](https://ted-h-com.github.io/ai-security-scanner/sample-reports.html)

Compare the **redacted** report with the **fully disclosed** report to see which details you can share. Both group 62 raw findings into 54 problems and list 42 inventory observations separately for the same fictional case. All 25 adapters used simulated inputs on December 27, 2026. No live targets were contacted.

| Edition | English | 繁體中文 |
| --- | --- | --- |
| Redacted | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-redacted-en.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-redacted-en.html) | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-redacted-zh-TW.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-redacted-zh-TW.html) |
| Fully disclosed | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-full-en.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-full-en.html) | [View](https://ted-h-com.github.io/ai-security-scanner/samples/v0.9.1/sample-report-full-zh-TW.html) · [Download from GitHub](https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/docs/samples/v0.9.1/sample-report-full-zh-TW.html) |

Redacted exports use the product’s `standard` redaction profile. Fully disclosed exports use `none`, retaining fictional asset names, endpoints and account context. Both preserve intrinsic adapter secret masking and exclude raw logs. Findings, priorities, sources and coverage are the same. Full disclosure does not undo secret filtering that happened before export.

## How the examples are produced

1. The [all-engine audit](../../../src-tauri/tests/all_engine_report_audit.rs) supplies upstream-format fixture output through a simulated execution transport. Real production adapters, scope planning, orchestration, persistence and the terminal report model run normally. Synthetic asset/grant IDs and reserved example hostnames bind fixture records to the scenario.
2. The [public sample generator](../../../src-tauri/tests/support/public_sample_reports.rs) marks the saved case as a demo, names the fictional organization and invokes `CaseService.export_case` for both disclosure profiles and languages. Every dispatchable adapter must contribute a finding or inventory observation. It checks identifying-field redaction and secret masking.
3. The [showcase publisher](../../../scripts/build-public-showcase.mjs) adds a visible sample label and a scanner source/purpose appendix. **The standard report body stays byte-for-byte unchanged.** `standardExportSha256` is the original export hash; `sha256` is the downloadable edition’s hash. Stripping the three `public-sample` comment-delimited additions reproduces the original hash. The sample-only appendix is not presented as a feature of the v0.9.1 exporter.
4. [manifest.json](manifest.json) records each scanner’s result count, input fixture path/hash, version and each file hash, and the release source commit. [SHA256SUMS.txt](SHA256SUMS.txt) verifies the four downloads. Fixture hashes identify the template before scenario substitutions; evidence hashes inside the report identify the ingested bytes after substitution. Execution timestamps and runtime receipts in the sample are simulated (they record the generation time), not live-scan evidence.

The [v0.9.1 release](https://github.com/TED-H-com/ai-security-scanner/tree/e9860df923681bbfdf807a4a556503f0f3a3e458) and the checkout used for these examples have identical report code and engine catalogs. The [source record](../v0.9.1.sources.json) retains the individual upstream review dates from [v0.8.1](../v0.8.1/README.md). The catalog and all 25 fixture hashes match that edition. The [v0.4.0 examples](../v0.4.0/README.md) also remain available.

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

Earlier examples remain available in the v0.4.0, v0.7.1 and v0.8.1 directories.
