# Read and share your results

[繁體中文](results-and-exports.zh-TW.md) · [Documentation](README.md)

When a scan finishes or stops, open **Results**. Start with the summary: which systems or files need attention, what matters first and what to do next. While a scan is running, follow it in **Scan progress**.

## Understand each result

| What the report says | What it means |
| --- | --- |
| Problems found | A security check found at least one issue affecting this item. Open it to see the evidence and suggested next step. |
| No problems in completed checks | The checks that finished found no problems within their stated scope. This does not rule out every possible risk. |
| Incomplete or failed | Some requested checks did not finish. Results from completed checks are still available. |
| Not tested | No applicable security check finished for this item. |

The report may also list services, open ports or installed software. These help describe what you have; they are not counted as vulnerabilities.

## Decide what to do first

Read the highest-priority problems first. For each one, the report explains what is affected, why it matters and a practical next step. When available, it also explains how to verify a fix or undo a change.

If someone else will investigate, expand the technical details. They contain the original scanner, rule number, evidence, severity rating and recommendation. “Unknown” means the tool did not provide a severity rating; it does not mean the problem is minor.

The app provides guidance. It does not apply fixes to your systems.

## Check what is still missing

Look at **What was actually tested** and **What was not tested**. A report can contain useful findings even when some work is unfinished. A successful connection or a list of systems does not mean a security check ran.

For unfinished checks, follow the next step shown in the app. Some need a new sign-in or different input before they can run.

In an HTML report, **Complete, with areas not tested** means the checks finished but some areas remain outside their coverage. A no-problem result invites you to check that the scan covered everything you meant to include.

## Return later and compare

Open **My scans** to return to a project. Its targets, findings, evidence and report history stay available. Select the scan you want before reading or exporting the report.

When two scans can be compared, the app shows which problems are new, still present or resolved. It marks results that cannot be compared, so missing coverage is not mistaken for a fix.

## Save a report to share

From **Results**, choose **Save or share report**, then **HTML report (recommended)**. Keep sensitive identifiers hidden unless the recipient needs them. Save the file and open it in a browser to check it before sharing.

The report uses the app language, English or Traditional Chinese. It follows the same order as the screen. Technical evidence is available in expandable sections, with formal terms at the end. Saving the report creates a local file; it does not send it to anyone.

When findings have framework mappings, their references follow the actionable results and their sources appear with the report terms. If no findings are mapped, the framework section is a single sentence.

With sensitive identifiers hidden, asset numbers follow the project's asset list, so a run that includes only some assets may have gaps. Traditional Chinese HTML shows an alias such as `Asset 1` as `資產 1`; JSON keeps `Asset 1`. A combined report uses the same alias for an asset across its selected reports.

Attach original reports only if the recipient may see sensitive data. Turn off **Hide sensitive identifiers** and select **Attach original reports at the end**. The last section offers a ZIP for each scanner check. Extract the whole ZIP to keep images and supporting files together. Some scanners provide JSON, XML or logs instead of HTML. Unfinished checks keep their recorded status.

Share the HTML file if you need the attachments. Printing or saving a PDF leaves them out. HTML can include up to 64 MiB of originals and 10,000 files. For a larger single-run collection, use a technical case bundle.

For a combined report, select 2 to 16 distinct finished or stopped runs from one case. The attachment limits apply across all selected runs. If you allow original files and they exceed the limits, the app saves them in a separate private case archive beside the report. **Keep the archive private.** It can contain sensitive evidence from other runs in the case, even when the HTML hides identifiers.

<details>
<summary>Formats for technical teams</summary>

- JSON keeps the product's structured report data.
- OCSF provides findings in a common security-data format.
- OSCAL and framework reports include reviewed control references where a mapping exists.
- A case bundle contains the selected project data and evidence allowed by its export options.

All formats use the same finished or stopped scan. SHA-256 hashes identify the exported files. CLI HTML exports use English by default; choose `--locale en` for English or `--locale zh-Hant` for Traditional Chinese. The scan facts remain the same.

</details>

## Save reports and restore a case

The v0.8.0 core saves a [report snapshot](report-snapshots.md) when a scan finishes or stops and when you export a single or combined HTML or JSON report. You can retrieve the saved files offline or recreate the report with a compatible renderer. Combined HTML reports also support original-file downloads.

Use a [private case archive](case-archives.md) to restore case data in a new workspace. You must approve the scope again before scanning. Original attachments and private archives require explicit consent to include sensitive data.

Cloudflare source audits run through the assistant workflow that is still in development (not part of the Gitleaks preview) appear in **Results** once [admitted to the case](cloudflare-provider.md#admitting-a-sealed-audit). Single and combined reports list confirmed findings alongside other problems. Leads appear under **To validate** and do not count as problems. Look under **What was not tested** for paths still awaiting review.

Single and combined HTML reports can include original audit files when you turn off redaction and request originals. See [Saved report snapshots](report-snapshots.md#admitted-source-audits) for details on redaction, framework reports, OCSF, OSCAL, case bundles and attachments. See [release definitions and current availability](release-model.md) for supported workflows.

Combined HTML shows each source's check names, recorded versions, outcomes and coverage gaps before its technical details.
For a source-audit lead, Standard HTML counts hidden evidence locations and directs the code owner to the claim and validation plan in the unredacted report or app.

### Source audits that did not finish

Check the reason and next action in **Results**. Each unfinished **Cloudflare source audit** shows one reason and one coverage gap for the affected asset. For example, an interruption shows “The audit was interrupted.” and “Start a new source audit.”

| Outcome | Message | What was not tested |
| --- | --- | --- |
| Preparation blocked (not executed) | “The Cloudflare source audit did not start.” | “No source audit was performed for this asset.” |
| Audit terminated (failed) | “The Cloudflare source audit ended before completion.” | “The source audit ended before completion; no audit results are available for this asset.” |

Neither outcome adds findings, validation leads, tested dimensions or completed coverage. You can select either outcome for a combined report. Each run and asset keeps its identity. Scanner resume, recovery, rescan, cleanup, **Check fixes** and comparisons are unavailable for these checks.

Expand **Source audit** in desktop Results to see the outcome first, followed by reason codes, custody times, digests, run and task IDs, and recorded counts. Standard redaction applies.

Framework reports count incomplete checks without adding control verdicts or findings. OCSF and OSCAL record no observations for these checks. Their required coverage files include the shared report rows. Case bundles keep the runs and tasks. Export previews count them separately from scanner jobs.
