# Foreground scans

Start with desktop v0.8.1 for your first scan. For [Gitleaks preview 2](release/skill-v0.8.0-preview.2.md), use the [pinned bootstrap](skill-bootstrap.md) with `--require-prebuilt`. The preview checks one approved local folder in Codex or Claude Code on Linux x86_64 or Windows x64. Use the desktop on macOS and for all other checks. Windows is an early preview. A Windows scan using the downloaded core remains unverified.

The v0.8.0 command-line tool (CLI) runs scans in the foreground. Foreground scans are a [Preview feature](release-model.md#preview-features) outside the stable desktop app. Keep the command open until it returns. The CLI uses the same coordinator and scanner adapters as the desktop. The bootstrap is a setup script. It can download the verified core or build it for development. When preparing selected scanner images, it can reuse a compatible runtime or automatically download a verified runtime bundle.

The examples below include development workflows outside the preview, including Semgrep and incident campaigns. For Cloudflare source audits, follow the [host procedure](cloudflare-provider.md). See [publication status](release-model.md) for the scope of each release.

Use a case whose assets you have reviewed and approved. Starting a run cannot create or expand that approval. If you also have the desktop installed, specify the intended data directory with `--data-dir`. Use the supported local sign-in flow for each provider or model. Never put credentials in command arguments.

To set up a case in a new skill data directory, follow these steps yourself. An assistant can prepare the commands. Only you can approve scope.

1. Create the case with `case create --title TITLE`.
2. Attach the local folder with `source attach-workspace --case-id CASE_ID --label LABEL --path ABSOLUTE_DIR --profile repository-working-tree`.
3. Review the asset with `case show CASE_ID`.
4. To approve local reading, run `scope approve --case-id CASE_ID --asset-id ASSET_ID --permission local-artifact-read --confirmed-by NAME`. Network permissions also require `--external-scope FILE`.
5. Check the saved decision with `scope list CASE_ID`.

For lost Cloudflare host copies, use `provider cloudflare status`, then the read-only
`provider cloudflare retrieve-captured` command with a recorded document revision
or accepted assignment ID and a new private destination. See [custody recovery](cloudflare-provider.md#recovering-lost-host-copies)
for its exact options and exit codes. Further recording still requires current
authority; retrieval creates no scan, event or permission.

Before scanning, `runtime prepare --engine semgrep,gitleaks` can prepare those
exact pinned images with the same explicit `--data-dir` and optional
`--managed-runtime-bundle`. It reports per-image readiness without creating a case
or scan and saves a receipt when possible.
For `runtime prepare` and `scan run`, add `--expected-managed-runtime-manifest-sha256`
with the bundle manifest's lowercase SHA-256 to require that exact bundle.
`runtime_unavailable_reason` is `managed_bundle_rejected`, `no_runtime`, or
`managed_runtime_unavailable` when runtime resolution fails, and `null` otherwise.
Its `--offline` mode uses only running runtimes and existing or verified local
images; it does not change the later scan's scope or network behavior.

```sh
ai-security-scanner-cli --data-dir /private/scanner-data --json \
  scan run --case-id CASE_ID --engine semgrep,gitleaks --wait
```

Omitting `--engine` selects applicable catalog checks within the existing scope.
`--campaign` selects an existing supported incident campaign. `scan run` creates
a new durable run; `scan plan` remains a planning operation and does not start a
background worker. `--wait` is required for `scan run` and `scan recover`.

Use `--json` for just the final record on standard output. By default, or with `--ndjson`, the CLI writes one JSON record per line for progress and a final record when it stops. Diagnostics go to standard error.

Check each task’s status, findings, coverage and pending cleanup separately. A command can finish even when some checks did not run. Completion alone cannot establish that a target is secure.

Progress records use `schema_version: ai-security-scanner.scan-event/v1` and
`type: event`; the one terminal record uses
`schema_version: ai-security-scanner.scan-command/v1` and `type: terminal`.
The terminal record separates `command_outcome`, `exit_code`, `error_code`,
`retryable`, the saved run summary and the exact durable `receipt`.
`scan status` exposes those saved receipts in `command_receipts`. It also lists
`run_report_snapshots`. Once results and cleanup have settled, the terminal response
includes the automatically saved private report in `result.report_snapshot`; details,
retrieval and storage-failure recovery are in [saved report snapshots](report-snapshots.md#reopen-a-completed-scan).
These reports preserve failed, cancelled and no-check outcomes as well as completed
checks. A report-save failure keeps the findings and returns
`terminal_report_snapshot_failed`; `result.report_snapshot_retry_command` selects the
same run for recovery without a fresh scanner execution.

Check `scan status` before retrying. If `scan run` saved a run or may have saved one, it sets `retryable` to false. Repeating it could create another scan. Follow `result.recovery.next_command` when present. It appears only when the CLI can recover captured results or finish cleanup. You can retry a failed `scan recover` only while that recovery is still supported.

Press Ctrl+C to cancel. The process stops scheduling new work and waits for its tasks to settle. It keeps its worker and exclusive write access to the data directory until it saves and reconciles the final state, even if writing output fails. Saved evidence and other completed checks remain available. Before returning a successful response, the CLI saves a command receipt in case history. Complete archives include that receipt.

For foreground scans and runtime preparation, Unix handles SIGINT (130) and
SIGTERM or SIGHUP (143). Windows handles Ctrl+C or Ctrl+Break (130) and console
close, logoff or shutdown (143). The first interruption sets the exit code;
later events are absorbed while work settles.

When started through the pinned bootstrap, the parent uses a fixed private
pipe to request cancellation for both `scan run` and `scan recover`. The core also
settles owned work if the bootstrap exits unexpectedly. It runs detached on all
platforms, including Windows, so parent exit closes the pipe without killing the
core. Standard output and standard error remain inherited. Repeated interruption
does not force termination. After losing the bootstrap connection, use
`scan status` to read the saved result before requesting any new work. The pipe
accepts only cancellation controls; it is not an input for targets or credentials.

Read saved status and receipts, including while another process owns the data:

```sh
ai-security-scanner-cli --data-dir /private/scanner-data --json \
  scan status --case-id CASE_ID --run-id RUN_ID
```

Status opens an existing compatible database read-only. It does not create a
workspace, migrate data, acquire the writer lease or recover an active run. Other
CLI commands that still use writable initialization acquire the lease, including
older management commands. A desktop or foreground owner therefore makes those
commands return busy. Offline report and archive readers retain their separate
read-only paths.

Recover the exact saved run after its prior owner has ended:

```sh
ai-security-scanner-cli --data-dir /private/scanner-data --json \
  scan recover --case-id CASE_ID --run-id RUN_ID --wait
```

`scan recover` cleans up recorded resources and reads verified captured files again. It uses the recorded runtime identity for cleanup and leaves unselected runs and cases alone.

If recovery requires contacting the target again, the CLI refuses that step. Keep the saved state, inspect it with `scan status` and use the desktop recovery controls to continue. An unfinished run can block a new scan. Damaged evidence leaves the check failed with no immediate retry. The CLI does not support `scan start`, `pause` or `resume` across processes.

Run/recover use these exit codes; older command conventions remain unchanged:

| Code | Meaning |
| --- | --- |
| 0 | A durable result and command receipt were delivered; inspect coverage and task outcomes |
| 2 | Invalid or unsupported request |
| 3 | Another owner holds the data directory, or an optimistic revision conflicts |
| 4 | Execution coordination, persistence, output or unresolved cleanup requires attention |
| 130 | Interrupted by SIGINT, Ctrl+C, Ctrl+Break or bootstrap cancellation, after settling owned work |
| 143 | Termination requested by SIGTERM, SIGHUP, a Windows close, logoff or shutdown event, or the bootstrap control pipe, after settling owned work |

Findings alone never select an error exit code. Reopen status after a lost output
acknowledgement instead of immediately repeating `scan run`.

A finished run saves its report automatically (see `result.report_snapshot`
above); use the [report snapshot commands](report-snapshots.md) to retrieve or
replay it. Create a [private archive](case-archives.md) when the case must be
restored elsewhere; archives are never created automatically. Platform and end-to-end acceptance are tracked in the
[development status](development-status.md) and [migration specification](plans/skill-first-cloudflare-migration.md).

For an audit that cannot be sealed and will not continue, use
`--json --data-dir DATA provider cloudflare terminate --request REQUEST.json`
with its exact recorded head and a typed reason. Termination is final; captured
retrieval remains available. Follow the [host closure procedure](cloudflare-provider.md#ending-an-audit-that-will-not-be-sealed).
