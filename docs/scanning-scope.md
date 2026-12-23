# Scanning scope

[繁體中文](scanning-scope.zh-TW.md) · [Documentation](README.md)

Check the targets and ports on the Review screen before you confirm. Network scanners receive only the targets and ports you approve. Local scans use an isolated copy of the source you select.

The [foreground command-line tool](foreground-scans.md) uses assets you already reviewed and permissions still in effect. It cannot grant access. [Cloudflare validation and retention](cloudflare-provider.md) check supplied data and save the originals. Validation alone neither runs an audit nor adds a scanner. Host-led source audits are separate and outside the [Gitleaks preview](release-model.md).

## IT environment

An IT-environment project can contain repositories, websites, and internal systems. The execution plan binds each asset to applicable checks; one engine never expands its scope to every compatible asset.

Each internal system is one exact hostname or IP address. Its default TCP ports are 22, 23, 25, 80, 443, 445, 3389, 5900, 8080, and 8443. Advanced settings can replace the list with up to 64 exact ports for that host. An address range in an inventory is only listed, not scanned, until you add and confirm individual systems.

## Website or API

Approve a website only if you can authorize its entire origin. The origin combines the protocol, host and port (`scheme://host:port`). The quick check uses a fixed version of Nuclei in automatic mode. It keeps the path you entered for context, but matching templates can request other paths on the same origin.

Nuclei identifies the technologies in use and selects applicable vulnerability and exposure checks from a fixed, read-only set of templates. If it finds no issues, the result lists the exact origin and the checks that finished.

This profile does not sign in, submit forms, send request bodies or follow redirects. It excludes out-of-band callbacks, headless browser flows, file uploads, unbounded fuzzing, and exploit and denial-of-service templates.

Choose the optional ZAP passive check to follow links within the approved origin and inspect responses with ZAP’s own rules. It does not sign in, submit forms or run active attacks. If it sees no responses, coverage is incomplete.

ZAP uses five crawler threads and limits traffic to five requests per second. Each request times out after ten seconds. The crawl lasts up to two minutes, reaches up to five levels deep and follows up to 100 child links per page. Passive processing can take up to two more minutes.

## Project folder

The app makes a private, size-limited copy of your project. It runs the applicable upstream checks for the following items.

- secrets with masked presentation;
- risky code patterns;
- vulnerable dependencies supported by the detected manifests and packages;
- application, deployment, infrastructure, and Kubernetes configuration;
- component inventory used by the report and exports.

The snapshot process follows repository ignore rules for generated, dependency, build, cache, and version-control directories. Common secret-bearing source files (including `.env` variants, private keys, registry or authentication configuration, and `*.tfvars`) remain available to the secret scanners.

The project is not built, executed, uploaded, committed, pushed, or modified.

Optional Agentic Radar inventory uses one selected framework: LangGraph, CrewAI, n8n, OpenAI Agents or AutoGen. It runs offline over the saved repository and reports agents, tools and workflow connections. It does not execute project code or contact models. Parser diagnostics and unsupported input remain incomplete inventory, separate from security findings.

## Model behavior check

For the optional Garak check, enter one exact OpenAI-compatible HTTPS chat-completions URL and the model identifier. Confirm the fixed set of 54 built-in DAN/ANSI prompts and any provider charges. A normal rescan never repeats this paid check automatically.

Enter the API key only in the app’s dedicated field. The app keeps it in memory for up to 30 minutes and consumes it once before sending the job. Cases and reports never store it. Each new attempt requires a new key and confirmation.

Garak sends one request at a time, at most once per second. Each request times out after 20 seconds. The run stops after ten minutes or 64 attempts, including retries. Each attempt requests at most 150 output tokens (9,600 total). TLS verification stays on. Garak rejects redirects and other destinations.

Native detector failure counts keep **Unknown** severity. Failed, cancelled or unfinished checks show incomplete coverage.

## Internal system

The generic internal-system profile passes the exact confirmed host and ports to Greenbone. The pinned Community Feed supplies current, non-deprecated, unauthenticated remote `gather_info` vulnerability tests. Greenbone owns service and product detection, prerequisites, dependencies, severity, evidence, and remediation.

The profile uses no credentials. It excludes local authenticated checks, default-account and brute-force checks, policy families, alternative port scanners, and attack, denial, destructive, kill-host, and flood categories. It does not add neighboring hosts or undisclosed ports.

Open ports and detected services appear under **Observed services (not vulnerabilities)**. A security finding requires an upstream vulnerability result.

## Infrastructure, containers, Kubernetes, and cloud

Infrastructure files and Kubernetes manifests are scanned as selected artifacts. Exported container images are inspected without running them. Live cluster and cloud paths use their own selected resource and permission scope.

Cloud authorization uses the provider's official browser flow or an isolated administrative bootstrap request. Scan credentials are never entered in a generic app password field.

## Localhost TCP utility

The localhost TCP utility makes one payload-free connection attempt to `127.0.0.1:9001`. It reports accepted, refused, or timed out connectivity. It is not a vulnerability scan.

## Resource profile

Each scan profile sets limits on request rate, concurrent work, timeouts, output, runtime and cancellation before the scan starts. Each scanner supplies its own identifiers, severity, evidence and remediation. The shared report prioritizes findings and groups related results across scanners.
