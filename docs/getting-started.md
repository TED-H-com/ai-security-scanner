# Getting started

[繁體中文](getting-started.zh-TW.md) · [Documentation](README.md)

**Start with the assistant skill**, the default entry. In Codex or Claude Code, the `ai-security-scanner` skill runs the published v0.9.0 core on your computer without a desktop installer; see [Use with an Agent Skill](#use-with-an-agent-skill). If you prefer a desktop window, desktop v0.9.0 for Linux, macOS and Windows remains available as a secondary entry. The earlier [skill preview 2](release/skill-v0.8.0-preview.2.md) stays available as a historical Gitleaks-only preview.

## From New scan to an HTML report

In the app, follow this path:

**New scan → Review and start → Scan progress → Results → Share results → HTML report**

1. Select **New scan** in the sidebar. Choose **Scan my environment**, **Check a website**, or **Check code or an AI project** for the targets you want to check.
2. Add your targets. For a local project, select **Choose the source-code folder** and pick your folder. You can leave the project name blank. Select **Review scan**.
3. In **Review and start**, review the listed targets and checks. Confirm the displayed scope. Select **Start one combined scan**, or **Confirm and start scan** for a single website or folder.
4. Follow the work in **Scan progress**. Tool preparation appears here too. Wait until the run finishes or stops; completed checks remain available even when another check could not finish.
5. Select **Results** in the sidebar. If there is more than one saved run, choose the intended scan in **Report run**. Read the affected assets, the highest-priority problems and next actions, and what was not tested.
6. Select **Save or share report** at the top of Results. The breadcrumb changes to **Share results**.
7. Select **HTML report (recommended)**, keep **Hide sensitive identifiers (recommended)** selected, then select **Save HTML report**. Choose a filename and location in the save dialog and save the file. Open the saved `.html` file in a browser to read or share the professional report.

The saved HTML uses the app language, English or Traditional Chinese. If you export from the command line (CLI), the default is `--locale en`. Use `--locale zh-Hant` for Traditional Chinese. The scan facts stay the same.

**Review and start**, **Scan progress**, and **Share results** open through these actions; they are not separate sidebar entries. Saving a report writes a local file.

### Return to a scan

Open **My scans** and select your project. For ongoing work, select **View scan progress**. For a finished or stopped run, select **Results** and check **Report run** before saving its report. If checks need another attempt, use **Review scanner status** from Results.

If Scan progress says the plan was saved but no checks started, choose **Continue the original scope** to resume it or **Start a new scan** for a fresh run. **Cancel this run** stops queued or active work when available.

See [Results and exports](results-and-exports.md) for more about the report.

When an AWS or Microsoft 365 read-only connection expires, Results offers **Reconnect and scan again**. Complete the connection in the app and keep the approved scope. Related AWS findings can share an action card; expand technical details to see every original finding.

## Install

The desktop app is the secondary entry. Download the **v0.9.0 stable release** for your computer from the [release page](https://github.com/TED-H-com/ai-security-scanner/releases/tag/v0.9.0):

| Computer | Installer | First launch |
| --- | --- | --- |
| macOS, Apple silicon or Intel | [ai-security-scanner_0.9.0_universal.dmg](https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner_0.9.0_universal.dmg) | Drag the app into **Applications**. It is not notarized, so run `xattr -dr com.apple.quarantine /Applications/ai-security-scanner.app` once in Terminal before opening it. |
| Windows x86-64 | [MSI](https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner_0.9.0_x64_en-US.msi) or [NSIS](https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner_0.9.0_x64-setup.exe) | Neither installer is code-signed. If SmartScreen warns, select **More info → Run anyway**. If Windows asks to install or update Windows Subsystem for Linux (WSL), allow it. |
| Debian or Ubuntu x86-64 | [ai-security-scanner_0.9.0_amd64.deb](https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner_0.9.0_amd64.deb) | Install with `sudo apt install ./ai-security-scanner_0.9.0_amd64.deb`. |

Launch **ai-security-scanner** after installation. The app prepares its own scanning runtime the first time a scan needs it; Docker is not required.

See the [v0.9.0 delivery record](release/v0.9.0.md) for what was verified on each platform.

## Use with an Agent Skill

The assistant skill is the default entry. It runs scans on your computer through the pinned bootstrap and the published v0.9.0 core, without installing the desktop app. It confirms the selected assets and scope with you, runs the approved checks, explains results and saves the HTML report. If you prefer the desktop app, the same skill can install the release above, check readiness and guide you through the app.

Open your local copy of this repository in **Claude Code** or **Codex** and use the repository's `ai-security-scanner` skill: [Claude Code instructions](../.claude/skills/ai-security-scanner/SKILL.md) · [Codex instructions](../.codex/skills/ai-security-scanner/SKILL.md). Both copies are generated from the [canonical skill](../skills/ai-security-scanner/SKILL.md). If your assistant cannot find the skill, open its instructions directly. Keep the repository available so the skill can read the guides.

Ask the agent:

> Use the ai-security-scanner skill to scan the project I select. Show me the exact scope for my approval, run the scan, and save the final HTML report.

Choose the folders and confirm any network targets yourself. The skill cannot approve them for you. The assistant keeps the scan running until it finishes or stops, then saves the report and tells you what was not tested.

Run the assistant on the same computer with network access and Node.js 24 and Git installed. If its sandbox blocks a download or a command, it asks permission for that command alone. A cloud assistant can only provide instructions and links because it cannot run the scan on your computer.

### Build from source

Use the [pinned bootstrap](skill-bootstrap.md) to try development features from source. To change or run the desktop from source, use the contributor build below. With Node.js 24 or newer, Rust 1.98, and Tauri's Linux development dependencies installed, build and open the app from this checkout:

```sh
npm ci
cargo build --locked --no-default-features --features cli --bin ai-security-scanner-cli
./target/debug/ai-security-scanner-cli doctor
npm run tauri dev
```

These commands have been exercised on Linux.

The current Grype image pin is `0.121.2-1` (`sha256:80b8f128…`). See [the exact pin and its verification](engine-catalog.md#grype-repository-support).

## Choose the first scan

### IT environment

On **New scan**, select **Scan my environment** when repositories, websites, and internal systems belong in one assessment.

1. Add one or more project folders.
2. Add complete `http://` or `https://` website URLs.
3. Add each approved internal system by exact hostname or IP address. The default profile checks ports 22, 23, 25, 80, 443, 445, 3389, 5900, 8080, and 8443. Advanced settings can replace this list with up to 64 exact ports.
4. Select **Review scan** to open **Review and start**, then review every asset and network boundary.
5. Confirm the displayed network targets and select **Start one combined scan**.

Each scanner receives only its assigned assets. All completed outcomes are combined in one report.

### Website

1. Select **Check a website**.
2. Enter one complete URL and select **Review scan**.
3. In **Review and start**, check the protocol, host and port (`scheme://host:port`). Select **Confirm and start scan** only if you approve that whole website origin.

Checks can reach other paths on that origin. See [Scanning scope](scanning-scope.md#website-or-api) for the request limits.

### Project folder

1. On **New scan**, select **Check code or an AI project**.
2. Select **Choose the source-code folder** and choose the local folder.
3. Select **Review scan**.
4. In **Review and start**, review the limits on what the app will copy. Select **Confirm and start scan**.

The app scans a read-only copy (a snapshot) within the reviewed limits. It leaves the original folder unchanged.

### Optional checks in v0.9.0

The release provides these explicit choices:

- **ZAP:** in website Advanced settings, choose passive website checks, review the exact origin and confirm the displayed limits. Nuclei remains the quick default.
- **Agentic Radar:** in repository Advanced settings, select LangGraph, CrewAI, n8n, OpenAI Agents or AutoGen for offline workflow inventory. Agent and tool inventory appears separately from security findings.
- **Garak:** in an AI-project or IT-environment Review screen, open **Optional model behavior check**. Enter the complete HTTPS chat-completions URL and model identifier, then the API key in the dedicated password field. Select internal/local networking only when applicable, confirm authorization and provider charges, then select **Start model check**. This starts a separate run with 54 fixed native DAN/ANSI prompts. The key is kept locally for up to 30 minutes and consumed once; another attempt requires a new key and confirmation.

See [Scanning scope](scanning-scope.md#model-behavior-check) for exact request and token limits. Supply model keys only in the app, never in chat or command arguments.

### Cloud account

This checks the identity and access settings of one AWS account, Azure subscription, Google Cloud organization, or Microsoft 365 tenant. If you own or administer the account, you can do every step yourself.

1. On **New scan**, open **More ways to scan** and select **Check a cloud account**.
2. Pick the cloud and select **Create scan project**.
3. In **Scan setup**, select **Open the connection guide** and keep **Sign in with read-only access**.
4. Follow **Step 1** in the guide to set up read-only access once in the provider’s console. Use the exact permission set, roles or permissions shown. If someone else manages the account, open **Someone else manages this account?** Copy the request, then import the setup file they send back.
5. In **Step 2**, enter only the public identifiers you copied in Step 1. Never paste a password or secret.
6. Select **Continue to official sign-in**. Sign in on the provider's own page, entering the one-time code the app shows when asked.
7. When the app shows that read-only access is verified, select **Continue: find cloud assets**, review the account, and select **Scan this signed-in account**.

For AWS and Microsoft 365, a script can do step 1 for you. It prints the step 2 values and saves them as a setup file. Running it again adds only what is missing and never removes anything.

- **AWS:** in the AWS console of the account that manages IAM Identity Center, open CloudShell and run:

  ```sh
  curl -fsSLO https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/cloud-setup/aws-read-only.sh
  bash aws-read-only.sh
  ```

  Turning on IAM Identity Center and adding the user who signs in stay console steps; the script says which one is missing.
- **Microsoft 365:** on Windows, run these in PowerShell. Open the Microsoft page the script prints, enter its code, and sign in as a Global Administrator. On macOS or Linux, run the script with `pwsh` (PowerShell 7).

  ```powershell
  Invoke-WebRequest https://raw.githubusercontent.com/TED-H-com/ai-security-scanner/main/cloud-setup/microsoft365-read-only.ps1 -OutFile microsoft365-read-only.ps1 -UseBasicParsing
  powershell -ExecutionPolicy Bypass -File .\microsoft365-read-only.ps1
  ```

Google Cloud needs an organization (Google Workspace or Cloud Identity); projects under a personal Gmail account cannot be scanned.

If the provider refuses the sign-in because the access can change the account or is missing a permission, the panel names the cause and the fix. Correct the access in the console, then sign in again.

An administrator who prefers not to keep standing read-only access can choose **Let the app create temporary access**. The app creates a separate read-only identity that expires within an hour; after the scan, choose **Remove only what this setup created**. See [Provider authorization](provider-authorization.md) for the exact permissions.

After starting, follow [the steps to an HTML report](#from-new-scan-to-an-html-report).
