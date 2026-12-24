//! Threat model T-33: verified Windows x64 NSIS installer automatic recovery.
//!
//! Only a qualified, updater-signed Windows x64 NSIS installer matching the
//! running binary's exact stable release version, published byte length,
//! published SHA-256 digest, and embedded minisign updater public key can be
//! admitted for recovery. Windows MSI packages carry neither an updater
//! signature nor an OS code signature and are always refused.
//!
//! Verified bytes are written directly from memory into a private product-owned
//! staging directory (never executing a caller-owned path) and tracked by an
//! idempotent, secret-free recovery journal.

use crate::error::{AppError, AppResult};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

/// Default bounded timeout for an out-of-process NSIS silent replacement.
pub const DEFAULT_NSIS_RECOVERY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

const EMBEDDED_UPDATER_PUBKEY: Option<&str> = option_env!("AI_SECURITY_SCANNER_UPDATER_PUBKEY");
const EMBEDDED_PUBLICATION_RECORD_HEX: Option<&str> =
    option_env!("AI_SECURITY_SCANNER_RELEASE_PUBLICATION_HEX");
const NSIS_RECOVERY_DIR_NAME: &str = "nsis-recovery";
const NSIS_RECOVERY_JOURNAL_NAME: &str = "journal.json";
const NSIS_RECOVERY_STAGING_DIR_NAME: &str = "staged";
const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsisExpectedAsset {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsisRecoveryPolicy {
    pub version: String,
    pub installer: NsisExpectedAsset,
    pub signature: NsisExpectedAsset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NsisRecoveryState {
    Pending,
    Verified,
    VerifiedAndStaged,
    Launching,
    Completed,
    Failed,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsisRecoveryJournal {
    pub operation_id: String,
    pub version: String,
    pub installer_file: String,
    pub expected_sha256: String,
    pub signature_sha256: String,
    pub updater_signature_verified: bool,
    pub state: NsisRecoveryState,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub exit_code: Option<i32>,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsisRecoveryOutcome {
    pub version: String,
    pub installer_file: String,
    pub sha256: String,
    pub signature_sha256: String,
    pub updater_signature_verified: bool,
    pub executed: bool,
    pub already_completed: bool,
    pub journal: NsisRecoveryJournal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsisInstallerRunOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

pub trait NsisInstallerRunner {
    fn run(&self, staged_installer: &Path, timeout: Duration)
    -> AppResult<NsisInstallerRunOutcome>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformNsisInstallerRunner;

impl NsisInstallerRunner for PlatformNsisInstallerRunner {
    fn run(
        &self,
        staged_installer: &Path,
        timeout: Duration,
    ) -> AppResult<NsisInstallerRunOutcome> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use std::process::{Command, Stdio};
            use std::time::Instant;
            use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

            let mut child = Command::new(staged_installer)
                .arg("/S")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|error| {
                    AppError::Runtime(format!(
                        "verified NSIS recovery installer could not start: {error}"
                    ))
                })?;

            let deadline = Instant::now() + timeout;
            loop {
                if let Some(status) = child.try_wait().map_err(|error| {
                    AppError::Runtime(format!(
                        "verified NSIS recovery installer status check failed: {error}"
                    ))
                })? {
                    return Ok(NsisInstallerRunOutcome {
                        exit_code: status.code(),
                        timed_out: false,
                    });
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(NsisInstallerRunOutcome {
                        exit_code: None,
                        timed_out: true,
                    });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (staged_installer, timeout);
            Err(AppError::NotAuthorized(
                "Windows NSIS installer recovery can only execute on Windows".into(),
            ))
        }
    }
}

/// Returns the outer-Base64 minisign updater public key embedded at build time
/// from `src-tauri/tauri.conf.json`.
pub fn embedded_updater_public_key() -> AppResult<String> {
    let pubkey = EMBEDDED_UPDATER_PUBKEY
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::NotAuthorized("embedded updater public key is missing".into()))?;
    Ok(pubkey.to_owned())
}

/// Returns the trusted release publication record embedded at build time for
/// this binary's exact package version, if one was present.
pub fn embedded_release_publication_record() -> Option<String> {
    let hex = EMBEDDED_PUBLICATION_RECORD_HEX?.trim();
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        let byte = u8::from_str_radix(s, 16).ok()?;
        bytes.push(byte);
    }
    let decoded = String::from_utf8(bytes).ok()?;
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Parses and validates a trusted release publication record for
/// `expected_version`, returning the exact Windows x64 NSIS installer and
/// adjacent `.sig` asset expectations.
pub fn parse_nsis_recovery_policy(
    publication_record_json: &str,
    expected_version: &str,
) -> AppResult<NsisRecoveryPolicy> {
    if !is_stable_semver(expected_version) {
        return Err(AppError::NotAuthorized(
            "NSIS automatic recovery requires a stable semantic version".into(),
        ));
    }
    let record: PublicationRecord =
        serde_json::from_str(publication_record_json).map_err(|error| {
            AppError::InvalidRequest(format!("invalid publication record: {error}"))
        })?;

    let expected_tag = format!("v{expected_version}");
    if record.release_channel != "stable"
        || record.stable_target != expected_version
        || record.publication.release.tag != expected_tag
        || record.publication.release.prerelease
    {
        return Err(AppError::NotAuthorized(
            "expected a stable publication record matching this exact build version".into(),
        ));
    }

    let windows_platforms: Vec<&OfferedPlatform> = record
        .offered_platforms
        .iter()
        .filter(|platform| platform.platform == "windows-x86_64")
        .collect();
    if windows_platforms.len() != 1 {
        return Err(AppError::NotAuthorized(
            "expected exactly one windows-x86_64 platform in the publication record".into(),
        ));
    }
    let windows = windows_platforms[0];

    let nsis_installers: Vec<&OfferedInstaller> = windows
        .installers
        .iter()
        .filter(|installer| installer.installer_type == "nsis")
        .collect();
    if nsis_installers.len() != 1 {
        return Err(AppError::NotAuthorized(
            "expected exactly one Windows x64 NSIS installer in the publication record".into(),
        ));
    }
    let nsis = nsis_installers[0];

    let expected_file = format!("ai-security-scanner_{expected_version}_x64-setup.exe");
    let expected_sig_file = format!("{expected_file}.sig");
    let artifact = nsis.artifact.as_ref().ok_or_else(|| {
        AppError::NotAuthorized("NSIS installer artifact metadata is missing".into())
    })?;
    let qualification_passed = artifact
        .technical_qualification
        .as_ref()
        .is_some_and(|q| q.state == "passed");
    let updater_signed = artifact.updater.as_ref().is_some_and(|u| {
        u.state == "signed"
            && u.payload_file.as_deref() == Some(expected_file.as_str())
            && u.signature_file.as_deref() == Some(expected_sig_file.as_str())
            && u.target_keys.iter().any(|key| key == "windows-x86_64-nsis")
    });

    if windows.availability != "offered"
        || nsis.availability != "offered"
        || !qualification_passed
        || artifact.file != expected_file
        || !updater_signed
    {
        return Err(AppError::NotAuthorized(
            "expected a qualified, updater-signed Windows x64 NSIS installer".into(),
        ));
    }

    let installer_asset = find_unique_published_asset(
        &record.publication.assets,
        &expected_file,
        MAX_INSTALLER_BYTES,
    )?;
    let signature_asset = find_unique_published_asset(
        &record.publication.assets,
        &expected_sig_file,
        MAX_SIGNATURE_BYTES,
    )?;

    if installer_asset.bytes != artifact.bytes || installer_asset.sha256 != artifact.sha256 {
        return Err(AppError::NotAuthorized(
            "NSIS qualification metadata does not match the published installer bytes".into(),
        ));
    }

    Ok(NsisRecoveryPolicy {
        version: expected_version.to_owned(),
        installer: installer_asset,
        signature: signature_asset,
    })
}

/// Reads the latest persisted NSIS recovery journal for this app data
/// directory, if any.
pub fn read_nsis_recovery_journal(
    app_local_data_directory: &Path,
) -> AppResult<Option<NsisRecoveryJournal>> {
    let journal_path = recovery_journal_path(app_local_data_directory);
    if !journal_path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(&journal_path)?;
    let journal: NsisRecoveryJournal = serde_json::from_str(&content)
        .map_err(|error| AppError::Storage(format!("corrupt NSIS recovery journal: {error}")))?;
    Ok(Some(journal))
}

/// Verifies a Windows x64 NSIS installer snapshot from `source_directory`
/// against the embedded release publication record and embedded minisign
/// updater public key, and optionally performs bounded out-of-process
/// replacement with an idempotent journal.
pub fn recover_from_verified_nsis_installer(
    app_local_data_directory: &Path,
    source_directory: &Path,
    explicit_release_record_path: Option<&Path>,
    execute: bool,
    timeout: Duration,
) -> AppResult<NsisRecoveryOutcome> {
    let pubkey = embedded_updater_public_key()?;
    let record_json = match explicit_release_record_path {
        Some(path) => fs::read_to_string(path).map_err(|error| {
            AppError::InvalidRequest(format!(
                "could not read release publication record {}: {error}",
                path.display()
            ))
        })?,
        None => embedded_release_publication_record()
            .ok_or_else(|| {
                AppError::NotAuthorized(
                    "this build does not contain an embedded stable release publication record for NSIS recovery"
                        .into(),
                )
            })?
            .to_owned(),
    };
    let policy = parse_nsis_recovery_policy(&record_json, env!("CARGO_PKG_VERSION"))?;
    recover_with_policy_and_runner(
        app_local_data_directory,
        source_directory,
        &policy,
        &pubkey,
        execute,
        timeout,
        &PlatformNsisInstallerRunner,
    )
}

/// Core T-33 recovery flow parameterized by policy, updater key, and runner
/// so every verification, staging, idempotency, and timeout branch is
/// unit-testable on all platforms.
pub fn recover_with_policy_and_runner(
    app_local_data_directory: &Path,
    source_directory: &Path,
    policy: &NsisRecoveryPolicy,
    encoded_updater_pubkey: &str,
    execute: bool,
    timeout: Duration,
    runner: &dyn NsisInstallerRunner,
) -> AppResult<NsisRecoveryOutcome> {
    ensure_private_directory(&recovery_root(app_local_data_directory))?;

    // Idempotent check: if this exact version and installer digest already
    // completed recovery, do not re-launch the installer.
    if execute
        && let Some(existing) = read_nsis_recovery_journal(app_local_data_directory)?
        && existing.state == NsisRecoveryState::Completed
        && existing.version == policy.version
        && existing.expected_sha256 == policy.installer.sha256
        && existing.updater_signature_verified
    {
        return Ok(NsisRecoveryOutcome {
            version: policy.version.clone(),
            installer_file: policy.installer.name.clone(),
            sha256: policy.installer.sha256.clone(),
            signature_sha256: policy.signature.sha256.clone(),
            updater_signature_verified: true,
            executed: false,
            already_completed: true,
            journal: existing,
        });
    }

    let now = Utc::now();
    let mut journal = NsisRecoveryJournal {
        operation_id: Uuid::new_v4().to_string(),
        version: policy.version.clone(),
        installer_file: policy.installer.name.clone(),
        expected_sha256: policy.installer.sha256.clone(),
        signature_sha256: policy.signature.sha256.clone(),
        updater_signature_verified: false,
        state: NsisRecoveryState::Pending,
        started_at: now,
        updated_at: now,
        completed_at: None,
        exit_code: None,
        failure_reason: None,
    };
    write_recovery_journal(app_local_data_directory, &journal)?;

    // Read and digest-check both files from single handles (no path reopen).
    let (sig_bytes, payload_bytes) = match (
        read_verified_recovery_asset(source_directory, &policy.signature),
        read_verified_recovery_asset(source_directory, &policy.installer),
    ) {
        (Ok(sig), Ok(payload)) => (sig, payload),
        (Err(error), _) | (_, Err(error)) => {
            journal.state = NsisRecoveryState::Rejected;
            journal.updated_at = Utc::now();
            journal.failure_reason = Some(error.to_string());
            let _ = write_recovery_journal(app_local_data_directory, &journal);
            return Err(error);
        }
    };

    // Verify minisign updater signature over the exact verified payload bytes.
    if let Err(error) =
        verify_updater_signature_bytes(encoded_updater_pubkey, &payload_bytes, &sig_bytes)
    {
        journal.state = NsisRecoveryState::Rejected;
        journal.updated_at = Utc::now();
        journal.failure_reason = Some(error.to_string());
        let _ = write_recovery_journal(app_local_data_directory, &journal);
        return Err(error);
    }

    journal.updater_signature_verified = true;
    journal.updated_at = Utc::now();

    if !execute {
        journal.state = NsisRecoveryState::Verified;
        write_recovery_journal(app_local_data_directory, &journal)?;
        return Ok(NsisRecoveryOutcome {
            version: policy.version.clone(),
            installer_file: policy.installer.name.clone(),
            sha256: policy.installer.sha256.clone(),
            signature_sha256: policy.signature.sha256.clone(),
            updater_signature_verified: true,
            executed: false,
            already_completed: false,
            journal,
        });
    }

    // Stage the exact verified in-memory bytes into a private product-owned
    // directory, never executing a caller-owned path.
    let staging_dir = recovery_staging_dir(app_local_data_directory, &journal.operation_id);
    ensure_private_directory(&staging_dir)?;
    let staged_installer = staging_dir.join(&policy.installer.name);

    let stage_result = write_and_reverify_staged_installer(
        &staged_installer,
        &payload_bytes,
        &policy.installer.sha256,
    );
    if let Err(error) = stage_result {
        let _ = fs::remove_dir_all(&staging_dir);
        journal.state = NsisRecoveryState::Failed;
        journal.updated_at = Utc::now();
        journal.failure_reason = Some(error.to_string());
        let _ = write_recovery_journal(app_local_data_directory, &journal);
        return Err(error);
    }

    journal.state = NsisRecoveryState::VerifiedAndStaged;
    journal.updated_at = Utc::now();
    write_recovery_journal(app_local_data_directory, &journal)?;

    journal.state = NsisRecoveryState::Launching;
    journal.updated_at = Utc::now();
    write_recovery_journal(app_local_data_directory, &journal)?;

    let run_result = runner.run(&staged_installer, timeout);
    let _ = fs::remove_dir_all(&staging_dir);

    match run_result {
        Ok(outcome) if !outcome.timed_out && outcome.exit_code == Some(0) => {
            let done = Utc::now();
            journal.state = NsisRecoveryState::Completed;
            journal.exit_code = outcome.exit_code;
            journal.updated_at = done;
            journal.completed_at = Some(done);
            write_recovery_journal(app_local_data_directory, &journal)?;
            Ok(NsisRecoveryOutcome {
                version: policy.version.clone(),
                installer_file: policy.installer.name.clone(),
                sha256: policy.installer.sha256.clone(),
                signature_sha256: policy.signature.sha256.clone(),
                updater_signature_verified: true,
                executed: true,
                already_completed: false,
                journal,
            })
        }
        Ok(outcome) => {
            let reason = if outcome.timed_out {
                format!(
                    "verified NSIS recovery installer exceeded its {}s execution budget",
                    timeout.as_secs()
                )
            } else {
                format!(
                    "verified NSIS recovery installer exited with status {:?}",
                    outcome.exit_code
                )
            };
            journal.state = NsisRecoveryState::Failed;
            journal.exit_code = outcome.exit_code;
            journal.updated_at = Utc::now();
            journal.failure_reason = Some(reason.clone());
            let _ = write_recovery_journal(app_local_data_directory, &journal);
            Err(AppError::Runtime(reason))
        }
        Err(error) => {
            journal.state = NsisRecoveryState::Failed;
            journal.updated_at = Utc::now();
            journal.failure_reason = Some(error.to_string());
            let _ = write_recovery_journal(app_local_data_directory, &journal);
            Err(error)
        }
    }
}

/// Verifies a minisign updater signature document (outer Base64) against
/// `encoded_public_key` (outer Base64) and `payload_bytes`, matching
/// `tauri-plugin-updater` and `updater_verifier.rs`.
pub fn verify_updater_signature_bytes(
    encoded_public_key: &str,
    payload_bytes: &[u8],
    signature_file_bytes: &[u8],
) -> AppResult<()> {
    let public_key_doc = decode_outer_base64_utf8(encoded_public_key.trim(), "updater public key")?;
    let public_key = PublicKey::decode(&public_key_doc).map_err(|error| {
        AppError::NotAuthorized(format!("embedded updater public key is invalid: {error}"))
    })?;

    let encoded_signature = std::str::from_utf8(signature_file_bytes)
        .map_err(|_| AppError::NotAuthorized("updater signature file is not UTF-8".into()))?
        .trim();
    let signature_doc = decode_outer_base64_utf8(encoded_signature, "updater signature")?;
    let signature = Signature::decode(&signature_doc).map_err(|error| {
        AppError::NotAuthorized(format!("updater signature document is invalid: {error}"))
    })?;

    public_key
        .verify(payload_bytes, &signature, true)
        .map_err(|error| {
            AppError::NotAuthorized(format!(
                "NSIS recovery payload does not verify against the embedded updater key: {error}"
            ))
        })
}

fn decode_outer_base64_utf8(encoded: &str, label: &str) -> AppResult<String> {
    let decoded = BASE64
        .decode(encoded)
        .map_err(|_| AppError::NotAuthorized(format!("{label} is not valid Base64")))?;
    String::from_utf8(decoded)
        .map_err(|_| AppError::NotAuthorized(format!("{label} is not valid UTF-8")))
}

fn read_verified_recovery_asset(directory: &Path, asset: &NsisExpectedAsset) -> AppResult<Vec<u8>> {
    if asset.name.contains('/') || asset.name.contains('\\') || asset.name.contains("..") {
        return Err(AppError::NotAuthorized(
            "invalid recovery asset filename".into(),
        ));
    }
    let path = directory.join(&asset.name);
    let before = fs::symlink_metadata(&path).map_err(|error| {
        AppError::InvalidRequest(format!(
            "recovery asset {} is unavailable: {error}",
            asset.name
        ))
    })?;
    if !before.file_type().is_file() || before.len() != asset.bytes {
        return Err(AppError::NotAuthorized(format!(
            "unexpected file type or size for recovery asset {}",
            asset.name
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.nlink() != 1 {
            return Err(AppError::NotAuthorized(format!(
                "recovery asset {} must have a single link",
                asset.name
            )));
        }
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(|error| {
        AppError::InvalidRequest(format!(
            "could not open recovery asset {}: {error}",
            asset.name
        ))
    })?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() != asset.bytes {
        return Err(AppError::NotAuthorized(format!(
            "recovery asset {} changed while opening",
            asset.name
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1 || opened.dev() != before.dev() || opened.ino() != before.ino() {
            return Err(AppError::NotAuthorized(format!(
                "recovery asset {} changed identity while opening",
                asset.name
            )));
        }
    }

    let mut buffer = Vec::with_capacity(usize::try_from(asset.bytes).unwrap_or(0));
    let mut limited = file.take(asset.bytes.saturating_add(1));
    limited.read_to_end(&mut buffer)?;
    if buffer.len() as u64 != asset.bytes {
        return Err(AppError::NotAuthorized(format!(
            "recovery asset {} byte length did not match the published record",
            asset.name
        )));
    }
    let digest = lowercase_sha256(&buffer);
    if digest != asset.sha256 {
        return Err(AppError::NotAuthorized(format!(
            "SHA-256 digest mismatch for recovery asset {}",
            asset.name
        )));
    }
    Ok(buffer)
}

fn write_and_reverify_staged_installer(
    staged_path: &Path,
    bytes: &[u8],
    expected_sha256: &str,
) -> AppResult<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(staged_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    let mut verify_file = File::open(staged_path)?;
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = verify_file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        hasher.update(&chunk[..read]);
    }
    let actual_sha256 = hex_encode(&hasher.finalize());
    if total != bytes.len() as u64 || actual_sha256 != expected_sha256 {
        return Err(AppError::NotAuthorized(
            "staged NSIS recovery installer failed post-write digest verification".into(),
        ));
    }
    Ok(())
}

fn recovery_root(app_local_data_directory: &Path) -> PathBuf {
    app_local_data_directory.join(NSIS_RECOVERY_DIR_NAME)
}

fn recovery_journal_path(app_local_data_directory: &Path) -> PathBuf {
    recovery_root(app_local_data_directory).join(NSIS_RECOVERY_JOURNAL_NAME)
}

fn recovery_staging_dir(app_local_data_directory: &Path, operation_id: &str) -> PathBuf {
    recovery_root(app_local_data_directory)
        .join(NSIS_RECOVERY_STAGING_DIR_NAME)
        .join(operation_id)
}

fn write_recovery_journal(
    app_local_data_directory: &Path,
    journal: &NsisRecoveryJournal,
) -> AppResult<()> {
    let root = recovery_root(app_local_data_directory);
    ensure_private_directory(&root)?;
    let final_path = recovery_journal_path(app_local_data_directory);
    let tmp_path = root.join(format!("journal.{}.tmp", Uuid::new_v4()));
    let encoded = serde_json::to_vec_pretty(journal).map_err(|error| {
        AppError::Storage(format!(
            "could not serialize NSIS recovery journal: {error}"
        ))
    })?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

fn ensure_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn find_unique_published_asset(
    assets: &[PublishedAsset],
    name: &str,
    max_bytes: u64,
) -> AppResult<NsisExpectedAsset> {
    let matches: Vec<&PublishedAsset> = assets.iter().filter(|a| a.name == name).collect();
    if matches.len() != 1 {
        return Err(AppError::NotAuthorized(format!(
            "expected exactly one published asset named {name}"
        )));
    }
    let asset = matches[0];
    if asset.path != name
        || asset.bytes == 0
        || asset.bytes > max_bytes
        || !is_lowercase_sha256(&asset.sha256)
    {
        return Err(AppError::NotAuthorized(format!(
            "published asset {name} has an invalid path, size, or SHA-256 digest"
        )));
    }
    Ok(NsisExpectedAsset {
        name: asset.name.clone(),
        bytes: asset.bytes,
        sha256: asset.sha256.clone(),
    })
}

fn is_stable_semver(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [major, minor, patch]
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn lowercase_sha256(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[derive(Debug, Deserialize)]
struct PublicationRecord {
    release_channel: String,
    stable_target: String,
    publication: PublicationSection,
    offered_platforms: Vec<OfferedPlatform>,
}

#[derive(Debug, Deserialize)]
struct PublicationSection {
    release: PublicationRelease,
    assets: Vec<PublishedAsset>,
}

#[derive(Debug, Deserialize)]
struct PublicationRelease {
    tag: String,
    prerelease: bool,
}

#[derive(Debug, Deserialize)]
struct PublishedAsset {
    name: String,
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct OfferedPlatform {
    platform: String,
    availability: String,
    installers: Vec<OfferedInstaller>,
}

#[derive(Debug, Deserialize)]
struct OfferedInstaller {
    #[serde(rename = "installerType")]
    installer_type: String,
    availability: String,
    artifact: Option<InstallerArtifact>,
}

#[derive(Debug, Deserialize)]
struct InstallerArtifact {
    file: String,
    bytes: u64,
    sha256: String,
    #[serde(rename = "technicalQualification")]
    technical_qualification: Option<QualificationState>,
    updater: Option<UpdaterArtifact>,
}

#[derive(Debug, Deserialize)]
struct QualificationState {
    state: String,
}

#[derive(Debug, Deserialize)]
struct UpdaterArtifact {
    state: String,
    #[serde(rename = "payloadFile")]
    payload_file: Option<String>,
    #[serde(rename = "signatureFile")]
    signature_file: Option<String>,
    #[serde(rename = "targetKeys", default)]
    target_keys: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestMinisignKey {
        signing_key: SigningKey,
        key_id: [u8; 8],
        outer_base64_pubkey: String,
    }

    impl TestMinisignKey {
        fn generate() -> Self {
            let signing_key = SigningKey::from_bytes(&[0x42; 32]);
            let key_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            let mut raw_pk = Vec::with_capacity(42);
            raw_pk.extend_from_slice(b"Ed");
            raw_pk.extend_from_slice(&key_id);
            raw_pk.extend_from_slice(signing_key.verifying_key().as_bytes());
            let pk_doc = format!(
                "untrusted comment: test minisign public key\n{}\n",
                BASE64.encode(&raw_pk)
            );
            let outer_base64_pubkey = BASE64.encode(pk_doc.as_bytes());
            Self {
                signing_key,
                key_id,
                outer_base64_pubkey,
            }
        }

        fn sign(&self, payload: &[u8]) -> Vec<u8> {
            let sig = self.signing_key.sign(payload).to_bytes();
            let trusted_comment = "timestamp:1700000000\tfile:test-setup.exe";
            let mut global_msg = Vec::with_capacity(sig.len() + trusted_comment.len());
            global_msg.extend_from_slice(&sig);
            global_msg.extend_from_slice(trusted_comment.as_bytes());
            let global_sig = self.signing_key.sign(&global_msg).to_bytes();

            let mut raw_sig = Vec::with_capacity(74);
            raw_sig.extend_from_slice(b"Ed");
            raw_sig.extend_from_slice(&self.key_id);
            raw_sig.extend_from_slice(&sig);

            let sig_doc = format!(
                "untrusted comment: test signature\n{}\ntrusted comment: {trusted_comment}\n{}\n",
                BASE64.encode(&raw_sig),
                BASE64.encode(global_sig)
            );
            BASE64.encode(sig_doc.as_bytes()).into_bytes()
        }
    }

    struct RecordingRunner {
        calls: AtomicUsize,
        expected_staging_root: PathBuf,
        expected_sha256: String,
        outcome: NsisInstallerRunOutcome,
    }

    impl NsisInstallerRunner for RecordingRunner {
        fn run(
            &self,
            staged_installer: &Path,
            _timeout: Duration,
        ) -> AppResult<NsisInstallerRunOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert!(
                staged_installer.starts_with(&self.expected_staging_root),
                "runner must only execute a private staged copy, not caller source"
            );
            let bytes = fs::read(staged_installer).expect("read staged installer");
            assert_eq!(lowercase_sha256(&bytes), self.expected_sha256);
            Ok(self.outcome)
        }
    }

    fn build_policy(version: &str, payload: &[u8], sig: &[u8]) -> NsisRecoveryPolicy {
        let name = format!("ai-security-scanner_{version}_x64-setup.exe");
        NsisRecoveryPolicy {
            version: version.to_owned(),
            installer: NsisExpectedAsset {
                name: name.clone(),
                bytes: payload.len() as u64,
                sha256: lowercase_sha256(payload),
            },
            signature: NsisExpectedAsset {
                name: format!("{name}.sig"),
                bytes: sig.len() as u64,
                sha256: lowercase_sha256(sig),
            },
        }
    }

    #[test]
    fn embedded_updater_key_and_publication_record_parse_for_current_version() {
        let pubkey = embedded_updater_public_key().expect("embedded updater public key");
        let doc = decode_outer_base64_utf8(&pubkey, "pubkey").expect("outer base64");
        PublicKey::decode(&doc).expect("valid minisign public key");

        if let Some(record_json) = embedded_release_publication_record() {
            let policy = parse_nsis_recovery_policy(&record_json, env!("CARGO_PKG_VERSION"))
                .expect("embedded publication record must satisfy T-33 NSIS policy");
            assert_eq!(policy.version, env!("CARGO_PKG_VERSION"));
            assert!(policy.installer.name.ends_with("_x64-setup.exe"));
            assert_eq!(
                policy.signature.name,
                format!("{}.sig", policy.installer.name)
            );
        }
    }

    #[test]
    fn rejects_msi_only_or_mismatched_version_publication_record() {
        let msi_only = r#"{
            "release_channel": "stable",
            "stable_target": "0.8.1",
            "publication": {
                "release": { "tag": "v0.8.1", "prerelease": false },
                "assets": []
            },
            "offered_platforms": [{
                "platform": "windows-x86_64",
                "availability": "offered",
                "installers": [{
                    "installerType": "msi",
                    "availability": "offered",
                    "artifact": null
                }]
            }]
        }"#;
        assert!(parse_nsis_recovery_policy(msi_only, "0.8.1").is_err());

        if let Some(record_json) = embedded_release_publication_record() {
            assert!(parse_nsis_recovery_policy(&record_json, "0.8.0").is_err());
        }
    }

    #[test]
    fn verified_nsis_recovery_stages_privately_executes_and_is_idempotent() {
        let temp = tempfile::tempdir().expect("tempdir");
        let app_data = temp.path().join("app-data");
        let source_dir = temp.path().join("source");
        fs::create_dir_all(&source_dir).expect("source dir");

        let key = TestMinisignKey::generate();
        let payload = b"verified-nsis-installer-payload-bytes";
        let sig = key.sign(payload);
        let policy = build_policy("0.8.1", payload, &sig);
        fs::write(source_dir.join(&policy.installer.name), payload).expect("write payload");
        fs::write(source_dir.join(&policy.signature.name), &sig).expect("write sig");

        let runner = RecordingRunner {
            calls: AtomicUsize::new(0),
            expected_staging_root: app_data
                .join(NSIS_RECOVERY_DIR_NAME)
                .join(NSIS_RECOVERY_STAGING_DIR_NAME),
            expected_sha256: policy.installer.sha256.clone(),
            outcome: NsisInstallerRunOutcome {
                exit_code: Some(0),
                timed_out: false,
            },
        };

        // First: verify-only mode does not execute runner.
        let verified = recover_with_policy_and_runner(
            &app_data,
            &source_dir,
            &policy,
            &key.outer_base64_pubkey,
            false,
            DEFAULT_NSIS_RECOVERY_TIMEOUT,
            &runner,
        )
        .expect("verify-only recovery");
        assert!(verified.updater_signature_verified);
        assert!(!verified.executed);
        assert!(!verified.already_completed);
        assert_eq!(verified.journal.state, NsisRecoveryState::Verified);
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);

        // Second: execute mode stages privately, runs once, and cleans up staging.
        let executed = recover_with_policy_and_runner(
            &app_data,
            &source_dir,
            &policy,
            &key.outer_base64_pubkey,
            true,
            DEFAULT_NSIS_RECOVERY_TIMEOUT,
            &runner,
        )
        .expect("execute recovery");
        assert!(executed.executed);
        assert!(!executed.already_completed);
        assert_eq!(executed.journal.state, NsisRecoveryState::Completed);
        assert_eq!(executed.journal.exit_code, Some(0));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
        assert!(
            !recovery_staging_dir(&app_data, &executed.journal.operation_id).exists(),
            "staged installer must be removed after execution"
        );

        // Third: repeat execute for the same version + digest is idempotent.
        let replay = recover_with_policy_and_runner(
            &app_data,
            &source_dir,
            &policy,
            &key.outer_base64_pubkey,
            true,
            DEFAULT_NSIS_RECOVERY_TIMEOUT,
            &runner,
        )
        .expect("idempotent replay");
        assert!(!replay.executed);
        assert!(replay.already_completed);
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_tampered_payload_or_invalid_updater_signature_without_executing() {
        let temp = tempfile::tempdir().expect("tempdir");
        let app_data = temp.path().join("app-data");
        let source_dir = temp.path().join("source");
        fs::create_dir_all(&source_dir).expect("source dir");

        let key = TestMinisignKey::generate();
        let payload = b"legitimate-nsis-payload";
        let sig = key.sign(payload);
        let policy = build_policy("0.8.1", payload, &sig);

        // Write tampered payload of identical length.
        let tampered = b"Xegitimate-nsis-payload";
        fs::write(source_dir.join(&policy.installer.name), tampered).expect("write tampered");
        fs::write(source_dir.join(&policy.signature.name), &sig).expect("write sig");

        let runner = RecordingRunner {
            calls: AtomicUsize::new(0),
            expected_staging_root: app_data.clone(),
            expected_sha256: policy.installer.sha256.clone(),
            outcome: NsisInstallerRunOutcome {
                exit_code: Some(0),
                timed_out: false,
            },
        };

        assert!(
            recover_with_policy_and_runner(
                &app_data,
                &source_dir,
                &policy,
                &key.outer_base64_pubkey,
                true,
                DEFAULT_NSIS_RECOVERY_TIMEOUT,
                &runner,
            )
            .is_err()
        );
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        let journal = read_nsis_recovery_journal(&app_data)
            .expect("read journal")
            .expect("journal recorded");
        assert_eq!(journal.state, NsisRecoveryState::Rejected);

        // Even if policy digest matched tampered bytes, signature verification still fails.
        let forged_policy = build_policy("0.8.1", tampered, &sig);
        assert!(
            recover_with_policy_and_runner(
                &app_data,
                &source_dir,
                &forged_policy,
                &key.outer_base64_pubkey,
                true,
                DEFAULT_NSIS_RECOVERY_TIMEOUT,
                &runner,
            )
            .is_err()
        );
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn timeout_records_failed_journal_and_cleans_up_staged_bytes() {
        let temp = tempfile::tempdir().expect("tempdir");
        let app_data = temp.path().join("app-data");
        let source_dir = temp.path().join("source");
        fs::create_dir_all(&source_dir).expect("source dir");

        let key = TestMinisignKey::generate();
        let payload = b"slow-nsis-payload";
        let sig = key.sign(payload);
        let policy = build_policy("0.8.1", payload, &sig);
        fs::write(source_dir.join(&policy.installer.name), payload).expect("write payload");
        fs::write(source_dir.join(&policy.signature.name), &sig).expect("write sig");

        let runner = RecordingRunner {
            calls: AtomicUsize::new(0),
            expected_staging_root: app_data
                .join(NSIS_RECOVERY_DIR_NAME)
                .join(NSIS_RECOVERY_STAGING_DIR_NAME),
            expected_sha256: policy.installer.sha256.clone(),
            outcome: NsisInstallerRunOutcome {
                exit_code: None,
                timed_out: true,
            },
        };

        let error = recover_with_policy_and_runner(
            &app_data,
            &source_dir,
            &policy,
            &key.outer_base64_pubkey,
            true,
            Duration::from_secs(5),
            &runner,
        )
        .expect_err("timed-out recovery must fail");
        assert!(error.to_string().contains("execution budget"));
        let journal = read_nsis_recovery_journal(&app_data)
            .expect("read journal")
            .expect("journal recorded");
        assert_eq!(journal.state, NsisRecoveryState::Failed);
        assert!(!recovery_staging_dir(&app_data, &journal.operation_id).exists());
    }
}
