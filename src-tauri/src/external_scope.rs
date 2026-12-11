use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use url::Url;

const MAX_FROZEN_ADDRESSES: usize = 4_096;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ExternalActivity {
    PassivePublicDiscovery,
    LowImpactExternal,
    ActiveExternal,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Tls,
    Http,
    Https,
}

/// The structural target forms a direct-network engine can consume. This is
/// deliberately separate from `CanonicalTarget`: manifests describe kinds,
/// while grants retain the exact authorized value.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DirectNetworkTargetKind {
    Hostname,
    Address,
    Network,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum CanonicalTarget {
    Hostname(String),
    Address(IpAddr),
    Network(IpNet),
}

impl CanonicalTarget {
    pub fn kind(&self) -> DirectNetworkTargetKind {
        match self {
            Self::Hostname(_) => DirectNetworkTargetKind::Hostname,
            Self::Address(_) => DirectNetworkTargetKind::Address,
            Self::Network(_) => DirectNetworkTargetKind::Network,
        }
    }

    pub fn parse(input: &str) -> AppResult<Self> {
        let input = input.trim();
        if input.is_empty() || input.contains(['\n', '\r', '\0']) {
            return Err(AppError::InvalidRequest(
                "scan target is empty or malformed".into(),
            ));
        }
        if input.contains('*') {
            return Err(AppError::InvalidRequest(
                "wildcard targets are not accepted; authorize each bounded target".into(),
            ));
        }
        if let Ok(network) = input.parse::<IpNet>() {
            return Ok(Self::Network(network.trunc()));
        }
        if let Ok(address) = input.parse::<IpAddr>() {
            return Ok(Self::Address(address));
        }

        let input = input.trim_end_matches('.');
        let ascii = idna::domain_to_ascii(input)
            .map_err(|_| AppError::InvalidRequest("target hostname is not valid IDNA".into()))?
            .to_ascii_lowercase();
        validate_hostname(&ascii)?;
        Ok(Self::Hostname(ascii))
    }

    pub fn canonical_text(&self) -> String {
        match self {
            Self::Hostname(host) => host.clone(),
            Self::Address(address) => address.to_string(),
            Self::Network(network) => network.to_string(),
        }
    }

    fn contains_address(&self, address: IpAddr) -> bool {
        match self {
            Self::Address(approved) => *approved == address,
            Self::Network(approved) => approved.contains(&address),
            Self::Hostname(_) => true,
        }
    }
}

/// Classifies only exact targets whose sensitive/local nature is knowable
/// without DNS. Ordinary hostnames keep their explicit case classification.
pub(crate) fn explicit_target_requires_sensitive_network_allowance(
    target: &CanonicalTarget,
) -> bool {
    match target {
        CanonicalTarget::Hostname(hostname) => {
            hostname == "localhost" || hostname.ends_with(".localhost")
        }
        CanonicalTarget::Address(address) => is_sensitive_address(*address),
        CanonicalTarget::Network(network) => is_sensitive_address(network.network()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RatePolicy {
    pub requests_per_second: u16,
    pub concurrency: u16,
    pub timeout_seconds: u32,
}

impl RatePolicy {
    fn validate(&self, activity: ExternalActivity) -> AppResult<()> {
        let (max_rate, max_concurrency, max_timeout) = match activity {
            ExternalActivity::PassivePublicDiscovery => (100, 20, 3_600),
            ExternalActivity::LowImpactExternal => (25, 10, 1_800),
            ExternalActivity::ActiveExternal => (10, 5, 3_600),
        };
        if self.requests_per_second == 0 || self.requests_per_second > max_rate {
            return Err(AppError::InvalidRequest(format!(
                "request rate must be between 1 and {max_rate} for this activity"
            )));
        }
        if self.concurrency == 0 || self.concurrency > max_concurrency {
            return Err(AppError::InvalidRequest(format!(
                "concurrency must be between 1 and {max_concurrency} for this activity"
            )));
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > max_timeout {
            return Err(AppError::InvalidRequest(format!(
                "timeout must be between 1 and {max_timeout} seconds"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplatePolicy {
    pub revision: String,
    pub allowed_template_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub allow_headless: bool,
    pub allow_out_of_band: bool,
    pub allow_fuzzing: bool,
    pub allow_file_upload: bool,
    pub allow_denial_of_service: bool,
    pub allow_credential_attacks: bool,
}

impl TemplatePolicy {
    pub fn conservative(revision: impl Into<String>, allowed_template_ids: Vec<String>) -> Self {
        Self {
            revision: revision.into(),
            allowed_template_ids,
            profile_id: None,
            allow_headless: false,
            allow_out_of_band: false,
            allow_fuzzing: false,
            allow_file_upload: false,
            allow_denial_of_service: false,
            allow_credential_attacks: false,
        }
    }

    pub fn conservative_profile(
        revision: impl Into<String>,
        profile_id: impl Into<String>,
    ) -> Self {
        Self {
            revision: revision.into(),
            allowed_template_ids: Vec::new(),
            profile_id: Some(profile_id.into()),
            allow_headless: false,
            allow_out_of_band: false,
            allow_fuzzing: false,
            allow_file_upload: false,
            allow_denial_of_service: false,
            allow_credential_attacks: false,
        }
    }

    pub(crate) fn validate(&self, activity: ExternalActivity) -> AppResult<()> {
        let revision = self.revision.trim();
        if revision.is_empty() || revision.len() > 512 || revision.contains(['\n', '\r', '\0']) {
            return Err(AppError::InvalidRequest(
                "external template policy must have a pinned revision".into(),
            ));
        }
        if activity == ExternalActivity::ActiveExternal && !valid_pinned_revision(revision) {
            return Err(AppError::InvalidRequest(
                "active external template policy requires an exact git or sha256 revision".into(),
            ));
        }
        if activity != ExternalActivity::ActiveExternal
            && revision != "not_applicable"
            && !valid_pinned_revision(revision)
        {
            return Err(AppError::InvalidRequest(
                "external policy revision must be exact or explicitly not_applicable".into(),
            ));
        }
        let has_template_allowlist = !self.allowed_template_ids.is_empty();
        let has_profile = self.profile_id.is_some();
        if self
            .profile_id
            .as_deref()
            .is_some_and(|profile_id| !valid_profile_id(profile_id))
        {
            return Err(AppError::InvalidRequest(
                "external template profile identifier is invalid".into(),
            ));
        }
        if has_template_allowlist && has_profile {
            return Err(AppError::InvalidRequest(
                "external template policy must select either a template allowlist or one profile, not both"
                    .into(),
            ));
        }
        if activity == ExternalActivity::ActiveExternal && !(has_template_allowlist ^ has_profile) {
            return Err(AppError::NotAuthorized(
                "active external testing requires exactly one template allowlist or bounded profile"
                    .into(),
            ));
        }
        if self.allowed_template_ids.len() > 1_000
            || self.allowed_template_ids.iter().any(|id| {
                let id = id.trim();
                id.is_empty()
                    || id.len() > 256
                    || id == "*"
                    || id.starts_with('-')
                    || id.starts_with('/')
                    || id.contains(['\n', '\r', '\0', '\\'])
                    || id
                        .split('/')
                        .any(|component| matches!(component, "." | ".."))
            })
            || self
                .allowed_template_ids
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.allowed_template_ids.len()
        {
            return Err(AppError::InvalidRequest(
                "external template allowlist contains an invalid identifier".into(),
            ));
        }
        if self.allow_headless
            || self.allow_out_of_band
            || self.allow_fuzzing
            || self.allow_file_upload
            || self.allow_denial_of_service
            || self.allow_credential_attacks
        {
            return Err(AppError::NotAuthorized(
                "headless, callback, fuzzing, upload, denial-of-service, and credential-attack template capabilities are prohibited"
                    .into(),
            ));
        }
        Ok(())
    }
}

fn valid_profile_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !value.starts_with('-')
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn valid_pinned_revision(value: &str) -> bool {
    let revision = value
        .rsplit_once('@')
        .map_or(value, |(_, revision)| revision);
    let revision = revision.strip_prefix("sha256:").unwrap_or(revision);
    matches!(revision.len(), 40 | 64)
        && revision
            .chars()
            .all(|character| character.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalScopeGrant {
    pub id: String,
    pub case_id: String,
    pub asset_id: String,
    pub target: CanonicalTarget,
    pub ports: BTreeSet<u16>,
    pub protocol: TransportProtocol,
    pub activity: ExternalActivity,
    pub rate_policy: RatePolicy,
    pub template_policy: TemplatePolicy,
    pub asserted_authority: String,
    pub approved_by: String,
    pub approved_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub allow_sensitive_networks: bool,
}

/// User-confirmed external activity details before backend case/source/asset
/// identity and approval timestamps are attached. The target remains a string
/// at the IPC boundary and is canonicalized before it can become a grant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalScopeRequest {
    pub target: String,
    pub ports: BTreeSet<u16>,
    pub protocol: TransportProtocol,
    pub activity: ExternalActivity,
    pub rate_policy: RatePolicy,
    pub template_policy: TemplatePolicy,
    pub asserted_authority: String,
    #[serde(default)]
    pub allow_sensitive_networks: bool,
}

impl ExternalScopeGrant {
    pub fn validate(&self, now: DateTime<Utc>) -> AppResult<()> {
        if self.id.trim().is_empty()
            || self.case_id.trim().is_empty()
            || self.asset_id.trim().is_empty()
        {
            return Err(AppError::InvalidRequest(
                "scope grant, case, and asset identifiers are required".into(),
            ));
        }
        if self.asserted_authority.trim().is_empty() || self.approved_by.trim().is_empty() {
            return Err(AppError::NotAuthorized(
                "the approver and authority assertion must be recorded".into(),
            ));
        }
        if self.expires_at <= now || self.expires_at <= self.approved_at {
            return Err(AppError::NotAuthorized(
                "external scope grant is expired".into(),
            ));
        }
        if self.expires_at - self.approved_at > chrono::Duration::days(30) {
            return Err(AppError::InvalidRequest(
                "external scope grants cannot last longer than 30 days".into(),
            ));
        }
        if self.activity != ExternalActivity::PassivePublicDiscovery && self.ports.is_empty() {
            return Err(AppError::InvalidRequest(
                "direct external activity requires at least one approved port".into(),
            ));
        }
        if self.ports.contains(&0) {
            return Err(AppError::InvalidRequest(
                "port zero is not a valid target".into(),
            ));
        }
        if self.activity == ExternalActivity::ActiveExternal
            && self.asserted_authority.trim().len() < 8
        {
            return Err(AppError::NotAuthorized(
                "active testing requires a meaningful authorization reference".into(),
            ));
        }
        self.rate_policy.validate(self.activity)?;
        self.template_policy.validate(self.activity)?;
        self.validate_static_target()?;
        Ok(())
    }

    /// Rejects address and CIDR scopes that can never become an executable
    /// frozen plan. Hostnames remain a runtime concern because their bounded
    /// DNS answer can legitimately change between setup and execution.
    fn validate_static_target(&self) -> AppResult<()> {
        match &self.target {
            CanonicalTarget::Hostname(_) => Ok(()),
            CanonicalTarget::Address(address) => validate_resolved_address(self, *address),
            CanonicalTarget::Network(network) => {
                let addresses = bounded_network_addresses(network)?;
                for address in addresses {
                    validate_resolved_address(self, address)?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolutionSnapshot {
    pub hostname: Option<String>,
    pub addresses: BTreeSet<IpAddr>,
    pub resolved_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedExternalPlan {
    pub grant_id: String,
    pub case_id: String,
    pub asset_id: String,
    pub target: CanonicalTarget,
    pub resolution: ResolutionSnapshot,
    pub ports: BTreeSet<u16>,
    pub protocol: TransportProtocol,
    pub activity: ExternalActivity,
    pub rate_policy: RatePolicy,
    pub template_policy: TemplatePolicy,
    pub frozen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub allow_sensitive_networks: bool,
}

pub fn freeze_external_plan(
    grant: &ExternalScopeGrant,
    resolved_addresses: impl IntoIterator<Item = IpAddr>,
    now: DateTime<Utc>,
) -> AppResult<ResolvedExternalPlan> {
    grant.validate(now)?;
    let addresses: BTreeSet<IpAddr> = match grant.target {
        CanonicalTarget::Address(address) => [address].into_iter().collect(),
        _ => resolved_addresses.into_iter().collect(),
    };
    if grant.activity != ExternalActivity::PassivePublicDiscovery && addresses.is_empty() {
        return Err(AppError::NotAuthorized(
            "target did not resolve to a bounded address set".into(),
        ));
    }
    for address in &addresses {
        validate_resolved_address(grant, *address)?;
    }

    Ok(ResolvedExternalPlan {
        grant_id: grant.id.clone(),
        case_id: grant.case_id.clone(),
        asset_id: grant.asset_id.clone(),
        target: grant.target.clone(),
        resolution: ResolutionSnapshot {
            hostname: match &grant.target {
                CanonicalTarget::Hostname(hostname) => Some(hostname.clone()),
                _ => None,
            },
            addresses,
            resolved_at: now,
        },
        ports: grant.ports.clone(),
        protocol: grant.protocol,
        activity: grant.activity,
        rate_policy: grant.rate_policy.clone(),
        template_policy: grant.template_policy.clone(),
        frozen_at: now,
        expires_at: grant.expires_at,
        allow_sensitive_networks: grant.allow_sensitive_networks,
    })
}

/// Resolves only the already-authorized canonical target and freezes the exact
/// address set before a managed network is created. Container engines never
/// receive host DNS access; hostname requests are mapped to this set by the
/// credential-free SOCKS gateway.
pub fn resolve_external_plan(
    grant: &ExternalScopeGrant,
    now: DateTime<Utc>,
) -> AppResult<ResolvedExternalPlan> {
    grant.validate(now)?;
    let addresses = match &grant.target {
        CanonicalTarget::Address(address) => [*address].into_iter().collect(),
        CanonicalTarget::Hostname(hostname) => {
            let lookup_port = grant.ports.iter().next().copied().unwrap_or(443);
            let resolved = (hostname.as_str(), lookup_port)
                .to_socket_addrs()
                .map_err(|error| {
                    AppError::NotAvailable(format!(
                        "authorized target DNS resolution failed: {error}"
                    ))
                })?
                .map(|socket| socket.ip())
                .collect::<BTreeSet<_>>();
            if resolved.len() > MAX_FROZEN_ADDRESSES {
                return Err(AppError::InvalidRequest(format!(
                    "authorized hostname resolved to more than {MAX_FROZEN_ADDRESSES} addresses"
                )));
            }
            resolved
        }
        CanonicalTarget::Network(network) => bounded_network_addresses(network)?,
    };
    freeze_external_plan(grant, addresses, now)
}

fn bounded_network_addresses(network: &IpNet) -> AppResult<BTreeSet<IpAddr>> {
    let addresses = network
        .hosts()
        .take(MAX_FROZEN_ADDRESSES + 1)
        .collect::<BTreeSet<_>>();
    if addresses.len() > MAX_FROZEN_ADDRESSES {
        return Err(AppError::InvalidRequest(format!(
            "authorized network expands beyond the {MAX_FROZEN_ADDRESSES}-address execution limit"
        )));
    }
    Ok(addresses)
}

impl ResolvedExternalPlan {
    pub fn authorize_connection(
        &self,
        address: IpAddr,
        port: u16,
        now: DateTime<Utc>,
    ) -> AppResult<()> {
        if now >= self.expires_at {
            return Err(AppError::NotAuthorized(
                "external run plan is expired".into(),
            ));
        }
        if !self.ports.contains(&port) {
            return Err(AppError::NotAuthorized(format!(
                "port {port} is outside the frozen scope"
            )));
        }
        if !self.resolution.addresses.contains(&address) {
            return Err(AppError::NotAuthorized(format!(
                "address {address} was not in the frozen DNS resolution"
            )));
        }
        Ok(())
    }

    pub fn authorize_redirect(
        &self,
        location: &str,
        now: DateTime<Utc>,
    ) -> AppResult<(String, u16)> {
        let url = Url::parse(location)
            .map_err(|_| AppError::NotAuthorized("redirect URL is malformed".into()))?;
        let expected_scheme = match self.protocol {
            TransportProtocol::Https | TransportProtocol::Tls => "https",
            TransportProtocol::Http => "http",
            _ => {
                return Err(AppError::NotAuthorized(
                    "redirects are not allowed for this protocol".into(),
                ));
            }
        };
        if url.scheme() != expected_scheme || url.username() != "" || url.password().is_some() {
            return Err(AppError::NotAuthorized(
                "redirect changed protocol or included user information".into(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| AppError::NotAuthorized("redirect has no host".into()))?;
        let redirect_target = CanonicalTarget::parse(host)?;
        if redirect_target != self.target {
            return Err(AppError::NotAuthorized(
                "redirect target is outside the frozen scope".into(),
            ));
        }
        let port = url.port_or_known_default().ok_or_else(|| {
            AppError::NotAuthorized("redirect does not resolve to an approved port".into())
        })?;
        if now >= self.expires_at || !self.ports.contains(&port) {
            return Err(AppError::NotAuthorized(
                "redirect port or grant lifetime is outside scope".into(),
            ));
        }
        Ok((redirect_target.canonical_text(), port))
    }
}

fn validate_resolved_address(grant: &ExternalScopeGrant, address: IpAddr) -> AppResult<()> {
    if !grant.target.contains_address(address) {
        return Err(AppError::NotAuthorized(format!(
            "resolved address {address} is outside the approved target"
        )));
    }
    validate_frozen_address_policy(address, grant.allow_sensitive_networks)
}

/// Re-applies the address safety boundary to an already-frozen DNS or network
/// snapshot. Durable execution plans call this during intrinsic validation so
/// deserialized or otherwise reconstructed snapshots cannot bypass the same
/// metadata and sensitive-network rules used at resolution time.
pub(crate) fn validate_frozen_address_policy(
    address: IpAddr,
    allow_sensitive_networks: bool,
) -> AppResult<()> {
    if is_cloud_metadata(address) {
        return Err(AppError::NotAuthorized(format!(
            "cloud metadata address {address} is never accepted as an external target"
        )));
    }
    if is_sensitive_address(address) && !allow_sensitive_networks {
        return Err(AppError::NotAuthorized(format!(
            "sensitive, local, or non-routable address {address} requires an explicit internal-network grant"
        )));
    }
    Ok(())
}

fn validate_hostname(hostname: &str) -> AppResult<()> {
    if hostname == "localhost" {
        return Ok(());
    }
    if hostname.len() > 253 || !hostname.contains('.') {
        return Err(AppError::InvalidRequest(
            "target must be a fully qualified hostname".into(),
        ));
    }
    // A name whose last label is a number is not a DNS name: system resolvers
    // read it as a legacy IPv4 form, so `010.0.0.1` would reach 8.0.0.1 and
    // `123.456` would reach 123.0.1.200. Refuse it instead of scanning an
    // address the user never typed.
    if hostname.rsplit('.').next().is_some_and(is_numeric_label) {
        return Err(AppError::InvalidRequest(
            "target looks like a numeric address; use a plain IPv4 address (four numbers from 0 to 255 with no leading zeros, such as 10.0.0.1) or a hostname that ends in letters"
                .into(),
        ));
    }
    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return Err(AppError::InvalidRequest(
                "target hostname is malformed".into(),
            ));
        }
    }
    Ok(())
}

/// Mirrors the WHATWG URL "ends in a number" test: all decimal digits, or a
/// `0x` prefix followed only by hexadecimal digits.
fn is_numeric_label(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits
            .chars()
            .all(|character| character.is_ascii_hexdigit()),
        None => !label.is_empty() && label.chars().all(|character| character.is_ascii_digit()),
    }
}

fn is_cloud_metadata(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address == Ipv4Addr::new(169, 254, 169, 254)
                || address == Ipv4Addr::new(169, 254, 170, 2)
                || address == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(address) => address == "fd00:ec2::254".parse::<Ipv6Addr>().expect("literal"),
    }
}

fn is_sensitive_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_unspecified()
                || address.is_broadcast()
                || address.octets()[0] == 0
                || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1]))
                || (address.octets()[0] == 198 && (18..=19).contains(&address.octets()[1]))
                || address.octets()[0] >= 240
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_multicast()
                || address.is_unspecified()
                || (address.segments()[0] & 0xfe00) == 0xfc00
                || (address.segments()[0] & 0xffc0) == 0xfe80
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| is_sensitive_address(IpAddr::V4(mapped)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn grant(target: &str, activity: ExternalActivity) -> ExternalScopeGrant {
        let approved_at = Utc::now();
        ExternalScopeGrant {
            id: "grant-1".into(),
            case_id: "case-1".into(),
            asset_id: "asset-1".into(),
            target: CanonicalTarget::parse(target).expect("target"),
            ports: [443].into_iter().collect(),
            protocol: TransportProtocol::Https,
            activity,
            rate_policy: RatePolicy {
                requests_per_second: 5,
                concurrency: 2,
                timeout_seconds: 300,
            },
            template_policy: TemplatePolicy::conservative(
                "nuclei-templates@0123456789abcdef0123456789abcdef01234567",
                vec!["http/misconfiguration/example".into()],
            ),
            asserted_authority: "ticket SEC-1042".into(),
            approved_by: "owner@example.test".into(),
            approved_at,
            expires_at: approved_at + Duration::days(7),
            allow_sensitive_networks: false,
        }
    }

    #[test]
    fn canonicalizes_idna_and_rejects_wildcards() {
        assert_eq!(
            CanonicalTarget::parse("BÜCHER.Example.").expect("idna"),
            CanonicalTarget::Hostname("xn--bcher-kva.example".into())
        );
        assert!(CanonicalTarget::parse("*.example.com").is_err());
    }

    #[test]
    fn canonical_target_acceptance_matches_the_shared_frontend_corpus() {
        let corpus: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/external-target-corpus.json"
        ))
        .expect("shared external-target corpus");

        for target in corpus["accepted"].as_array().expect("accepted targets") {
            let target = target.as_str().expect("accepted target string");
            assert!(CanonicalTarget::parse(target).is_ok(), "accepted: {target}");
        }
        for target in corpus["rejected"].as_array().expect("rejected targets") {
            let target = target.as_str().expect("rejected target string");
            assert!(
                CanonicalTarget::parse(target).is_err(),
                "rejected: {target}"
            );
        }
    }

    #[test]
    fn explicit_local_targets_require_sensitive_network_authorization() {
        for target in ["127.0.0.1", "10.20.30.40", "::1", "localhost"] {
            let target = CanonicalTarget::parse(target).expect("local target");
            assert!(explicit_target_requires_sensitive_network_allowance(
                &target
            ));
        }
        assert!(!explicit_target_requires_sensitive_network_allowance(
            &CanonicalTarget::parse("app.example.test").expect("public hostname")
        ));
        assert!(!explicit_target_requires_sensitive_network_allowance(
            &CanonicalTarget::parse("203.0.113.8").expect("public address")
        ));
    }

    #[test]
    fn freezes_dns_and_rejects_rebinding() {
        let now = Utc::now();
        let plan = freeze_external_plan(
            &grant("app.example.test", ExternalActivity::ActiveExternal),
            ["203.0.113.8".parse().expect("address")],
            now,
        )
        .expect("plan");
        plan.authorize_connection("203.0.113.8".parse().expect("address"), 443, now)
            .expect("approved connection");
        assert!(
            plan.authorize_connection("127.0.0.1".parse().expect("address"), 443, now)
                .is_err()
        );
        assert!(
            plan.authorize_connection("203.0.113.8".parse().expect("address"), 80, now)
                .is_err()
        );
    }

    #[test]
    fn system_resolution_enumerates_only_bounded_authorized_networks() {
        let now = Utc::now();
        let plan = resolve_external_plan(
            &grant("203.0.113.0/30", ExternalActivity::LowImpactExternal),
            now,
        )
        .expect("bounded network");
        assert_eq!(plan.resolution.addresses.len(), 2);

        let error = resolve_external_plan(
            &grant("203.0.0.0/16", ExternalActivity::LowImpactExternal),
            now,
        )
        .expect_err("large network refused");
        assert!(matches!(error, AppError::InvalidRequest(_)));
    }

    #[test]
    fn static_network_mistakes_are_rejected_during_setup() {
        let now = Utc::now();
        let oversized = grant("203.0.0.0/16", ExternalActivity::LowImpactExternal);
        assert!(
            oversized
                .validate(now)
                .unwrap_err()
                .to_string()
                .contains("4096-address execution limit")
        );

        let private = grant("192.168.50.0/30", ExternalActivity::LowImpactExternal);
        assert!(
            private
                .validate(now)
                .unwrap_err()
                .to_string()
                .contains("explicit internal-network grant")
        );

        let mut approved_private = private;
        approved_private.allow_sensitive_networks = true;
        approved_private
            .validate(now)
            .expect("bounded explicitly approved private network");
    }

    #[test]
    fn metadata_is_denied_even_with_internal_flag() {
        let now = Utc::now();
        let mut scope = grant("169.254.169.254", ExternalActivity::LowImpactExternal);
        scope.allow_sensitive_networks = true;
        assert!(freeze_external_plan(&scope, [], now).is_err());
    }

    #[test]
    fn redirects_cannot_change_host_or_port() {
        let now = Utc::now();
        let plan = freeze_external_plan(
            &grant("app.example.test", ExternalActivity::LowImpactExternal),
            ["203.0.113.8".parse().expect("address")],
            now,
        )
        .expect("plan");
        plan.authorize_redirect("https://app.example.test/path", now)
            .expect("same-host redirect");
        assert!(
            plan.authorize_redirect("https://other.example.test/path", now)
                .is_err()
        );
        assert!(
            plan.authorize_redirect("https://app.example.test:8443/path", now)
                .is_err()
        );
    }

    #[test]
    fn active_policy_never_allows_denial_of_service() {
        let mut scope = grant("app.example.test", ExternalActivity::ActiveExternal);
        scope.template_policy.allow_denial_of_service = true;
        assert!(scope.validate(Utc::now()).is_err());

        let mut headless = grant("app.example.test", ExternalActivity::ActiveExternal);
        headless.template_policy.allow_headless = true;
        assert!(headless.validate(Utc::now()).is_err());

        let mut floating = grant("app.example.test", ExternalActivity::ActiveExternal);
        floating.template_policy.revision = "latest".into();
        assert!(floating.validate(Utc::now()).is_err());

        let mut traversal = grant("app.example.test", ExternalActivity::ActiveExternal);
        traversal.template_policy.allowed_template_ids = vec!["http/../unsafe".into()];
        assert!(traversal.validate(Utc::now()).is_err());
    }

    #[test]
    fn legacy_allowlist_policy_omits_and_defaults_profile_id() {
        let policy = TemplatePolicy::conservative(
            "nuclei-templates@0123456789abcdef0123456789abcdef01234567",
            vec!["http/misconfiguration/example".into()],
        );
        let serialized = serde_json::to_value(&policy).expect("serialize policy");
        assert!(serialized.get("profile_id").is_none());

        let decoded: TemplatePolicy = serde_json::from_value(serialized).expect("legacy policy");
        assert_eq!(decoded.profile_id, None);
    }

    #[test]
    fn active_policy_accepts_exactly_one_bounded_profile_or_allowlist() {
        let mut profile_scope = grant("app.example.test", ExternalActivity::ActiveExternal);
        profile_scope.template_policy = TemplatePolicy::conservative_profile(
            "greenbone-community-feed@0123456789abcdef0123456789abcdef01234567",
            "greenbone_remote_safe_v1",
        );
        profile_scope
            .validate(Utc::now())
            .expect("bounded profile is a complete active policy selection");
        let serialized = serde_json::to_value(&profile_scope.template_policy).unwrap();
        assert_eq!(serialized["profile_id"], "greenbone_remote_safe_v1");
        assert_eq!(serialized["allowed_template_ids"], serde_json::json!([]));

        let mut ambiguous = profile_scope.clone();
        ambiguous.template_policy.allowed_template_ids = vec!["1.2.3".into()];
        assert!(ambiguous.validate(Utc::now()).is_err());

        let mut missing = profile_scope.clone();
        missing.template_policy.profile_id = None;
        assert!(missing.validate(Utc::now()).is_err());

        for invalid in ["", "-unsafe", "Unsafe", "contains/slash"] {
            let mut malformed = profile_scope.clone();
            malformed.template_policy.profile_id = Some(invalid.into());
            assert!(malformed.validate(Utc::now()).is_err(), "{invalid}");
        }
        let mut oversized = profile_scope;
        oversized.template_policy.profile_id = Some("a".repeat(129));
        assert!(oversized.validate(Utc::now()).is_err());
    }
}
