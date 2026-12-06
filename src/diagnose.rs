//! CloudFront and forward proxy diagnostics.
//!
//! A `dcert check` run captures evidence at every layer it reaches: the
//! proxy environment, the proxy `CONNECT` reply, the TLS handshake, the
//! negotiated session, the certificate chain and its trust anchor, and the
//! HTTP status, headers and body excerpt. This module scores that evidence
//! against a YAML knowledge base of failure signatures (`kb/diagnostics.yaml`,
//! embedded at build time and extendable at runtime with `--kb-file`) and
//! reports the most likely root cause per layer, earliest layer first.
//!
//! The engine is pure: it performs no I/O and never touches the network.

use anyhow::{Context, Result};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

use crate::cert::CertInfo;
use crate::proxy::{ProxyConfig, ProxyConnectFailed};
use crate::tls::{HttpHeader, TlsConnectionInfo};
use crate::trust::{RootTrustClass, RootTrustInfo};

/// The knowledge base compiled into the binary.
pub const BUILTIN_KB: &str = include_str!("../kb/diagnostics.yaml");

/// Entries below this confidence are not reported.
pub const MIN_CONFIDENCE: f32 = 0.45;

// ---------------------------------------------------------------------------
// Knowledge base schema
// ---------------------------------------------------------------------------

/// Where in the request path a failure is attributed. The order is the order
/// in which a probe traverses the path, and the order diagnoses are reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    LocalProxyEnv,
    ProxyConnect,
    TlsHandshake,
    ViewerMtls,
    Interception,
    EdgeHttp,
    GatewayHttp,
    OriginHttp,
}

impl Layer {
    pub fn label(self) -> &'static str {
        match self {
            Layer::LocalProxyEnv => "local proxy environment",
            Layer::ProxyConnect => "proxy CONNECT",
            Layer::TlsHandshake => "TLS handshake",
            Layer::ViewerMtls => "client certificate (mTLS)",
            Layer::Interception => "TLS interception",
            Layer::EdgeHttp => "edge / CDN",
            Layer::GatewayHttp => "API gateway",
            Layer::OriginHttp => "origin",
        }
    }
}

/// Broad grouping used for filtering and display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Cloudfront,
    ApiGateway,
    Proxy,
    Tls,
    Mtls,
    Interception,
    Apigee,
    Envoy,
    Nginx,
}

/// Products dcert can fingerprint from a probe. Vendor specific knowledge
/// base entries require one with a `platform` signal, so an mTLS refusal from
/// Apigee or nginx is never explained with CloudFront or API Gateway advice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// Amazon CloudFront (Via, X-Cache, X-Amz-Cf-* headers, *.cloudfront.net).
    AwsCloudfront,
    /// Amazon API Gateway (x-amzn-RequestId, x-amz-apigw-id, x-amzn-ErrorType,
    /// *.execute-api.*.amazonaws.com).
    AwsApiGateway,
    /// An AWS Network Load Balancer (*.elb.<region>.amazonaws.com). A TCP
    /// listener passes the handshake through to its targets.
    AwsNlb,
    /// Any AWS service: implied by the two above, or an Amazon issued (ACM)
    /// certificate or an amazonaws.com host. Weak on its own: an ACM
    /// certificate can front CloudFront, an ALB, API Gateway and more.
    Aws,
    /// Google Apigee (X, hybrid or Edge): its `{"fault": ...}` error body.
    Apigee,
    /// Envoy or Istio (server: envoy / istio-envoy, x-envoy-* headers).
    Envoy,
    /// nginx (server header or its default error pages).
    Nginx,
    /// Google Cloud front ends (Via: 1.1 google, Google Frontend).
    GoogleCloud,
}

impl Platform {
    pub fn label(self) -> &'static str {
        match self {
            Platform::AwsCloudfront => "Amazon CloudFront",
            Platform::AwsApiGateway => "Amazon API Gateway",
            Platform::AwsNlb => "AWS Network Load Balancer",
            Platform::Aws => "AWS",
            Platform::Apigee => "Apigee",
            Platform::Envoy => "Envoy / Istio",
            Platform::Nginx => "nginx",
            Platform::GoogleCloud => "Google Cloud",
        }
    }
}

/// One identified platform and the first piece of evidence that named it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
pub struct PlatformHint {
    pub platform: Platform,
    pub reason: String,
}

/// Root trust classes a signal can test for; mirrors [`RootTrustClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RootClass {
    PubliclyTrusted,
    PubliclyTrustedEmail,
    IndustryPki,
    PubliclyTrustedOther,
    CloudServiceCa,
    PrivatePki,
    SelfSigned,
    Incomplete,
    Unknown,
}

impl From<&RootTrustClass> for RootClass {
    fn from(c: &RootTrustClass) -> Self {
        match c {
            RootTrustClass::PubliclyTrusted => RootClass::PubliclyTrusted,
            RootTrustClass::PubliclyTrustedEmail => RootClass::PubliclyTrustedEmail,
            RootTrustClass::IndustryPki => RootClass::IndustryPki,
            RootTrustClass::PubliclyTrustedOther => RootClass::PubliclyTrustedOther,
            RootTrustClass::CloudServiceCa => RootClass::CloudServiceCa,
            RootTrustClass::PrivatePki => RootClass::PrivatePki,
            RootTrustClass::SelfSigned => RootClass::SelfSigned,
            RootTrustClass::Incomplete => RootClass::Incomplete,
            RootTrustClass::Unknown => RootClass::Unknown,
        }
    }
}

/// One observable condition. Regex patterns use the `regex-lite` syntax
/// (no look around); prefix with `(?i)` for case insensitive matching.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalKind {
    /// HTTP status code of the final response is one of `codes`.
    Status { codes: Vec<u16> },
    /// A response header named `name` matches `pattern`.
    Header { name: String, pattern: String },
    /// No response header named `name` is present.
    HeaderAbsent { name: String },
    /// The captured body excerpt matches `pattern`.
    Body { pattern: String },
    /// The connection error text matches `pattern` (TLS alerts, socket errors).
    Error { pattern: String },
    /// The proxy answered `CONNECT` with one of `codes`.
    ProxyStatus { codes: Vec<u16> },
    /// A header in the proxy's `CONNECT` reply matches `pattern`.
    ProxyHeader { name: String, pattern: String },
    /// Whether a forward proxy applies to this target.
    ProxyConfigured { value: bool },
    /// `HTTP_PROXY` is set while neither `HTTPS_PROXY` nor `ALL_PROXY` is.
    HttpsProxyMissingHttpSet,
    /// Any subject, issuer or trust anchor name in the chain matches `pattern`.
    ChainName { pattern: String },
    /// The chain's root trust classification.
    RootClass { is: RootClass },
    /// The target host is a public internet name (not an IP, not internal).
    PublicHostname,
    /// The target host matches `pattern`.
    TargetHost { pattern: String },
    /// Negotiated TLS version matches `pattern`.
    TlsVersion { pattern: String },
    /// Negotiated ALPN protocol matches `pattern`.
    Alpn { pattern: String },
    /// The server asked for a client certificate and refused the connection
    /// without one (during the handshake or, on TLS 1.3, right after it).
    ClientAuthRequired,
    /// The server sent a CertificateRequest, whatever happened next.
    ClientCertRequested,
    /// The probe fingerprinted one of `any_of` (see [`Platform`]).
    Platform { any_of: Vec<Platform> },
    /// A client certificate was supplied on the command line.
    ClientCertSupplied,
    /// `--sni` overrode the server name.
    SniOverridden,
    /// `--no-verify` was set.
    VerificationDisabled,
    /// The OpenSSL verify result text matches `pattern`.
    VerifyResult { pattern: String },
    /// The failed handshake was classified as one of `any_of`:
    /// `closed_before_server_hello`, `reset_before_server_hello`,
    /// `no_server_response`, `alert_received`, `not_tls`,
    /// `closed_mid_handshake`.
    HandshakeOutcome { any_of: Vec<String> },
    /// The server sent at most `max` bytes during the failed handshake.
    ServerBytes { max: usize },
    /// Whether `--resolve` or `--connect-to` redirected this target (which
    /// also bypasses any forward proxy).
    ConnectOverride { value: bool },
}

/// A weighted, optionally required, optionally negated signal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
pub struct Signal {
    #[serde(flatten)]
    pub kind: SignalKind,
    /// The entry cannot match unless this signal matches.
    #[serde(default)]
    pub required: bool,
    /// Contribution to the confidence score (default 1).
    #[serde(default = "default_signal_weight")]
    pub weight: f32,
    /// Invert the signal: it matches when the condition does not hold.
    #[serde(default)]
    pub negate: bool,
}

fn default_signal_weight() -> f32 {
    1.0
}

fn default_entry_weight() -> f32 {
    1.0
}

/// One failure signature with its explanation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Stable identifier, e.g. `cloudfront.edge.waf-blocked`.
    pub id: String,
    pub title: String,
    pub layer: Layer,
    pub category: Category,
    /// Maximum confidence when every signal matches (0 to 1).
    #[serde(default = "default_entry_weight")]
    pub weight: f32,
    pub signals: Vec<Signal>,
    pub root_cause: String,
    #[serde(default)]
    pub remediation: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    /// A catch all for its layer: reported only when no other entry in the
    /// same layer matched.
    #[serde(default)]
    pub fallback: bool,
}

/// The whole knowledge base file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KnowledgeBase {
    pub version: u32,
    pub entries: Vec<Entry>,
}

impl KnowledgeBase {
    /// Parse and validate the embedded knowledge base.
    pub fn builtin() -> Result<Self> {
        Self::parse(BUILTIN_KB).context("built in diagnostics knowledge base is invalid")
    }

    /// Parse and validate a YAML document.
    pub fn parse(yaml: &str) -> Result<Self> {
        let kb: Self = serde_norway::from_str(yaml).context("failed to parse diagnostics YAML")?;
        kb.validate()?;
        Ok(kb)
    }

    /// Load the built in base, then merge an optional operator file over it.
    /// An entry in the file with an existing id replaces the built in one.
    pub fn load(extra: Option<&Path>) -> Result<Self> {
        let mut kb = Self::builtin()?;
        if let Some(path) = extra {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read knowledge base file {}", path.display()))?;
            let other =
                Self::parse(&text).with_context(|| format!("invalid knowledge base file {}", path.display()))?;
            kb.merge(other);
        }
        Ok(kb)
    }

    /// Replace or append entries from `other`.
    pub fn merge(&mut self, other: Self) {
        for entry in other.entries {
            match self.entries.iter_mut().find(|e| e.id == entry.id) {
                Some(slot) => *slot = entry,
                None => self.entries.push(entry),
            }
        }
    }

    /// Structural validation: unique ids, compiling regexes, sane weights.
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            anyhow::bail!("unsupported knowledge base version {}", self.version);
        }
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            if entry.id.trim().is_empty() {
                anyhow::bail!("an entry has an empty id");
            }
            if !seen.insert(entry.id.as_str()) {
                anyhow::bail!("duplicate entry id '{}'", entry.id);
            }
            if !(0.0..=1.0).contains(&entry.weight) {
                anyhow::bail!("entry '{}': weight must be between 0 and 1", entry.id);
            }
            if entry.signals.is_empty() {
                anyhow::bail!("entry '{}': at least one signal is required", entry.id);
            }
            if entry.root_cause.trim().is_empty() {
                anyhow::bail!("entry '{}': root_cause is required", entry.id);
            }
            for signal in &entry.signals {
                if signal.weight <= 0.0 {
                    anyhow::bail!("entry '{}': signal weight must be positive", entry.id);
                }
                if let Some(p) = signal.kind.pattern() {
                    Regex::new(p).with_context(|| format!("entry '{}': invalid regex '{p}'", entry.id))?;
                }
                if let SignalKind::Status { codes } | SignalKind::ProxyStatus { codes } = &signal.kind
                    && codes.is_empty()
                {
                    anyhow::bail!("entry '{}': status signal needs at least one code", entry.id);
                }
                if let SignalKind::Platform { any_of } = &signal.kind
                    && any_of.is_empty()
                {
                    anyhow::bail!("entry '{}': platform signal needs at least one platform", entry.id);
                }
            }
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// JSON schema for the YAML file, for editor validation.
    pub fn json_schema() -> serde_json::Value {
        #[cfg(feature = "mcp")]
        {
            serde_json::to_value(schemars::schema_for!(KnowledgeBase)).unwrap_or_default()
        }
        // The CLI is built without schemars. A test built with the `mcp`
        // feature proves this checked-in file equals the generated schema.
        #[cfg(not(feature = "mcp"))]
        {
            serde_json::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/kb/diagnostics.schema.json"
            )))
            .unwrap_or_default()
        }
    }
}

impl SignalKind {
    fn pattern(&self) -> Option<&str> {
        match self {
            SignalKind::Header { pattern, .. }
            | SignalKind::Body { pattern }
            | SignalKind::Error { pattern }
            | SignalKind::ProxyHeader { pattern, .. }
            | SignalKind::ChainName { pattern }
            | SignalKind::TargetHost { pattern }
            | SignalKind::TlsVersion { pattern }
            | SignalKind::Alpn { pattern }
            | SignalKind::VerifyResult { pattern } => Some(pattern),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

/// Facts about the probe that do not come from the response itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeContext<'a> {
    pub proxy: Option<&'a ProxyConfig>,
    pub client_cert_supplied: bool,
    pub sni_overridden: bool,
    /// The `--resolve` and `--connect-to` table; a target it matches is
    /// dialled directly, never through the proxy.
    pub overrides: Option<&'a crate::connect::ConnectOverrides>,
}

/// What a failed handshake looked like on the wire.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HandshakeEvidence {
    /// The classification name (see [`crate::handshake::HandshakeFailure::name`]).
    pub outcome: String,
    pub server_bytes: usize,
    pub client_hello_sent: bool,
}

/// Everything the engine can test. Built from a successful probe or from
/// the error of a failed one.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Evidence {
    pub target_host: String,
    pub error: Option<String>,
    pub proxy_configured: bool,
    pub https_proxy_missing_http_set: bool,
    pub proxy_status: Option<u16>,
    pub proxy_headers: Vec<HttpHeader>,
    pub http_status: Option<u16>,
    pub http_headers: Vec<HttpHeader>,
    pub http_body: Option<String>,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub verify_result: Option<String>,
    pub chain_errors: Vec<String>,
    pub client_auth_required: bool,
    /// The server sent a CertificateRequest (from the OpenSSL callback).
    pub client_cert_requested: bool,
    pub client_cert_supplied: bool,
    pub sni_overridden: bool,
    pub verification_disabled: bool,
    /// Subjects, issuers and the trust anchor name, for vendor matching.
    pub chain_names: Vec<String>,
    pub root_class: Option<RootClass>,
    /// `--resolve` or `--connect-to` redirected this target.
    pub connect_override: bool,
    /// Set when the handshake failed and was classified.
    pub handshake: Option<HandshakeEvidence>,
}

impl Evidence {
    fn base(target: &str, ctx: &ProbeContext<'_>) -> Self {
        let host = target_host(target);
        let connect_override = ctx
            .overrides
            .is_some_and(|o| o.lookup(&host, target_port(target)).is_some());
        // An overridden target is dialled directly, so no proxy applies.
        let proxy_configured = !connect_override
            && ctx
                .proxy
                .map(|p| p.get_proxy_url("https").is_some() && !p.should_bypass(&host))
                .unwrap_or(false);
        Self {
            target_host: host,
            proxy_configured,
            connect_override,
            https_proxy_missing_http_set: https_proxy_missing_http_set(),
            client_cert_supplied: ctx.client_cert_supplied,
            sni_overridden: ctx.sni_overridden,
            ..Default::default()
        }
    }

    /// Evidence from a probe that produced a result.
    pub fn from_result(
        target: &str,
        ctx: &ProbeContext<'_>,
        conn: Option<&TlsConnectionInfo>,
        infos: &[CertInfo],
        root_trust: Option<&RootTrustInfo>,
    ) -> Self {
        let mut ev = Self::base(target, ctx);
        if let Some(c) = conn {
            ev.http_status = (c.http_response_code > 0).then_some(c.http_response_code);
            ev.http_headers = c.http_headers.clone();
            ev.http_body = c.http_body_excerpt.clone();
            ev.tls_version = Some(c.tls_version.clone());
            ev.alpn = c.negotiated_protocol.clone();
            ev.verify_result = c.verify_result.clone();
            ev.chain_errors = c.chain_validation_errors.clone();
            ev.client_auth_required = c.client_auth_required;
            ev.client_cert_requested = c.client_auth != crate::mtls::ClientAuthStatus::NotRequested;
            ev.verification_disabled = c.verification_disabled;
        }
        for info in infos {
            ev.chain_names.push(info.subject.clone());
            ev.chain_names.push(info.issuer.clone());
        }
        if let Some(rt) = root_trust {
            ev.root_class = Some(RootClass::from(&rt.classification));
            if let Some(anchor) = &rt.trust_anchor_subject {
                ev.chain_names.push(anchor.clone());
            }
        }
        ev
    }

    /// Evidence from a probe that failed before producing a result.
    pub fn from_error(target: &str, ctx: &ProbeContext<'_>, err: &anyhow::Error) -> Self {
        let mut ev = Self::base(target, ctx);
        ev.error = Some(format!("{err:#}"));
        if let Some(h) = err.downcast_ref::<crate::handshake::HandshakeFailureError>() {
            // The message plus OpenSSL's text, which the entries match.
            ev.error = Some(h.evidence_text());
            ev.handshake = Some(HandshakeEvidence {
                outcome: h.class.name().to_string(),
                server_bytes: h.tls.bytes_received,
                client_hello_sent: h.tls.client_hello_sent,
            });
        }
        if let Some(p) = err.downcast_ref::<ProxyConnectFailed>() {
            ev.proxy_status = Some(p.status);
            ev.proxy_headers = p.headers.clone();
        }
        let text = ev.error.as_deref().unwrap_or("");
        ev.client_auth_required = crate::tls::is_client_auth_required(text);
        ev.client_cert_requested =
            ev.client_auth_required || err.downcast_ref::<crate::mtls::CertRequestedError>().is_some();
        ev
    }

    /// Fingerprint the products on the request path from headers, body,
    /// target host and chain names. Evidence that names no vendor yields an
    /// empty list, and vendor specific entries then stay silent.
    pub fn platforms(&self) -> Vec<PlatformHint> {
        let mut hints: Vec<PlatformHint> = Vec::new();
        let header_matches = |name: &str, pattern: &str| {
            self.header(name)
                .filter(|v| matches_pattern(pattern, Some(v)))
                .map(|v| format!("header {name}: {}", short(v)))
        };
        let header_present = |name: &str| self.header(name).map(|v| format!("header {name}: {}", short(v)));
        let header_prefix = |prefix: &str| {
            self.http_headers
                .iter()
                .find(|h| h.name.to_ascii_lowercase().starts_with(prefix))
                .map(|h| format!("header {}", h.name))
        };
        let body_matches = |pattern: &str, what: &str| {
            matches_pattern(pattern, self.http_body.as_deref()).then(|| format!("body is {what}"))
        };
        let host_matches = |pattern: &str| {
            matches_pattern(pattern, Some(&self.target_host)).then(|| format!("target host {}", self.target_host))
        };
        let chain_matches = |pattern: &str| {
            self.chain_names
                .iter()
                .find(|n| matches_pattern(pattern, Some(n)))
                .map(|n| format!("chain name: {}", short(n)))
        };

        if let Some(r) = header_matches("via", "(?i)cloudfront")
            .or_else(|| header_matches("server", "(?i)^cloudfront$"))
            .or_else(|| header_present("x-amz-cf-id"))
            .or_else(|| header_present("x-amz-cf-pop"))
            .or_else(|| header_matches("x-cache", "(?i)cloudfront"))
            .or_else(|| host_matches(r"(?i)\.cloudfront\.net$"))
            .or_else(|| chain_matches(r"(?i)\*\.cloudfront\.net"))
        {
            add_hint(&mut hints, Platform::AwsCloudfront, r);
        }
        if let Some(r) = header_present("x-amz-apigw-id")
            .or_else(|| header_present("x-amzn-errortype"))
            .or_else(|| header_present("x-amzn-requestid"))
            .or_else(|| host_matches(r"(?i)\.execute-api\.[a-z0-9-]+\.(vpce\.)?amazonaws\.com$"))
            .or_else(|| chain_matches(r"(?i)\.execute-api\.[a-z0-9-]+\.amazonaws\.com"))
        {
            add_hint(&mut hints, Platform::AwsApiGateway, r);
        }
        // NLB DNS names are <name>-<id>.elb.<region>.amazonaws.com; ALB and
        // classic names end in .elb.amazonaws.com, which this does not match.
        if let Some(r) = host_matches(r"(?i)\.elb\.[a-z0-9-]+\.amazonaws\.com$") {
            add_hint(&mut hints, Platform::AwsNlb, r);
        }
        if let Some(r) = hints
            .iter()
            .find(|h| {
                matches!(
                    h.platform,
                    Platform::AwsCloudfront | Platform::AwsApiGateway | Platform::AwsNlb
                )
            })
            .map(|h| h.reason.clone())
            .or_else(|| host_matches(r"(?i)\.amazonaws\.com$"))
            .or_else(|| chain_matches(r"(?i)\bO=Amazon\b|\bAmazon (RSA|ECDSA) |\bAmazon Root CA\b"))
        {
            add_hint(&mut hints, Platform::Aws, r);
        }
        if let Some(r) = body_matches(
            r#"(?i)"fault"\s*:\s*\{\s*"faultstring"|"errorcode"\s*:\s*"(messaging|steps|policies|keymanagement|oauth|protocol|security|classification|flow|distribution|entities|jwt|accesscontrol)\."#,
            "an Apigee fault response",
        )
        .or_else(|| header_prefix("x-apigee-"))
        .or_else(|| host_matches(r"(?i)\.apigee\.net$"))
        {
            add_hint(&mut hints, Platform::Apigee, r);
        }
        if let Some(r) = header_matches("server", "(?i)^(istio-)?envoy$")
            .or_else(|| header_prefix("x-envoy-"))
            .or_else(|| {
                body_matches(
                    "(?i)upstream connect error or disconnect/reset before headers|no healthy upstream",
                    "an Envoy upstream error",
                )
            })
        {
            add_hint(&mut hints, Platform::Envoy, r);
        }
        if let Some(r) = header_matches("server", "(?i)^nginx").or_else(|| {
            body_matches(
                "(?i)<center>nginx|no required ssl certificate was sent|the ssl certificate error",
                "an nginx error page",
            )
        }) {
            add_hint(&mut hints, Platform::Nginx, r);
        }
        if let Some(r) = header_matches("via", r"(?i)\bgoogle\b")
            .or_else(|| header_matches("server", "(?i)^(google frontend|gfe|esf)"))
        {
            add_hint(&mut hints, Platform::GoogleCloud, r);
        }
        hints.sort_by_key(|h| h.platform);
        hints
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.http_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    fn proxy_header(&self, name: &str) -> Option<&str> {
        self.proxy_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

/// Extract the host from a target string (`https://host:port/path`, bare
/// `host:port`, or a file path which yields an empty host).
/// The port of a probe target: the URL's port (or its scheme default), the
/// `host:port` suffix, or 443.
pub fn target_port(target: &str) -> u16 {
    if let Ok(url) = url::Url::parse(target)
        && url.host_str().is_some()
    {
        return url.port_or_known_default().unwrap_or(443);
    }
    target.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(443)
}

pub fn target_host(target: &str) -> String {
    if let Ok(url) = url::Url::parse(target)
        && let Some(h) = url.host_str()
    {
        return h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    }
    let bare = target.rsplit_once(':').map(|(h, _)| h).unwrap_or(target);
    if bare.contains('/') || bare.contains('\\') {
        return String::new();
    }
    bare.to_ascii_lowercase()
}

/// `true` for names that belong to the public internet rather than a LAN.
pub fn is_public_hostname(host: &str) -> bool {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return false;
    }
    const PRIVATE_SUFFIXES: [&str; 12] = [
        ".local",
        ".localhost",
        ".internal",
        ".intranet",
        ".lan",
        ".corp",
        ".home",
        ".home.arpa",
        ".test",
        ".invalid",
        ".example",
        ".private",
    ];
    !PRIVATE_SUFFIXES.iter().any(|s| host.ends_with(s))
}

fn add_hint(hints: &mut Vec<PlatformHint>, platform: Platform, reason: String) {
    if !hints.iter().any(|h| h.platform == platform) {
        hints.push(PlatformHint { platform, reason });
    }
}

/// HTTP_PROXY is set but nothing routes HTTPS through a proxy, read with
/// the same precedence the probe itself applies.
fn https_proxy_missing_http_set() -> bool {
    let config = ProxyConfig::from_env();
    config.http_proxy.is_some() && config.https_proxy.is_none()
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

/// One reported finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
pub struct Diagnosis {
    pub id: String,
    pub title: String,
    pub layer: Layer,
    pub category: Category,
    /// 0 to 1.
    pub confidence: f32,
    pub root_cause: String,
    /// Human readable list of the signals that matched.
    pub evidence: Vec<String>,
    pub remediation: Vec<String>,
    pub references: Vec<String>,
}

/// Result of a diagnosis pass.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DiagnosisReport {
    /// Findings ordered earliest layer first, then by confidence.
    pub findings: Vec<Diagnosis>,
    /// Products identified on the request path; empty when none was.
    pub platforms: Vec<PlatformHint>,
    /// `true` when at least one finding matched on the body excerpt, so the
    /// excerpt is worth showing.
    pub body_matched: bool,
}

/// Score every entry against the evidence.
pub fn diagnose(kb: &KnowledgeBase, ev: &Evidence) -> DiagnosisReport {
    let mut report = DiagnosisReport {
        platforms: ev.platforms(),
        ..Default::default()
    };
    let platforms = &report.platforms;
    let mut fallbacks: Vec<bool> = Vec::new();
    let mut body_hits: Vec<bool> = Vec::new();
    for entry in &kb.entries {
        let mut matched_weight = 0.0f32;
        let mut total_weight = 0.0f32;
        let mut evidence = Vec::new();
        let mut required_failed = false;
        let mut body_hit = false;
        for signal in &entry.signals {
            total_weight += signal.weight;
            let (hit, description) = evaluate(&signal.kind, ev, platforms);
            let hit = hit != signal.negate;
            if hit {
                matched_weight += signal.weight;
                if let Some(d) = description
                    && !signal.negate
                {
                    evidence.push(d);
                }
                if matches!(signal.kind, SignalKind::Body { .. }) && !signal.negate {
                    body_hit = true;
                }
            } else if signal.required {
                required_failed = true;
                break;
            }
        }
        if required_failed || total_weight <= 0.0 {
            continue;
        }
        let confidence = entry.weight * (matched_weight / total_weight);
        if confidence < MIN_CONFIDENCE {
            continue;
        }
        // Apigee in front of an AWS backend passes the backend's x-amzn-*
        // headers through: the API Gateway answer came from the origin.
        let mut layer = entry.layer;
        if entry.layer == Layer::GatewayHttp
            && entry.category == Category::ApiGateway
            && platforms.iter().any(|h| h.platform == Platform::Apigee)
        {
            layer = Layer::OriginHttp;
            evidence.push("API Gateway headers relayed by Apigee: attributed to the origin".to_string());
        }
        fallbacks.push(entry.fallback);
        body_hits.push(body_hit);
        report.findings.push(Diagnosis {
            id: entry.id.clone(),
            title: entry.title.clone(),
            layer,
            category: entry.category,
            confidence: (confidence * 100.0).round() / 100.0,
            root_cause: entry.root_cause.trim().to_string(),
            evidence,
            remediation: entry.remediation.clone(),
            references: entry.references.clone(),
        });
    }
    // Drop layer fallbacks that a specific entry in the same layer superseded.
    let specific_layers: BTreeSet<Layer> = report
        .findings
        .iter()
        .zip(&fallbacks)
        .filter(|(_, fb)| !**fb)
        .map(|(d, _)| d.layer)
        .collect();
    let mut keep = fallbacks.iter().map(|fb| !*fb).collect::<Vec<_>>();
    for (i, d) in report.findings.iter().enumerate() {
        if fallbacks[i] && !specific_layers.contains(&d.layer) {
            keep[i] = true;
        }
    }
    let mut idx = 0;
    report.findings.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
    // The body excerpt is kept only when a *surviving* finding matched on it.
    // Counting a suppressed fallback here would print the excerpt with nothing
    // left in the report that explains why it is there.
    report.body_matched = keep.iter().zip(&body_hits).any(|(kept, hit)| *kept && *hit);
    report.findings.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    report
}

fn re(pattern: &str) -> Option<Regex> {
    // Patterns were validated when the base was loaded; a failure here can
    // only come from an unvalidated in memory entry and is treated as no match.
    Regex::new(pattern).ok()
}

fn matches_pattern(pattern: &str, value: Option<&str>) -> bool {
    match (re(pattern), value) {
        (Some(r), Some(v)) => r.is_match(v),
        _ => false,
    }
}

fn short(value: &str) -> String {
    let one_line: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > 120 {
        let cut: String = one_line.chars().take(117).collect();
        format!("{cut}...")
    } else {
        one_line
    }
}

/// Evaluate one signal. Returns whether it holds and, if so, a description.
fn evaluate(kind: &SignalKind, ev: &Evidence, platforms: &[PlatformHint]) -> (bool, Option<String>) {
    match kind {
        SignalKind::Status { codes } => match ev.http_status {
            Some(s) if codes.contains(&s) => (true, Some(format!("HTTP status {s}"))),
            _ => (false, None),
        },
        SignalKind::Header { name, pattern } => match ev.header(name) {
            Some(v) if matches_pattern(pattern, Some(v)) => (true, Some(format!("header {name}: {}", short(v)))),
            _ => (false, None),
        },
        SignalKind::HeaderAbsent { name } => (ev.header(name).is_none(), None),
        SignalKind::Body { pattern } => {
            let hit = matches_pattern(pattern, ev.http_body.as_deref());
            let desc = hit.then(|| {
                let excerpt = re(pattern)
                    .and_then(|r| {
                        r.find(ev.http_body.as_deref().unwrap_or(""))
                            .map(|m| m.as_str().to_string())
                    })
                    .unwrap_or_default();
                format!("body contains \"{}\"", short(&excerpt))
            });
            (hit, desc)
        }
        SignalKind::Error { pattern } => {
            let hit = matches_pattern(pattern, ev.error.as_deref());
            (
                hit,
                hit.then(|| format!("error: {}", short(ev.error.as_deref().unwrap_or("")))),
            )
        }
        SignalKind::ProxyStatus { codes } => match ev.proxy_status {
            Some(s) if codes.contains(&s) => (true, Some(format!("proxy CONNECT answered {s}"))),
            _ => (false, None),
        },
        SignalKind::ProxyHeader { name, pattern } => match ev.proxy_header(name) {
            Some(v) if matches_pattern(pattern, Some(v)) => (true, Some(format!("proxy header {name}: {}", short(v)))),
            _ => (false, None),
        },
        SignalKind::ProxyConfigured { value } => (
            ev.proxy_configured == *value,
            (ev.proxy_configured == *value).then(|| {
                if *value {
                    "a forward proxy applies to this target".to_string()
                } else {
                    "no forward proxy applies to this target".to_string()
                }
            }),
        ),
        SignalKind::HttpsProxyMissingHttpSet => (
            ev.https_proxy_missing_http_set,
            ev.https_proxy_missing_http_set
                .then(|| "HTTP_PROXY is set but HTTPS_PROXY and ALL_PROXY are not".to_string()),
        ),
        SignalKind::ChainName { pattern } => {
            let hit = ev.chain_names.iter().find(|n| matches_pattern(pattern, Some(n)));
            (hit.is_some(), hit.map(|n| format!("chain name: {}", short(n))))
        }
        SignalKind::RootClass { is } => {
            let hit = ev.root_class == Some(*is);
            (hit, hit.then(|| format!("root trust: {}", serde_variant_name(is))))
        }
        SignalKind::PublicHostname => {
            let hit = is_public_hostname(&ev.target_host);
            (hit, hit.then(|| format!("public hostname {}", ev.target_host)))
        }
        SignalKind::TargetHost { pattern } => {
            let hit = matches_pattern(pattern, Some(&ev.target_host));
            (hit, hit.then(|| format!("target host {}", ev.target_host)))
        }
        SignalKind::TlsVersion { pattern } => {
            let hit = matches_pattern(pattern, ev.tls_version.as_deref());
            (
                hit,
                hit.then(|| format!("TLS version {}", ev.tls_version.as_deref().unwrap_or(""))),
            )
        }
        SignalKind::Alpn { pattern } => {
            let hit = matches_pattern(pattern, ev.alpn.as_deref());
            (hit, hit.then(|| format!("ALPN {}", ev.alpn.as_deref().unwrap_or(""))))
        }
        SignalKind::ClientAuthRequired => (
            ev.client_auth_required,
            ev.client_auth_required
                .then(|| "server refused the connection without a client certificate".to_string()),
        ),
        SignalKind::ClientCertRequested => (
            ev.client_cert_requested,
            ev.client_cert_requested
                .then(|| "server sent a CertificateRequest".to_string()),
        ),
        SignalKind::Platform { any_of } => {
            let hit = platforms.iter().find(|h| any_of.contains(&h.platform));
            (
                hit.is_some(),
                hit.map(|h| format!("platform {} ({})", h.platform.label(), h.reason)),
            )
        }
        SignalKind::ClientCertSupplied => (
            ev.client_cert_supplied,
            ev.client_cert_supplied
                .then(|| "a client certificate was supplied".to_string()),
        ),
        SignalKind::SniOverridden => (
            ev.sni_overridden,
            ev.sni_overridden.then(|| "SNI was overridden with --sni".to_string()),
        ),
        SignalKind::VerificationDisabled => (
            ev.verification_disabled,
            ev.verification_disabled
                .then(|| "certificate verification was disabled".to_string()),
        ),
        SignalKind::VerifyResult { pattern } => {
            let hit = matches_pattern(pattern, ev.verify_result.as_deref());
            (
                hit,
                hit.then(|| format!("verify result: {}", ev.verify_result.as_deref().unwrap_or(""))),
            )
        }
        SignalKind::HandshakeOutcome { any_of } => match &ev.handshake {
            Some(h) if any_of.iter().any(|o| o == &h.outcome) => {
                (true, Some(format!("handshake outcome: {}", h.outcome)))
            }
            _ => (false, None),
        },
        SignalKind::ServerBytes { max } => match &ev.handshake {
            Some(h) if h.server_bytes <= *max => (
                true,
                Some(format!("the server sent {} bytes during the handshake", h.server_bytes)),
            ),
            _ => (false, None),
        },
        SignalKind::ConnectOverride { value } => (
            ev.connect_override == *value,
            (ev.connect_override == *value).then(|| {
                if *value {
                    "--resolve or --connect-to redirected the connection (no proxy applies)".to_string()
                } else {
                    "the target was dialled as named".to_string()
                }
            }),
        ),
    }
}

fn serde_variant_name(c: &RootClass) -> &'static str {
    match c {
        RootClass::PubliclyTrusted => "publicly_trusted",
        RootClass::PubliclyTrustedEmail => "publicly_trusted_email",
        RootClass::IndustryPki => "industry_pki",
        RootClass::PubliclyTrustedOther => "publicly_trusted_other",
        RootClass::CloudServiceCa => "cloud_service_ca",
        RootClass::PrivatePki => "private_pki",
        RootClass::SelfSigned => "self_signed",
        RootClass::Incomplete => "incomplete",
        RootClass::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> HttpHeader {
        HttpHeader {
            name: name.to_string(),
            value: value.to_string(),
        }
    }

    fn cloudfront_page(status: u16, sentence: &str) -> Evidence {
        Evidence {
            target_host: "www.example.com".to_string(),
            http_status: Some(status),
            http_headers: vec![
                header("server", "CloudFront"),
                header("x-cache", "Error from cloudfront"),
                header("via", "1.1 abc.cloudfront.net (CloudFront)"),
                header(
                    "x-amz-cf-id",
                    "gcnHsvlAfKdvMxW7RauXeFH_J3aCxf9Sxw13X_KUle3-dbH776K1pw==",
                ),
            ],
            http_body: Some(format!(
                "<html><h1>ERROR: The request could not be satisfied</h1><p>{sentence}</p>\
                 Generated by cloudfront (CloudFront) Request ID: abc</html>"
            )),
            ..Default::default()
        }
    }

    fn kb() -> KnowledgeBase {
        KnowledgeBase::builtin().expect("built in kb parses")
    }

    fn handshake_ev(host: &str, outcome: &str, server_bytes: usize) -> Evidence {
        Evidence {
            target_host: host.to_string(),
            handshake: Some(HandshakeEvidence {
                outcome: outcome.to_string(),
                server_bytes,
                client_hello_sent: true,
            }),
            ..Default::default()
        }
    }

    fn ids(ev: &Evidence) -> Vec<String> {
        diagnose(&kb(), ev).findings.into_iter().map(|d| d.id).collect()
    }

    #[test]
    fn target_port_reads_the_url_or_defaults() {
        assert_eq!(target_port("https://a.example:8443/x"), 8443);
        assert_eq!(target_port("https://a.example"), 443);
        assert_eq!(target_port("a.example:9000"), 9000);
        assert_eq!(target_port("a.example"), 443);
    }

    #[test]
    fn connect_override_clears_the_proxy_and_is_a_signal() {
        let proxy = ProxyConfig {
            https_proxy: Some("http://proxy.example:3128".to_string()),
            ..Default::default()
        };
        let resolve = crate::connect::parse_resolve("api.example.test:443:127.0.0.1").expect("valid --resolve");
        let overrides = crate::connect::ConnectOverrides::new(&[resolve], &[]);
        let ctx = ProbeContext {
            proxy: Some(&proxy),
            client_cert_supplied: false,
            sni_overridden: false,
            overrides: Some(&overrides),
        };
        let ev = Evidence::base("https://api.example.test", &ctx);
        assert!(ev.connect_override);
        assert!(!ev.proxy_configured, "an overridden target never uses the proxy");
        let other = Evidence::base("https://other.example.test", &ctx);
        assert!(!other.connect_override);
        assert!(other.proxy_configured);
    }

    #[test]
    fn plain_http_behind_resolve_does_not_blame_a_proxy() {
        let mut ev = handshake_ev("api.example.test", "not_tls", 5);
        ev.connect_override = true;
        ev.error = Some("TLS handshake failed: the server answered in plain text (raw: wrong version number)".into());
        let found = ids(&ev);
        assert_eq!(
            found.first().map(String::as_str),
            Some("tls.handshake.plaintext-backend"),
            "{found:?}"
        );
        assert!(!found.iter().any(|i| i.starts_with("proxy.")), "{found:?}");
    }

    #[test]
    fn nlb_hosts_get_the_nlb_entries_and_others_do_not() {
        let nlb = "my-nlb-0123456789abcdef.elb.eu-west-2.amazonaws.com";
        let hints: Vec<_> = handshake_ev(nlb, "closed_before_server_hello", 0)
            .platforms()
            .into_iter()
            .map(|h| h.platform)
            .collect();
        assert_eq!(hints, vec![Platform::AwsNlb, Platform::Aws]);
        let found = ids(&handshake_ev(nlb, "closed_before_server_hello", 0));
        assert!(
            found
                .iter()
                .any(|i| i == "tls.handshake.closed-before-server-hello.aws-nlb"),
            "{found:?}"
        );
        let found = ids(&handshake_ev(nlb, "reset_before_server_hello", 0));
        assert!(
            found
                .iter()
                .any(|i| i == "tls.handshake.reset-before-server-hello.aws-nlb"),
            "{found:?}"
        );
        // An ALB name has no region label before amazonaws.com.
        let alb = handshake_ev("my-alb-1.eu-west-2.elb.amazonaws.com", "closed_before_server_hello", 0);
        assert!(!alb.platforms().iter().any(|h| h.platform == Platform::AwsNlb));
        for outcome in [
            "closed_before_server_hello",
            "reset_before_server_hello",
            "no_server_response",
        ] {
            let report = diagnose(&kb(), &handshake_ev("api.example.com", outcome, 0));
            assert!(!report.findings.is_empty(), "{outcome}");
            for d in report.findings {
                assert!(!mentions_aws(&d), "{outcome} produced AWS entry {}", d.id);
            }
        }
    }

    #[test]
    fn server_bytes_limits_the_closed_entry() {
        // The closed entry needs a silent server; TLS bytes mean something else.
        let found = ids(&handshake_ev("api.example.com", "closed_before_server_hello", 7));
        assert!(
            !found.iter().any(|i| i == "tls.handshake.closed-before-server-hello"),
            "{found:?}"
        );
    }

    fn primary(ev: &Evidence) -> Diagnosis {
        let report = diagnose(&kb(), ev);
        report.findings.into_iter().next().expect("at least one finding")
    }

    #[test]
    fn builtin_kb_is_valid_and_non_trivial() {
        let kb = kb();
        assert!(kb.entries.len() >= 30, "expected a substantial catalogue");
        for entry in &kb.entries {
            assert!(!entry.remediation.is_empty(), "{} has no remediation", entry.id);
            assert!(!entry.references.is_empty(), "{} has no references", entry.id);
        }
    }

    #[cfg(feature = "mcp")]
    #[test]
    fn schema_file_is_current() {
        let expected = serde_json::to_string_pretty(&KnowledgeBase::json_schema()).unwrap();
        let on_disk = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/kb/diagnostics.schema.json"))
            .unwrap_or_default();
        assert_eq!(
            on_disk.trim(),
            expected.trim(),
            "kb/diagnostics.schema.json is stale; run `cargo run --features mcp -- kb schema > kb/diagnostics.schema.json`"
        );
    }

    #[test]
    fn rejects_duplicate_ids_and_bad_regex() {
        let dup = "version: 1\nentries:\n  - {id: a, title: t, layer: edge_http, category: cloudfront, signals: [{type: status, codes: [500]}], root_cause: x}\n  - {id: a, title: t, layer: edge_http, category: cloudfront, signals: [{type: status, codes: [500]}], root_cause: x}\n";
        assert!(KnowledgeBase::parse(dup).unwrap_err().to_string().contains("duplicate"));
        let bad = "version: 1\nentries:\n  - {id: a, title: t, layer: edge_http, category: cloudfront, signals: [{type: body, pattern: '('}], root_cause: x}\n";
        assert!(
            KnowledgeBase::parse(bad)
                .unwrap_err()
                .to_string()
                .contains("invalid regex")
        );
        let unknown = "version: 1\nentries:\n  - {id: a, title: t, layer: edge_http, category: cloudfront, bogus: 1, signals: [{type: status, codes: [500]}], root_cause: x}\n";
        assert!(KnowledgeBase::parse(unknown).is_err());
    }

    #[test]
    fn merge_replaces_by_id() {
        let mut base = kb();
        let before = base.entries.len();
        let extra = KnowledgeBase::parse(
            "version: 1\nentries:\n  - {id: cloudfront.edge.waf-blocked, title: Custom, layer: edge_http, category: cloudfront, signals: [{type: status, codes: [403]}], root_cause: custom}\n  - {id: org.new, title: New, layer: origin_http, category: cloudfront, signals: [{type: status, codes: [418]}], root_cause: teapot}\n",
        )
        .unwrap();
        base.merge(extra);
        assert_eq!(base.entries.len(), before + 1);
        assert_eq!(base.get("cloudfront.edge.waf-blocked").unwrap().title, "Custom");
    }

    #[test]
    fn waf_block_is_identified() {
        let d = primary(&cloudfront_page(403, "Request blocked."));
        assert_eq!(d.id, "cloudfront.edge.waf-blocked");
        assert!(d.confidence > 0.9);
        assert!(d.evidence.iter().any(|e| e.contains("Request blocked")));
    }

    #[test]
    fn cname_not_configured_is_identified() {
        let d = primary(&cloudfront_page(
            403,
            "Bad request. We can't connect to the server for this app or website at this time.",
        ));
        assert_eq!(d.id, "cloudfront.edge.cname-not-configured");
    }

    #[test]
    fn geo_restriction_is_identified() {
        let d = primary(&cloudfront_page(
            403,
            "The Amazon CloudFront distribution is configured to block access from your country.",
        ));
        assert_eq!(d.id, "cloudfront.edge.geo-restricted");
    }

    #[test]
    fn origin_dns_failure_is_identified() {
        let d = primary(&cloudfront_page(
            502,
            "CloudFront wasn't able to resolve the origin domain name.",
        ));
        assert_eq!(d.id, "cloudfront.edge.origin-dns");
    }

    #[test]
    fn origin_tls_failure_is_identified() {
        let d = primary(&cloudfront_page(
            502,
            "CloudFront attempted to establish a connection with the origin, but either the attempt failed or the origin closed the connection.",
        ));
        assert_eq!(d.id, "cloudfront.edge.origin-tls-failure");
        assert!(d.remediation.iter().any(|r| r.contains("origin mTLS")));
    }

    #[test]
    fn origin_timeout_is_identified() {
        let d = primary(&cloudfront_page(
            504,
            "CloudFront wasn't able to connect to the origin.",
        ));
        assert_eq!(d.id, "cloudfront.edge.origin-timeout");
    }

    #[test]
    fn lambda_edge_and_function_errors_are_distinguished() {
        let d = primary(&cloudfront_page(
            503,
            "The Lambda function associated with the CloudFront distribution is invalid or doesn't have the required permissions.",
        ));
        assert_eq!(d.id, "cloudfront.edge.lambda-edge-invalid");
        let d = primary(&cloudfront_page(
            503,
            "The CloudFront function associated with the CloudFront distribution is invalid or doesn't have the required permissions.",
        ));
        assert_eq!(d.id, "cloudfront.edge.function-invalid");
    }

    #[test]
    fn unknown_edge_sentence_falls_back_to_generic_page() {
        let d = primary(&cloudfront_page(500, "Something new."));
        assert_eq!(d.id, "cloudfront.edge.generic-error-page");
    }

    #[test]
    fn generic_page_is_suppressed_when_a_specific_entry_matches() {
        let report = diagnose(&kb(), &cloudfront_page(403, "Request blocked."));
        assert!(
            !report
                .findings
                .iter()
                .any(|d| d.id == "cloudfront.edge.generic-error-page"),
            "{:?}",
            report.findings.iter().map(|d| &d.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn s3_access_denied_is_attributed_to_the_origin() {
        let mut ev = cloudfront_page(403, "");
        ev.http_headers = vec![
            header("server", "AmazonS3"),
            header("x-cache", "Error from cloudfront"),
            header("via", "1.1 abc.cloudfront.net (CloudFront)"),
        ];
        ev.http_body = Some("<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>".to_string());
        let d = primary(&ev);
        assert_eq!(d.id, "cloudfront.origin.s3-access-denied");
        assert_eq!(d.layer, Layer::OriginHttp);
    }

    #[test]
    fn origin_error_passed_through_is_flagged_as_origin() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            http_status: Some(500),
            http_headers: vec![
                header("server", "nginx"),
                header("via", "1.1 abc.cloudfront.net (CloudFront)"),
                header("x-cache", "Miss from cloudfront"),
            ],
            http_body: Some("internal error".to_string()),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "cloudfront.origin.error-forwarded");
    }

    #[test]
    fn healthy_cloudfront_response_is_informational_only() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            http_status: Some(200),
            http_headers: vec![
                header("via", "1.1 abc.cloudfront.net (CloudFront)"),
                header("x-cache", "Hit from cloudfront"),
                header("x-amz-cf-pop", "LHR62-P1"),
            ],
            ..Default::default()
        };
        let report = diagnose(&kb(), &ev);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id, "cloudfront.info.served-by-cloudfront");
    }

    #[test]
    fn proxy_407_is_attributed_to_the_proxy_layer() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            error: Some("Proxy CONNECT failed: HTTP/1.1 407 Proxy Authentication Required".to_string()),
            proxy_configured: true,
            proxy_status: Some(407),
            proxy_headers: vec![header("proxy-authenticate", "Basic realm=\"corp\"")],
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "proxy.connect.407-auth-required");
        assert_eq!(d.layer, Layer::ProxyConnect);
    }

    #[test]
    fn squid_upstream_failure_is_identified() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            error: Some("Proxy CONNECT failed: HTTP/1.1 503 Service Unavailable".to_string()),
            proxy_configured: true,
            proxy_status: Some(503),
            proxy_headers: vec![header("x-squid-error", "ERR_DNS_FAIL 0"), header("via", "1.1 squid")],
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "proxy.connect.5xx-upstream");
        assert!(d.evidence.iter().any(|e| e.contains("ERR_DNS_FAIL")));
    }

    #[test]
    fn http_proxy_only_environment_is_flagged() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            error: Some("Failed to connect: connection timed out".to_string()),
            https_proxy_missing_http_set: true,
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "proxy.env.https-without-https-proxy");
        assert_eq!(d.layer, Layer::LocalProxyEnv);
    }

    fn mtls_required(host: &str, chain: &[&str]) -> Evidence {
        Evidence {
            target_host: host.to_string(),
            client_auth_required: true,
            client_cert_requested: true,
            chain_names: chain.iter().map(ToString::to_string).collect(),
            ..Default::default()
        }
    }

    fn mentions_aws(d: &Diagnosis) -> bool {
        let text = format!("{} {} {:?} {:?}", d.title, d.root_cause, d.remediation, d.references).to_lowercase();
        ["cloudfront", "api gateway", "amazon", "aws"]
            .iter()
            .any(|w| text.contains(w))
    }

    #[test]
    fn mtls_required_is_vendor_neutral_without_aws_evidence() {
        // An Apigee hybrid style endpoint: Google issued chain, no headers
        // (the TLS 1.3 refusal arrives before any HTTP response).
        let ev = mtls_required(
            "api.payments.example.co.uk",
            &["CN=api.payments.example.co.uk", "C=US, O=Google Trust Services, CN=WR2"],
        );
        let report = diagnose(&kb(), &ev);
        assert_eq!(report.findings[0].id, "mtls.server.certificate-required");
        assert!(report.platforms.is_empty(), "{:?}", report.platforms);
        for d in &report.findings {
            assert!(!mentions_aws(d), "{} mentions AWS on a non AWS endpoint", d.id);
        }
    }

    #[test]
    fn mtls_required_on_an_acm_certificate_adds_cloudfront_as_secondary() {
        let ev = mtls_required(
            "api.example.com",
            &["CN=api.example.com", "C=US, O=Amazon, CN=Amazon RSA 2048 M02"],
        );
        let report = diagnose(&kb(), &ev);
        assert_eq!(report.findings[0].id, "mtls.server.certificate-required");
        let cf = report
            .findings
            .iter()
            .find(|d| d.id == "mtls.viewer.certificate-required")
            .expect("CloudFront variant as a secondary finding");
        assert!(cf.confidence < report.findings[0].confidence);
    }

    #[test]
    fn mtls_required_on_cloudfront_is_attributed_to_cloudfront() {
        let ev = mtls_required("d111111abcdef8.cloudfront.net", &["CN=*.cloudfront.net"]);
        let d = primary(&ev);
        assert_eq!(d.id, "mtls.viewer.certificate-required");
        assert!(d.confidence > 0.9);
    }

    #[test]
    fn viewer_mtls_unknown_ca_with_cert() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            error: Some("TLS handshake failed: tlsv1 alert unknown ca".to_string()),
            client_cert_supplied: true,
            client_cert_requested: true,
            ..Default::default()
        };
        let report = diagnose(&kb(), &ev);
        assert_eq!(report.findings[0].id, "mtls.server.unknown-ca");
        assert!(report.findings.iter().all(|d| !mentions_aws(d)));
    }

    #[test]
    fn expired_client_cert_is_identified() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            error: Some("TLS handshake failed: sslv3 alert certificate expired".to_string()),
            client_cert_supplied: true,
            ..Default::default()
        };
        assert_eq!(primary(&ev).id, "mtls.server.certificate-expired");
    }

    #[test]
    fn handshake_failure_after_a_certificate_request_is_not_a_cipher_problem() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            error: Some("TLS handshake failed: sslv3 alert handshake failure".to_string()),
            client_cert_supplied: true,
            client_cert_requested: true,
            ..Default::default()
        };
        let ids: Vec<String> = diagnose(&kb(), &ev).findings.into_iter().map(|d| d.id).collect();
        assert!(
            !ids.iter()
                .any(|i| i == "tls.handshake.no-shared-cipher" || i == "tls.handshake.sni-required"),
            "{ids:?}"
        );
    }

    #[test]
    fn optional_mtls_refused_at_http_is_explained() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            http_status: Some(403),
            client_cert_requested: true,
            ..Default::default()
        };
        assert_eq!(primary(&ev).id, "mtls.server.certificate-requested-optional");
        // A 200 with an optional request is reported by the banner only.
        let ok = Evidence {
            http_status: Some(200),
            ..ev
        };
        assert!(diagnose(&kb(), &ok).findings.is_empty());
    }

    #[test]
    fn supplied_certificate_that_was_never_requested_is_flagged() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            http_status: Some(403),
            client_cert_supplied: true,
            ..Default::default()
        };
        assert_eq!(primary(&ev).id, "mtls.server.certificate-not-requested");
    }

    #[test]
    fn nginx_mtls_pages_are_identified() {
        let page = |sentence: &str| Evidence {
            target_host: "api.example.com".to_string(),
            http_status: Some(400),
            http_headers: vec![header("server", "nginx")],
            http_body: Some(format!(
                "<html><head><title>400 {sentence}</title></head><body><center><h1>400 Bad Request</h1></center>\
                 <center>{sentence}</center><hr><center>nginx</center></body></html>"
            )),
            ..Default::default()
        };
        assert_eq!(
            primary(&page("No required SSL certificate was sent")).id,
            "mtls.nginx.no-required-certificate"
        );
        assert_eq!(
            primary(&page("The SSL certificate error")).id,
            "mtls.nginx.certificate-error"
        );
    }

    #[test]
    fn generic_error_pages_no_longer_trigger_aws_entries() {
        let cases = [
            (
                504,
                "<html><head><title>504 Gateway Time-out</title></head><body><center><h1>504 Gateway Time-out</h1></center><hr><center>nginx</center></body></html>",
            ),
            (
                413,
                "<html><head><title>413 Request Entity Too Large</title></head><body><center><h1>413 Request Entity Too Large</h1></center><hr><center>nginx</center></body></html>",
            ),
            (421, "Misdirected Request"),
            (401, r#"{"message":"Unauthorized"}"#),
        ];
        for (status, body) in cases {
            let ev = Evidence {
                target_host: "api.example.com".to_string(),
                http_status: Some(status),
                http_headers: vec![header("server", "nginx")],
                http_body: Some(body.to_string()),
                ..Default::default()
            };
            for d in diagnose(&kb(), &ev).findings {
                assert!(!mentions_aws(&d), "HTTP {status} produced AWS entry {}", d.id);
            }
        }
    }

    #[test]
    fn platforms_are_fingerprinted() {
        let names = |ev: &Evidence| ev.platforms().into_iter().map(|h| h.platform).collect::<Vec<_>>();
        let apigee = Evidence {
            http_status: Some(401),
            http_body: Some(
                r#"{"fault":{"faultstring":"Invalid ApiKey","detail":{"errorcode":"oauth.v2.InvalidApiKey"}}}"#
                    .to_string(),
            ),
            http_headers: vec![header("via", "1.1 google")],
            ..Default::default()
        };
        assert_eq!(names(&apigee), vec![Platform::Apigee, Platform::GoogleCloud]);
        let envoy = Evidence {
            http_headers: vec![
                header("server", "istio-envoy"),
                header("x-envoy-upstream-service-time", "3"),
            ],
            ..Default::default()
        };
        assert_eq!(names(&envoy), vec![Platform::Envoy]);
        assert_eq!(
            names(&cloudfront_page(403, "Request blocked.")),
            vec![Platform::AwsCloudfront, Platform::Aws]
        );
        assert_eq!(
            names(&apigw(200, None, "{}")),
            vec![Platform::AwsApiGateway, Platform::Aws]
        );
        let acm = Evidence {
            chain_names: vec!["C=US, O=Amazon, CN=Amazon RSA 2048 M03".to_string()],
            ..Default::default()
        };
        assert_eq!(names(&acm), vec![Platform::Aws]);
        assert!(Evidence::default().platforms().is_empty());
    }

    #[test]
    fn api_gateway_answers_relayed_by_apigee_are_attributed_to_the_origin() {
        let mut ev = apigw(403, Some("ForbiddenException"), r#"{"message":"Forbidden"}"#);
        ev.target_host = "api.example.com".to_string();
        ev.http_headers.push(header("x-apigee-message-id", "abc"));
        let report = diagnose(&kb(), &ev);
        let gw = report
            .findings
            .iter()
            .find(|d| d.id == "apigateway.gateway.forbidden")
            .expect("API Gateway finding");
        assert_eq!(gw.layer, Layer::OriginHttp);
    }

    #[test]
    fn envoy_and_apigee_target_failures_are_identified() {
        let envoy = Evidence {
            http_status: Some(503),
            http_headers: vec![header("server", "envoy")],
            http_body: Some(
                "upstream connect error or disconnect/reset before headers. retried and the latest reset reason: \
                 remote connection failure, transport failure reason: TLS_error:|268435581:SSL routines:\
                 OPENSSL_internal:CERTIFICATE_VERIFY_FAILED"
                    .to_string(),
            ),
            ..Default::default()
        };
        assert_eq!(primary(&envoy).id, "envoy.upstream.tls-failure");
        let apigee = Evidence {
            http_status: Some(503),
            http_body: Some(
                r#"{"fault":{"faultstring":"SSL Handshake failed sun.security.validator.ValidatorException","detail":{"errorcode":"messaging.adaptors.http.flow.SslHandshakeFailed"}}}"#
                    .to_string(),
            ),
            ..Default::default()
        };
        assert_eq!(primary(&apigee).id, "apigee.target.ssl-handshake-failed");
        let generic = Evidence {
            http_status: Some(401),
            http_body: Some(
                r#"{"fault":{"faultstring":"Invalid ApiKey","detail":{"errorcode":"oauth.v2.InvalidApiKey"}}}"#
                    .to_string(),
            ),
            ..Default::default()
        };
        let d = primary(&generic);
        assert_eq!(d.id, "apigee.fault.generic");
        assert!(!mentions_aws(&d));
    }

    #[test]
    fn interception_vendor_is_identified() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            http_status: Some(200),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "CN=Zscaler Intermediate Root CA (zscalerthree.net)".to_string(),
                "CN=Zscaler Root CA, O=Zscaler Inc.".to_string(),
            ],
            root_class: Some(RootClass::PrivatePki),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "interception.vendor-ca");
        assert_eq!(d.layer, Layer::Interception);
    }

    #[test]
    fn private_root_on_public_host_is_suspicious() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            http_status: Some(200),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "CN=Contoso Corp Issuing CA".to_string(),
            ],
            root_class: Some(RootClass::PrivatePki),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "interception.private-root-public-host");
    }

    #[test]
    fn private_root_on_internal_host_is_normal() {
        let ev = Evidence {
            target_host: "vault.corp".to_string(),
            http_status: Some(200),
            chain_names: vec!["CN=vault.corp".to_string(), "CN=Contoso Corp Issuing CA".to_string()],
            root_class: Some(RootClass::PrivatePki),
            ..Default::default()
        };
        assert!(diagnose(&kb(), &ev).findings.is_empty());
    }

    #[test]
    fn default_cloudfront_certificate_for_custom_host() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            http_status: Some(403),
            verify_result: Some("hostname mismatch".to_string()),
            chain_names: vec!["CN=*.cloudfront.net".to_string(), "CN=Amazon RSA 2048 M02".to_string()],
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "tls.handshake.default-cloudfront-cert");
    }

    #[test]
    fn protocol_version_failure() {
        let ev = Evidence {
            target_host: "legacy.example.com".to_string(),
            error: Some("TLS handshake failed: tlsv1 alert protocol version".to_string()),
            ..Default::default()
        };
        assert_eq!(primary(&ev).id, "tls.handshake.protocol-version");
    }

    #[test]
    fn body_match_marks_report() {
        let report = diagnose(&kb(), &cloudfront_page(403, "Request blocked."));
        assert!(report.body_matched);
    }

    #[test]
    fn a_suppressed_fallback_does_not_mark_the_body_as_matched() {
        // One fallback entry that matches on the body, and one specific entry
        // in the same layer that does not. The fallback is dropped, so nothing
        // left in the report explains the body excerpt and it must not be
        // flagged as matched.
        let kb = KnowledgeBase {
            version: 1,
            entries: vec![
                Entry {
                    id: "edge.fallback".to_string(),
                    title: "Generic edge page".to_string(),
                    layer: Layer::EdgeHttp,
                    category: Category::Cloudfront,
                    weight: 1.0,
                    signals: vec![Signal {
                        kind: SignalKind::Body {
                            pattern: "generated by cloudfront".to_string(),
                        },
                        required: true,
                        weight: 1.0,
                        negate: false,
                    }],
                    root_cause: "An edge error page was returned.".to_string(),
                    remediation: vec!["Check the origin.".to_string()],
                    references: vec![],
                    fallback: true,
                },
                Entry {
                    id: "edge.specific".to_string(),
                    title: "Specific edge failure".to_string(),
                    layer: Layer::EdgeHttp,
                    category: Category::Cloudfront,
                    weight: 1.0,
                    signals: vec![Signal {
                        kind: SignalKind::Status { codes: vec![502] },
                        required: true,
                        weight: 1.0,
                        negate: false,
                    }],
                    root_cause: "The origin refused the connection.".to_string(),
                    remediation: vec!["Check the origin listener.".to_string()],
                    references: vec![],
                    fallback: false,
                },
            ],
        };
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            http_status: Some(502),
            http_body: Some("Generated by cloudfront".to_string()),
            ..Default::default()
        };

        let report = diagnose(&kb, &ev);
        assert_eq!(report.findings.len(), 1, "the fallback must be suppressed");
        assert_eq!(report.findings[0].id, "edge.specific");
        assert!(
            !report.body_matched,
            "no surviving finding matched on the body, so the excerpt must not be flagged"
        );
    }

    fn apigw(status: u16, error_type: Option<&str>, body: &str) -> Evidence {
        let mut headers = vec![
            header("x-amzn-RequestId", "8b1c2d3e-0000-1111-2222-333344445555"),
            header("x-amz-apigw-id", "AbCdEfGhIjKlMnO="),
            header("content-type", "application/json"),
        ];
        if let Some(t) = error_type {
            headers.push(header("x-amzn-ErrorType", t));
        }
        Evidence {
            target_host: "abc123.execute-api.eu-west-2.amazonaws.com".to_string(),
            http_status: Some(status),
            http_headers: headers,
            http_body: Some(body.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn api_gateway_missing_token_is_attributed_to_the_gateway_layer() {
        let ev = apigw(
            403,
            Some("MissingAuthenticationTokenException"),
            r#"{"message":"Missing Authentication Token"}"#,
        );
        let report = diagnose(&kb(), &ev);
        let d = &report.findings[0];
        assert_eq!(d.id, "apigateway.gateway.missing-authentication-token");
        assert_eq!(d.layer, Layer::GatewayHttp);
        assert_eq!(d.category, Category::ApiGateway);
        assert!(d.confidence > 0.9);
        // The gateway fallback yields to the specific entry.
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.id == "cloudfront.origin.api-gateway-error")
        );
        assert!(report.body_matched);
    }

    #[test]
    fn api_gateway_forbidden_points_at_mtls_only_with_a_client_certificate() {
        let mut ev = apigw(403, Some("ForbiddenException"), r#"{"message":"Forbidden"}"#);
        assert_eq!(primary(&ev).id, "apigateway.gateway.forbidden");
        ev.client_cert_supplied = true;
        ev.client_cert_requested = true;
        let d = primary(&ev);
        assert_eq!(d.id, "apigateway.gateway.forbidden-mtls");
        assert_eq!(d.category, Category::Mtls);
    }

    #[test]
    fn api_gateway_access_denied_signature_and_unauthorized() {
        let denied = apigw(
            403,
            Some("AccessDeniedException"),
            r#"{"Message":"User: anonymous is not authorized to perform: execute-api:Invoke on resource: arn:aws:execute-api:eu-west-2:1:abc/prod/GET/"}"#,
        );
        assert_eq!(primary(&denied).id, "apigateway.gateway.access-denied");
        let sig = apigw(
            403,
            Some("InvalidSignatureException"),
            r#"{"message":"Signature expired"}"#,
        );
        assert_eq!(primary(&sig).id, "apigateway.gateway.signature");
        let unauth = apigw(401, Some("UnauthorizedException"), r#"{"message":"Unauthorized"}"#);
        assert_eq!(primary(&unauth).id, "apigateway.gateway.unauthorized");
    }

    #[test]
    fn api_gateway_throttle_timeout_and_size_limits() {
        let throttled = apigw(429, None, r#"{"message":"Too Many Requests"}"#);
        assert_eq!(primary(&throttled).id, "apigateway.gateway.throttled");
        let timeout = apigw(504, None, r#"{"message":"Endpoint request timed out"}"#);
        assert_eq!(primary(&timeout).id, "apigateway.gateway.integration-timeout");
        let too_large = apigw(
            413,
            None,
            r#"{"message":"HTTP content length exceeded 10485760 bytes."}"#,
        );
        assert_eq!(primary(&too_large).id, "apigateway.gateway.request-too-large");
        let bad_gateway = apigw(502, None, r#"{"message": "Internal server error"}"#);
        assert_eq!(primary(&bad_gateway).id, "apigateway.gateway.bad-gateway");
        let internal = apigw(500, None, r#"{"message": "Internal server error"}"#);
        assert_eq!(primary(&internal).id, "apigateway.gateway.internal-server-error");
    }

    #[test]
    fn api_gateway_unknown_error_type_falls_back_to_the_generic_entry() {
        let ev = Evidence {
            target_host: "api.example.com".to_string(),
            http_status: Some(500),
            http_headers: vec![header("x-amzn-ErrorType", "SomethingNewException")],
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "cloudfront.origin.api-gateway-error");
        assert_eq!(d.layer, Layer::GatewayHttp);
    }

    #[test]
    fn healthy_api_gateway_response_is_informational() {
        let ev = apigw(200, None, r#"{"ok":true}"#);
        let report = diagnose(&kb(), &ev);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id, "apigateway.info.served-by-api-gateway");
    }

    #[test]
    fn cloudfront_request_size_limits_are_identified() {
        let mut ev = cloudfront_page(414, "The request could not be satisfied.");
        assert_eq!(primary(&ev).id, "cloudfront.edge.uri-too-long");
        ev.http_status = Some(494);
        assert_eq!(primary(&ev).id, "cloudfront.edge.header-too-large");
        let method = cloudfront_page(
            403,
            "This distribution is not configured to allow the HTTP request method that was used for this request.",
        );
        assert_eq!(primary(&method).id, "cloudfront.edge.method-not-allowed");
    }

    #[test]
    fn edge_503_is_split_between_capacity_and_function_or_origin_mtls() {
        let capacity = cloudfront_page(503, "CloudFront capacity exceeded. Please try again later.");
        assert_eq!(primary(&capacity).id, "cloudfront.edge.capacity");
        let other = cloudfront_page(503, "The request could not be satisfied.");
        let d = primary(&other);
        assert_eq!(d.id, "cloudfront.edge.function-or-origin-mtls-503");
        assert!(d.root_cause.contains("origin mTLS"));
    }

    #[test]
    fn handshake_failures_name_the_service_security_policy() {
        let cf = Evidence {
            target_host: "d111111abcdef8.cloudfront.net".to_string(),
            error: Some("TLS handshake failed: sslv3 alert handshake failure".to_string()),
            ..Default::default()
        };
        assert_eq!(primary(&cf).id, "tls.handshake.cloudfront-security-policy");
        let gw = Evidence {
            target_host: "abc123.execute-api.eu-west-2.amazonaws.com".to_string(),
            error: Some("TLS handshake failed: tlsv1 alert protocol version".to_string()),
            ..Default::default()
        };
        assert_eq!(primary(&gw).id, "apigateway.tls.security-policy");
    }

    #[test]
    fn expired_amazon_certificate_hints_at_propagation() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            verify_result: Some("certificate has expired".to_string()),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "CN=Amazon RSA 2048 M02, O=Amazon".to_string(),
            ],
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "cloudfront.edge.stale-viewer-certificate");
        assert!(d.root_cause.contains("24 hours"));
    }

    // --- retired intermediates and distrusted roots -------------------

    #[test]
    fn expired_lets_encrypt_r3_intermediate_is_explained() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            verify_result: Some("certificate has expired".to_string()),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "C=US, O=Let's Encrypt, CN=R3".to_string(),
                "C=US, O=Internet Security Research Group, CN=ISRG Root X1".to_string(),
            ],
            root_class: Some(RootClass::PubliclyTrusted),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "tls.handshake.letsencrypt-expired-intermediate");
        assert!(d.root_cause.contains("2025-09-15"));
        // The same chain without a failure is not reported: the entry
        // explains a verification failure, not the mere presence of R3.
        let ok = Evidence {
            verify_result: None,
            ..ev
        };
        assert!(
            !diagnose(&kb(), &ok)
                .findings
                .iter()
                .any(|d| d.id == "tls.handshake.letsencrypt-expired-intermediate")
        );
    }

    #[test]
    fn expired_lets_encrypt_intermediate_matches_from_handshake_error() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            error: Some("TLS handshake failed: certificate verify failed: certificate has expired".to_string()),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "C=US, O=Let's Encrypt, CN=E1".to_string(),
            ],
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "tls.handshake.letsencrypt-expired-intermediate");
    }

    #[test]
    fn retired_lets_encrypt_r11_intermediate_only_reported_on_failure() {
        let mut ev = Evidence {
            target_host: "www.example.com".to_string(),
            verify_result: Some("unable to get local issuer certificate".to_string()),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "C=US, O=Let's Encrypt, CN=R11".to_string(),
            ],
            root_class: Some(RootClass::Incomplete),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "tls.handshake.letsencrypt-retired-intermediate");
        assert!(d.root_cause.contains("2026-05-13"));
        ev.verify_result = None;
        ev.root_class = Some(RootClass::PubliclyTrusted);
        assert!(diagnose(&kb(), &ev).findings.is_empty());
        // R3 does not match the retired pattern and vice versa.
        let r3 = Evidence {
            chain_names: vec!["C=US, O=Let's Encrypt, CN=R3".to_string()],
            verify_result: Some("certificate has expired".to_string()),
            ..Default::default()
        };
        assert!(
            !diagnose(&kb(), &r3)
                .findings
                .iter()
                .any(|d| d.id == "tls.handshake.letsencrypt-retired-intermediate")
        );
    }

    #[test]
    fn entrust_anchored_chain_is_explained_when_not_publicly_trusted() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            verify_result: Some("unable to get local issuer certificate".to_string()),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "C=US, O=Entrust, Inc., CN=Entrust Certification Authority - L1K".to_string(),
                "C=US, O=Entrust, Inc., CN=Entrust Root Certification Authority - G2".to_string(),
            ],
            root_class: Some(RootClass::Incomplete),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "tls.handshake.distrusted-root-entrust");
        assert!(d.root_cause.contains("2026-04-15"));
        // A chain the embedded set still verifies as public is not an Entrust distrust case.
        let public = Evidence {
            verify_result: None,
            root_class: Some(RootClass::PubliclyTrusted),
            ..ev
        };
        assert!(
            !diagnose(&kb(), &public)
                .findings
                .iter()
                .any(|d| d.id == "tls.handshake.distrusted-root-entrust")
        );
    }

    #[test]
    fn entrust_pattern_covers_base_g2_and_ec1_roots() {
        for cn in [
            "Entrust Root Certification Authority",
            "Entrust Root Certification Authority - G2",
            "Entrust Root Certification Authority - EC1",
        ] {
            let ev = Evidence {
                target_host: "www.example.com".to_string(),
                chain_names: vec![format!("O=Entrust, Inc., CN={cn}")],
                root_class: Some(RootClass::PrivatePki),
                ..Default::default()
            };
            assert_eq!(primary(&ev).id, "tls.handshake.distrusted-root-entrust", "{cn}");
        }
    }

    #[test]
    fn digicert_g1_anchored_chain_is_explained() {
        let ev = Evidence {
            target_host: "www.example.com".to_string(),
            verify_result: Some("self-signed certificate in certificate chain".to_string()),
            chain_names: vec![
                "CN=www.example.com".to_string(),
                "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1".to_string(),
                "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root CA".to_string(),
            ],
            root_class: Some(RootClass::PrivatePki),
            ..Default::default()
        };
        let d = primary(&ev);
        assert_eq!(d.id, "tls.handshake.distrusted-root-digicert-g1");
        assert!(d.root_cause.contains("G5"));
        // G2 and G5 roots are still trusted and must not match.
        let g2 = Evidence {
            chain_names: vec!["C=US, O=DigiCert Inc, CN=DigiCert Global Root G2".to_string()],
            root_class: Some(RootClass::Incomplete),
            verify_result: Some("unable to get local issuer certificate".to_string()),
            ..Default::default()
        };
        assert!(
            !diagnose(&kb(), &g2)
                .findings
                .iter()
                .any(|d| d.id == "tls.handshake.distrusted-root-digicert-g1")
        );
    }

    #[test]
    fn chunghwa_and_netlock_roots_are_flagged_for_chrome() {
        for anchor in [
            "C=TW, O=Chunghwa Telecom Co., Ltd., CN=HiPKI Root CA - G1",
            "C=HU, O=NetLock Kft., CN=NetLock Arany (Class Gold) Főtanúsítvány",
        ] {
            let ev = Evidence {
                target_host: "www.example.com.tw".to_string(),
                chain_names: vec!["CN=www.example.com.tw".to_string(), anchor.to_string()],
                root_class: Some(RootClass::PubliclyTrusted),
                ..Default::default()
            };
            let d = primary(&ev);
            assert_eq!(
                d.id, "tls.handshake.chrome-distrusted-root-chunghwa-netlock",
                "{anchor}"
            );
            assert!(d.root_cause.contains("2025-07-31"));
        }
    }

    #[test]
    fn every_layer_has_a_label_and_sorts_in_path_order() {
        assert!(Layer::EdgeHttp < Layer::GatewayHttp && Layer::GatewayHttp < Layer::OriginHttp);
        assert_eq!(Layer::GatewayHttp.label(), "API gateway");
    }

    #[test]
    fn target_host_parsing() {
        assert_eq!(target_host("https://www.example.com:8443/x"), "www.example.com");
        assert_eq!(target_host("mail.example.com:587"), "mail.example.com");
        assert_eq!(target_host("https://[::1]:443"), "::1");
        assert_eq!(target_host("tests/data/valid.pem"), "");
    }

    #[test]
    fn public_hostname_heuristic() {
        assert!(is_public_hostname("www.example.com"));
        assert!(!is_public_hostname("10.0.0.1"));
        assert!(!is_public_hostname("vault.internal"));
        assert!(!is_public_hostname("localhost"));
        assert!(!is_public_hostname("printer.local"));
    }
}
