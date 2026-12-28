use clap::{Args, Parser, Subcommand, ValueEnum};
use openssl::ssl::SslVersion;
use std::ffi::OsString;

pub use crate::secret::Secret;
pub use crate::term::ColorChoice;

/// Return the version string for `--version` output.
///
/// Uses CARGO_PKG_VERSION from Cargo.toml, which is set to the correct
/// semver by the CI auto-tag job before building.
pub fn dcert_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Exit codes for machine-readable scripting.
pub mod exit_code {
    /// All certificates are valid and no warnings triggered.
    pub const SUCCESS: i32 = 0;
    /// At least one certificate is expiring soon (--expiry-warn threshold).
    pub const EXPIRY_WARNING: i32 = 1;
    /// A connection or processing error occurred.
    pub const ERROR: i32 = 2;
    /// TLS certificate verification failed.
    pub const VERIFY_FAILED: i32 = 3;
    /// At least one certificate in the chain is already expired.
    pub const CERT_EXPIRED: i32 = 4;
    /// At least one certificate has been revoked (OCSP).
    pub const CERT_REVOKED: i32 = 5;
    /// Client certificate error (invalid, unreadable, wrong password) or the
    /// remote server requires client-certificate authentication and none was
    /// supplied. Returned by `dcert <host>` when the TLS handshake aborts due
    /// to the server's `CertificateRequest` going unanswered.
    pub const CLIENT_CERT_ERROR: i32 = 6;
    /// Private key does not match the certificate.
    pub const KEY_MISMATCH: i32 = 7;
    /// `--check-revocation` could not determine the status (responder
    /// unreachable, malformed or unverifiable response).
    pub const REVOCATION_CHECK_FAILED: i32 = 8;
    /// `dcert policy test`: the endpoint does not behave like the policy.
    pub const POLICY_NON_CONFORMANT: i32 = 9;
    /// `dcert policy test --strict`: no check failed but some could not run.
    pub const POLICY_INCONCLUSIVE: i32 = 10;
    /// Ended by Ctrl+C (128 + SIGINT, the Unix convention).
    pub const INTERRUPTED: i32 = 130;
}

// -- Value enums --

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum StarttlsProtocol {
    /// SMTP STARTTLS (default port: 587)
    #[value(name = "smtp")]
    Smtp,
    /// IMAP STARTTLS (default port: 143)
    #[value(name = "imap")]
    Imap,
    /// POP3 STLS (default port: 110)
    #[value(name = "pop3")]
    Pop3,
    /// FTP AUTH TLS (default port: 21)
    #[value(name = "ftp")]
    Ftp,
}

impl StarttlsProtocol {
    /// Default port for each STARTTLS protocol.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Smtp => 587,
            Self::Imap => 143,
            Self::Pop3 => 110,
            Self::Ftp => 21,
        }
    }
}

impl std::fmt::Display for StarttlsProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Smtp => write!(f, "smtp"),
            Self::Imap => write!(f, "imap"),
            Self::Pop3 => write!(f, "pop3"),
            Self::Ftp => write!(f, "ftp"),
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum KeyAlgorithmArg {
    /// RSA 4096-bit — strong, widely compatible (default)
    #[value(name = "rsa-4096")]
    Rsa4096,
    /// RSA 2048-bit — minimum accepted by CAs
    #[value(name = "rsa-2048")]
    Rsa2048,
    /// ECDSA P-256 — modern, fast, recommended for new deployments
    #[value(name = "ecdsa-p256")]
    EcdsaP256,
    /// ECDSA P-384 — high-security, CNSA 2.0 compliant
    #[value(name = "ecdsa-p384")]
    EcdsaP384,
    /// Ed25519 — modern EdDSA, compact signatures, high performance (requires OpenSSL 3.x)
    #[value(name = "ed25519")]
    Ed25519,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    Pretty,
    Json,
    Yaml,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum HttpProtocol {
    Http1_1,
    Http2,
}

/// A TLS protocol version, oldest first so the derived order compares them.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsVersionArg {
    /// Deprecated (RFC 8996); offered only with --allow-legacy-tls
    #[value(name = "1.0")]
    Tls1_0,
    /// Deprecated (RFC 8996); offered only with --allow-legacy-tls
    #[value(name = "1.1")]
    Tls1_1,
    #[value(name = "1.2")]
    Tls1_2,
    #[value(name = "1.3")]
    Tls1_3,
}

impl TlsVersionArg {
    pub fn to_ssl_version(self) -> SslVersion {
        match self {
            TlsVersionArg::Tls1_0 => SslVersion::TLS1,
            TlsVersionArg::Tls1_1 => SslVersion::TLS1_1,
            TlsVersionArg::Tls1_2 => SslVersion::TLS1_2,
            TlsVersionArg::Tls1_3 => SslVersion::TLS1_3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TlsVersionArg::Tls1_0 => "TLS 1.0",
            TlsVersionArg::Tls1_1 => "TLS 1.1",
            TlsVersionArg::Tls1_2 => "TLS 1.2",
            TlsVersionArg::Tls1_3 => "TLS 1.3",
        }
    }

    /// The version as the flags take it, e.g. `1.2`.
    pub fn number(self) -> &'static str {
        match self {
            TlsVersionArg::Tls1_0 => "1.0",
            TlsVersionArg::Tls1_1 => "1.1",
            TlsVersionArg::Tls1_2 => "1.2",
            TlsVersionArg::Tls1_3 => "1.3",
        }
    }

    /// TLS 1.0 and 1.1, deprecated by RFC 8996.
    pub fn is_legacy(self) -> bool {
        self < TlsVersionArg::Tls1_2
    }
}

/// The cipher suite family `dcert ciphers list --protocol` selects.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherFamilyArg {
    /// Suites of TLS 1.2 and earlier
    #[value(name = "1.2")]
    Tls1_2,
    /// TLS 1.3 suites
    #[value(name = "1.3")]
    Tls1_3,
}

impl std::fmt::Display for TlsVersionArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(ValueEnum, Clone, Debug)]
pub enum HttpMethod {
    Get,
    Post,
    Head,
    Options,
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpMethod::Get => write!(f, "GET"),
            HttpMethod::Post => write!(f, "POST"),
            HttpMethod::Head => write!(f, "HEAD"),
            HttpMethod::Options => write!(f, "OPTIONS"),
        }
    }
}

#[derive(ValueEnum, Clone, Debug, Copy)]
pub enum SortOrder {
    Asc,
    Desc,
}

#[derive(ValueEnum, Clone, Debug, Copy, Default, PartialEq, Eq)]
pub enum CipherNotation {
    /// IANA/RFC standard names (e.g. TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    Iana,
    /// OpenSSL names (e.g. ECDHE-RSA-AES128-GCM-SHA256); TLS 1.3 suites keep their IANA name
    Openssl,
    /// Every notation: OpenSSL and IANA names, code point, protocol, forward secrecy and AEAD
    #[default]
    All,
}

/// Canonical one sentence description of the CLI, used by `--help`, `--version`
/// and the `description` in Cargo.toml (kept equal by a unit test).
pub const DCERT_DESCRIPTION: &str =
    "dcert is a command line tool that decodes, validates and converts X.509 certificates and diagnoses TLS endpoints.";

/// Long version string: version + description, for `dcert --version`.
pub fn dcert_long_version() -> &'static str {
    use std::sync::OnceLock;
    static LONG_VER: OnceLock<String> = OnceLock::new();
    let s = LONG_VER.get_or_init(|| {
        // OPENSSLDIR is where the linked OpenSSL looks for openssl.cnf; on
        // Windows it comes from the registry (OSSL_WINCTX=dcert).
        format!(
            "{}\n{}\n{}\n{}",
            dcert_version(),
            DCERT_DESCRIPTION,
            crate::keyex::openssl_summary(),
            openssl::version::dir()
        )
    });
    s.as_str()
}

// -- Top-level CLI --

#[derive(Parser, Debug)]
#[command(name = "dcert")]
#[command(about = DCERT_DESCRIPTION)]
#[command(
    long_about = "dcert is a command line tool that decodes, validates and converts X.509 certificates and diagnoses TLS endpoints.\n\n\
    The 'check' command is the default and can be omitted:\n  \
    dcert example.com  ≡  dcert check example.com"
)]
#[command(version = dcert_version())]
#[command(long_version = dcert_long_version())]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert example.com                          Check TLS certificate for a domain
  dcert check cert.pem                       Analyze a local PEM file
  dcert check example.com -f json            Output as JSON
  dcert check example.com --compliance       Run CA/B Forum compliance checks
  dcert convert pfx-to-pem cert.pfx --password secret
  dcert csr create --cn www.example.com      Generate CSR + private key
  dcert verify-key cert.pem --key key.pem    Verify key matches certificate
  dcert vault issue --cn app.example.com     Issue cert from Vault PKI

\x1b[1mExit codes:\x1b[0m
  0    success                          6    client certificate error or required
  1    expiry warning, strict warnings  7    private key does not match
  2    error, usage error included      8    revocation check inconclusive
  3    TLS verification failed          9    policy test: not conformant
  4    a certificate has expired        10   policy test --strict: inconclusive
  5    a certificate is revoked         130  interrupted (Ctrl+C)")]
pub struct Cli {
    /// When to use colour; `auto` colours a stream that is a terminal and honours NO_COLOR and TERM=dumb
    #[arg(long, global = true, value_enum, value_name = "WHEN", default_value_t)]
    pub color: ColorChoice,

    /// Silence notes and warnings on stderr; errors are still printed
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Analyze TLS certificates from PEM files or HTTPS endpoints (default command)
    #[command(name = "check", alias = "c")]
    Check(Box<CheckArgs>),

    /// Convert certificate formats (PFX/PEM/PKCS12 keystore/truststore)
    #[command(name = "convert")]
    Convert(ConvertArgs),

    /// Verify that a private key matches a certificate
    #[command(name = "verify-key", alias = "vk")]
    VerifyKey(Box<VerifyKeyArgs>),

    /// Create or validate Certificate Signing Requests (CSRs)
    #[command(name = "csr")]
    Csr(CsrArgs),

    /// HashiCorp Vault PKI operations (issue, sign, revoke, list, store, validate, renew)
    #[command(name = "vault")]
    Vault(Box<VaultArgs>),

    /// Diagnose CloudFront, mTLS and forward proxy failures for a target (same flags as check)
    #[command(name = "diagnose", alias = "dx")]
    Diagnose(Box<CheckArgs>),

    /// Inspect or validate the diagnostics knowledge base
    #[command(name = "kb")]
    Kb(KbArgs),

    /// Look up TLS cipher suites in any notation (offline)
    #[command(name = "ciphers")]
    Ciphers(CiphersArgs),

    /// Enumerate the TLS versions, cipher suites and groups a server accepts
    #[command(name = "tls-scan")]
    TlsScan(Box<TlsScanArgs>),

    /// Inspect the catalogue of named TLS security policies (AWS, Mozilla)
    #[command(name = "policy")]
    Policy(PolicyArgs),

    /// Print a shell completion script
    #[command(
        name = "completions",
        after_help = "\x1b[1mExamples:\x1b[0m
  dcert completions bash > ~/.local/share/bash-completion/completions/dcert
  dcert completions zsh > ~/.zfunc/_dcert
  dcert completions fish > ~/.config/fish/completions/dcert.fish"
    )]
    Completions {
        /// The shell to generate for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Print a manual page (roff), for the whole tool or one command
    #[command(
        name = "man",
        after_help = "\x1b[1mExamples:\x1b[0m
  dcert man > dcert.1 && man ./dcert.1
  dcert man vault renew > dcert-vault-renew.1"
    )]
    Man {
        /// The command to describe, e.g. `check` or `vault renew`
        #[arg(value_name = "COMMAND")]
        command: Vec<String>,
    },
}

/// `dcert policy` arguments.
#[derive(Args, Debug)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub mode: PolicyMode,
}

#[derive(Subcommand, Debug)]
pub enum PolicyMode {
    /// List the catalogued policies
    #[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert policy list --provider aws_alb
  dcert policy list -f json")]
    List {
        /// Only policies of this provider
        #[arg(long, value_enum)]
        provider: Option<crate::tlspolicy::PolicyProvider>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
    },
    /// Show one policy: protocols, suites in every notation, groups, source
    #[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert policy show ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
  dcert policy show ELBSecurityPolicy-2016-08 --provider aws_nlb -f json")]
    Show {
        /// Policy id, e.g. ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 (case insensitive)
        id: String,
        /// The provider, when several publish the same id (ALB and NLB do)
        #[arg(long, value_enum)]
        provider: Option<crate::tlspolicy::PolicyProvider>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
    },
    /// Print the JSON schema of the catalogue file (kb/tls_policies.yaml)
    Schema,
    /// Test whether an endpoint behaves exactly like a policy, or find the closest one
    Test(Box<PolicyTestArgs>),
}

/// `dcert policy test` arguments.
#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert policy test alb.example.com --policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
  dcert policy test alb.example.com --policy ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 --versions 1.3
  dcert policy test alb.example.com --identify
  dcert policy test legacy.example.com --policy ELBSecurityPolicy-2016-08 --allow-legacy-tls --strict

\x1b[1mExit codes:\x1b[0m 0 conformant (or inconclusive without --strict), 9 non conformant,
10 inconclusive with --strict, 2 when the endpoint cannot be reached")]
pub struct PolicyTestArgs {
    /// HTTPS URL or hostname (host[:port] with --starttls)
    #[arg(value_parser = validate_target)]
    pub target: String,

    /// The policy to test against, e.g. ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
    #[arg(
        long,
        value_name = "ID",
        required_unless_present = "identify",
        conflicts_with = "identify"
    )]
    pub policy: Option<String>,

    /// The provider, when several publish the policy id (ALB and NLB do); defaults to the first listed
    #[arg(long, value_enum)]
    pub provider: Option<crate::tlspolicy::PolicyProvider>,

    /// Test only these protocol versions, comma separated (default: all)
    #[arg(long, value_enum, value_delimiter = ',', value_name = "VERSIONS")]
    pub versions: Vec<TlsVersionArg>,

    /// Rank every catalogued policy by how well the endpoint matches it
    #[arg(long)]
    pub identify: bool,

    /// Exit 10 when the verdict is inconclusive instead of 0
    #[arg(long)]
    pub strict: bool,

    /// Offer TLS 1.0 and 1.1 too, at OpenSSL security level 0; without it
    /// their checks are not testable
    #[arg(long)]
    pub allow_legacy_tls: bool,

    /// Override the SNI hostname
    #[arg(long)]
    pub sni: Option<String>,

    /// Negotiate STARTTLS first (mail and FTP servers); the target is host[:port]
    #[arg(long, value_enum, value_name = "PROTOCOL")]
    pub starttls: Option<StarttlsProtocol>,

    #[command(flatten)]
    pub identity: crate::tlsopts::IdentityOptions,

    #[command(flatten)]
    pub connection: crate::tlsopts::ConnectionOptions,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Print every handshake's OpenSSL details to stderr
    #[arg(long)]
    pub debug: bool,
}

/// `dcert tls-scan` arguments.
#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert tls-scan example.com                     Versions, suites and groups
  dcert tls-scan example.com -f json             Structured report
  dcert tls-scan legacy.example.com --allow-legacy-tls
  dcert tls-scan mail.example.com:587 --starttls smtp")]
pub struct TlsScanArgs {
    /// HTTPS URL or hostname (host[:port] with --starttls)
    #[arg(value_parser = validate_target)]
    pub target: String,

    /// Also test TLS 1.0 and 1.1 (deprecated by RFC 8996) at OpenSSL
    /// security level 0
    #[arg(long)]
    pub allow_legacy_tls: bool,

    /// Most handshakes the scan may make; the report says when it stopped early
    #[arg(long, value_name = "N", default_value_t = crate::limits::DEFAULT_MAX_HANDSHAKES,
          value_parser = clap::value_parser!(u64).range(crate::limits::MAX_HANDSHAKES_RANGE))]
    pub max_handshakes: u64,

    /// Override the SNI hostname
    #[arg(long)]
    pub sni: Option<String>,

    /// Negotiate STARTTLS first (mail and FTP servers); the target is host[:port]
    #[arg(long, value_enum, value_name = "PROTOCOL")]
    pub starttls: Option<StarttlsProtocol>,

    #[command(flatten)]
    pub connection: crate::tlsopts::ConnectionOptions,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Print every handshake's OpenSSL details to stderr
    #[arg(long)]
    pub debug: bool,
}

/// `dcert ciphers` arguments.
#[derive(Args, Debug)]
pub struct CiphersArgs {
    #[command(subcommand)]
    pub mode: CiphersMode,
}

#[derive(Subcommand, Debug)]
pub enum CiphersMode {
    /// List the cipher suites of the IANA registry
    #[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert ciphers list --protocol 1.3              TLS 1.3 suites
  dcert ciphers list --offerable -f json         What this build can offer")]
    List {
        /// Only suites of this protocol family: 1.2 (TLS 1.2 and earlier) or 1.3
        #[arg(long, value_enum, value_name = "VERSION")]
        protocol: Option<CipherFamilyArg>,
        /// Only suites the linked OpenSSL can offer at its default security level
        #[arg(long)]
        offerable: bool,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
    },
    /// Show one cipher suite in every notation
    #[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert ciphers explain C02F
  dcert ciphers explain TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  dcert ciphers explain ECDHE-RSA-AES128-GCM-SHA256 -f json")]
    Explain {
        /// IANA name, OpenSSL name or code point (0xC02F, C02F, 0xC0,0x2F)
        suite: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
    },
}

/// `dcert kb` arguments.
#[derive(Args, Debug)]
pub struct KbArgs {
    #[command(subcommand)]
    pub mode: KbMode,
}

#[derive(Subcommand, Debug)]
pub enum KbMode {
    /// List every entry (id, layer, category, title)
    List {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
        /// Extra knowledge base file merged over the built in one
        #[arg(long, value_name = "PATH", env = "DCERT_KB_FILE")]
        kb_file: Option<String>,
    },
    /// Show one entry in full
    Show {
        /// Entry id, e.g. cloudfront.edge.waf-blocked
        id: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
        /// Extra knowledge base file merged over the built in one
        #[arg(long, value_name = "PATH", env = "DCERT_KB_FILE")]
        kb_file: Option<String>,
    },
    /// Validate a knowledge base file (schema, unique ids, regexes)
    Validate {
        /// YAML file to validate
        file: String,
    },
    /// Print the JSON schema for knowledge base files
    Schema {
        /// Print the schema of the reference base (kb/reference.yaml) instead
        #[arg(long)]
        reference: bool,
    },
    /// Explain a status code, header, error name or topic for CloudFront and API Gateway
    Explain {
        /// What to look up: a status code (502), a header (x-cache), an API exception
        /// (NoSuchDistribution), a gateway response (INTEGRATION_TIMEOUT) or a topic
        /// keyword (passthrough, truststore)
        query: String,
        /// Restrict the answer to one service: cloudfront or api_gateway
        #[arg(long, value_name = "ID")]
        service: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
    },
    /// List what `kb explain` can answer, per service
    Topics {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,
    },
}

/// Position of the first argument that is not one of the global options, which
/// may come before the subcommand. `None` when nothing else was given.
pub fn first_argument(args: &[OsString]) -> Option<usize> {
    let mut at = 1;
    while let Some(arg) = args.get(at) {
        match arg.to_str() {
            Some("--color") => at += 2,
            Some("-q" | "--quiet") => at += 1,
            Some(a) if a.starts_with("--color=") => at += 1,
            _ => return Some(at),
        }
    }
    None
}

/// Whether `name` is a subcommand or an alias of one. Read from clap, so a
/// new subcommand needs no second list.
fn is_subcommand(name: &str) -> bool {
    use clap::CommandFactory;
    name == "help"
        || Cli::command()
            .get_subcommands()
            .any(|c| c.get_name() == name || c.get_all_aliases().any(|a| a == name))
}

/// Insert `check` where the command was left out (`dcert example.com`).
///
/// Only an argument that can be a target gets it: an option, `-`, an existing
/// path, a URL, or a name with a dot, a port or a path separator. A lone word
/// is left for clap, which reports a mistyped subcommand and suggests the
/// right one.
pub fn default_to_check(mut args: Vec<OsString>) -> Vec<OsString> {
    let Some(at) = first_argument(&args) else {
        return args;
    };
    let is_target = match args[at].to_str() {
        // Not text: `check` reports it as an invalid target.
        None => true,
        Some("-h" | "--help" | "-V" | "--version") => false,
        Some(a) if a.starts_with('-') => true,
        Some(a) if is_subcommand(a) => false,
        Some(a) => a.contains(['.', ':', '/', '\\']) || std::path::Path::new(a).exists(),
    };
    if is_target {
        args.insert(at, OsString::from("check"));
    }
    args
}

// -- Check subcommand (default) --

#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert check example.com                       Basic TLS certificate check
  dcert check example.com -f json               JSON output
  dcert check cert.pem --fingerprint             Show SHA-256 fingerprints
  dcert check example.com --expiry-warn 30       Warn if expiring within 30 days
  dcert check a.com b.com --diff                 Compare two certificate chains
  dcert check example.com --watch 60             Re-check every 60 seconds
  dcert check example.com --check-revocation     OCSP revocation check
  dcert check smtp.gmail.com --starttls smtp     Inspect mail server certificate
  dcert check --jobs 8 a.com b.com c.com         Probe eight targets at a time
  dcert check --schema                           JSON schema of the output
  cat cert.pem | dcert check -                   Read PEM from stdin")]
pub struct CheckArgs {
    /// Path(s) to PEM file(s) or HTTPS URL(s). Use '-' to read targets from stdin (one per line)
    #[arg(value_parser = validate_target, num_args = 1..)]
    pub targets: Vec<String>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Show only expired certificates
    #[arg(long)]
    pub expired_only: bool,

    /// Maximum response body bytes captured for diagnostics (0 disables body capture)
    #[arg(long, value_name = "BYTES", default_value_t = crate::tls::DEFAULT_BODY_LIMIT, value_parser = parse_body_limit)]
    pub body_limit: usize,

    /// Include the captured response body excerpt in the output
    #[arg(long)]
    pub show_body: bool,

    /// Skip the CloudFront and proxy diagnostics pass
    #[arg(long)]
    pub no_diagnose: bool,

    /// `diagnose` only: probe N times (per address when the name resolves to
    /// several) and show how the outcomes are distributed (1 to 20)
    #[arg(long, value_name = "N", default_value_t = 1,
          value_parser = clap::value_parser!(u64).range(crate::limits::REPEAT_RANGE))]
    pub repeat: u64,

    /// Set by `dcert diagnose`: print only the diagnosis.
    #[arg(skip)]
    pub diagnose_only: bool,

    /// Extra diagnostics knowledge base file (YAML) merged over the built in one
    #[arg(long, value_name = "PATH", env = "DCERT_KB_FILE")]
    pub kb_file: Option<String>,

    /// Export the fetched PEM chain to a file, or `-` to include it in the
    /// output (printed after the report, or `pem_data` in JSON and YAML)
    #[arg(long, value_name = "PATH|-")]
    pub export_pem: Option<String>,

    /// Replace the --export-pem file when it exists
    #[arg(long)]
    pub force: bool,

    /// Targets probed at the same time; results keep the order of the targets
    #[arg(long, value_name = "N", default_value_t = crate::limits::DEFAULT_JOBS,
          value_parser = clap::value_parser!(u64).range(crate::limits::JOBS_RANGE))]
    pub jobs: u64,

    /// Print the JSON schema of the `--format json` output and exit
    #[arg(long, conflicts_with = "targets")]
    pub schema: bool,

    /// Exclude expired or invalid certificates from export (only with --export-pem)
    #[arg(long)]
    pub exclude_expired: bool,

    /// Sort certificates by expiry date (asc = soonest first, desc = latest first)
    #[arg(long, value_enum)]
    pub sort_expiry: Option<SortOrder>,

    /// HTTP method to use for HTTPS requests (default: GET)
    #[arg(long, value_enum, ignore_case = true, default_value_t = HttpMethod::Get, conflicts_with = "starttls")]
    pub method: HttpMethod,

    /// Custom HTTP headers (key:value), can be repeated
    #[arg(long, value_parser = parse_header, num_args = 0.., value_name = "HEADER", conflicts_with = "starttls")]
    pub header: Vec<(String, String)>,

    /// Read HTTP headers from a file, one `Key: Value` per line (blank lines
    /// and lines starting with `#` are ignored). Keeps secrets such as bearer
    /// tokens out of the process list; added after any --header values.
    #[arg(long, value_name = "FILE", conflicts_with = "starttls")]
    pub headers_file: Option<String>,

    /// Send data as the request body (implies POST if --method is not explicitly set).
    /// Similar to curl's -d flag.
    #[arg(short = 'd', long = "data", value_name = "DATA", conflicts_with = "starttls")]
    pub data: Option<String>,

    /// Read request body from a file (implies POST if --method is not explicitly set).
    /// Similar to curl's --data-binary @file.
    #[arg(long = "data-file", value_name = "FILE", conflicts_with_all = ["data", "starttls"])]
    pub data_file: Option<String>,

    /// HTTP protocol to use (default: http1-1)
    #[arg(long, value_enum, default_value_t = HttpProtocol::Http1_1, conflicts_with = "starttls")]
    pub http_protocol: HttpProtocol,

    /// Show SHA-256 fingerprint for each certificate
    #[arg(long)]
    pub fingerprint: bool,

    /// Show certificate extensions (key usage, basic constraints, etc.)
    #[arg(long)]
    pub extensions: bool,

    /// Warn if any certificate expires within the given number of days (exit code 1)
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u64).range(crate::limits::EXPIRY_WARN_RANGE))]
    pub expiry_warn: Option<u64>,

    /// Compare certificates between exactly two targets
    #[arg(long)]
    pub diff: bool,

    /// Periodically re-check targets at the given interval in seconds (minimum 1)
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(crate::limits::WATCH_RANGE))]
    pub watch: Option<u64>,

    /// Check certificate revocation status via OCSP
    #[arg(long)]
    pub check_revocation: bool,

    /// Run compliance checks against CA/B Forum Baseline Requirements, DigiCert, and X9 standards.
    /// Reports findings (error/warning/info) and overall COMPLIANT/NON-COMPLIANT status.
    #[arg(long)]
    pub compliance: bool,

    /// Show verbose debug output with OSI layer diagnostics on stderr
    #[arg(long)]
    pub debug: bool,

    // -- mTLS options --
    /// Client certificate PEM file for mutual TLS authentication
    #[arg(long, value_name = "PATH", requires = "client_key")]
    pub client_cert: Option<String>,

    /// Client private key PEM file for mutual TLS (unencrypted RSA/EC key)
    #[arg(long, value_name = "PATH", requires = "client_cert", conflicts_with = "pkcs12")]
    pub client_key: Option<String>,

    /// PKCS12/PFX file containing client certificate and private key for mTLS
    #[arg(long, value_name = "PATH", conflicts_with_all = ["client_cert", "client_key"])]
    pub pkcs12: Option<String>,

    /// Password for the PKCS12/PFX file (or set DCERT_CERT_PASSWORD env var)
    #[arg(long, value_name = "PASS", env = "DCERT_CERT_PASSWORD", hide_env_values = true)]
    pub cert_password: Option<Secret>,

    // -- Root CA trust classification --
    /// Skip the root-CA trust classification (publicly trusted vs private PKI vs
    /// self-signed). Classification is on by default and runs fully offline.
    #[arg(long)]
    pub no_trust_check: bool,

    /// For chains that do not anchor to a publicly trusted root, follow the
    /// Authority Information Access "CA Issuers" URLs to fetch missing issuer
    /// certificates over the network, completing the chain and probing whether a
    /// private CA backend is reachable. Off by default. Respects the standard
    /// forward-proxy environment variables (http_proxy/https_proxy/no_proxy).
    #[arg(long)]
    pub resolve_issuers: bool,

    /// Short connect/read timeout (seconds) for issuer (--resolve-issuers) and
    /// public-root refresh fetches. Kept low so batches of many certificates
    /// fail fast instead of stalling on per-host timeouts.
    #[arg(long, value_name = "SECONDS", default_value_t = crate::limits::DEFAULT_ISSUER_TIMEOUT_SECS,
          value_parser = clap::value_parser!(u64).range(crate::limits::ISSUER_TIMEOUT_RANGE))]
    pub issuer_timeout: u64,

    /// Refresh the embedded Mozilla/CCADB public root set from the upstream
    /// bundle (https://curl.se/ca/cacert.pem) and union it into the trust store
    /// for this run. Respects forward-proxy environment variables.
    #[arg(long)]
    pub refresh_public_roots: bool,

    #[command(flatten)]
    pub tls: crate::tlsopts::TlsOptions,

    #[command(flatten)]
    pub connection: crate::tlsopts::ConnectionOptions,
}

// -- Convert subcommand --

#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert convert pfx-to-pem cert.pfx --password secret
  dcert convert pem-to-pfx --cert cert.pem --key key.pem -o out.pfx --password secret
  dcert convert create-keystore --cert cert.pem --key key.pem -o keystore.p12 --password secret
  dcert convert create-truststore ca.pem -o truststore.p12
  dcert convert create-truststore --explain ca.pem -o truststore.p12   # beginner primer
  dcert convert --format json create-truststore ca.pem -o truststore.p12  # machine-readable")]
pub struct ConvertArgs {
    /// Output format. `pretty` (default) prints a human-readable summary with
    /// warnings and trust-anchor labels. `json` keeps the original
    /// machine-readable shape used by scripts and the MCP layer.
    #[arg(long, value_enum, default_value = "pretty", global = true)]
    pub format: OutputFormat,
    #[command(subcommand)]
    pub mode: ConvertMode,
}

#[derive(Subcommand, Debug)]
pub enum ConvertMode {
    /// Convert PKCS12/PFX file to PEM certificate + key files
    #[command(name = "pfx-to-pem")]
    PfxToPem {
        /// Input PKCS12/PFX file
        input: String,
        /// Password for PKCS12 file (or set DCERT_CERT_PASSWORD env var)
        #[arg(long, env = "DCERT_CERT_PASSWORD", hide_env_values = true)]
        password: Secret,
        /// Output directory for PEM files (cert.pem, key.pem, ca.pem)
        #[arg(short, long, default_value = crate::limits::DEFAULT_OUTPUT_DIR)]
        output_dir: String,
        /// Replace output files that exist
        #[arg(long)]
        force: bool,
    },

    /// Convert PEM certificate + key to PKCS12/PFX file
    #[command(name = "pem-to-pfx")]
    PemToPfx {
        /// PEM certificate file
        #[arg(long)]
        cert: String,
        /// PEM private key file (unencrypted)
        #[arg(long)]
        key: String,
        /// Output PFX file path
        #[arg(short, long)]
        output: String,
        /// Password for the output PKCS12 file
        #[arg(long, env = "DCERT_CERT_PASSWORD", hide_env_values = true)]
        password: Secret,
        /// Additional CA certificate PEM file to include in the chain
        #[arg(long)]
        ca: Option<String>,
        /// Replace output files that exist
        #[arg(long)]
        force: bool,
    },

    /// Create a PKCS12 keystore from a private key + certificate (Java-compatible since JDK 9)
    #[command(name = "create-keystore")]
    CreateKeystore {
        /// PEM certificate file (or chain)
        #[arg(long)]
        cert: String,
        /// PEM private key file
        #[arg(long)]
        key: String,
        /// Output PKCS12 keystore file path
        #[arg(short, long)]
        output: String,
        /// KeyStore password
        #[arg(long, env = "DCERT_KEYSTORE_PASSWORD", hide_env_values = true)]
        password: Secret,
        /// Alias for the key entry
        #[arg(long, default_value = crate::limits::DEFAULT_KEYSTORE_ALIAS)]
        alias: String,
        /// Replace output files that exist
        #[arg(long)]
        force: bool,
        /// Print a beginner primer explaining what a keystore is before
        /// creating it. Aimed at users new to Java keystore/truststore
        /// concepts (e.g. external partners receiving a CA rotation request).
        #[arg(long)]
        explain: bool,
    },

    /// Create a PKCS12 truststore from CA certificates (Java-compatible since JDK 9)
    #[command(name = "create-truststore")]
    CreateTruststore {
        /// PEM file(s) containing CA certificates to trust
        #[arg(num_args = 1..)]
        certs: Vec<String>,
        /// Output PKCS12 truststore file path
        #[arg(short, long)]
        output: String,
        /// TrustStore password (or set DCERT_TRUSTSTORE_PASSWORD env var)
        #[arg(
            long,
            env = "DCERT_TRUSTSTORE_PASSWORD",
            hide_env_values = true,
            default_value = crate::limits::DEFAULT_TRUSTSTORE_PASSWORD
        )]
        password: String,
        /// Allow non-CA (leaf/server) certificates in the truststore. By
        /// default dcert rejects leaf certs and prints guidance, because a
        /// truststore is meant to hold trust anchors (CAs) — the server's own
        /// cert does not belong here. Use this flag only if you know exactly
        /// why you want a leaf in your truststore.
        #[arg(long)]
        allow_non_ca: bool,
        /// Replace output files that exist
        #[arg(long)]
        force: bool,
        /// Print a beginner primer explaining what a truststore is, what
        /// belongs in it, and how to rotate CAs safely. Useful when handing
        /// instructions to external partners who are unfamiliar with Java
        /// keystore/truststore concepts.
        #[arg(long)]
        explain: bool,
    },
}

// -- Verify-key subcommand --

#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert verify-key cert.pem --key key.pem    Verify a specific cert/key pair
  dcert verify-key https://example.com --key key.pem
  dcert verify-key                           Auto-discover pairs in current directory
  dcert verify-key --dir /etc/ssl            Auto-discover pairs in a directory")]
pub struct VerifyKeyArgs {
    /// PEM certificate file or HTTPS URL to verify against.
    /// If omitted (along with --key), scans the current directory for matching cert/key pairs.
    #[arg(value_parser = validate_target)]
    pub target: Option<String>,

    /// Private key PEM file to verify against the certificate.
    /// If omitted (along with target), scans the current directory for matching cert/key pairs.
    #[arg(long)]
    pub key: Option<String>,

    /// Directory to scan for matching cert/key pairs (default: current directory).
    /// Only used when target and --key are omitted.
    #[arg(long, default_value = ".")]
    pub dir: String,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Show verbose debug output
    #[arg(long)]
    pub debug: bool,

    #[command(flatten)]
    pub tls: crate::tlsopts::TlsOptions,

    #[command(flatten)]
    pub connection: crate::tlsopts::ConnectionOptions,
}

// -- CSR subcommand --

#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert csr create                               Interactive wizard
  dcert csr create --cn www.example.com --san DNS:*.example.com
  dcert csr create --cn app.local --key-algo ecdsa-p256
  dcert csr validate request.csr                 Validate against CA/B Forum standards
  dcert csr validate request.csr --warnings-as-errors   Treat warnings as errors")]
pub struct CsrArgs {
    #[command(subcommand)]
    pub mode: CsrMode,
}

#[derive(Subcommand, Debug)]
pub enum CsrMode {
    /// Create a new Certificate Signing Request (CSR) with private key generation.
    /// Run without --cn for an interactive guided wizard.
    #[command(name = "create")]
    Create(Box<CsrCreateArgs>),

    /// Validate a CSR file against industry standards (CA/Browser Forum Baseline Requirements)
    #[command(name = "validate")]
    Validate(CsrValidateArgs),
}

#[derive(Args, Debug)]
pub struct CsrCreateArgs {
    /// Common Name (e.g., www.example.com). If omitted, enters interactive wizard mode.
    #[arg(long)]
    pub cn: Option<String>,

    /// Organization name (e.g., "Example Inc")
    #[arg(long)]
    pub org: Option<String>,

    /// Organizational Unit — can be repeated. Supports metadata identifiers (e.g., "AppId:my-app-123").
    /// Note: OU is deprecated for public CA certificates but valid for internal/private PKI.
    #[arg(long, num_args = 0..)]
    pub ou: Vec<String>,

    /// Country code (2-letter ISO 3166, e.g., GB, US)
    #[arg(long)]
    pub country: Option<String>,

    /// State or Province name
    #[arg(long)]
    pub state: Option<String>,

    /// Locality or City name
    #[arg(long)]
    pub locality: Option<String>,

    /// Email address (uncommon for TLS certs; prefer SAN Email)
    #[arg(long)]
    pub email: Option<String>,

    /// Subject Alternative Names — can be repeated. Use prefix DNS:, IP:, Email:, URI: (DNS: is default)
    #[arg(long, num_args = 0..)]
    pub san: Vec<String>,

    /// Key algorithm [default: rsa-4096]
    #[arg(long, value_enum, default_value_t = KeyAlgorithmArg::Rsa4096)]
    pub key_algo: KeyAlgorithmArg,

    /// Encrypt the private key with a passphrase (AES-256-CBC)
    #[arg(long)]
    pub encrypt_key: bool,

    /// Passphrase for private key encryption (or set DCERT_KEY_PASSWORD env var).
    /// Required when --encrypt-key is set.
    #[arg(long, env = "DCERT_KEY_PASSWORD", hide_env_values = true, requires = "encrypt_key")]
    pub key_password: Option<Secret>,

    /// Output CSR file path [default: <cn>.csr]
    #[arg(long)]
    pub csr_out: Option<String>,

    /// Output private key file path [default: <cn>.key]
    #[arg(long)]
    pub key_out: Option<String>,

    /// Replace output files that exist
    #[arg(long)]
    pub force: bool,

    /// Output format for result summary
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,
}

#[derive(Args, Debug)]
pub struct CsrValidateArgs {
    /// Path to CSR PEM file to validate
    pub csr_file: String,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Treat warnings as errors (exit code 1 if any warnings are found).
    /// `--strict` is a deprecated alias kept for backward compatibility.
    #[arg(long, visible_alias = "strict")]
    pub warnings_as_errors: bool,
}

// -- Vault subcommand --

#[derive(Args, Debug)]
#[command(after_help = "\x1b[1mExamples:\x1b[0m
  dcert vault issue --cn app.example.com         Issue cert from Vault PKI
  dcert vault issue                              Interactive wizard
  dcert vault sign --csr-file request.csr        Sign a CSR via Vault
  dcert vault list                               List all PKI certificates
  dcert vault list --show-details --valid-only   List valid certs with details
  dcert vault revoke --serial 01:23:AB           Revoke by serial number
  dcert vault store --cert-file c.pem --key-file k.pem secret/certs/app
  dcert vault validate secret/certs/app          Validate cert stored in KV
  dcert vault renew secret/certs/app             Re-issue expiring cert")]
pub struct VaultArgs {
    /// Skip TLS certificate verification for Vault (insecure). Also: VAULT_SKIP_VERIFY=1
    #[arg(long, global = true)]
    pub skip_verify: bool,

    /// Custom CA certificate PEM file for Vault TLS verification. Also: VAULT_CACERT env var
    #[arg(long, value_name = "PATH", global = true)]
    pub vault_cacert: Option<String>,

    /// Show verbose debug output for Vault connectivity and API diagnostics
    #[arg(long, global = true)]
    pub debug: bool,

    /// Authentication method
    #[arg(long, global = true, value_enum, value_name = "METHOD", default_value = crate::limits::DEFAULT_VAULT_AUTH_METHOD)]
    pub auth_method: crate::vault::VaultAuthMethod,

    /// LDAP username (required when auth_method is "ldap"). Also: DCERT_LDAP_USERNAME
    #[arg(
        long,
        global = true,
        value_name = "USERNAME",
        env = "DCERT_LDAP_USERNAME",
        hide_env_values = true
    )]
    pub ldap_username: Option<String>,

    /// LDAP password (required when auth_method is "ldap"). Also: DCERT_LDAP_PASSWORD
    #[arg(
        long,
        global = true,
        value_name = "PASSWORD",
        env = "DCERT_LDAP_PASSWORD",
        hide_env_values = true
    )]
    pub ldap_password: Option<Secret>,

    /// LDAP auth mount point (default: "ldap")
    #[arg(long, global = true, value_name = "PATH", default_value = crate::limits::DEFAULT_VAULT_LDAP_MOUNT)]
    pub ldap_mount: String,

    /// AppRole role_id (required when auth_method is "approle"). Also: DCERT_APPROLE_ROLE_ID
    #[arg(
        long,
        global = true,
        value_name = "ID",
        env = "DCERT_APPROLE_ROLE_ID",
        hide_env_values = true
    )]
    pub approle_role_id: Option<String>,

    /// AppRole secret_id (required when auth_method is "approle"). Also: DCERT_APPROLE_SECRET_ID
    #[arg(
        long,
        global = true,
        value_name = "ID",
        env = "DCERT_APPROLE_SECRET_ID",
        hide_env_values = true
    )]
    pub approle_secret_id: Option<Secret>,

    /// AppRole auth mount point (default: "approle")
    #[arg(long, global = true, value_name = "PATH", default_value = crate::limits::DEFAULT_VAULT_APPROLE_MOUNT)]
    pub approle_mount: String,

    #[command(subcommand)]
    pub mode: VaultMode,
}

#[derive(Subcommand, Debug)]
pub enum VaultMode {
    /// Issue a new TLS certificate from Vault PKI (generates private key).
    /// Run without --cn for an interactive guided wizard.
    #[command(name = "issue")]
    Issue(Box<VaultIssueArgs>),

    /// Sign a Certificate Signing Request (CSR) using Vault PKI
    #[command(name = "sign")]
    Sign(VaultSignArgs),

    /// Revoke a certificate in Vault PKI by serial number or PEM file
    #[command(name = "revoke")]
    Revoke(VaultRevokeArgs),

    /// List all certificates issued by Vault PKI (with optional filtering)
    #[command(name = "list")]
    List(VaultListArgs),

    /// Store a local certificate and private key in Vault KV
    #[command(name = "store")]
    Store(VaultStoreArgs),

    /// Read and validate a certificate stored in Vault KV
    #[command(name = "validate")]
    Validate(VaultValidateArgs),

    /// Renew an existing certificate in Vault KV by re-issuing from Vault PKI
    #[command(name = "renew")]
    Renew(VaultRenewArgs),
}

#[derive(Args, Debug)]
pub struct VaultIssueArgs {
    /// Common Name (e.g., www.example.com). If omitted, enters interactive wizard mode.
    #[arg(long)]
    pub cn: Option<String>,

    /// Subject Alternative Names (can be repeated, e.g., --san DNS:*.example.com)
    #[arg(long, num_args = 0..)]
    pub san: Vec<String>,

    /// IP Subject Alternative Names (can be repeated, e.g., --ip-san 10.0.0.1)
    #[arg(long, num_args = 0..)]
    pub ip_san: Vec<String>,

    /// Certificate TTL (e.g., 8760h for 1 year)
    #[arg(long, default_value = crate::limits::DEFAULT_VAULT_TTL)]
    pub ttl: String,

    /// Vault PKI role name
    #[arg(long)]
    pub role: Option<String>,

    /// Vault PKI mount point
    #[arg(long, env = "DCERT_VAULT_PKI_MOUNT", default_value = crate::limits::DEFAULT_VAULT_PKI_MOUNT)]
    pub mount: String,

    /// Output file base name (without extension). Defaults to sanitised CN.
    #[arg(long)]
    pub output: Option<String>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// PFX password — if provided, output will be PKCS12/PFX instead of PEM
    #[arg(long, env = "DCERT_CERT_PASSWORD", hide_env_values = true)]
    pub pfx_password: Option<Secret>,

    /// Store certificate and key in Vault KV at this path after issuance
    #[arg(long)]
    pub store_path: Option<String>,

    /// Vault KV version (1 or 2) for --store-path
    #[arg(long, default_value_t = crate::limits::DEFAULT_KV_VERSION,
          value_parser = clap::value_parser!(u8).range(1..=2))]
    pub kv_version: u8,

    /// Replace output files that exist
    #[arg(long)]
    pub force: bool,

    /// Replace a secret that exists in Vault KV without asking
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct VaultSignArgs {
    /// Path to CSR PEM file to sign. If omitted, enters interactive wizard mode.
    #[arg(long)]
    pub csr_file: Option<String>,

    /// Common Name override (defaults to CN from CSR)
    #[arg(long)]
    pub cn: Option<String>,

    /// Subject Alternative Names (can be repeated)
    #[arg(long, num_args = 0..)]
    pub san: Vec<String>,

    /// IP Subject Alternative Names (can be repeated, e.g., --ip-san 10.0.0.1)
    #[arg(long, num_args = 0..)]
    pub ip_san: Vec<String>,

    /// Certificate TTL
    #[arg(long, default_value = crate::limits::DEFAULT_VAULT_TTL)]
    pub ttl: String,

    /// Vault PKI role name
    #[arg(long)]
    pub role: Option<String>,

    /// Vault PKI mount point
    #[arg(long, env = "DCERT_VAULT_PKI_MOUNT", default_value = crate::limits::DEFAULT_VAULT_PKI_MOUNT)]
    pub mount: String,

    /// Output file base name
    #[arg(long)]
    pub output: Option<String>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// PFX password — if provided, output will be PKCS12/PFX instead of PEM
    #[arg(long, env = "DCERT_CERT_PASSWORD", hide_env_values = true)]
    pub pfx_password: Option<Secret>,

    /// Store certificate in Vault KV at this path after signing
    #[arg(long)]
    pub store_path: Option<String>,

    /// Vault KV version (1 or 2) for --store-path
    #[arg(long, default_value_t = crate::limits::DEFAULT_KV_VERSION,
          value_parser = clap::value_parser!(u8).range(1..=2))]
    pub kv_version: u8,

    /// Replace output files that exist
    #[arg(long)]
    pub force: bool,

    /// Replace a secret that exists in Vault KV without asking
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct VaultRevokeArgs {
    /// Certificate serial number (colon or hyphen-separated hex)
    #[arg(long, conflicts_with = "cert_file")]
    pub serial: Option<String>,

    /// PEM certificate file to revoke
    #[arg(long, conflicts_with = "serial")]
    pub cert_file: Option<String>,

    /// Vault PKI mount point
    #[arg(long, env = "DCERT_VAULT_PKI_MOUNT", default_value = crate::limits::DEFAULT_VAULT_PKI_MOUNT)]
    pub mount: String,

    /// Revoke without asking (needed without a terminal)
    #[arg(short, long)]
    pub yes: bool,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,
}

#[derive(Args, Debug)]
pub struct VaultListArgs {
    /// Vault PKI mount point
    #[arg(long, env = "DCERT_VAULT_PKI_MOUNT", default_value = crate::limits::DEFAULT_VAULT_PKI_MOUNT)]
    pub mount: String,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Fetch and display details for each certificate (slower for large lists)
    #[arg(long)]
    pub show_details: bool,

    /// Show only expired certificates
    #[arg(long)]
    pub expired_only: bool,

    /// Show only valid (non-expired) certificates
    #[arg(long, conflicts_with = "expired_only")]
    pub valid_only: bool,

    /// Export results to a file (JSON, CSV, or XLSX based on extension)
    #[arg(long, value_name = "FILE")]
    pub export: Option<String>,

    /// Replace the --export file when it exists
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct VaultStoreArgs {
    /// Local PEM certificate file to store
    #[arg(long)]
    pub cert_file: String,

    /// Local PEM private key file to store
    #[arg(long)]
    pub key_file: String,

    /// Vault KV path (e.g., secret/company/project/certs/my-cert)
    pub path: String,

    /// Key name for the certificate in Vault KV
    #[arg(long, default_value = crate::limits::DEFAULT_KV_CERT_KEY)]
    pub cert_key: String,

    /// Key name for the private key in Vault KV
    #[arg(long, default_value = crate::limits::DEFAULT_KV_KEY_KEY)]
    pub key_key: String,

    /// Vault KV version (1 or 2). KV v1 uses flat paths; v2 uses /data/ prefix.
    #[arg(long, default_value_t = crate::limits::DEFAULT_KV_VERSION,
          value_parser = clap::value_parser!(u8).range(1..=2))]
    pub kv_version: u8,

    /// Replace a secret that exists in Vault KV without asking
    #[arg(short, long)]
    pub yes: bool,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,
}

#[derive(Args, Debug)]
pub struct VaultValidateArgs {
    /// Vault KV path to read certificate from (e.g., secret/company/project/certs/my-cert)
    pub path: String,

    /// Key name for the certificate in Vault KV
    #[arg(long, default_value = crate::limits::DEFAULT_KV_CERT_KEY)]
    pub cert_key: String,

    /// Key name for the private key in Vault KV
    #[arg(long, default_value = crate::limits::DEFAULT_KV_KEY_KEY)]
    pub key_key: String,

    /// Vault KV version (1 or 2)
    #[arg(long, default_value_t = crate::limits::DEFAULT_KV_VERSION,
          value_parser = clap::value_parser!(u8).range(1..=2))]
    pub kv_version: u8,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,
}

#[derive(Args, Debug)]
pub struct VaultRenewArgs {
    /// Vault KV path containing the existing certificate to renew
    pub path: String,

    /// Vault PKI role name for issuing the new certificate
    #[arg(long)]
    pub role: Option<String>,

    /// Vault PKI mount point
    #[arg(long, env = "DCERT_VAULT_PKI_MOUNT", default_value = crate::limits::DEFAULT_VAULT_PKI_MOUNT)]
    pub mount: String,

    /// TTL for the new certificate
    #[arg(long, default_value = crate::limits::DEFAULT_VAULT_TTL)]
    pub ttl: String,

    /// Key name for the certificate in Vault KV
    #[arg(long, default_value = crate::limits::DEFAULT_KV_CERT_KEY)]
    pub cert_key: String,

    /// Key name for the private key in Vault KV
    #[arg(long, default_value = crate::limits::DEFAULT_KV_KEY_KEY)]
    pub key_key: String,

    /// Vault KV version (1 or 2)
    #[arg(long, default_value_t = crate::limits::DEFAULT_KV_VERSION,
          value_parser = clap::value_parser!(u8).range(1..=2))]
    pub kv_version: u8,

    /// Additional Subject Alternative Names (override existing SANs if provided)
    #[arg(long, num_args = 0..)]
    pub san: Vec<String>,

    /// Additional IP Subject Alternative Names
    #[arg(long, num_args = 0..)]
    pub ip_san: Vec<String>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Replace the stored certificate and key without asking (needed without a terminal)
    #[arg(short, long)]
    pub yes: bool,
}

// -- Helper functions --

/// Parse `--body-limit`, bounded so a typo cannot ask for gigabytes.
fn parse_body_limit(s: &str) -> Result<usize, String> {
    let n: usize = s.parse().map_err(|_| format!("'{s}' is not a number"))?;
    if n > crate::tls::MAX_BODY_LIMIT {
        return Err(format!(
            "--body-limit must be at most {} bytes",
            crate::tls::MAX_BODY_LIMIT
        ));
    }
    Ok(n)
}

/// Whether a target that does not exist was meant as a file: it has a path
/// separator, or ends like a certificate or key file.
fn looks_like_file(s: &str) -> bool {
    const EXTENSIONS: [&str; 8] = ["pem", "crt", "cer", "der", "key", "csr", "p12", "pfx"];
    s.contains(['/', '\\'])
        || std::path::Path::new(s)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| EXTENSIONS.iter().any(|known| e.eq_ignore_ascii_case(known)))
}

pub fn validate_target(s: &str) -> Result<String, String> {
    if s == "-" || s.starts_with("https://") || std::path::Path::new(s).exists() {
        Ok(s.to_string())
    } else if let Some(rest) = s.strip_prefix("http://") {
        Err(format!("HTTP is not supported. Did you mean https://{rest}?"))
    } else if !s.contains("://") && looks_like_file(s) {
        Err(format!("file not found: '{s}'"))
    } else if looks_like_hostname(s) {
        // Bare hostname like "www.google.com" or "10.0.0.1:8443"
        Ok(format!("https://{s}"))
    } else {
        Err(format!(
            "'{s}' is not a valid target. Provide an HTTPS URL, hostname, PEM file path, or '-' for stdin"
        ))
    }
}

/// Check if a string looks like a hostname (with optional port) rather than a file path.
pub fn looks_like_hostname(s: &str) -> bool {
    // Must not be empty
    if s.is_empty() {
        return false;
    }
    // Strip optional port suffix (e.g. "example.com:8443")
    let host_part = if let Some(idx) = s.rfind(':') {
        let port_part = &s[idx + 1..];
        // If what follows ':' is all digits, treat it as host:port
        if port_part.chars().all(|c| c.is_ascii_digit()) && !port_part.is_empty() {
            &s[..idx]
        } else {
            s
        }
    } else {
        s
    };
    // Must contain a dot (domain) or be a valid IP address
    if host_part.contains('.') {
        // Hostname chars: alphanumeric, hyphens, dots
        host_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    } else {
        // Could be a single-label hostname like "localhost"
        host_part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && host_part.len() > 1
    }
}

/// Parse the contents of a `--headers-file`: one `Key: Value` per line,
/// ignoring blank lines and `#` comments. Errors name the line number but
/// never echo the line, which may carry a secret.
pub fn parse_headers_file(text: &str) -> Result<Vec<(String, String)>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .map(|(i, line)| parse_header(line).map_err(|e| format!("line {}: {e}", i + 1)))
        .collect()
}

pub fn parse_header(s: &str) -> Result<(String, String), String> {
    let parts: Vec<&str> = s.splitn(2, ':').collect();
    if parts.len() != 2 {
        return Err("Header must be in key:value format".to_string());
    }
    let key = parts[0].trim();
    if key.is_empty() {
        return Err("Header key must not be empty".to_string());
    }
    Ok((key.to_string(), parts[1].trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------
    // parse_header tests
    // ---------------------------------------------------------------

    #[test]
    fn test_parse_header() {
        assert_eq!(
            parse_header("Content-Type: application/json").unwrap(),
            ("Content-Type".to_string(), "application/json".to_string())
        );
        assert_eq!(
            parse_header("Authorization: Bearer token:with:colons").unwrap(),
            ("Authorization".to_string(), "Bearer token:with:colons".to_string())
        );
        assert!(parse_header("InvalidHeader").is_err());
    }

    #[test]
    fn test_parse_header_whitespace_trimming() {
        let (key, value) = parse_header("  X-Custom  :  some value  ").unwrap();
        assert_eq!(key, "X-Custom");
        assert_eq!(value, "some value");
    }

    #[test]
    fn test_parse_header_empty_value() {
        let (key, value) = parse_header("X-Empty:").unwrap();
        assert_eq!(key, "X-Empty");
        assert_eq!(value, "");
    }

    #[test]
    fn test_parse_header_empty_key_rejected() {
        assert!(parse_header(":value").is_err());
        assert!(parse_header("  :value").is_err());
    }

    // ---------------------------------------------------------------
    // validate_target tests
    // ---------------------------------------------------------------

    #[test]
    fn test_validate_target_https_url() {
        assert!(validate_target("https://example.com").is_ok());
        assert!(validate_target("https://example.com:8443/path").is_ok());
    }

    #[test]
    fn test_validate_target_invalid() {
        assert!(validate_target("http://example.com").is_err());
        assert!(validate_target("ftp://example.com").is_err());
        assert!(validate_target("/nonexistent/path.pem").is_err());
    }

    #[test]
    fn test_validate_target_existing_file() {
        let path = "tests/data/valid.pem";
        assert!(validate_target(path).is_ok());
    }

    #[test]
    fn test_validate_target_stdin() {
        assert!(validate_target("-").is_ok());
    }

    #[test]
    fn test_validate_target_bare_hostname() {
        // Bare hostnames should auto-prepend https://
        let result = validate_target("www.google.com");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "https://www.google.com");

        let result = validate_target("example.com");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "https://example.com");

        let result = validate_target("api.example.com:8443");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "https://api.example.com:8443");
    }

    #[test]
    fn test_validate_target_http_rejected_with_hint() {
        let result = validate_target("http://example.com");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("https://example.com"), "Should suggest HTTPS: {err}");
    }

    #[test]
    fn test_looks_like_hostname() {
        assert!(looks_like_hostname("www.google.com"));
        assert!(looks_like_hostname("example.com"));
        assert!(looks_like_hostname("example.com:443"));
        assert!(looks_like_hostname("10.0.0.1"));
        assert!(looks_like_hostname("sub-domain.example.co.uk"));
        assert!(looks_like_hostname("localhost"));

        // Should NOT look like hostnames
        assert!(!looks_like_hostname(""));
        assert!(!looks_like_hostname("a")); // too short single-label
        assert!(!looks_like_hostname("/etc/ssl/certs"));
        assert!(!looks_like_hostname("file with spaces.pem"));
    }

    // ---------------------------------------------------------------
    // HttpMethod Display tests
    // ---------------------------------------------------------------

    #[test]
    fn test_http_method_display() {
        assert_eq!(HttpMethod::Get.to_string(), "GET");
        assert_eq!(HttpMethod::Post.to_string(), "POST");
        assert_eq!(HttpMethod::Head.to_string(), "HEAD");
        assert_eq!(HttpMethod::Options.to_string(), "OPTIONS");
    }

    // ---------------------------------------------------------------
    // Subcommand backward-compat tests
    // ---------------------------------------------------------------

    /// `args` after routing, without the program name.
    fn routed(args: &[&str]) -> Vec<String> {
        let args = std::iter::once("dcert").chain(args.iter().copied()).map(OsString::from);
        default_to_check(args.collect())
            .into_iter()
            .skip(1)
            .map(|a| a.into_string().unwrap())
            .collect()
    }

    #[test]
    fn every_subcommand_and_alias_is_routed_as_itself() {
        use clap::CommandFactory;
        let command = Cli::command();
        let names: Vec<&str> = command
            .get_subcommands()
            .flat_map(|c| std::iter::once(c.get_name()).chain(c.get_all_aliases()))
            .collect();
        assert!(names.contains(&"vk") && names.contains(&"completions"), "{names:?}");
        for name in names.into_iter().chain(["help", "--help", "-h", "--version", "-V"]) {
            assert_eq!(routed(&[name]), [name]);
        }
    }

    #[test]
    fn a_target_gets_the_check_command() {
        for target in [
            "example.com",
            "localhost:8443",
            "https://x",
            "-",
            "./a",
            "Cargo.toml",
            "tests",
        ] {
            assert_eq!(routed(&[target]), ["check", target]);
        }
        assert_eq!(routed(&["-f", "json", "x.com"]), ["check", "-f", "json", "x.com"]);
    }

    #[test]
    fn a_lone_word_is_left_for_clap_to_report() {
        assert_eq!(routed(&["verfy-key", "x"]), ["verfy-key", "x"]);
        assert_eq!(routed(&["localhost"]), ["localhost"]);
    }

    #[test]
    fn global_options_may_come_first() {
        assert_eq!(
            routed(&["--color", "never", "-q", "example.com"]),
            ["--color", "never", "-q", "check", "example.com"]
        );
        assert_eq!(
            routed(&["--color=never", "kb", "list"]),
            ["--color=never", "kb", "list"]
        );
        assert_eq!(routed(&["--quiet"]), ["--quiet"]);
    }

    #[test]
    fn a_missing_file_is_never_a_hostname() {
        for file in [
            "server.pem",
            "Server.CRT",
            "certs/leaf",
            r"certs\leaf",
            "store.p12",
            "/nonexistent/x",
        ] {
            let err = validate_target(file).unwrap_err();
            assert!(err.contains("file not found") && !err.contains("https://"), "{err}");
        }
        assert_eq!(validate_target("localhost").unwrap(), "https://localhost");
        assert_eq!(validate_target("pem.example").unwrap(), "https://pem.example");
    }

    #[test]
    fn test_check_subcommand_parse() {
        let cli = Cli::parse_from(["dcert", "check", "tests/data/valid.pem"]);
        assert!(matches!(cli.command, Command::Check(_)));
        if let Command::Check(args) = cli.command {
            assert_eq!(args.targets.len(), 1);
        }
    }

    #[test]
    fn test_verify_key_subcommand_parse() {
        let cli = Cli::parse_from([
            "dcert",
            "verify-key",
            "tests/data/valid.pem",
            "--key",
            "tests/data/valid.pem",
        ]);
        assert!(matches!(cli.command, Command::VerifyKey(_)));
    }
}

#[cfg(test)]
mod description_tests {
    use super::DCERT_DESCRIPTION;

    #[test]
    fn description_names_the_cli_only_and_matches_cargo_toml() {
        assert!(!DCERT_DESCRIPTION.contains("MCP"));
        assert_eq!(DCERT_DESCRIPTION, env!("CARGO_PKG_DESCRIPTION"));
    }
}
