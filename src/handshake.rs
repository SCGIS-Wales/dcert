//! What happened on the wire when a TLS handshake failed.
//!
//! OpenSSL reports a failed handshake as "unexpected eof", "Connection reset
//! by peer" or "a nonblocking read call would have blocked", which says
//! nothing about the server. [`TapStream`] sits between the TCP socket and
//! OpenSSL and records the bytes each way, the first bytes the server sent
//! and how the last read ended; [`classify`] turns that into a
//! [`HandshakeFailure`] that names what the server did: closed the connection
//! before answering the ClientHello, reset it, stayed silent, sent an alert,
//! or answered in plain text.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How many bytes of the server's first reads are kept.
pub const PREFIX_LEN: usize = 64;

/// The random of a TLS 1.3 HelloRetryRequest (RFC 8446, section 4.1.3).
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// How the last read from the server ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadEnd {
    /// The read returned data.
    Data,
    /// The server closed its side (FIN).
    Eof,
    /// The server reset the connection (RST).
    Reset,
    /// No data before the read timeout.
    TimedOut,
    /// Another socket error.
    Other(io::ErrorKind),
}

/// Everything [`TapStream`] saw.
#[derive(Debug, Clone)]
pub struct Transcript {
    started: Instant,
    pub bytes_written: usize,
    pub bytes_read: usize,
    /// The first byte the client wrote (0x16 for a ClientHello record).
    pub first_written: Option<u8>,
    /// Up to [`PREFIX_LEN`] bytes the server sent first.
    pub prefix: Vec<u8>,
    pub first_read_after: Option<Duration>,
    pub last_read: Option<ReadEnd>,
    pub ended_after: Option<Duration>,
    /// A write the server refused (broken pipe, reset).
    pub write_error: Option<io::ErrorKind>,
}

impl Default for Transcript {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            bytes_written: 0,
            bytes_read: 0,
            first_written: None,
            prefix: Vec::new(),
            first_read_after: None,
            last_read: None,
            ended_after: None,
            write_error: None,
        }
    }
}

/// A shared, poison tolerant handle on a [`Transcript`]; `connect` consumes
/// the stream, so the caller keeps one of these.
#[derive(Debug, Clone, Default)]
pub struct TranscriptHandle(Arc<Mutex<Transcript>>);

impl TranscriptHandle {
    pub fn snapshot(&self) -> Transcript {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn with<R>(&self, f: impl FnOnce(&mut Transcript) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A stream that records what passes through it.
#[derive(Debug)]
pub struct TapStream<S> {
    inner: S,
    transcript: TranscriptHandle,
}

impl<S> TapStream<S> {
    /// Wrap `inner`; the returned handle sees everything read and written.
    pub fn new(inner: S) -> (Self, TranscriptHandle) {
        let handle = TranscriptHandle::default();
        (
            Self {
                inner,
                transcript: handle.clone(),
            },
            handle,
        )
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

/// The [`ReadEnd`] of a failed read.
pub fn read_end(kind: io::ErrorKind) -> ReadEnd {
    match kind {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => ReadEnd::Reset,
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ReadEnd::TimedOut,
        io::ErrorKind::UnexpectedEof => ReadEnd::Eof,
        other => ReadEnd::Other(other),
    }
}

impl<S: Read> Read for TapStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let result = self.inner.read(buf);
        self.transcript.with(|t| {
            let now = t.started.elapsed();
            match &result {
                Ok(0) => t.last_read = Some(ReadEnd::Eof),
                Ok(n) => {
                    if t.first_read_after.is_none() {
                        t.first_read_after = Some(now);
                    }
                    let room = PREFIX_LEN.saturating_sub(t.prefix.len());
                    t.prefix.extend_from_slice(&buf[..(*n).min(room)]);
                    t.bytes_read += n;
                    t.last_read = Some(ReadEnd::Data);
                }
                Err(e) => t.last_read = Some(read_end(e.kind())),
            }
            t.ended_after = Some(now);
        });
        result
    }
}

impl<S: Write> Write for TapStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = self.inner.write(buf);
        self.transcript.with(|t| match &result {
            Ok(n) => {
                if t.first_written.is_none() && *n > 0 {
                    t.first_written = buf.first().copied();
                }
                t.bytes_written += n;
            }
            Err(e) => {
                t.write_error = Some(e.kind());
                t.ended_after = Some(t.started.elapsed());
            }
        });
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------
// Record parsing
// ---------------------------------------------------------------------------

/// RFC 8446 section 6 alert names, with the TLS 1.2 ones still seen.
pub fn alert_name(description: u8) -> &'static str {
    match description {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        115 => "unknown_psk_identity",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "unknown",
    }
}

fn handshake_name(kind: u8) -> &'static str {
    match kind {
        1 => "ClientHello",
        2 => "ServerHello",
        4 => "NewSessionTicket",
        8 => "EncryptedExtensions",
        11 => "Certificate",
        12 => "ServerKeyExchange",
        13 => "CertificateRequest",
        14 => "ServerHelloDone",
        15 => "CertificateVerify",
        20 => "Finished",
        _ => "handshake message",
    }
}

/// What the first bytes the server sent contain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerRecords {
    /// Nothing was received.
    Empty,
    /// A TLS alert; `before_server_hello` when no handshake record preceded it.
    Alert {
        level: u8,
        description: u8,
        before_server_hello: bool,
    },
    /// TLS records; the last handshake message seen, if any.
    Tls { last_message: Option<&'static str> },
    /// Not TLS at all.
    NotTls { looks_like: Option<&'static str> },
}

/// Walk the TLS records at the start of `prefix`.
pub fn parse_records(prefix: &[u8]) -> ServerRecords {
    if prefix.is_empty() {
        return ServerRecords::Empty;
    }
    if !(20..=23).contains(&prefix[0]) || prefix.get(1).is_some_and(|&v| v != 3) {
        return ServerRecords::NotTls {
            looks_like: sniff_plaintext(prefix),
        };
    }
    let mut at = 0;
    let mut last_message = None;
    let mut handshake_seen = false;
    while at + 5 <= prefix.len() {
        let kind = prefix[at];
        let len = usize::from(u16::from_be_bytes([prefix[at + 3], prefix[at + 4]]));
        let body = &prefix[at + 5..prefix.len().min(at + 5 + len)];
        match kind {
            21 if body.len() >= 2 => {
                return ServerRecords::Alert {
                    level: body[0],
                    description: body[1],
                    before_server_hello: !handshake_seen,
                };
            }
            22 if !body.is_empty() => {
                handshake_seen = true;
                let is_hrr = body[0] == 2 && body.len() >= 38 && body[6..38] == HELLO_RETRY_RANDOM;
                last_message = Some(if is_hrr {
                    "HelloRetryRequest"
                } else {
                    handshake_name(body[0])
                });
            }
            _ => {}
        }
        at += 5 + len;
    }
    ServerRecords::Tls { last_message }
}

/// Recognise a plain text protocol from its first bytes.
pub fn sniff_plaintext(prefix: &[u8]) -> Option<&'static str> {
    const PROXY_V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
    if prefix.starts_with(b"HTTP/") {
        Some("an HTTP response")
    } else if prefix.starts_with(b"SSH-") {
        Some("an SSH server banner")
    } else if prefix.starts_with(b"220 ") || prefix.starts_with(b"220-") {
        Some("an SMTP or FTP greeting")
    } else if prefix.starts_with(b"PROXY ") {
        Some("a PROXY protocol v1 header")
    } else if prefix.starts_with(PROXY_V2) {
        Some("a PROXY protocol v2 header")
    } else {
        None
    }
}

/// Printable ASCII of `bytes`, other bytes as `.`, at most 64 characters.
pub fn printable_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(PREFIX_LEN)
        .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
        .collect()
}

/// Lower case hex of `bytes`, space separated.
pub fn hex_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(PREFIX_LEN)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// What the server did to the handshake.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum HandshakeFailure {
    /// The server closed the TCP connection without sending anything.
    ClosedBeforeServerHello {
        client_hello_sent: bool,
        bytes_sent: usize,
        after_ms: u128,
    },
    /// The server reset the TCP connection without sending anything.
    ResetBeforeServerHello { bytes_sent: usize, after_ms: u128 },
    /// The server sent nothing before the read timeout.
    NoServerResponse { waited_secs: u64 },
    /// The server sent a TLS alert.
    AlertReceived {
        level: u8,
        description: u8,
        name: &'static str,
        before_server_hello: bool,
    },
    /// The server answered with something that is not TLS.
    NotTls {
        preview: String,
        looks_like: Option<&'static str>,
    },
    /// The server sent TLS records, then the connection ended.
    ClosedMidHandshake {
        server_bytes: usize,
        last_message: Option<&'static str>,
    },
    /// None of the above (a local error, a verification failure).
    Other,
}

impl HandshakeFailure {
    /// The `class` name as serialized.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ClosedBeforeServerHello { .. } => "closed_before_server_hello",
            Self::ResetBeforeServerHello { .. } => "reset_before_server_hello",
            Self::NoServerResponse { .. } => "no_server_response",
            Self::AlertReceived { .. } => "alert_received",
            Self::NotTls { .. } => "not_tls",
            Self::ClosedMidHandshake { .. } => "closed_mid_handshake",
            Self::Other => "other",
        }
    }

    /// One sentence naming what the server did.
    pub fn headline(&self) -> String {
        match self {
            Self::ClosedBeforeServerHello {
                client_hello_sent: true,
                ..
            } => "the server closed the TCP connection without answering the TLS ClientHello".to_string(),
            Self::ClosedBeforeServerHello { .. } => {
                "the server closed the TCP connection before the TLS ClientHello was sent".to_string()
            }
            Self::ResetBeforeServerHello { .. } => {
                "the server reset the TCP connection without answering the TLS ClientHello".to_string()
            }
            Self::NoServerResponse { waited_secs } => {
                format!(
                    "the server accepted the TCP connection but sent nothing for {waited_secs}s after the TLS ClientHello"
                )
            }
            Self::AlertReceived {
                description,
                name,
                before_server_hello,
                ..
            } => format!(
                "the server refused the handshake with TLS alert {description} ({name}){}",
                if *before_server_hello {
                    " before ServerHello"
                } else {
                    ""
                }
            ),
            Self::NotTls { looks_like, .. } => format!(
                "the server answered in plain text, not TLS{}",
                looks_like.map(|l| format!(" ({l})")).unwrap_or_default()
            ),
            Self::ClosedMidHandshake { last_message, .. } => format!(
                "the server ended the connection during the TLS handshake{}",
                last_message.map(|m| format!(" after {m}")).unwrap_or_default()
            ),
            Self::Other => "the TLS handshake failed".to_string(),
        }
    }
}

/// Turn a transcript into what the server did. `read_timeout` is the
/// configured per read timeout, reported when the server stayed silent;
/// `deadline_expired` says the probe's wall clock budget cut the read short.
pub fn classify(t: &Transcript, read_timeout: Duration, deadline_expired: bool) -> HandshakeFailure {
    let after_ms = t.ended_after.unwrap_or_default().as_millis();
    match parse_records(&t.prefix) {
        ServerRecords::Alert {
            level,
            description,
            before_server_hello,
        } => HandshakeFailure::AlertReceived {
            level,
            description,
            name: alert_name(description),
            before_server_hello,
        },
        ServerRecords::NotTls { looks_like } => HandshakeFailure::NotTls {
            preview: printable_preview(&t.prefix),
            looks_like,
        },
        ServerRecords::Tls { last_message } => HandshakeFailure::ClosedMidHandshake {
            server_bytes: t.bytes_read,
            last_message,
        },
        ServerRecords::Empty => {
            if deadline_expired || t.last_read == Some(ReadEnd::TimedOut) {
                return HandshakeFailure::NoServerResponse {
                    waited_secs: read_timeout.as_secs().max(1),
                };
            }
            let reset = t.last_read == Some(ReadEnd::Reset)
                || matches!(
                    t.write_error,
                    Some(io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted)
                );
            if reset {
                HandshakeFailure::ResetBeforeServerHello {
                    bytes_sent: t.bytes_written,
                    after_ms,
                }
            } else if t.last_read == Some(ReadEnd::Eof) || t.write_error == Some(io::ErrorKind::BrokenPipe) {
                HandshakeFailure::ClosedBeforeServerHello {
                    client_hello_sent: t.bytes_written > 0,
                    bytes_sent: t.bytes_written,
                    after_ms,
                }
            } else {
                HandshakeFailure::Other
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The error
// ---------------------------------------------------------------------------

/// The transcript, as reported.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TranscriptSummary {
    pub bytes_sent: usize,
    pub bytes_received: usize,
    /// The first record the client sent was a TLS handshake (ClientHello).
    pub client_hello_sent: bool,
    pub first_byte_ms: Option<u128>,
    pub ended_ms: Option<u128>,
    /// How the last read ended: data, eof, reset, timed_out or the io error kind.
    pub last_read: Option<String>,
    /// Hex of up to 64 bytes the server sent first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_hex: Option<String>,
}

impl From<&Transcript> for TranscriptSummary {
    fn from(t: &Transcript) -> Self {
        Self {
            bytes_sent: t.bytes_written,
            bytes_received: t.bytes_read,
            client_hello_sent: t.first_written == Some(22),
            first_byte_ms: t.first_read_after.map(|d| d.as_millis()),
            ended_ms: t.ended_after.map(|d| d.as_millis()),
            last_read: t.last_read.map(|r| match r {
                ReadEnd::Data => "data".to_string(),
                ReadEnd::Eof => "eof".to_string(),
                ReadEnd::Reset => "reset".to_string(),
                ReadEnd::TimedOut => "timed_out".to_string(),
                ReadEnd::Other(kind) => format!("{kind:?}"),
            }),
            received_hex: (!t.prefix.is_empty()).then(|| hex_preview(&t.prefix)),
        }
    }
}

/// How the TCP connection was made.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TcpSummary {
    pub peer: Option<String>,
    pub connect_ms: u128,
    /// The `--resolve` or `--connect-to` override that was used, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_override: Option<String>,
}

/// One entry of OpenSSL's error queue.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OpensslStackEntry {
    pub library: Option<String>,
    pub reason: Option<String>,
    pub code: String,
    pub file: String,
    pub line: u32,
}

/// What OpenSSL reported.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct OpensslDetail {
    /// `SSL_ERROR_SYSCALL`, `SSL_ERROR_SSL`, `SSL_ERROR_ZERO_RETURN`, ...
    pub code: Option<String>,
    /// The io error under a syscall error, as text.
    pub io_error: Option<String>,
    pub stack: Vec<OpensslStackEntry>,
    /// The OpenSSL error as it prints (what dcert printed before).
    pub raw: String,
    /// The OpenSSL library dcert runs with.
    pub version: String,
}

/// The name of an `SSL_get_error` result.
pub fn ssl_error_code_name(raw: i32) -> String {
    match raw {
        1 => "SSL_ERROR_SSL".to_string(),
        2 => "SSL_ERROR_WANT_READ".to_string(),
        3 => "SSL_ERROR_WANT_WRITE".to_string(),
        4 => "SSL_ERROR_WANT_X509_LOOKUP".to_string(),
        5 => "SSL_ERROR_SYSCALL".to_string(),
        6 => "SSL_ERROR_ZERO_RETURN".to_string(),
        7 => "SSL_ERROR_WANT_CONNECT".to_string(),
        8 => "SSL_ERROR_WANT_ACCEPT".to_string(),
        other => format!("SSL_ERROR({other})"),
    }
}

impl OpensslDetail {
    /// From an OpenSSL error stack (no `SSL_get_error` code).
    pub fn from_stack(stack: &openssl::error::ErrorStack) -> Self {
        Self {
            code: None,
            io_error: None,
            stack: stack_entries(stack),
            raw: stack.to_string(),
            version: openssl::version::version().to_string(),
        }
    }

    /// From a failed `SslConnector::connect`.
    pub fn from_handshake<S: std::fmt::Debug>(err: &openssl::ssl::HandshakeError<S>) -> Self {
        use openssl::ssl::HandshakeError;
        let mut detail = match err {
            HandshakeError::SetupFailure(stack) => Self::from_stack(stack),
            HandshakeError::Failure(mid) | HandshakeError::WouldBlock(mid) => Self::from_ssl_error(mid.error()),
        };
        detail.raw = err.to_string();
        detail
    }

    /// From the error of a failed handshake (the HTTP client's AIA, OCSP and
    /// Vault connections, which keep no transcript).
    pub fn from_ssl_error(e: &openssl::ssl::Error) -> Self {
        Self {
            code: Some(ssl_error_code_name(e.code().as_raw())),
            io_error: e.io_error().map(ToString::to_string),
            stack: e.ssl_error().map(stack_entries).unwrap_or_default(),
            raw: e.to_string(),
            version: openssl::version::version().to_string(),
        }
    }

    /// One line for the detail block.
    pub fn summary(&self) -> String {
        let code = self.code.clone().unwrap_or_else(|| "error".to_string());
        let cause = match (&self.io_error, self.stack.first()) {
            (Some(io), _) => io.clone(),
            (None, Some(top)) => top.reason.clone().unwrap_or_else(|| top.code.clone()),
            (None, None) => "no detail".to_string(),
        };
        let queue = if self.stack.is_empty() {
            "error queue empty".to_string()
        } else {
            format!("{} queued error(s)", self.stack.len())
        };
        format!("{code}, {cause}, {queue} ({})", self.version)
    }
}

fn stack_entries(stack: &openssl::error::ErrorStack) -> Vec<OpensslStackEntry> {
    stack
        .errors()
        .iter()
        .map(|e| OpensslStackEntry {
            library: e.library().map(str::to_string),
            reason: e.reason().map(str::to_string),
            code: format!("{:08X}", e.code()),
            file: e.file().to_string(),
            line: e.line(),
        })
        .collect()
}

/// A failed handshake with what was seen on the wire.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HandshakeFailureError {
    #[serde(flatten)]
    pub class: HandshakeFailure,
    pub tcp: TcpSummary,
    pub tls: TranscriptSummary,
    /// The server name sent in the ClientHello.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub openssl: OpensslDetail,
    /// The message printed for this error.
    pub message: String,
}

impl std::fmt::Display for HandshakeFailureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HandshakeFailureError {}

impl HandshakeFailureError {
    /// The fixed detail block printed under the headline (no trailing newline).
    pub fn detail_lines(&self, debug: bool) -> Vec<String> {
        let mut lines = Vec::new();
        let peer = self.tcp.peer.clone().unwrap_or_else(|| "the target".to_string());
        let via = self
            .tcp
            .connect_override
            .as_ref()
            .map(|o| format!(" ({o})"))
            .unwrap_or_default();
        lines.push(format!("TCP: connected to {peer} in {} ms{via}", self.tcp.connect_ms));
        let hello = if self.tls.client_hello_sent {
            match &self.sni {
                Some(sni) => format!(" (ClientHello, SNI {sni})"),
                None => " (ClientHello, no SNI)".to_string(),
            }
        } else {
            String::new()
        };
        let ending = match (&self.class, self.tls.ended_ms) {
            (HandshakeFailure::ClosedBeforeServerHello { .. }, Some(ms)) => format!(", closed by peer after {ms} ms"),
            (HandshakeFailure::ResetBeforeServerHello { .. }, Some(ms)) => format!(", reset by peer after {ms} ms"),
            (HandshakeFailure::NoServerResponse { waited_secs }, _) => format!(", no answer within {waited_secs}s"),
            (HandshakeFailure::ClosedMidHandshake { .. }, Some(ms)) => format!(", connection ended after {ms} ms"),
            _ => String::new(),
        };
        lines.push(format!(
            "TLS: sent {} bytes{hello}, received {} bytes{ending}",
            self.tls.bytes_sent, self.tls.bytes_received
        ));
        if let HandshakeFailure::NotTls { preview, .. } = &self.class {
            lines.push(format!("Received: \"{preview}\""));
        }
        lines.push(format!("OpenSSL: {}", self.openssl.summary()));
        if debug && let Some(hex) = &self.tls.received_hex {
            lines.push(format!("Received bytes: {hex}"));
        }
        lines
    }

    /// The error text the diagnostics engine matches: the message plus what
    /// OpenSSL printed, so patterns written for OpenSSL's text still match.
    pub fn evidence_text(&self) -> String {
        if self.openssl.raw.is_empty() || self.message.contains(&self.openssl.raw) {
            self.message.clone()
        } else {
            format!("{} ({})", self.message, self.openssl.raw)
        }
    }
}

/// One follow-up probe of `dcert diagnose`: one address (when the name
/// resolves to several) and one attempt (with `--repeat`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProbeRecord {
    /// The address dialled, when the probe was pinned to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// 1 based attempt number for this address.
    pub attempt: u32,
    /// `ok`, a [`HandshakeFailure`] class name, or `other`.
    pub outcome: String,
    /// Bytes the server sent during a failed handshake.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<usize>,
    pub elapsed_ms: u128,
}

impl ProbeRecord {
    /// Record the result of one probe.
    pub fn from_result<T>(address: Option<String>, attempt: u32, result: &anyhow::Result<T>, elapsed_ms: u128) -> Self {
        let (outcome, bytes_received) = match result {
            Ok(_) => ("ok".to_string(), None),
            Err(e) => match e.downcast_ref::<HandshakeFailureError>() {
                Some(h) => (h.class.name().to_string(), Some(h.tls.bytes_received)),
                None => ("other".to_string(), None),
            },
        };
        Self {
            address,
            attempt,
            outcome,
            bytes_received,
            elapsed_ms,
        }
    }
}

/// How many probes ended in each outcome.
pub fn outcome_counts(records: &[ProbeRecord]) -> std::collections::BTreeMap<String, usize> {
    let mut counts = std::collections::BTreeMap::new();
    for r in records {
        *counts.entry(r.outcome.clone()).or_insert(0) += 1;
    }
    counts
}

/// When probes pinned to different addresses disagree, one sentence naming
/// the addresses that failed. `None` when every address behaved the same.
pub fn address_split(records: &[ProbeRecord]) -> Option<String> {
    let mut by_addr: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for r in records {
        if let Some(a) = &r.address {
            by_addr.entry(a.as_str()).or_default().insert(r.outcome.as_str());
        }
    }
    if by_addr.len() < 2 {
        return None;
    }
    let all_ok = |s: &std::collections::BTreeSet<&str>| s.len() == 1 && s.contains("ok");
    let failing: Vec<String> = by_addr
        .iter()
        .filter(|(_, s)| !all_ok(s))
        .map(|(a, s)| format!("{a} ({})", s.iter().copied().collect::<Vec<_>>().join(", ")))
        .collect();
    let distinct: std::collections::BTreeSet<_> = by_addr.values().collect();
    if distinct.len() < 2 {
        return None;
    }
    Some(if failing.len() < by_addr.len() {
        format!(
            "Only some addresses fail: {}. The targets or zone behind those addresses are the likely cause, not the whole service.",
            failing.join("; ")
        )
    } else {
        format!("The addresses fail in different ways: {}.", failing.join("; "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript(written: usize, prefix: &[u8], last: Option<ReadEnd>) -> Transcript {
        Transcript {
            bytes_written: written,
            bytes_read: prefix.len(),
            first_written: (written > 0).then_some(22),
            prefix: prefix.to_vec(),
            last_read: last,
            ended_after: Some(Duration::from_millis(3)),
            ..Transcript::default()
        }
    }

    const T: Duration = Duration::from_secs(5);

    #[test]
    fn an_empty_read_after_the_hello_is_closed_before_server_hello() {
        let c = classify(&transcript(325, &[], Some(ReadEnd::Eof)), T, false);
        assert_eq!(
            c,
            HandshakeFailure::ClosedBeforeServerHello {
                client_hello_sent: true,
                bytes_sent: 325,
                after_ms: 3
            }
        );
        assert!(c.headline().contains("without answering the TLS ClientHello"));
        let before = classify(&transcript(0, &[], Some(ReadEnd::Eof)), T, false);
        assert!(before.headline().contains("before the TLS ClientHello was sent"));
    }

    #[test]
    fn a_reset_or_a_refused_write_is_reset_before_server_hello() {
        assert_eq!(
            classify(&transcript(325, &[], Some(ReadEnd::Reset)), T, false).name(),
            "reset_before_server_hello"
        );
        let mut refused = transcript(0, &[], None);
        refused.write_error = Some(io::ErrorKind::ConnectionReset);
        assert_eq!(classify(&refused, T, false).name(), "reset_before_server_hello");
        refused.write_error = Some(io::ErrorKind::BrokenPipe);
        assert_eq!(classify(&refused, T, false).name(), "closed_before_server_hello");
    }

    #[test]
    fn silence_is_no_server_response_with_the_timeout() {
        assert_eq!(
            classify(&transcript(325, &[], Some(ReadEnd::TimedOut)), T, false),
            HandshakeFailure::NoServerResponse { waited_secs: 5 }
        );
        assert_eq!(
            classify(&transcript(325, &[], Some(ReadEnd::Eof)), T, true).name(),
            "no_server_response"
        );
    }

    #[test]
    fn a_tls_1_2_alert_record_is_named() {
        let c = classify(
            &transcript(325, &[21, 3, 3, 0, 2, 2, 112], Some(ReadEnd::Eof)),
            T,
            false,
        );
        assert_eq!(
            c,
            HandshakeFailure::AlertReceived {
                level: 2,
                description: 112,
                name: "unrecognized_name",
                before_server_hello: true
            }
        );
        assert_eq!(
            c.headline(),
            "the server refused the handshake with TLS alert 112 (unrecognized_name) before ServerHello"
        );
    }

    #[test]
    fn an_alert_after_server_hello_is_not_before_it() {
        let mut bytes = vec![22, 3, 3, 0, 4, 2, 0, 0, 0];
        bytes.extend_from_slice(&[21, 3, 3, 0, 2, 2, 40]);
        match parse_records(&bytes) {
            ServerRecords::Alert {
                before_server_hello, ..
            } => assert!(!before_server_hello),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_http_status_line_is_not_tls() {
        let c = classify(
            &transcript(
                325,
                b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0",
                Some(ReadEnd::Eof),
            ),
            T,
            false,
        );
        match &c {
            HandshakeFailure::NotTls { preview, looks_like } => {
                assert_eq!(*looks_like, Some("an HTTP response"));
                assert!(preview.starts_with("HTTP/1.1 400 Bad Request.."), "{preview}");
            }
            other => panic!("{other:?}"),
        }
        assert!(c.headline().contains("plain text"));
    }

    #[test]
    fn plaintext_protocols_are_recognised() {
        assert_eq!(
            sniff_plaintext(b"\r\n\r\n\0\r\nQUIT\n\x21\x11"),
            Some("a PROXY protocol v2 header")
        );
        assert_eq!(
            sniff_plaintext(b"PROXY TCP4 1.2.3.4"),
            Some("a PROXY protocol v1 header")
        );
        assert_eq!(sniff_plaintext(b"SSH-2.0-OpenSSH"), Some("an SSH server banner"));
        assert_eq!(sniff_plaintext(b"220 mail ESMTP"), Some("an SMTP or FTP greeting"));
        assert_eq!(sniff_plaintext(b"\x00\x01"), None);
    }

    #[test]
    fn server_hello_then_close_is_mid_handshake() {
        let c = classify(
            &transcript(325, &[22, 3, 3, 0, 4, 2, 0, 0, 0], Some(ReadEnd::Eof)),
            T,
            false,
        );
        assert_eq!(
            c,
            HandshakeFailure::ClosedMidHandshake {
                server_bytes: 9,
                last_message: Some("ServerHello")
            }
        );
    }

    #[test]
    fn a_hello_retry_request_is_named() {
        let mut body = vec![2, 0, 0, 40, 3, 3];
        body.extend_from_slice(&HELLO_RETRY_RANDOM);
        let mut record = vec![22, 3, 3, 0, u8::try_from(body.len()).unwrap()];
        record.extend_from_slice(&body);
        assert_eq!(
            parse_records(&record),
            ServerRecords::Tls {
                last_message: Some("HelloRetryRequest")
            }
        );
    }

    #[test]
    fn nothing_known_is_other() {
        assert_eq!(classify(&transcript(325, &[], None), T, false), HandshakeFailure::Other);
    }

    /// Reads from one buffer and writes to another, like a socket.
    struct Duplex {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn tap_stream_records_both_directions() {
        let data: &[u8] = b"HTTP/1.1 400 Bad";
        let (mut tap, handle) = TapStream::new(Duplex {
            input: io::Cursor::new(data.to_vec()),
            output: Vec::new(),
        });
        tap.write_all(&[22, 3, 1]).unwrap();
        let mut buf = [0u8; 64];
        let n = tap.read(&mut buf).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(tap.read(&mut buf).unwrap(), 0);
        let t = handle.snapshot();
        assert_eq!(t.bytes_written, 3);
        assert_eq!(t.first_written, Some(22));
        assert_eq!(t.bytes_read, data.len());
        assert_eq!(t.prefix, data);
        assert_eq!(t.last_read, Some(ReadEnd::Eof));
    }

    #[test]
    fn read_errors_map_to_read_ends() {
        assert_eq!(read_end(io::ErrorKind::ConnectionReset), ReadEnd::Reset);
        assert_eq!(read_end(io::ErrorKind::ConnectionAborted), ReadEnd::Reset);
        assert_eq!(read_end(io::ErrorKind::WouldBlock), ReadEnd::TimedOut);
        assert_eq!(read_end(io::ErrorKind::TimedOut), ReadEnd::TimedOut);
        assert_eq!(
            read_end(io::ErrorKind::PermissionDenied),
            ReadEnd::Other(io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn previews_are_printable_and_bounded() {
        assert_eq!(printable_preview(b"a\x00b\xffc"), "a.b.c");
        assert_eq!(printable_preview(&[b'x'; 100]).len(), 64);
        assert_eq!(hex_preview(&[0x15, 0x03]), "15 03");
    }

    #[test]
    fn the_detail_block_names_bytes_each_way() {
        let err = HandshakeFailureError {
            class: HandshakeFailure::ClosedBeforeServerHello {
                client_hello_sent: true,
                bytes_sent: 325,
                after_ms: 2,
            },
            tcp: TcpSummary {
                peer: Some("10.1.2.3:443".into()),
                connect_ms: 4,
                connect_override: None,
            },
            tls: TranscriptSummary {
                bytes_sent: 325,
                bytes_received: 0,
                client_hello_sent: true,
                ended_ms: Some(2),
                ..TranscriptSummary::default()
            },
            sni: Some("api.example.com".into()),
            openssl: OpensslDetail {
                code: Some("SSL_ERROR_SYSCALL".into()),
                io_error: None,
                stack: Vec::new(),
                raw: "unexpected eof".into(),
                version: "OpenSSL 3.0.2 15 Mar 2022".into(),
            },
            message: "the server closed the TCP connection without answering the TLS ClientHello".into(),
        };
        assert_eq!(
            err.detail_lines(false),
            vec![
                "TCP: connected to 10.1.2.3:443 in 4 ms".to_string(),
                "TLS: sent 325 bytes (ClientHello, SNI api.example.com), received 0 bytes, closed by peer after 2 ms"
                    .to_string(),
                "OpenSSL: SSL_ERROR_SYSCALL, no detail, error queue empty (OpenSSL 3.0.2 15 Mar 2022)".to_string(),
            ]
        );
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(json["class"], "closed_before_server_hello");
        assert_eq!(json["tls"]["bytes_sent"], 325);
        assert!(err.evidence_text().contains("unexpected eof"));
    }

    fn record(addr: &str, outcome: &str) -> ProbeRecord {
        ProbeRecord {
            address: Some(addr.to_string()),
            attempt: 1,
            outcome: outcome.to_string(),
            bytes_received: None,
            elapsed_ms: 1,
        }
    }

    #[test]
    fn outcomes_are_counted_and_address_splits_named() {
        let records = vec![
            record("10.0.1.5", "ok"),
            record("10.0.1.5", "ok"),
            record("10.0.2.5", "closed_before_server_hello"),
            record("10.0.2.5", "closed_before_server_hello"),
        ];
        let counts = outcome_counts(&records);
        assert_eq!(counts.get("ok"), Some(&2));
        assert_eq!(counts.get("closed_before_server_hello"), Some(&2));
        let split = address_split(&records).expect("addresses disagree");
        assert!(
            split.starts_with("Only some addresses fail: 10.0.2.5 (closed_before_server_hello)"),
            "{split}"
        );
        assert!(!split.contains("10.0.1.5"), "{split}");
    }

    #[test]
    fn agreeing_addresses_are_not_a_split() {
        let same = vec![
            record("10.0.1.5", "reset_before_server_hello"),
            record("10.0.2.5", "reset_before_server_hello"),
        ];
        assert_eq!(address_split(&same), None);
        let one = vec![record("10.0.1.5", "ok"), record("10.0.1.5", "not_tls")];
        assert_eq!(address_split(&one), None);
        let differ = vec![
            record("10.0.1.5", "reset_before_server_hello"),
            record("10.0.2.5", "no_server_response"),
        ];
        assert!(
            address_split(&differ)
                .expect("differ")
                .starts_with("The addresses fail in different ways")
        );
    }

    #[test]
    fn records_classify_results() {
        let ok: anyhow::Result<()> = Ok(());
        assert_eq!(ProbeRecord::from_result(None, 1, &ok, 3).outcome, "ok");
        let other: anyhow::Result<()> = Err(anyhow::anyhow!("dns failure"));
        assert_eq!(ProbeRecord::from_result(None, 2, &other, 3).outcome, "other");
    }
}
