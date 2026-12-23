//! HashiCorp Vault: a PKI and KV client for the `dcert vault` commands.

mod auth;
mod client;
mod export;
mod kv;
mod pki;

pub use auth::*;
pub use client::*;
pub use export::*;
pub use kv::*;
pub use pki::*;

pub use crate::csr::sanitise_cn;

/// Helpers the tests of several submodules share.
#[cfg(test)]
mod test_support {
    use super::{VaultClient, VaultClientConfig};

    /// A fresh random passphrase for PFX fixtures, so no test carries a
    /// hard coded secret.
    pub(super) fn test_password() -> String {
        let mut raw = [0u8; 12];
        openssl::rand::rand_bytes(&mut raw).expect("random bytes");
        raw.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Serializes tests that mutate process-global environment variables.
    /// Env access is process-wide and not thread-safe, so the `unsafe`
    /// `set_var`/`remove_var` calls below must not run concurrently. Tests hold
    /// this lock for their whole body to guarantee single-threaded env access.
    pub(super) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A minimal HTTP/1.1 server on the loopback interface that answers each
    /// request from `handler(method, path)` with `(status, json body)`. It
    /// serves until the test process exits; connections are closed after each
    /// reply so the blocking client never waits on keep-alive.
    pub(super) fn fake_vault(handler: impl Fn(&str, &str) -> (u16, String) + Send + 'static) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let (status, reply) = handler(&method, &path);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    pub(super) fn test_client(addr: &str) -> VaultClient {
        VaultClient::new(addr, "test-token", &VaultClientConfig::default()).unwrap()
    }

    pub(super) fn server_pair() -> (String, String) {
        let pair = crate::testutil::fixture_pair();
        (
            String::from_utf8(pair.cert.to_pem().unwrap()).unwrap(),
            String::from_utf8(pair.key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
        )
    }
}
