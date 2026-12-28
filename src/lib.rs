//! Shared library for the `dcert` CLI and the `dcert-mcp` server.
//!
//! Both binaries link against this crate so that certificate parsing, TLS
//! probing, trust classification, Vault access and diagnostics live in one
//! place instead of being duplicated per binary.

// First, so its output macros are in scope in every module below.
#[macro_use]
pub mod term;

pub mod cert;
pub mod ciphers;
pub mod cli;
pub mod compliance;
pub mod connect;
pub mod convert;
pub mod csr;
pub mod deadline;
pub mod debug;
pub mod diagnose;
pub mod dns;
pub mod fileio;
pub mod handshake;
pub mod http;
pub mod kbref;
pub mod keyex;
pub mod limits;
pub mod mtls;
pub mod netpolicy;
pub mod ocsp;
pub mod output;
pub mod proxy;
pub mod root_stores;
pub mod secret;
#[cfg(test)]
pub(crate) mod testutil;
pub mod tls;
pub mod tlsopts;
pub mod tlspolicy;
pub mod tlsscan;
pub mod trust;
pub mod trust_programs;
pub mod vault;
