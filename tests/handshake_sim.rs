//! Smoke tests for the handshake failure simulator itself (plan task T01).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use support::handshake_sim::{PLAIN_HTTP_RESPONSE, SimShape, alert_record, spawn};

/// A ClientHello sized write; the content does not matter to the simulator.
const HELLO: &[u8] = &[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00];

/// Connect, send a hello, and return what the read produced.
fn exchange(shape: SimShape) -> std::io::Result<Vec<u8>> {
    let addr = spawn(shape);
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    if shape != SimShape::CloseOnAccept {
        stream.write_all(HELLO)?;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => return if out.is_empty() { Err(e) } else { Ok(out) },
        }
    }
}

#[test]
fn close_on_accept_reads_eof() {
    assert_eq!(exchange(SimShape::CloseOnAccept).expect("eof"), Vec::<u8>::new());
}

#[test]
fn close_after_hello_reads_eof() {
    assert_eq!(exchange(SimShape::CloseAfterHello).expect("eof"), Vec::<u8>::new());
}

#[test]
fn reset_after_hello_reads_a_reset() {
    let err = exchange(SimShape::ResetAfterHello).expect_err("reset");
    assert!(
        matches!(err.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted),
        "{err:?}"
    );
}

#[test]
fn silence_times_out() {
    let err = exchange(SimShape::Silence).expect_err("timeout");
    assert!(
        matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "{err:?}"
    );
}

#[test]
fn alerts_arrive_as_a_tls_record() {
    assert_eq!(exchange(SimShape::Alert(112)).expect("alert"), alert_record(2, 112));
    assert_eq!(exchange(SimShape::Alert(40)).expect("alert"), alert_record(2, 40));
}

#[test]
fn plain_http_arrives_in_clear() {
    assert_eq!(exchange(SimShape::PlainHttp).expect("http"), PLAIN_HTTP_RESPONSE);
}
