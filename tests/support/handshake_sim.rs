//! Loopback servers that fail a TLS handshake the way real middle boxes do.
//!
//! Each shape reproduces what an L4 pass through load balancer (an AWS
//! Network Load Balancer) in front of a TLS terminator (Envoy, the Apigee
//! hybrid ingress) does when something is wrong: no listener, a connection
//! closed before or after the ClientHello, a reset, silence, a TLS alert, or
//! a plain HTTP answer. See the plan's Appendix A for the Python original.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

/// How the simulated server answers a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimShape {
    /// FIN at once, before reading anything.
    CloseOnAccept,
    /// Read the ClientHello, then FIN (an Envoy filter chain miss).
    CloseAfterHello,
    /// Read the ClientHello, then RST (an NLB target that turned unhealthy).
    ResetAfterHello,
    /// Read the ClientHello and never answer (a blackhole).
    Silence,
    /// Read the ClientHello and send a fatal TLS 1.2 alert record with this
    /// description (112 unrecognized_name, 40 handshake_failure).
    Alert(u8),
    /// Read the ClientHello and answer with an HTTP 400 in clear text.
    PlainHttp,
}

/// The HTTP response [`SimShape::PlainHttp`] sends.
pub const PLAIN_HTTP_RESPONSE: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

/// A TLS 1.2 record carrying one alert.
pub fn alert_record(level: u8, description: u8) -> [u8; 7] {
    [21, 0x03, 0x03, 0x00, 0x02, level, description]
}

/// Serve `shape` on `127.0.0.1:0` from a background thread; returns the address.
pub fn spawn(shape: SimShape) -> SocketAddr {
    spawn_on(TcpListener::bind("127.0.0.1:0").expect("bind the simulator"), shape)
}

/// Serve `shape` on `listener` from a background thread. The caller binds it,
/// so a test that needs one port on two addresses keeps the port it was given.
pub fn spawn_on(listener: TcpListener, shape: SimShape) -> SocketAddr {
    let addr = listener.local_addr().expect("simulator address");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            std::thread::spawn(move || handle(shape, conn));
        }
    });
    addr
}

fn handle(shape: SimShape, mut conn: TcpStream) {
    if shape == SimShape::CloseOnAccept {
        // Only the sending side is closed. A ClientHello that reaches a fully
        // closed socket is answered with a reset, and which of the two the
        // client sees first then depends on the platform.
        let _ = conn.shutdown(Shutdown::Write);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = std::io::copy(&mut conn, &mut std::io::sink());
        return;
    }
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 4096];
    let _ = conn.read(&mut buf);
    match shape {
        SimShape::CloseOnAccept => {}
        SimShape::CloseAfterHello => {
            let _ = conn.shutdown(Shutdown::Both);
        }
        SimShape::ResetAfterHello => {
            // SO_LINGER with a zero timeout makes close() send RST.
            let _ = socket2::SockRef::from(&conn).set_linger(Some(Duration::ZERO));
        }
        SimShape::Silence => std::thread::sleep(Duration::from_secs(60)),
        SimShape::Alert(description) => {
            let _ = conn.write_all(&alert_record(2, description));
            let _ = conn.flush();
            std::thread::sleep(Duration::from_millis(200));
        }
        SimShape::PlainHttp => {
            let _ = conn.write_all(PLAIN_HTTP_RESPONSE);
            let _ = conn.flush();
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    drop(conn);
}
