//! Host sockets for mods (a listening TCP socket on the host's network). On Linux a helper
//! process owns the socket and passes descriptors; Windows has no descriptor passing, so this
//! module keeps the API with a plain listening-socket implementation.

use std::io;
use std::net::{TcpListener, UdpSocket};

pub const HELPER: &str = "host-sockets-helper";

#[derive(Default)]
pub struct HostSockets;

impl HostSockets {
    pub fn start() -> io::Result<HostSockets> {
        Ok(HostSockets)
    }

    /// A TCP listener on 127.0.0.1:`port` (0 picks a free port) and the port it is bound to.
    pub fn listen(&self, port: u16, backlog: u32) -> io::Result<(TcpListener, u16)> {
        let _ = backlog;
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        let bound = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        Ok((listener, bound))
    }

    pub fn local_port(socket: &TcpListener) -> io::Result<u16> {
        Ok(socket.local_addr()?.port())
    }
}

/// A UDP socket bound to 127.0.0.1:0, returning the socket and its port.
pub fn bind_udp() -> io::Result<(UdpSocket, u16)> {
    let socket = UdpSocket::bind(("127.0.0.1", 0))?;
    let port = socket.local_addr()?.port();
    Ok((socket, port))
}

pub fn serve() -> ! {
    std::process::exit(1)
}
