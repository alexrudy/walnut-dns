//! The sockets to serve: inherited from systemd, or bound here.

use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
};

use listenfd::ListenFd;

use crate::doh::DohListener;

/// The `FileDescriptorName=` which marks a socket as serving DNS over TLS.
const DOT_NAME: &str = "dot";

/// The `FileDescriptorName=` which marks a socket as serving DNS over HTTP.
const DOH_NAME: &str = "doh";

/// Non-blocking sockets, ready to be handed to tokio.
#[derive(Debug)]
pub(crate) struct Sockets {
    pub(crate) udp: Vec<UdpSocket>,
    pub(crate) tcp: Vec<TcpListener>,
    /// TCP listeners for DNS over TLS.
    pub(crate) dot: Vec<TcpListener>,
    /// Listeners for DNS over HTTP.
    pub(crate) doh: Vec<DohListener>,
}

impl Sockets {
    /// The sockets passed in by systemd socket activation, or `None` if there are none.
    ///
    /// There must be at least one for UDP and one for TCP, as RFC 7766 requires both.
    /// TCP sockets named `dot` are for DNS over TLS, and TCP or Unix sockets named
    /// `doh` for DNS over HTTP. Neither counts towards that.
    ///
    /// This removes `LISTEN_FDS` and `LISTEN_PID` from the environment, so call it
    /// before starting any threads.
    pub(crate) fn inherited() -> io::Result<Option<Self>> {
        // In the order of the descriptors. `ListenFd` does not report these.
        let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
        let names: Vec<&str> = names.split(':').collect();
        let mut fds = ListenFd::from_env();
        if fds.len() == 0 {
            return Ok(None);
        }

        let mut sockets = Self {
            udp: Vec::new(),
            tcp: Vec::new(),
            dot: Vec::new(),
            doh: Vec::new(),
        };
        for index in 0..fds.len() {
            // A socket of the wrong type is an error, and is left to be taken again.
            if names.get(index) == Some(&DOT_NAME) {
                if let Some(listener) = fds.take_tcp_listener(index)? {
                    listener.set_nonblocking(true)?;
                    sockets.dot.push(listener);
                }
            } else if names.get(index) == Some(&DOH_NAME) {
                #[cfg(unix)]
                if let Ok(Some(listener)) = fds.take_unix_listener(index) {
                    listener.set_nonblocking(true)?;
                    sockets.doh.push(DohListener::Unix(listener));
                    continue;
                }
                if let Some(listener) = fds.take_tcp_listener(index)? {
                    listener.set_nonblocking(true)?;
                    sockets.doh.push(DohListener::Tcp(listener));
                }
            } else if let Ok(Some(socket)) = fds.take_udp_socket(index) {
                socket.set_nonblocking(true)?;
                sockets.udp.push(socket);
            } else if let Some(listener) = fds.take_tcp_listener(index)? {
                listener.set_nonblocking(true)?;
                sockets.tcp.push(listener);
            }
        }

        if sockets.udp.is_empty() || sockets.tcp.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "need both a UDP and a TCP socket (ListenDatagram= and ListenStream=)",
            ));
        }
        Ok(Some(sockets))
    }

    /// Bind UDP and TCP to `address`, and TCP to `dot` and `doh` if given. All are
    /// bound before any is served, so a conflict on one fails startup.
    pub(crate) fn bind(
        address: SocketAddr,
        dot: Option<SocketAddr>,
        doh: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let udp = UdpSocket::bind(address)?;
        udp.set_nonblocking(true)?;
        let tcp = |address| {
            let listener = TcpListener::bind(address)?;
            listener.set_nonblocking(true)?;
            Ok::<_, io::Error>(listener)
        };
        Ok(Self {
            udp: vec![udp],
            tcp: vec![tcp(address)?],
            dot: dot.map(tcp).transpose()?.into_iter().collect(),
            doh: doh
                .map(tcp)
                .transpose()?
                .map(DohListener::Tcp)
                .into_iter()
                .collect(),
        })
    }
}
