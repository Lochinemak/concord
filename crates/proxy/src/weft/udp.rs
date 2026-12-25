use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession};
use concord_weft::{EVENT_CLOSE, EVENT_READ, Io, UdpAssoc};

#[derive(Default)]
pub(super) struct UdpWaker {
    read: Mutex<Option<Waker>>,
}

impl UdpWaker {
    pub(super) fn wake(&self, events: i32) {
        if (events & (EVENT_READ | EVENT_CLOSE)) != 0
            && let Some(waker) = lock(&self.read).take()
        {
            waker.wake();
        }
    }
}

pub(super) struct WeftPacketSession {
    assoc: UdpAssoc,
    waker: Arc<UdpWaker>,
    _node: Arc<concord_weft::Node>,
}

impl WeftPacketSession {
    pub(super) fn new(
        assoc: UdpAssoc,
        waker: Arc<UdpWaker>,
        node: Arc<concord_weft::Node>,
    ) -> Self {
        Self {
            assoc,
            waker,
            _node: node,
        }
    }
}

impl PacketSession for WeftPacketSession {
    fn poll_send_with(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        let addr = dst.to_string();
        match self.assoc.send(pkt.as_slice(), &addr) {
            Io::Done(_) => Poll::Ready(Ok(())),
            Io::Again => Poll::Ready(Ok(())),
            Io::Closed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "weft udp association closed",
            ))),
            Io::Failed => Poll::Ready(Err(io::Error::other("weft udp send failed"))),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        buf.clear();
        match self.assoc.recv(buf.spare_mut()) {
            Io::Done((len, src)) => {
                buf.advance(len);
                Poll::Ready(parse_source_addr(&src))
            }
            Io::Again => {
                *lock(&self.waker.read) = Some(cx.waker().clone());
                match self.assoc.recv(buf.spare_mut()) {
                    Io::Done((len, src)) => {
                        buf.advance(len);
                        Poll::Ready(parse_source_addr(&src))
                    }
                    Io::Again => Poll::Pending,
                    Io::Closed => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "weft udp association closed",
                    ))),
                    Io::Failed => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "weft udp recv failed",
                    ))),
                }
            }
            Io::Closed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "weft udp association closed",
            ))),
            Io::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "weft udp recv failed",
            ))),
        }
    }

    fn close(&self) {
        self.assoc.close();
    }
}

fn parse_source_addr(src: &str) -> io::Result<Address> {
    if let Ok(addr) = src.parse::<SocketAddr>() {
        return Ok(Address::Socket(addr));
    }
    let (host, port) = src
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid weft udp address"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid weft udp port"))?;
    Ok(Address::Domain(host.trim_matches(['[', ']']).into(), port))
}
