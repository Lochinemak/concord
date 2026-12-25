use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use concord_common::sync::lock;
use concord_common::{Stream, stream_policy};
use concord_weft::{EVENT_CLOSE, EVENT_READ, EVENT_WRITE, Io, TcpConn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
pub(super) struct StreamWakers {
    read: Mutex<Option<Waker>>,
    write: Mutex<Option<Waker>>,
}

impl StreamWakers {
    pub(super) fn wake(&self, events: i32) {
        if (events & (EVENT_READ | EVENT_CLOSE)) != 0
            && let Some(waker) = lock(&self.read).take()
        {
            waker.wake();
        }
        if (events & (EVENT_WRITE | EVENT_CLOSE)) != 0
            && let Some(waker) = lock(&self.write).take()
        {
            waker.wake();
        }
    }
}

pub(super) struct WeftStream {
    conn: TcpConn,
    wakers: Arc<StreamWakers>,
    _node: Arc<concord_weft::Node>,
}

impl WeftStream {
    pub(super) fn new(
        conn: TcpConn,
        wakers: Arc<StreamWakers>,
        node: Arc<concord_weft::Node>,
    ) -> Self {
        Self {
            conn,
            wakers,
            _node: node,
        }
    }
}

impl AsyncRead for WeftStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let slice = buf.initialize_unfilled();
        match self.conn.read(slice) {
            Io::Done(n) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Io::Again => {
                *lock(&self.wakers.read) = Some(cx.waker().clone());
                match self.conn.read(slice) {
                    Io::Done(n) => {
                        buf.advance(n);
                        Poll::Ready(Ok(()))
                    }
                    Io::Again => Poll::Pending,
                    Io::Closed => Poll::Ready(Ok(())),
                    Io::Failed => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "weft stream read failed",
                    ))),
                }
            }
            Io::Closed => Poll::Ready(Ok(())),
            Io::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "weft stream read failed",
            ))),
        }
    }
}

impl AsyncWrite for WeftStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.conn.write(buf) {
            Io::Done(n) => Poll::Ready(Ok(n)),
            Io::Again => {
                *lock(&self.wakers.write) = Some(cx.waker().clone());
                match self.conn.write(buf) {
                    Io::Done(n) => Poll::Ready(Ok(n)),
                    Io::Again => Poll::Pending,
                    Io::Closed => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "weft stream closed",
                    ))),
                    Io::Failed => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "weft stream write failed",
                    ))),
                }
            }
            Io::Closed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "weft stream closed",
            ))),
            Io::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "weft stream write failed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.conn.close_write())
    }
}

impl Stream for WeftStream {
    stream_policy!(default: all);
}
