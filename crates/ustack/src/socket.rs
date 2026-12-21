//! Async TCP sockets on a [`Stack`], with the same shape as `tokio::net`.
//!
//! ```no_run
//! # async fn demo(stack: ustack::Stack) -> std::io::Result<()> {
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//! let listener = ustack::TcpListener::bind(&stack, 8080)?;
//! let (mut stream, peer) = listener.accept().await?;
//! let mut buf = [0u8; 1024];
//! let n = stream.read(&mut buf).await?;
//! stream.write_all(&buf[..n]).await?;
//! # Ok(()) }
//! ```

use std::future::poll_fn;
use std::io;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::iface::{SocketHandle, TcpError};
use crate::stack::Stack;
use crate::tcp::{CloseReason, State};

/// Accept queue length for [`TcpListener::bind`].
pub const DEFAULT_BACKLOG: usize = 128;

fn io_error(e: TcpError) -> io::Error {
    use io::ErrorKind as K;
    let kind = match e {
        TcpError::InvalidHandle => K::NotConnected,
        TcpError::AddrInUse => K::AddrInUse,
        TcpError::NoPorts => K::AddrNotAvailable,
        TcpError::NoRoute => K::HostUnreachable,
        TcpError::NotWritable => K::BrokenPipe,
        TcpError::Finished => K::UnexpectedEof,
        TcpError::Closed(r) => match r {
            CloseReason::Refused => K::ConnectionRefused,
            CloseReason::Reset => K::ConnectionReset,
            CloseReason::Timeout => K::TimedOut,
            CloseReason::Aborted => K::ConnectionAborted,
            CloseReason::Normal => K::BrokenPipe,
        },
    };
    io::Error::new(kind, e)
}

/// A TCP listening socket.
#[derive(Debug)]
pub struct TcpListener {
    stack: Stack,
    port: u16,
}

impl TcpListener {
    /// Listen on `port` at the stack's address.
    pub fn bind(stack: &Stack, port: u16) -> io::Result<TcpListener> {
        stack
            .shared()
            .lock()
            .iface
            .tcp_listen(port, DEFAULT_BACKLOG)
            .map_err(io_error)?;
        Ok(TcpListener {
            stack: stack.clone(),
            port,
        })
    }

    pub fn local_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.stack.config().ip, self.port)
    }

    /// Wait for the next established connection.
    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddrV4)> {
        poll_fn(|cx| self.poll_accept(cx)).await
    }

    pub fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<(TcpStream, SocketAddrV4)>> {
        let mut core = self.stack.shared().lock();
        match core.iface.tcp_accept(self.port) {
            Some(h) => {
                let (_, remote) = core.iface.tcp_endpoints(h).expect("accepted socket exists");
                drop(core);
                Poll::Ready(Ok((TcpStream::from_handle(&self.stack, h), remote)))
            }
            None => {
                core.wakers.accept.insert(self.port, cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        let shared = self.stack.shared();
        let mut core = shared.lock();
        core.iface.tcp_unlisten(self.port, Instant::now());
        core.wakers.accept.remove(&self.port);
        drop(core);
        shared.kick();
    }
}

/// A TCP connection. Reads and writes go through the stack's buffers:
/// `poll_write` returns `Pending` when the send buffer is full
/// (backpressure), and `poll_flush` returns once data is handed to the stack,
/// like `tokio::net::TcpStream`. Dropping the stream closes it gracefully.
#[derive(Debug)]
pub struct TcpStream {
    stack: Stack,
    h: SocketHandle,
}

impl TcpStream {
    fn from_handle(stack: &Stack, h: SocketHandle) -> TcpStream {
        TcpStream {
            stack: stack.clone(),
            h,
        }
    }

    /// Open a connection to `remote` and wait for the handshake.
    pub async fn connect(stack: &Stack, remote: SocketAddrV4) -> io::Result<TcpStream> {
        let h = {
            let mut core = stack.shared().lock();
            core.iface
                .tcp_connect(remote, Instant::now())
                .map_err(io_error)?
        };
        stack.shared().kick();
        // From here on, dropping `stream` (e.g. if this future is cancelled)
        // releases the half-open connection.
        let stream = TcpStream::from_handle(stack, h);
        poll_fn(|cx| stream.poll_connected(cx)).await?;
        Ok(stream)
    }

    fn poll_connected(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut core = self.stack.shared().lock();
        match core.iface.tcp_state(self.h) {
            Some(State::SynSent | State::SynReceived) => {
                core.wakers.write.insert(self.h, cx.waker().clone());
                Poll::Pending
            }
            Some(State::Closed) => match core.iface.tcp_close_reason(self.h) {
                // The handshake completed and the peer then reset or closed
                // before we looked: like Linux, `connect` succeeds and the
                // next read or write reports what happened.
                Some(CloseReason::Reset | CloseReason::Normal) => Poll::Ready(Ok(())),
                reason => Poll::Ready(Err(io_error(TcpError::Closed(
                    reason.unwrap_or(CloseReason::Normal),
                )))),
            },
            Some(_) => Poll::Ready(Ok(())),
            None => Poll::Ready(Err(io_error(TcpError::InvalidHandle))),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddrV4> {
        self.endpoints().map(|(l, _)| l)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddrV4> {
        self.endpoints().map(|(_, r)| r)
    }

    fn endpoints(&self) -> io::Result<(SocketAddrV4, SocketAddrV4)> {
        let core = self.stack.shared().lock();
        core.iface
            .tcp_endpoints(self.h)
            .ok_or_else(|| io_error(TcpError::InvalidHandle))
    }

    /// Reset the connection (send RST) instead of closing it gracefully.
    pub fn abort(self) {
        let shared = self.stack.shared();
        let _ = shared.lock().iface.tcp_abort(self.h, Instant::now());
        shared.kick();
        // Drop then releases the (already closed) socket.
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let shared = self.stack.shared();
        let mut core = shared.lock();
        match core
            .iface
            .tcp_recv(self.h, buf.initialize_unfilled(), Instant::now())
        {
            Ok(0) => {
                core.wakers.read.insert(self.h, cx.waker().clone());
                Poll::Pending
            }
            Ok(n) => {
                buf.advance(n);
                drop(core);
                shared.kick(); // reading may have queued a window update
                Poll::Ready(Ok(()))
            }
            Err(TcpError::Finished) => Poll::Ready(Ok(())), // EOF
            Err(e) => Poll::Ready(Err(io_error(e))),
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let shared = self.stack.shared();
        let mut core = shared.lock();
        match core.iface.tcp_send(self.h, data, Instant::now()) {
            Ok(0) => {
                core.wakers.write.insert(self.h, cx.waker().clone());
                Poll::Pending
            }
            Ok(n) => {
                drop(core);
                shared.kick();
                Poll::Ready(Ok(n))
            }
            Err(e) => Poll::Ready(Err(io_error(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stack.shared().kick();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shared = self.stack.shared();
        let res = shared.lock().iface.tcp_close(self.h, Instant::now());
        shared.kick();
        Poll::Ready(res.map_err(io_error))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let shared = self.stack.shared();
        let mut core = shared.lock();
        core.iface.tcp_release(self.h, Instant::now());
        core.wakers.read.remove(&self.h);
        core.wakers.write.remove(&self.h);
        drop(core);
        shared.kick();
    }
}
