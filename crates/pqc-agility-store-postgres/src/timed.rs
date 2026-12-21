//! A time limit for the server's answers. The statement timeout runs on the server, so it does not
//! help when the server is frozen, or when a device in between keeps the connection open.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use postgres::Socket;
use postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep};
use tokio_postgres_rustls::MakeRustlsConnect;

/// An answer that arrived while the connection was idle is noticed only once the runtime runs
/// again, so an expired limit is checked a second time after this.
const RECHECK: Duration = Duration::from_millis(100);

type Rustls = <MakeRustlsConnect as MakeTlsConnect<Socket>>::TlsConnect;
type RustlsStream = <MakeRustlsConnect as MakeTlsConnect<Socket>>::Stream;

/// The TLS connector whose streams wait at most `limit` for an answer.
#[derive(Clone)]
pub(crate) struct TimedTls {
    pub(crate) tls: MakeRustlsConnect,
    pub(crate) limit: Duration,
}

pub(crate) struct TimedConnect {
    tls: Rustls,
    limit: Duration,
}

impl MakeTlsConnect<Socket> for TimedTls {
    type Stream = Timed<RustlsStream>;
    type TlsConnect = TimedConnect;
    type Error = <MakeRustlsConnect as MakeTlsConnect<Socket>>::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<TimedConnect, Self::Error> {
        Ok(TimedConnect {
            tls: MakeTlsConnect::<Socket>::make_tls_connect(&mut self.tls, domain)?,
            limit: self.limit,
        })
    }
}

impl TlsConnect<Socket> for TimedConnect {
    type Stream = Timed<RustlsStream>;
    type Error = <Rustls as TlsConnect<Socket>>::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, socket: Socket) -> Self::Future {
        Box::pin(async move { Ok(Timed::new(self.tls.connect(socket).await?, self.limit)) })
    }
}

/// How long the stream has waited for an answer.
enum Waiting {
    /// No request is unanswered.
    No,
    Until(Pin<Box<Sleep>>),
    /// The same, for the second check.
    Recheck(Pin<Box<Sleep>>),
    /// The limit has passed; the connection must not be used again.
    Failed,
}

pub(crate) struct Timed<S> {
    stream: S,
    limit: Duration,
    waiting: Waiting,
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the server did not answer in time")
}

impl<S> Timed<S> {
    fn new(stream: S, limit: Duration) -> Self {
        Self {
            stream,
            limit,
            waiting: Waiting::No,
        }
    }

    /// Fails when the limit has passed; otherwise wakes the task when it does.
    fn poll_limit(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        loop {
            match &mut self.waiting {
                Waiting::No => return Ok(()),
                Waiting::Failed => return Err(timed_out()),
                Waiting::Until(at) => match at.as_mut().poll(cx) {
                    Poll::Pending => return Ok(()),
                    Poll::Ready(()) => self.waiting = Waiting::Recheck(Box::pin(sleep(RECHECK))),
                },
                Waiting::Recheck(at) => match at.as_mut().poll(cx) {
                    Poll::Pending => return Ok(()),
                    Poll::Ready(()) => self.waiting = Waiting::Failed,
                },
            }
        }
    }

    /// A request was sent: its answer is due within the limit.
    fn sent(&mut self) {
        if let Waiting::Until(at) = &mut self.waiting {
            if let Some(due) = Instant::now().checked_add(self.limit) {
                at.as_mut().reset(due);
            }
        } else {
            self.waiting = Waiting::Until(Box::pin(sleep(self.limit)));
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if matches!(self.waiting, Waiting::Failed) {
            return Poll::Ready(Err(timed_out()));
        }
        if let Poll::Ready(result) = Pin::new(&mut self.stream).poll_read(cx, buf) {
            self.waiting = Waiting::No;
            return Poll::Ready(result);
        }
        self.poll_limit(cx)?;
        Poll::Pending
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.waiting, Waiting::Failed) {
            return Poll::Ready(Err(timed_out()));
        }
        let n = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.sent();
        self.poll_limit(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl<S: TlsStream + Unpin> TlsStream for Timed<S> {
    fn channel_binding(&self) -> ChannelBinding {
        self.stream.channel_binding()
    }
}
