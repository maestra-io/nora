// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! One client connection of the HTTP server, served under the limits of `[server]`.
//!
//! hyper has one timer for a request head and starts it whenever the connection waits for
//! a head, also on an idle keep-alive connection, so with only hyper's setting the header
//! timeout would be the idle timeout too: 30 s would close idle connections that a reverse
//! proxy still means to reuse (traefik keeps them 90 s), and a larger value would let a
//! slow client hold a connection that long. [`HeadTimer`] is the timer hyper is given: the
//! first head of a connection gets `header_read_timeout` from the accept; a later one gets
//! `keep_alive_timeout` while no byte of it has arrived, then `header_read_timeout` from
//! its first byte. Bytes are counted by [`CountingIo`] under the connection's stream.
//!
//! A client may also speak HTTP/2 from its first byte (prior knowledge, as before: axum's
//! server took both). The first bytes are read here, under the header timeout, until they
//! show the HTTP/2 preface or not; an HTTP/2 connection is served with keep-alive pings, so
//! a peer that stops answering them is closed. A peer that answers them is held to the same
//! limits as an HTTP/1 client by [`Streams`]: its first stream must open within
//! `header_read_timeout` from the accept, and with no stream open the connection is idle and
//! closed after `keep_alive_timeout`. A response body that ended still has its data in h2's
//! buffer when the peer's flow-control window does not admit it; the idle close then keeps
//! the connection while that data goes out, and drops it once no DATA byte has left it for
//! `body_idle_timeout` with no stream open ([`DataFrames`]; keep-alive pings and other
//! control frames do not count, review R44).
//!
//! Past the head, a connection is closed once the client has moved nothing for
//! `body_idle_timeout`: while a handler waits for request body bytes that do not come, or a
//! response frame waits for a client that does not read it ([`ClientWait`]), or the socket
//! takes no byte of what hyper has to write (a response body that ended in one frame, still
//! being flushed: [`CountingIo`]). Time the server itself takes (a handler, an upstream
//! fetch, a spool fill) is never counted.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Router;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Limits on the server's client connections, from `[server]`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnLimits {
    /// Time a client has to send a complete request head: the first head of a connection
    /// from the accept, a later one from its first byte.
    pub header_read_timeout: Duration,
    /// Time an idle keep-alive connection waits for the first byte of its next request.
    pub keep_alive_timeout: Duration,
    /// Open connections at most; past it new ones wait in the listen backlog.
    pub max_connections: usize,
    /// Time a connection may wait on its client, for request body bytes or for it to read
    /// the response, before it is closed. Zero: no limit.
    pub body_idle_timeout: Duration,
}

impl ConnLimits {
    pub fn from_config(server: &crate::config::ServerConfig) -> Self {
        Self {
            header_read_timeout: Duration::from_secs(server.header_read_timeout),
            keep_alive_timeout: Duration::from_secs(server.keep_alive_timeout),
            max_connections: server.max_connections,
            body_idle_timeout: Duration::from_secs(server.body_idle_timeout),
        }
    }
}

/// Serve the requests of one connection with `app` until the client closes it, a limit
/// closes it, or `stop` turns true (then the requests in flight finish and it closes).
/// `stream` is the accepted socket; tests give an in-memory pipe.
pub(crate) async fn serve_connection<S>(
    mut stream: S,
    remote: SocketAddr,
    app: Router,
    limits: ConnLimits,
    stop: tokio::sync::watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let clock = Arc::new(HeadClock::new(tokio::time::Instant::now()));
    // CANCEL-SAFETY: on timeout the bytes read so far are dropped with the connection.
    let preface =
        match tokio::time::timeout(limits.header_read_timeout, read_preface(&mut stream)).await {
            Ok(Ok(Some(preface))) => preface,
            // Closed, failed, or silent past the header timeout.
            _ => return,
        };
    let is_h2 = preface.is_h2;
    let streams = Arc::new(Streams::default());
    let accepted = clock.accepted;
    let io = TokioIo::new(CountingIo {
        inner: stream,
        replay: preface.bytes,
        replayed: 0,
        clock: Arc::clone(&clock),
        writing: ClientWait::new(&streams, accepted),
        frames: is_h2.then(DataFrames::default),
    });
    let open = Arc::clone(&streams);
    let service = hyper::service::service_fn(move |mut request: hyper::Request<Incoming>| {
        use futures::FutureExt;
        use tower::ServiceExt;
        // What `into_make_service_with_connect_info` gave handlers: the peer address.
        request.extensions_mut().insert(ConnectInfo(remote));
        let stream = StreamOpen::new(&open, accepted);
        let reading = ClientWait::new(&open, accepted);
        let sending = ClientWait::new(&open, accepted);
        app.clone()
            .oneshot(request.map(|body| axum::body::Body::new(FromClient { body, reading })))
            .map(|response| {
                response.map(|response| {
                    response.map(|body| {
                        axum::body::Body::new(InStream {
                            body,
                            sending,
                            _stream: stream,
                        })
                    })
                })
            })
    });
    if is_h2 {
        let mut builder =
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
        builder
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive_interval(limits.keep_alive_timeout)
            .keep_alive_timeout(limits.header_read_timeout);
        let idle = Arc::clone(&streams).idle(accepted, limits);
        let stalled = Arc::clone(&streams).stalled(accepted, limits.body_idle_timeout);
        let unflushed = streams.unflushed(accepted, limits.body_idle_timeout);
        drive(
            builder.serve_connection(io, service),
            stop,
            idle,
            stalled,
            unflushed,
            remote,
        )
        .await;
    } else {
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(HeadTimer { clock, limits })
            .header_read_timeout(limits.header_read_timeout)
            .keep_alive(true);
        // HTTP/1 keeps its head limits in `HeadTimer`.
        let idle = std::future::pending();
        let stalled = streams.stalled(accepted, limits.body_idle_timeout);
        drive(
            builder.serve_connection(io, service),
            stop,
            idle,
            stalled,
            std::future::pending(),
            remote,
        )
        .await;
    }
}

/// Run `connection` to its end, shutting it down gracefully once `stop` turns true or the
/// connection has been `idle` too long. Once it has `stalled` on its client it is dropped at
/// once: a graceful shutdown would wait for the very request that stalled. An idle one whose
/// shutdown is still waiting on its client to take data of a stream that ended is dropped
/// once that data has stopped moving (`unflushed`), or on a stall of a stream it took since.
async fn drive<C>(
    connection: C,
    mut stop: tokio::sync::watch::Receiver<bool>,
    idle: impl Future<Output = ()>,
    stalled: impl Future<Output = ()>,
    unflushed: impl Future<Output = ()>,
    remote: SocketAddr,
) where
    C: hyper_util::server::graceful::GracefulConnection,
    C::Error: std::fmt::Display,
{
    tokio::pin!(connection);
    tokio::pin!(stalled);
    // CANCEL-SAFETY: the connection future stays pinned here and is polled to its end in
    // every arm; `stopped`, `idle`, `stalled` and `unflushed` hold nothing the connection
    // needs, and on a stall or an unflushed close the connection is dropped.
    let served = tokio::select! {
        served = connection.as_mut() => served,
        () = stopped(&mut stop) => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
        () = idle => {
            connection.as_mut().graceful_shutdown();
            tokio::select! {
                served = connection.as_mut() => served,
                () = unflushed => return closed_stalled(remote),
                () = stalled.as_mut() => return closed_stalled(remote),
            }
        }
        () = stalled.as_mut() => return closed_stalled(remote),
    };
    if let Err(e) = served {
        tracing::debug!(error = %e, peer = %remote, "connection ended with an error");
    }
}

/// Log and count a connection dropped because its client moved nothing for
/// `server.body_idle_timeout`.
fn closed_stalled(remote: SocketAddr) {
    tracing::info!(peer = %remote, "connection closed: its client moved nothing for server.body_idle_timeout");
    crate::metrics::CONNECTIONS_STALLED_TOTAL.inc();
}

/// Resolves once `stop` turns true or its sender is gone. The guard `wait_for` returns is
/// dropped here, so it is not held across the shutdown that follows.
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// The streams of a connection: how many are open, and when the last one ended. A stream is
/// open from the request's head until its response is sent or the stream is reset.
struct Streams {
    open: AtomicU64,
    /// Milliseconds from the accept to the end of the last stream; `u64::MAX` before one ends.
    last_end_ms: AtomicU64,
    /// Streams waiting on the client now, see [`ClientWait`].
    client_waits: AtomicU64,
    /// Milliseconds from the accept to when the last wait on the client began.
    wait_began_ms: AtomicU64,
    /// Milliseconds from the accept to the last DATA byte the socket took (HTTP/2).
    last_data_ms: AtomicU64,
    /// Woken when a stream opens or ends, and when a first stream starts waiting on the client.
    changed: tokio::sync::Notify,
}

impl Default for Streams {
    fn default() -> Self {
        Self {
            open: AtomicU64::new(0),
            last_end_ms: AtomicU64::new(u64::MAX),
            client_waits: AtomicU64::new(0),
            wait_began_ms: AtomicU64::new(0),
            last_data_ms: AtomicU64::new(0),
            changed: tokio::sync::Notify::new(),
        }
    }
}

impl Streams {
    /// Resolves once the connection has had no stream open for too long: before its first
    /// stream, `header_read_timeout` from the accept; after one, `keep_alive_timeout` from
    /// the end of the last.
    async fn idle(self: Arc<Self>, accepted: tokio::time::Instant, limits: ConnLimits) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the state is read, so a change after the read wakes it.
            changed.as_mut().enable();
            if self.open.load(Ordering::Acquire) > 0 {
                changed.await;
                continue;
            }
            let deadline =
                idle_deadline(accepted, self.last_end_ms.load(Ordering::Acquire), limits);
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            // CANCEL-SAFETY: both arms only wake the loop, which reads the state again.
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = changed => {}
            }
        }
    }

    /// Resolves once no stream is open and no DATA byte has left the connection for `limit`
    /// since this was first polled (its idle close began), the end of the last stream, or the
    /// last DATA byte; never with a zero `limit`. A stream that opens holds it: its own waits
    /// on the client are [`Self::stalled`]'s.
    async fn unflushed(self: Arc<Self>, accepted: tokio::time::Instant, limit: Duration) {
        if limit.is_zero() {
            return std::future::pending().await;
        }
        let began = millis_since(accepted);
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the state is read, so a change after the read wakes it.
            changed.as_mut().enable();
            if self.open.load(Ordering::Acquire) > 0 {
                changed.await;
                continue;
            }
            let last_end = match self.last_end_ms.load(Ordering::Acquire) {
                u64::MAX => 0,
                ms => ms,
            };
            let moved = began
                .max(last_end)
                .max(self.last_data_ms.load(Ordering::Acquire));
            let deadline = accepted + Duration::from_millis(moved) + limit;
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            // CANCEL-SAFETY: both arms only wake the loop, which reads the state again.
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = changed => {}
            }
        }
    }

    /// Resolves once a stream has waited on the client for `limit` and none has started
    /// waiting since; never with a zero `limit`.
    async fn stalled(self: Arc<Self>, accepted: tokio::time::Instant, limit: Duration) {
        if limit.is_zero() {
            return std::future::pending().await;
        }
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the state is read, so a change after the read wakes it.
            changed.as_mut().enable();
            if self.client_waits.load(Ordering::Acquire) == 0 {
                changed.await;
                continue;
            }
            let began = Duration::from_millis(self.wait_began_ms.load(Ordering::Acquire));
            let deadline = accepted + began + limit;
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            // CANCEL-SAFETY: both arms only wake the loop, which reads the state again.
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = changed => {}
            }
        }
    }
}

/// Whether one stream is waiting on its client, counted in [`Streams::client_waits`]: its
/// request body is read and has no bytes, or hyper took a response frame and has not come
/// back for the next one (it is still writing that one to a client that does not read). A
/// wait ends when the body yields, or when hyper polls the response again; a response that
/// then waits on the handler is not waiting on the client.
struct ClientWait {
    streams: Arc<Streams>,
    accepted: tokio::time::Instant,
    waiting: bool,
}

impl ClientWait {
    fn new(streams: &Arc<Streams>, accepted: tokio::time::Instant) -> Self {
        Self {
            streams: Arc::clone(streams),
            accepted,
            waiting: false,
        }
    }

    fn begin(&mut self) {
        if self.waiting {
            return;
        }
        self.waiting = true;
        let ms = millis_since(self.accepted);
        // Stored before the count, so a reader that sees the count sees this start.
        self.streams.wait_began_ms.store(ms, Ordering::Release);
        if self.streams.client_waits.fetch_add(1, Ordering::AcqRel) == 0 {
            self.streams.changed.notify_waiters();
        }
    }

    fn end(&mut self) {
        if std::mem::take(&mut self.waiting) {
            self.streams.client_waits.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for ClientWait {
    fn drop(&mut self) {
        self.end();
    }
}

/// A request body, waiting on the client while it has no bytes for the handler.
struct FromClient {
    body: Incoming,
    reading: ClientWait,
}

impl hyper::body::Body for FromClient {
    type Data = axum::body::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        if polled.is_pending() {
            self.reading.begin();
        } else {
            self.reading.end();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// Milliseconds since `accepted`, saturating.
fn millis_since(accepted: tokio::time::Instant) -> u64 {
    u64::try_from(accepted.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// When a connection with no stream open is idle too long: `header_read_timeout` from the
/// accept if no stream has ended yet (`u64::MAX`), else `keep_alive_timeout` from the end of
/// the last one, `last_end_ms` after the accept.
fn idle_deadline(
    accepted: tokio::time::Instant,
    last_end_ms: u64,
    limits: ConnLimits,
) -> tokio::time::Instant {
    match last_end_ms {
        u64::MAX => accepted + limits.header_read_timeout,
        ms => accepted + Duration::from_millis(ms) + limits.keep_alive_timeout,
    }
}

/// One open stream of a connection's [`Streams`]; ends it when dropped.
struct StreamOpen {
    streams: Arc<Streams>,
    accepted: tokio::time::Instant,
}

impl StreamOpen {
    fn new(streams: &Arc<Streams>, accepted: tokio::time::Instant) -> Self {
        streams.open.fetch_add(1, Ordering::AcqRel);
        streams.changed.notify_waiters();
        Self {
            streams: Arc::clone(streams),
            accepted,
        }
    }
}

impl Drop for StreamOpen {
    fn drop(&mut self) {
        let ms = u64::try_from(self.accepted.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        self.streams.last_end_ms.store(ms, Ordering::Release);
        self.streams.open.fetch_sub(1, Ordering::AcqRel);
        self.streams.changed.notify_waiters();
    }
}

/// A response body that holds its stream open until hyper is done with it: sent to its end,
/// or dropped with a reset stream. From each frame it yields until hyper polls it again, it
/// waits on the client.
struct InStream {
    body: axum::body::Body,
    sending: ClientWait,
    _stream: StreamOpen,
}

impl hyper::body::Body for InStream {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.sending.end();
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(_))) = polled {
            self.sending.begin();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// The connection preface of HTTP/2 (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The first bytes of a connection, and whether they are the HTTP/2 preface.
struct Preface {
    bytes: Vec<u8>,
    is_h2: bool,
}

/// Read the first bytes of a connection until they are the HTTP/2 preface or cannot be
/// (any HTTP/1 request differs from it by its second byte at the latest). `None` when the
/// client closes first.
async fn read_preface<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<Preface>> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::with_capacity(H2_PREFACE.len());
    let mut buf = [0u8; 24];
    loop {
        let read = stream
            .read(&mut buf[..H2_PREFACE.len() - bytes.len()])
            .await?;
        if read == 0 {
            return Ok(None);
        }
        bytes.extend_from_slice(&buf[..read]);
        if !H2_PREFACE.starts_with(&bytes) {
            return Ok(Some(Preface {
                bytes,
                is_h2: false,
            }));
        }
        if bytes.len() == H2_PREFACE.len() {
            return Ok(Some(Preface { bytes, is_h2: true }));
        }
    }
}

/// What a connection's stream and its head timer share.
struct HeadClock {
    /// When the connection was accepted.
    accepted: tokio::time::Instant,
    /// Bytes read from the client so far.
    bytes_read: AtomicU64,
    /// Whether a head timer was armed on this connection before.
    armed_before: AtomicBool,
}

impl HeadClock {
    fn new(accepted: tokio::time::Instant) -> Self {
        Self {
            accepted,
            bytes_read: AtomicU64::new(0),
            armed_before: AtomicBool::new(false),
        }
    }
}

/// The connection's stream: first the bytes [`read_preface`] took, then the socket;
/// counting the bytes read for [`HeadTimer`]. A write the socket cannot take waits on the
/// client until one makes progress: it covers what hyper still has to flush after the
/// response body is gone (one in-memory frame ends the body at once).
struct CountingIo<S> {
    inner: S,
    replay: Vec<u8>,
    replayed: usize,
    clock: Arc<HeadClock>,
    writing: ClientWait,
    /// HTTP/2 only: the frames written, so DATA that leaves is seen as progress.
    frames: Option<DataFrames>,
}

impl<S> CountingIo<S> {
    /// `polled` is a write or flush of the socket: pending waits on the client, done ends it.
    fn wrote<T>(&mut self, polled: Poll<T>) -> Poll<T> {
        if polled.is_pending() {
            self.writing.begin();
        } else {
            self.writing.end();
        }
        polled
    }

    /// `bufs` were written, their first `written` bytes taken by the socket.
    fn took<'a>(&mut self, bufs: impl IntoIterator<Item = &'a [u8]>, written: usize) {
        let Some(frames) = &mut self.frames else {
            return;
        };
        let mut left = written;
        let mut data = 0;
        for buf in bufs {
            let take = left.min(buf.len());
            data += frames.feed(&buf[..take]);
            left -= take;
        }
        if data > 0 {
            // DATA leaving is the client moving: a response frame that h2 still sends as the
            // window opens is not a stall, however long hyper takes to poll the body again.
            let streams = &self.writing.streams;
            let ms = millis_since(self.writing.accepted);
            streams.last_data_ms.store(ms, Ordering::Release);
            streams.wait_began_ms.store(ms, Ordering::Release);
        }
    }
}

/// The HTTP/2 frames a server writes (RFC 9113 §4.1: a 9-byte header, its first 3 bytes the
/// payload length, its 4th the type), read across writes to count DATA payload bytes.
#[derive(Default)]
struct DataFrames {
    header: [u8; 9],
    /// Header bytes read so far of the next frame.
    have: usize,
    /// Payload bytes left of the current frame.
    left: u32,
    is_data: bool,
}

impl DataFrames {
    /// The DATA payload bytes in `bytes`, the next ones written.
    fn feed(&mut self, mut bytes: &[u8]) -> u64 {
        let mut data = 0u64;
        while !bytes.is_empty() {
            if self.left == 0 {
                let take = (9 - self.have).min(bytes.len());
                self.header[self.have..self.have + take].copy_from_slice(&bytes[..take]);
                self.have += take;
                bytes = &bytes[take..];
                if self.have == 9 {
                    self.have = 0;
                    let [a, b, c, kind, ..] = self.header;
                    self.left = u32::from_be_bytes([0, a, b, c]);
                    self.is_data = kind == 0;
                }
            } else {
                let take = bytes.len().min(self.left as usize);
                if self.is_data {
                    data += take as u64;
                }
                self.left -= take as u32;
                bytes = &bytes[take..];
            }
        }
        data
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let polled = if this.replayed < this.replay.len() {
            let take = buf.remaining().min(this.replay.len() - this.replayed);
            buf.put_slice(&this.replay[this.replayed..this.replayed + take]);
            this.replayed += take;
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut this.inner).poll_read(cx, buf)
        };
        if let Poll::Ready(Ok(())) = polled {
            let read = (buf.filled().len() - before) as u64;
            this.clock.bytes_read.fetch_add(read, Ordering::Relaxed);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = polled {
            self.took([buf], n);
        }
        self.wrote(polled)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = polled {
            self.took(bufs.iter().map(|b| &**b), n);
        }
        self.wrote(polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.wrote(polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The timer hyper's HTTP/1 connection gets. hyper arms it, with a deadline of
/// `header_read_timeout` from now, each time the connection starts waiting for a head,
/// and uses it for nothing else.
struct HeadTimer {
    clock: Arc<HeadClock>,
    limits: ConnLimits,
}

impl hyper::rt::Timer for HeadTimer {
    // hyper times each head from this: on tokio's clock like the deadlines here, so a test
    // on a paused clock drives the whole timeout (outside tests it is `Instant::now()`).
    fn now(&self) -> std::time::Instant {
        tokio::time::Instant::now().into_std()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(HeadSleep::fixed(tokio::time::Instant::now() + duration))
    }

    fn sleep_until(&self, deadline: std::time::Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        let deadline = tokio::time::Instant::from_std(deadline);
        if !self.clock.armed_before.swap(true, Ordering::Relaxed) {
            // The first head of the connection: the header timeout runs from the accept.
            let from_accept = self.clock.accepted + self.limits.header_read_timeout;
            return Box::pin(HeadSleep::fixed(deadline.min(from_accept)));
        }
        // A later head, none of it read yet: the connection is idle until its first byte.
        let armed = deadline
            .checked_sub(self.limits.header_read_timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        Box::pin(HeadSleep {
            sleep: Box::pin(tokio::time::sleep_until(
                armed + self.limits.keep_alive_timeout,
            )),
            idle: Some(Idle {
                clock: Arc::clone(&self.clock),
                bytes_at_arm: self.clock.bytes_read.load(Ordering::Relaxed),
                header_read_timeout: self.limits.header_read_timeout,
            }),
        })
    }
}

/// A head deadline. While `idle` is set it is the keep-alive deadline, and the first byte
/// read after arming moves it to `header_read_timeout` from then.
struct HeadSleep {
    sleep: Pin<Box<tokio::time::Sleep>>,
    idle: Option<Idle>,
}

struct Idle {
    clock: Arc<HeadClock>,
    bytes_at_arm: u64,
    header_read_timeout: Duration,
}

impl HeadSleep {
    fn fixed(deadline: tokio::time::Instant) -> Self {
        Self {
            sleep: Box::pin(tokio::time::sleep_until(deadline)),
            idle: None,
        }
    }
}

impl Future for HeadSleep {
    type Output = ();

    // hyper polls this each time a read leaves the head incomplete, so the first byte of a
    // later head is seen on the poll right after it is read.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        if let Some(idle) = &this.idle {
            if idle.clock.bytes_read.load(Ordering::Relaxed) > idle.bytes_at_arm {
                let deadline = tokio::time::Instant::now() + idle.header_read_timeout;
                this.sleep.as_mut().reset(deadline);
                this.idle = None;
            }
        }
        this.sleep.as_mut().poll(cx)
    }
}

impl hyper::rt::Sleep for HeadSleep {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each limit the server runs with comes from its own key of `[server]`: the bridge
    /// `run_server` uses, given values no two keys share.
    #[test]
    fn the_limits_come_from_their_own_keys() {
        let server = crate::config::ServerConfig {
            header_read_timeout: 7,
            keep_alive_timeout: 123,
            max_connections: 9,
            body_idle_timeout: 45,
            ..crate::config::ServerConfig::default()
        };
        let limits = ConnLimits::from_config(&server);
        assert_eq!(limits.header_read_timeout, Duration::from_secs(7));
        assert_eq!(limits.keep_alive_timeout, Duration::from_secs(123));
        assert_eq!(limits.max_connections, 9);
        assert_eq!(limits.body_idle_timeout, Duration::from_secs(45));
        let defaults = ConnLimits::from_config(&crate::config::ServerConfig::default());
        assert_eq!(defaults.header_read_timeout, Duration::from_secs(30));
        assert_eq!(defaults.keep_alive_timeout, Duration::from_secs(120));
        assert_eq!(defaults.max_connections, 4096);
        assert_eq!(defaults.body_idle_timeout, Duration::from_secs(120));
    }

    fn limits() -> ConnLimits {
        ConnLimits {
            header_read_timeout: Duration::from_secs(7),
            keep_alive_timeout: Duration::from_secs(120),
            max_connections: 1,
            body_idle_timeout: Duration::from_secs(10),
        }
    }

    /// With no stream open, a connection is idle too long at the header timeout from the
    /// accept until a stream has ended, and at the keep-alive timeout from the end of the
    /// last stream after.
    #[test]
    fn the_idle_deadline_is_the_header_timeout_first_and_the_keep_alive_after() {
        let accepted = tokio::time::Instant::now();
        for (last_end_ms, deadline) in [
            (u64::MAX, Duration::from_secs(7)),
            (0, Duration::from_secs(120)),
            (5_000, Duration::from_secs(125)),
        ] {
            assert_eq!(
                idle_deadline(accepted, last_end_ms, limits()) - accepted,
                deadline,
                "{last_end_ms}"
            );
        }
        assert_eq!(Streams::default().last_end_ms.into_inner(), u64::MAX);
    }

    /// A stream open holds the connection however long it runs; once the last one ends, the
    /// keep-alive timeout runs from its end.
    #[tokio::test(start_paused = true)]
    async fn a_connection_is_idle_only_with_no_stream_open() {
        let streams = Arc::new(Streams::default());
        let accepted = tokio::time::Instant::now();
        let idle = tokio::spawn(Arc::clone(&streams).idle(accepted, limits()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let first = StreamOpen::new(&streams, accepted);
        let second = StreamOpen::new(&streams, accepted);
        tokio::time::sleep(Duration::from_secs(300)).await;
        drop(first);
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert!(!idle.is_finished(), "idle with a stream open");
        drop(second);
        tokio::time::sleep(Duration::from_secs(119)).await;
        assert!(!idle.is_finished(), "closed before the keep-alive timeout");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(idle.is_finished(), "kept past the keep-alive timeout");
    }

    /// A connection stalls once a stream has waited on its client for the body idle timeout;
    /// a wait that ends, or a new one that begins, starts the window again, and with no wait
    /// it never stalls.
    #[tokio::test(start_paused = true)]
    async fn a_connection_stalls_after_a_whole_window_waiting_on_its_client() {
        let streams = Arc::new(Streams::default());
        let accepted = tokio::time::Instant::now();
        let window = Duration::from_secs(10);
        let stalled = tokio::spawn(Arc::clone(&streams).stalled(accepted, window));
        let mut reading = ClientWait::new(&streams, accepted);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(!stalled.is_finished(), "stalled with no wait on the client");
        reading.begin();
        tokio::time::sleep(Duration::from_secs(9)).await;
        reading.end();
        reading.begin();
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(!stalled.is_finished(), "stalled though the client moved");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            stalled.is_finished(),
            "kept a client silent for the whole window"
        );

        let off = tokio::spawn(Arc::clone(&streams).stalled(accepted, Duration::ZERO));
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(!off.is_finished(), "a zero window closes nothing");
        drop(reading);
        assert_eq!(streams.client_waits.load(Ordering::Acquire), 0);
    }

    /// An app with a 64 MiB response (streamed, and in one frame), a handler that answers after 30 s, and an upload
    /// that reads its whole body.
    fn stall_app() -> Router {
        use axum::routing::{get, put};
        use futures::StreamExt;
        Router::new()
            .route(
                "/big",
                get(|| async {
                    axum::body::Body::from_stream(futures::stream::iter(0..1024u32).map(|_| {
                        Ok::<_, io::Error>(axum::body::Bytes::from(vec![b'x'; 64 * 1024]))
                    }))
                }),
            )
            .route(
                "/full",
                get(|| async { axum::body::Bytes::from(vec![b'x'; 64 * 1024 * 1024]) }),
            )
            .route(
                "/chunks",
                get(|| async {
                    axum::body::Body::from_stream(futures::stream::iter(0..4u32).map(|_| {
                        Ok::<_, io::Error>(axum::body::Bytes::from(vec![b'x'; 64 * 1024]))
                    }))
                }),
            )
            .route(
                "/mid",
                get(|| async { axum::body::Bytes::from(vec![b'x'; 2 * 1024 * 1024]) }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    "late"
                }),
            )
            .route(
                "/upload",
                put(|body: axum::body::Bytes| async move { body.len().to_string() }),
            )
    }

    /// One connection over an in-memory pipe with the given body idle timeout: the client
    /// end and the connection's task.
    fn serve_stall_app(window: Duration) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let limits = ConnLimits {
            header_read_timeout: Duration::from_secs(30),
            keep_alive_timeout: Duration::from_secs(120),
            max_connections: 1,
            body_idle_timeout: window,
        };
        let task = tokio::spawn(async move {
            let _stop = stop;
            let remote = SocketAddr::from(([127, 0, 0, 1], 40000));
            serve_connection(server, remote, stall_app(), limits, stopped).await;
        });
        (client, task)
    }

    /// Audit A071: a client that never reads a large response is closed at the body idle
    /// timeout, which drops the response body and whatever it holds (a spool file); with
    /// the timeout off (0) it is kept.
    #[tokio::test(start_paused = true)]
    async fn an_unread_response_is_closed_at_the_body_idle_timeout() {
        use tokio::io::AsyncWriteExt;
        for (window, closes) in [(Duration::from_secs(1), true), (Duration::ZERO, false)] {
            let (mut client, task) = serve_stall_app(window);
            client
                .write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(900)).await;
            assert!(!task.is_finished(), "{window:?}: closed before the window");
            tokio::time::sleep(Duration::from_secs(3600)).await;
            assert_eq!(task.is_finished(), closes, "{window:?}");
        }
    }

    /// Review R21: a response of one in-memory frame ends its body before hyper has written
    /// it; a client that never reads it is closed at the body idle timeout all the same, and
    /// one that reads it gets it whole.
    #[tokio::test(start_paused = true)]
    async fn an_unread_single_frame_response_is_closed_at_the_body_idle_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, task) = serve_stall_app(Duration::from_secs(1));
        client
            .write_all(b"GET /full HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!task.is_finished(), "closed before the window");
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(
            task.is_finished(),
            "an unflushed response held its connection"
        );

        let (mut client, task) = serve_stall_app(Duration::from_secs(1));
        client
            .write_all(b"GET /full HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // The head, then every byte of the body.
        let mut received = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        let body_at = loop {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed in the head");
            received.extend_from_slice(&buf[..n]);
            if let Some(at) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
        };
        assert!(received.starts_with(b"HTTP/1.1 200"));
        let mut body = (received.len() - body_at) as u64;
        while body < 64 * 1024 * 1024 {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed after {body} body bytes");
            body += n as u64;
        }
        assert_eq!(body, 64 * 1024 * 1024);
        assert!(!task.is_finished(), "a reading client was closed");
    }

    /// Audit A087: a request body that stops arriving is closed at the body idle timeout,
    /// one that keeps arriving slowly is read to its end.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_request_body_is_closed_and_a_slow_one_is_not() {
        use tokio::io::AsyncWriteExt;
        let window = Duration::from_secs(1);
        let (mut client, task) = serve_stall_app(window);
        client
            .write_all(b"PUT /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\na")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!task.is_finished(), "closed before the window");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(task.is_finished(), "a stalled body held its connection");

        let (mut client, task) = serve_stall_app(window);
        client
            .write_all(b"PUT /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(800)).await;
            client.write_all(b"a").await.unwrap();
        }
        let response = read_some(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("10"), "{response}");
        assert!(!task.is_finished());
    }

    /// Time the handler takes is not the client's: a response 30 s late is still sent
    /// under a 1 s body idle timeout.
    #[tokio::test(start_paused = true)]
    async fn a_slow_handler_is_not_a_client_stall() {
        use tokio::io::AsyncWriteExt;
        let (mut client, task) = serve_stall_app(Duration::from_secs(1));
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let response = read_some(&mut client).await;
        assert!(response.ends_with("late"), "{response}");
        assert!(!task.is_finished());
    }

    /// Whatever the server sends next, in one read.
    async fn read_some(client: &mut tokio::io::DuplexStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 4096];
        let read = client.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..read]).into_owned()
    }

    /// Review R44: an HTTP/2 idle close keeps the connection while DATA of a stream that
    /// ended still leaves it, or a stream is open (one that crossed the shutdown's GOAWAY,
    /// however long its handler takes), and drops it once neither holds for the window;
    /// with a zero window, never.
    #[tokio::test(start_paused = true)]
    async fn an_idle_close_waits_while_data_moves_or_a_stream_is_open() {
        let streams = Arc::new(Streams::default());
        let accepted = tokio::time::Instant::now();
        let window = Duration::from_secs(10);
        let unflushed = tokio::spawn(Arc::clone(&streams).unflushed(accepted, window));
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(9)).await;
            let ms = millis_since(accepted);
            streams.last_data_ms.store(ms, Ordering::Release);
        }
        assert!(!unflushed.is_finished(), "closed while data moved");
        let stream = StreamOpen::new(&streams, accepted);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(!unflushed.is_finished(), "closed with a stream open");
        drop(stream);
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(!unflushed.is_finished(), "closed before the window");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(unflushed.is_finished(), "kept with nothing moving");

        let off = tokio::spawn(Arc::clone(&streams).unflushed(accepted, Duration::ZERO));
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(!off.is_finished(), "a zero window closes nothing");
    }

    /// Only DATA payload counts, across frames split over writes in any way.
    #[test]
    fn only_data_payload_counts_as_progress() {
        let mut wire = Vec::new();
        // PING (type 6, 8 bytes), DATA (type 0, 5 bytes), WINDOW_UPDATE (type 8, 4 bytes),
        // an empty DATA frame, DATA of 3 bytes.
        for (kind, payload) in [(6u8, 8usize), (0, 5), (8, 4), (0, 0), (0, 3)] {
            let len = u32::try_from(payload).unwrap().to_be_bytes();
            wire.extend_from_slice(&[len[1], len[2], len[3], kind, 0, 0, 0, 0, 1]);
            wire.extend(std::iter::repeat_n(b'x', payload));
        }
        for split in 1..wire.len() {
            let mut frames = DataFrames::default();
            let counted: u64 = wire.chunks(split).map(|c| frames.feed(c)).sum();
            assert_eq!(counted, 8, "split {split}");
        }
    }

    /// Review R44: an HTTP/2 client that reads a single-frame response slowly, but within
    /// each body idle window, gets it whole although the connection's idle close begins
    /// while the data is still in h2's buffer; one that answers pings but never takes the
    /// data is closed a body idle window after the idle close began.
    #[tokio::test(start_paused = true)]
    async fn an_h2_idle_close_keeps_a_slow_reader_and_drops_one_that_reads_nothing() {
        use http_body_util::BodyExt;
        async fn get(client: tokio::io::DuplexStream) -> hyper::Response<Incoming> {
            let (mut send, conn) =
                hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .initial_stream_window_size(64 * 1024)
                    .initial_connection_window_size(64 * 1024)
                    .handshake(TokioIo::new(client))
                    .await
                    .unwrap();
            tokio::spawn(conn);
            let request = hyper::Request::get("http://x/mid")
                .body(http_body_util::Empty::<axum::body::Bytes>::new())
                .unwrap();
            send.send_request(request).await.unwrap()
        }

        let (client, task) = serve_stall_app(Duration::from_secs(10));
        let mut body = get(client).await.into_body();
        let started = tokio::time::Instant::now();
        let mut got = 0;
        while let Some(frame) = body.frame().await {
            let frame = frame.expect("the response was cut");
            got += frame.data_ref().map_or(0, |d| d.len());
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        assert_eq!(got, 2 * 1024 * 1024);
        assert!(
            started.elapsed() > Duration::from_secs(130),
            "read within the old cap: {:?}",
            started.elapsed()
        );
        drop(task);

        let (client, task) = serve_stall_app(Duration::from_secs(10));
        let response = get(client).await;
        tokio::time::sleep(Duration::from_secs(125)).await;
        assert!(!task.is_finished(), "closed before the window");
        tokio::time::sleep(Duration::from_secs(15)).await;
        assert!(
            task.is_finished(),
            "a client that took no data held its connection"
        );
        drop(response);
    }

    /// Review R44: a streamed response frame larger than the client's window waits on hyper
    /// while h2 sends it as the window opens; an HTTP/2 client that keeps reading it within
    /// each body idle window gets the whole body.
    #[tokio::test(start_paused = true)]
    async fn an_h2_response_frame_sent_as_the_window_opens_is_not_a_stall() {
        use http_body_util::BodyExt;
        let (client, _task) = serve_stall_app(Duration::from_secs(10));
        let (mut send, conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .initial_stream_window_size(16 * 1024)
                .initial_connection_window_size(16 * 1024)
                .handshake(TokioIo::new(client))
                .await
                .unwrap();
        tokio::spawn(conn);
        let request = hyper::Request::get("http://x/chunks")
            .body(http_body_util::Empty::<axum::body::Bytes>::new())
            .unwrap();
        let mut body = send.send_request(request).await.unwrap().into_body();
        let mut got = 0;
        while let Some(frame) = body.frame().await {
            let frame = frame.expect("the response was cut");
            got += frame.data_ref().map_or(0, |d| d.len());
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        assert_eq!(got, 4 * 64 * 1024);
    }

    /// Before its first stream a connection is kept the header timeout from the accept.
    #[tokio::test(start_paused = true)]
    async fn a_connection_without_a_stream_is_idle_at_the_header_timeout() {
        let streams = Arc::new(Streams::default());
        let accepted = tokio::time::Instant::now();
        let idle = tokio::spawn(streams.idle(accepted, limits()));
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(!idle.is_finished());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(idle.is_finished());
    }
}
