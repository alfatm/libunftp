//! Contains code pertaining to the FTP *data* channel

use super::{chancomms::ControlChanMsg, tls::FtpsConfig};
use crate::server::controlchan::{Reply, ReplyCode};
use crate::server::session::{GaveUp, Session, SharedSession};
use crate::server::shutdown;
use crate::{
    auth::UserDetail,
    storage::{Error, ErrorKind, Metadata, StorageBackend},
};

use crate::server::chancomms::{AbortSubscription, DataChanCmd, QueuedCommand};
use crate::server::ftpserver::options::{DEFAULT_DATA_STALL_TIMEOUT, DEFAULT_FTPS_DATA_HANDSHAKE_TIMEOUT, DEFAULT_PASSIVE_ACCEPT_TIMEOUT};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{path::PathBuf, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::metrics;

/// How long a data connection waits for its transfer command.
// TODO: Use configured timeout
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long opening a data connection may take, and how long its transfer may stall, as the server is
/// configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataTimeouts {
    /// How long a passive data port waits for the client to connect.
    pub passive_accept: Duration,
    /// How long the TLS handshake on a data connection secured with `PROT P` may take.
    pub tls_handshake: Duration,
    /// How long a transfer may go on with no byte moving on its data connection, in either direction.
    pub stall: Duration,
}

impl Default for DataTimeouts {
    fn default() -> Self {
        DataTimeouts {
            passive_accept: DEFAULT_PASSIVE_ACCEPT_TIMEOUT,
            tls_handshake: DEFAULT_FTPS_DATA_HANDSHAKE_TIMEOUT,
            stall: DEFAULT_DATA_STALL_TIMEOUT,
        }
    }
}

#[derive(Debug)]
struct DataCommandExecutor<Storage, User>
where
    Storage: StorageBackend<User>,
    Storage::Metadata: Metadata,
    User: UserDetail,
{
    pub user: Arc<Option<User>>,
    pub socket: TcpStream,
    pub control_msg_tx: Sender<ControlChanMsg>,
    pub storage: Arc<Storage>,
    /// The working directory in force when the client gave the transfer command, set by `execute`.
    pub cwd: PathBuf,
    /// The install's TLS configuration, which `execute` turns off for a command given without `PROT P`.
    pub ftps_mode: FtpsConfig,
    pub tls_handshake_timeout: Duration,
    pub stall_timeout: Duration,
    pub logger: slog::Logger,
    pub aborted_calls: AbortedBackendCalls,
}

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

struct MeasuringWriter<W> {
    writer: W,
    command: &'static str,
}

struct MeasuringReader<R> {
    reader: R,
    command: &'static str,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for MeasuringWriter<W> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();

        let result = Pin::new(&mut this.writer).poll_write(cx, buf);
        if let Poll::Ready(Ok(bytes_written)) = &result {
            metrics::inc_sent_bytes(*bytes_written, this.command);
        }

        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.writer).poll_shutdown(cx)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for MeasuringReader<R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.reader).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let bytes_read = buf.filled().len();
            metrics::inc_received_bytes(bytes_read, this.command);
        }
        result
    }
}

impl<W> MeasuringWriter<W> {
    fn new(writer: W, command: &'static str) -> MeasuringWriter<W> {
        Self { writer, command }
    }
}

impl<R> MeasuringReader<R> {
    fn new(reader: R, command: &'static str) -> MeasuringReader<R> {
        Self { reader, command }
    }
}

/// Why a transfer was cut short while its storage backend call ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// The client sent ABOR.
    Abor,
    /// No byte moved on the data connection for the data stall timeout.
    Stalled,
}

impl Cut {
    /// The error every read or write of the backend fails with once the transfer is cut short.
    fn io_error(self) -> std::io::Error {
        match self {
            Cut::Abor => std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "transfer aborted by ABOR"),
            Cut::Stalled => std::io::Error::new(std::io::ErrorKind::TimedOut, "no data moved on the data connection for the data stall timeout"),
        }
    }

    /// The transfer outcome the metrics count a transfer cut short as.
    fn metric(self) -> &'static str {
        match self {
            Cut::Abor => "client-interrupted",
            Cut::Stalled => "network-error",
        }
    }
}

/// Watches a data connection for a stall: no byte moved on it, in either direction, for `timeout`. The
/// reader or writer the storage backend uses records each byte that moves; the time the backend itself
/// takes, such as to build a listing before it sends any of it, counts as a stall too. An upload's reader
/// stops the watch once it reaches EOF: the data connection has delivered all it will, and the time the
/// backend then takes to store the upload is no stall of the data connection's.
#[derive(Clone)]
struct StallWatch(Arc<StallState>);

struct StallState {
    start: tokio::time::Instant,
    /// When a byte last moved, in milliseconds since `start`.
    moved: AtomicU64,
    /// Set once the data connection has reached its end, after which it never stalls.
    ended: AtomicBool,
    timeout: Duration,
}

impl StallWatch {
    /// A watch that counts from now, as if a byte moved this moment.
    fn new(timeout: Duration) -> StallWatch {
        StallWatch(Arc::new(StallState {
            start: tokio::time::Instant::now(),
            moved: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            timeout,
        }))
    }

    fn timeout(&self) -> Duration {
        self.0.timeout
    }

    /// Records that a byte moved now.
    fn moved(&self) {
        let elapsed = u64::try_from(self.0.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0.moved.fetch_max(elapsed, Ordering::Relaxed);
    }

    /// Records that the data connection has reached its end: no byte is to move on it any more.
    fn ended(&self) {
        self.0.ended.store(true, Ordering::Relaxed);
    }

    /// When the data connection stalls if no byte moves before then; `None` if never: once it has ended,
    /// or for a timeout beyond what the clock counts.
    fn deadline(&self) -> Option<tokio::time::Instant> {
        if self.0.ended.load(Ordering::Relaxed) {
            return None;
        }
        let moved = self.0.start.checked_add(Duration::from_millis(self.0.moved.load(Ordering::Relaxed)));
        moved.and_then(|moved| moved.checked_add(self.0.timeout))
    }

    /// Returns once no byte has moved for the timeout.
    async fn stalled(&self) {
        let mut deadline = self.deadline();
        while let Some(at) = deadline.filter(|at| *at > tokio::time::Instant::now()) {
            tokio::time::sleep_until(at).await;
            deadline = self.deadline();
        }
        if deadline.is_none() {
            std::future::pending::<()>().await;
        }
    }
}

/// A data connection the storage backend reads from or writes to, until the transfer is cut short.
enum CutShort<T> {
    Open(T),
    /// Dropping the connection closed it.
    Closed(Cut),
}

/// How an upload has ended so far, as its [`AbortableReader`] and the transfer share it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// Neither EOF nor a cut yet.
    Open,
    /// A read returned EOF: the upload is whole.
    Eof,
    /// ABOR or a stall cut the transfer short before a read returned EOF.
    Cut(Cut),
}

/// Settles which comes first for an upload: a read returning EOF, or ABOR or a stall cutting the transfer
/// short. The first one recorded holds, so that the server's answer and what the backend read agree, even
/// when both come at the same moment: a backend that got EOF has its upload answered by what `put`
/// returns, and one cut short first gets the cut's error from the read that would have been EOF.
#[derive(Debug)]
struct UploadEnd(std::sync::Mutex<Ended>);

impl UploadEnd {
    fn lock(&self) -> std::sync::MutexGuard<'_, Ended> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The cut, if the upload was cut short.
    fn cut_short(&self) -> Option<Cut> {
        match *self.lock() {
            Ended::Cut(cut) => Some(cut),
            Ended::Open | Ended::Eof => None,
        }
    }

    /// Records that a read reached EOF, unless the upload was cut short first; returns that cut then.
    fn reach_eof(&self) -> Option<Cut> {
        let mut ended = self.lock();
        if *ended == Ended::Open {
            *ended = Ended::Eof;
        }
        match *ended {
            Ended::Cut(cut) => Some(cut),
            Ended::Open | Ended::Eof => None,
        }
    }

    /// Records that the upload is cut short for `cut`, unless a read has returned EOF first; tells if it
    /// was cut short.
    fn cut(&self, cut: Cut) -> bool {
        let mut ended = self.lock();
        if *ended == Ended::Open {
            *ended = Ended::Cut(cut);
        }
        *ended != Ended::Eof
    }
}

/// The reader a storage backend consumes for STOR and APPE.
///
/// Once the transfer is cut short, the next read closes the data connection and fails, as does every read
/// after it, rather than reaching EOF, so that a backend can tell an unfinished upload from a finished one:
/// with [`std::io::ErrorKind::ConnectionAborted`] after ABOR, with [`std::io::ErrorKind::TimedOut`] after
/// a stall. `cut` tells if a read failed that way, and why. Each read that returns bytes tells `stall`, and
/// so does the read that reaches EOF, which ends the stall watch.
///
/// Once a read has returned EOF the upload is whole, so ABOR or a stall after it cuts nothing short, and
/// no longer wakes the backend: every later read returns EOF again, as a backend that polls the reader
/// once more (a framing layer, a `read_to_end` after a `read_exact`) expects, and the server answers the
/// upload by what `put` returns. [`UploadEnd`] settles which came first.
struct AbortableReader<R> {
    reader: CutShort<R>,
    /// Completes as the upload is cut short, so that a read waiting on the data connection wakes for it.
    /// Dropped once a read has returned EOF.
    woken: Option<oneshot::Receiver<()>>,
    end: Arc<UploadEnd>,
    cut: Arc<OnceLock<Cut>>,
    stall: StallWatch,
    /// Whether a read has returned EOF.
    eof: bool,
}

/// Cuts an upload short through its [`AbortableReader`], unless a read has returned EOF first.
struct ReaderCutter {
    end: Arc<UploadEnd>,
    wake: oneshot::Sender<()>,
}

impl ReaderCutter {
    /// Cuts the upload short for `cut`, so that the reader's next read closes the data connection and
    /// fails, and wakes a read waiting on the connection. Returns `false`, cutting nothing, if a read has
    /// returned EOF: the upload is whole.
    fn cut(self, cut: Cut) -> bool {
        let cut_short = self.end.cut(cut);
        if cut_short {
            // The reader is gone only once `put` has returned, and with it every read to wake.
            let _ = self.wake.send(());
        }
        cut_short
    }
}

/// The reader a storage backend consumes for an upload from `reader`, and what cuts it short. `cut` tells
/// if a read failed for the cut.
fn abortable_reader<R>(reader: R, cut: Arc<OnceLock<Cut>>, stall: StallWatch) -> (AbortableReader<R>, ReaderCutter) {
    let end = Arc::new(UploadEnd(std::sync::Mutex::new(Ended::Open)));
    let (wake, woken) = oneshot::channel();
    let reader = AbortableReader {
        reader: CutShort::Open(reader),
        woken: Some(woken),
        end: Arc::clone(&end),
        cut,
        stall,
        eof: false,
    };
    (reader, ReaderCutter { end, wake })
}

impl<R: AsyncRead + Unpin> AsyncRead for AbortableReader<R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        // Polled only to be woken by a cut: `end` tells whether one came.
        let woken = this.woken.as_mut().map(|woken| Pin::new(woken).poll(cx).is_ready());
        if woken == Some(true) {
            this.woken = None;
        }
        let cut_short = this.end.cut_short();
        if let (Some(cut), CutShort::Open(_)) = (cut_short, &this.reader) {
            // Dropping the reader closes the data connection.
            this.reader = CutShort::Closed(cut);
        }
        let reader = match &mut this.reader {
            CutShort::Open(reader) => reader,
            CutShort::Closed(cut) => {
                // Only the first read failing so sets it; every later one fails for the same cut.
                let _ = this.cut.set(*cut);
                return Poll::Ready(Err(cut.io_error()));
            }
        };
        let before = buf.filled().len();
        let room = buf.remaining() > 0;
        let polled = Pin::new(reader).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.stall.moved();
            return polled;
        }
        if !room || !matches!(polled, Poll::Ready(Ok(()))) {
            return polled;
        }
        // EOF, unless the upload was cut short since the check above: it is then not whole.
        let cut_first = this.end.reach_eof();
        match cut_first {
            None => {
                this.eof = true;
                // A cut that comes now cuts nothing, and has no read to wake.
                this.woken = None;
                this.stall.ended();
                polled
            }
            Some(cut) => {
                this.reader = CutShort::Closed(cut);
                let _ = this.cut.set(cut);
                Poll::Ready(Err(cut.io_error()))
            }
        }
    }
}

/// Runs `put`, an upload reading from an [`AbortableReader`], in a task of its own, and returns its output.
///
/// If ABOR arrives or the data connection stalls first, cuts the upload short through `cutter`, unless a
/// read has returned EOF by then. Such an upload is whole and `put` is storing it, so it is never
/// cancelled: it is waited for however long it takes, and the upload is answered by what it returns, the
/// ABOR after it as one with no transfer left to abort (RFC 959, section 4.1.3). No stall comes after EOF.
/// A call still running past [`ABORTED_CALL_GRACE`] is logged as a warning, once. Cancelled, a backend
/// that stores in a task of its own would store the file after the client was told the upload failed,
/// and one that stores inside `put` would be stopped halfway through. This holds once the control loop
/// has ended too: its end aborts the transfer as ABOR does, and `put` ends in this task
/// with no one to answer, one call for the session's one transfer. Until `put` returns, `shutdown_hold`
/// keeps the server's graceful shutdown waiting for it, up to the shutdown's grace period; the control
/// loop ends as the shutdown begins, so a commit would otherwise be dropped halfway as the host exits.
///
/// An upload cut short before its end is still waited for, as the backend may end on the failed read,
/// but only for [`ABORTED_CALL_GRACE`]: a backend that holds on past it, such as one waiting on a remote
/// store, would hold the transfer, and with it the session, forever. The call is then cancelled, and the
/// upload is answered for the cut only once the backend has dropped it: the client is told the upload
/// failed, so it must not land afterwards, after the client has, say, deleted the file. A call that
/// returns as it is cancelled keeps its output. Such a call lets `shutdown_hold` go as the cut comes.
async fn until_complete_or_cut<F>(
    put: F,
    cutter: ReaderCutter,
    shutdown_hold: Option<shutdown::Hold>,
    abort: &mut AbortSubscription,
    stall: &StallWatch,
    logger: &slog::Logger,
) -> Result<F::Output, Cut>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    // When the upload is done and ABOR is waiting too, the upload keeps its result, and the ABOR gets
    // only its 226.
    let (cut, mut putting) = match until_done_or_cut(put, abort, stall).await {
        Ok(result) => return Ok(result),
        Err(cut) => cut,
    };
    let cut_short = cutter.cut(cut);
    if !cut_short {
        slog::debug!(
            logger,
            "The upload had reached its end when {:?} came; waiting for the backend to store it",
            cut
        );
        // A commit that hangs holds the session's transfer, and a graceful shutdown, for as long as it
        // hangs: told once, past the grace a cut upload gets, so that an operator sees what holds them.
        let stored = tokio::time::timeout(ABORTED_CALL_GRACE, &mut putting).await;
        let stored = match stored {
            Ok(joined) => joined,
            Err(_) => {
                slog::warn!(
                    logger,
                    "The storage backend has not stored an upload read to its end within {} of {:?}; still waiting for it",
                    HumanDuration(ABORTED_CALL_GRACE),
                    cut
                );
                putting.await
            }
        };
        drop(shutdown_hold);
        return Ok(backend_call_output(stored));
    }
    // The call is cancelled after the grace anyway, so the shutdown need not wait for it.
    drop(shutdown_hold);
    let ended = tokio::time::timeout(ABORTED_CALL_GRACE, &mut putting).await;
    if let Ok(joined) = ended {
        return Ok(backend_call_output(joined));
    }
    slog::warn!(
        logger,
        "The storage backend did not end an upload cut short by ABOR or a stall within {}; cancelling it",
        HumanDuration(ABORTED_CALL_GRACE)
    );
    putting.abort();
    // A cancelled task drops the backend's future before its handle completes.
    let joined = putting.await;
    match joined {
        Err(err) if err.is_cancelled() => Err(cut),
        joined => Ok(backend_call_output(joined)),
    }
}

/// The data connection a download or a listing writes to.
type DataWriter = Box<dyn AsyncWrite + Send + Unpin + Sync>;

/// What an [`AbortableWriter`] and its [`DataConnectionCloser`] share.
struct WriterState {
    /// The data connection, until the transfer is cut short.
    writer: CutShort<DataWriter>,
    /// The task that last found the data connection not ready, so that closing it wakes that task.
    waker: Option<Waker>,
}

/// The writer a storage backend writes a download or a listing to, for RETR, LIST, NLST and MLSD.
///
/// Once the transfer is cut short, the [`DataConnectionCloser`] closes the data connection at once,
/// whether or not the backend is writing at that moment, and every write, flush or shutdown after that
/// fails: with [`std::io::ErrorKind::ConnectionAborted`] after ABOR, with
/// [`std::io::ErrorKind::TimedOut`] after a stall. The backend sees ABOR as it sees a client that hangs
/// up, and cleans up as it would then. Each write that takes bytes tells `stall`.
struct AbortableWriter {
    state: Arc<std::sync::Mutex<WriterState>>,
    stall: StallWatch,
}

/// Closes the data connection behind an [`AbortableWriter`].
struct DataConnectionCloser {
    state: Arc<std::sync::Mutex<WriterState>>,
}

fn abortable_writer(writer: DataWriter, stall: StallWatch) -> (AbortableWriter, DataConnectionCloser) {
    let state = Arc::new(std::sync::Mutex::new(WriterState {
        writer: CutShort::Open(writer),
        waker: None,
    }));
    let closer = DataConnectionCloser { state: Arc::clone(&state) };
    (AbortableWriter { state, stall }, closer)
}

impl AbortableWriter {
    fn poll_with<T>(
        &self,
        cx: &mut Context<'_>,
        op: impl FnOnce(Pin<&mut DataWriter>, &mut Context<'_>) -> Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let writer = match &mut state.writer {
            CutShort::Open(writer) => writer,
            CutShort::Closed(cut) => return Poll::Ready(Err(cut.io_error())),
        };
        let polled = op(Pin::new(writer), cx);
        if polled.is_pending() {
            state.waker = Some(cx.waker().clone());
        }
        polled
    }
}

impl AsyncWrite for AbortableWriter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let polled = self.poll_with(cx, |writer, cx| writer.poll_write(cx, buf));
        if matches!(polled, Poll::Ready(Ok(written)) if written > 0) {
            self.stall.moved();
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_with(cx, |writer, cx| writer.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_with(cx, |writer, cx| writer.poll_shutdown(cx))
    }
}

impl DataConnectionCloser {
    /// Closes the data connection and wakes a write waiting on it, which then fails for `cut`.
    fn close(self, cut: Cut) {
        let (writer, waker) = {
            let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            (std::mem::replace(&mut state.writer, CutShort::Closed(cut)), state.waker.take())
        };
        drop(writer);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// How long a transfer waits, before it calls the storage backend, for the backend call of an earlier
/// transfer that ABOR or a stall cut short to end. That call's next write to the closed data connection
/// fails, so a backend that is still writing ends well within this; one that holds the call without
/// writing, such as a large listing being built or a download waiting on its source, is cancelled once it
/// runs out. A session so runs at most one backend call for its transfer and one ending after it was cut
/// short, however many transfers the client aborts or lets stall, and a backend that serves one call at a
/// time per session (one connection to a remote server) is free for the next transfer.
const ABORTED_CALL_GRACE: Duration = Duration::from_secs(5);

/// The storage backend call of a download or a listing that ABOR or a stall cut short, still running in
/// its task after the client was answered. Dropping it cancels the call.
struct AbortedBackendCall {
    cancel: tokio::task::AbortHandle,
    ended: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// When the grace for the call runs out: [`ABORTED_CALL_GRACE`] after ABOR or a stall detached it. A
    /// transfer that ABOR aborts while it waits for the call puts the call back with this deadline, so
    /// aborting transfer after transfer does not extend the grace.
    deadline: tokio::time::Instant,
}

impl AbortedBackendCall {
    fn new<T: Send + 'static>(task: tokio::task::JoinHandle<T>) -> AbortedBackendCall {
        let cancel = task.abort_handle();
        let ended = Box::pin(async move {
            // The call's output and a panic in it are of no use any more: the transfer is answered.
            let _ = task.await;
        });
        let deadline = tokio::time::Instant::now() + ABORTED_CALL_GRACE;
        AbortedBackendCall { cancel, ended, deadline }
    }
}

/// How waiting for the backend call of an earlier transfer that ABOR or a stall cut short ended.
#[derive(Debug, PartialEq, Eq)]
enum Settled {
    /// No call is left: it ended, was cancelled, or there was none.
    Done,
    /// ABOR aborted the transfer that waited. The call is kept again, for the next transfer.
    Aborted,
}

impl Drop for AbortedBackendCall {
    fn drop(&mut self) {
        self.cancel.abort();
    }
}

/// Where a session keeps the backend call its last download or listing that ABOR or a stall cut short
/// left running, shared by the session's data connections and its control loop.
#[derive(Clone, Default)]
pub(crate) struct AbortedBackendCalls(Arc<std::sync::Mutex<KeptCall>>);

#[derive(Default)]
struct KeptCall {
    call: Option<AbortedBackendCall>,
    /// Set as the control loop ends: no transfer is left to settle a call, so none is kept from then on.
    closed: bool,
}

impl fmt::Debug for AbortedBackendCalls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kept = self.lock();
        f.debug_struct("AbortedBackendCalls")
            .field("running", &kept.call.is_some())
            .field("closed", &kept.closed)
            .finish()
    }
}

impl AbortedBackendCalls {
    fn lock(&self) -> std::sync::MutexGuard<'_, KeptCall> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps `call` until the next transfer settles it. A call kept before is cancelled, though there is
    /// none: every transfer settles the last one before it calls the backend. Once the control loop has
    /// ended, `call` is cancelled at once instead: the transfer the loop's end aborts keeps its call only
    /// after the loop is gone.
    fn keep(&self, call: AbortedBackendCall) {
        let dropped = {
            let mut kept = self.lock();
            match kept.closed {
                true => Some(call),
                false => kept.call.replace(call),
            }
        };
        drop(dropped);
    }

    fn take(&self) -> Option<AbortedBackendCall> {
        self.lock().call.take()
    }

    /// Waits for the kept call to end until its grace runs out, then cancels it, and returns once the
    /// backend is done with it. If ABOR aborts the waiting transfer first, keeps the call again and
    /// returns at once, so that the ABOR is answered without waiting for the backend.
    async fn settle(&self, logger: &slog::Logger, abort: &mut AbortSubscription) -> Settled {
        let Some(mut call) = self.take() else {
            return Settled::Done;
        };
        let ended = tokio::select! {
            // A call that has ended needs no keeping, whether or not ABOR is waiting too.
            biased;
            ended = tokio::time::timeout_at(call.deadline, &mut call.ended) => ended,
            () = abort.requested() => {
                self.keep(call);
                return Settled::Aborted;
            }
        };
        if ended.is_err() {
            slog::warn!(
                logger,
                "The storage backend did not end the call of a transfer cut short by ABOR or a stall within {}; cancelling it",
                HumanDuration(ABORTED_CALL_GRACE)
            );
            call.cancel.abort();
            // A cancelled task drops the backend's future before its handle completes.
            (&mut call.ended).await;
        }
        Settled::Done
    }

    /// Cancels the kept call, if any, and every call kept from now on, as the control loop ends.
    pub(crate) fn close(&self) {
        let call = {
            let mut kept = self.lock();
            kept.closed = true;
            kept.call.take()
        };
        drop(call);
    }
}

/// Cancels the backend call an aborted transfer left running as the control loop ends, whichever way
/// it ends, and any call kept afterwards, such as that of the transfer the loop's end aborts: with the
/// session gone, no transfer settles it.
pub(crate) struct CancelAbortedCallOnExit(pub(crate) AbortedBackendCalls);

impl Drop for CancelAbortedCallOnExit {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Runs `send`, a download or a listing writing to an [`AbortableWriter`], in a task of its own, and
/// returns its output. If ABOR arrives or the data connection stalls first, closes the data connection
/// through `closer` and returns why at once: the backend's next write fails, and the backend ends in
/// that task without the client waiting for it, as a backend may hold on to a download without writing
/// to it. The task is kept in `aborted_calls`, so that the next transfer waits for it, or cancels it,
/// before calling the backend. An ABOR that arrived before, such as one that came as the data
/// connection's TLS handshake ended, closes the data connection without starting `send`.
async fn until_sent_or_cut<F>(
    send: F,
    closer: DataConnectionCloser,
    abort: &mut AbortSubscription,
    stall: &StallWatch,
    aborted_calls: &AbortedBackendCalls,
) -> Result<F::Output, Cut>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    if abort.is_requested() {
        closer.close(Cut::Abor);
        return Err(Cut::Abor);
    }
    // When the transfer is done and ABOR is waiting too, the transfer keeps its result, and the ABOR gets
    // only its 226.
    let (cut, sending) = match until_done_or_cut(send, abort, stall).await {
        Ok(sent) => return Ok(sent),
        Err(cut) => cut,
    };
    closer.close(cut);
    aborted_calls.keep(AbortedBackendCall::new(sending));
    Err(cut)
}

/// Runs `call`, a transfer's storage backend call, in a task of its own until it returns, or until ABOR
/// arrives or the data connection stalls, whichever comes first. A call that returns at the same moment
/// keeps its output. On a cut, returns why, with the task still running.
async fn until_done_or_cut<F>(call: F, abort: &mut AbortSubscription, stall: &StallWatch) -> Result<F::Output, (Cut, tokio::task::JoinHandle<F::Output>)>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut running = tokio::spawn(tracing::Instrument::in_current_span(call));
    let cut = tokio::select! {
        biased;
        joined = &mut running => return Ok(backend_call_output(joined)),
        () = abort.requested() => Cut::Abor,
        () = stall.stalled() => Cut::Stalled,
    };
    Err((cut, running))
}

/// The output of a transfer's storage backend call that ran in a task of its own.
fn backend_call_output<T>(joined: Result<T, tokio::task::JoinError>) -> T {
    match joined {
        Ok(output) => output,
        // A panic in the backend is the transfer's panic, which the data channel answers with 451.
        Err(err) => match err.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Only the runtime cancels the task while it is awaited here, as it shuts down: its handle
            // reaches `aborted_calls`, which cancels it, only once the transfer was cut short. The data
            // channel's own task then ends with the rest of the runtime.
            Err(err) => panic!("The transfer's task was cancelled: {err}"),
        },
    }
}

/// The answer to a transfer cut short while its backend call ran, `returned` what an upload's backend
/// call returned.
fn cut_short(
    logger: &slog::Logger,
    cut: Cut,
    command: &str,
    path: &std::path::Path,
    duration: Duration,
    stall: &StallWatch,
    returned: Option<&dyn fmt::Debug>,
) -> ControlChanMsg {
    let returned = returned
        .map(|returned| format!("; the storage backend returned {returned:?}"))
        .unwrap_or_default();
    match cut {
        Cut::Abor => {
            slog::info!(
                logger,
                "{} {:?} aborted by the client after {}{}",
                command,
                path,
                HumanDuration(duration),
                returned
            );
            ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
        }
        Cut::Stalled => {
            slog::warn!(
                logger,
                "{} {:?} aborted after {}: no data moved on the data connection for {}{}",
                command,
                path,
                HumanDuration(duration),
                HumanDuration(stall.timeout()),
                returned
            );
            ControlChanMsg::CommandChannelReply(stalled_reply())
        }
    }
}

/// Shuts the data connection down once a download or a listing has been written to it.
async fn shutdown_output(output: &mut AbortableWriter, logger: &slog::Logger, command: &str) {
    let shutdown = output.shutdown().await;
    if let Err(err) = shutdown {
        match err.kind() {
            std::io::ErrorKind::BrokenPipe => {
                slog::debug!(logger, "Output stream was already closed by peer after {}: {:?}", command, err);
            }
            std::io::ErrorKind::NotConnected => {
                slog::debug!(logger, "Output stream was already closed after {}: {:?}", command, err);
            }
            std::io::ErrorKind::ConnectionAborted => {
                slog::debug!(logger, "Output stream was closed by ABOR during the shutdown after {}: {:?}", command, err);
            }
            std::io::ErrorKind::TimedOut => {
                slog::debug!(
                    logger,
                    "Output stream was closed as it stalled during the shutdown after {}: {:?}",
                    command,
                    err
                );
            }
            _ => slog::warn!(logger, "Could not shutdown output stream after {}: {:?}", command, err),
        }
    }
}

/// The reply to ABOR. It follows the reply to the transfer that ABOR aborted, if any (RFC 959,
/// section 4.1.3).
pub(crate) fn abor_reply() -> Reply {
    Reply::new(ReplyCode::ClosingDataConnection, "Closed data channel")
}

/// The reply to a transfer that ABOR aborted (RFC 959, section 4.1.3).
pub(crate) fn transfer_aborted_reply() -> Reply {
    Reply::new(ReplyCode::ConnectionClosed, "Connection closed; transfer aborted")
}

/// The reply to a transfer whose data connection stalled: RFC 959 section 5.4 lists 426 among the replies
/// that may follow the 150 of a transfer command.
fn stalled_reply() -> Reply {
    Reply::new(ReplyCode::ConnectionClosed, "Data connection stalled; transfer aborted")
}

/// The error an NLST whose listing failed is answered with. A storage error the backend refused
/// the listing with (carried inside the I/O error, as the default `StorageBackend::nlst` does) is
/// answered as LIST answers it, so a backend's `552` for a directory too large to list stays `552`.
/// Any other failure is `550`. This matters to lftp, which reads a `550` to an NLST without a path
/// (the one it sends after a CWD) as an empty directory, and so takes a refusal for a listing.
fn nlst_failure(err: std::io::Error) -> Error {
    match err.downcast::<Error>() {
        Ok(refused) => refused,
        Err(err) => Error::new(ErrorKind::PermanentDirectoryNotAvailable, err),
    }
}

/// Tells the control loop that the transfer `id` is over, with its final reply.
async fn end_transfer(tx: &Sender<ControlChanMsg>, logger: &slog::Logger, id: u64, reply: ControlChanMsg) {
    let reply = Box::new(reply);
    let sent = tx.send(ControlChanMsg::TransferEnded { id, reply }).await;
    if let Err(err) = sent {
        slog::warn!(logger, "Could not send the end of the transfer to the control channel: {:?}", err);
    }
}

/// The answer to a transfer command whose data connection could not be set up, such as one on which the
/// client's TLS handshake failed. RFC 959 section 5.4 lists 425 among the replies that may follow the
/// 150 of a transfer command.
fn data_connection_failed(logger: &slog::Logger, command: &str, err: std::io::Error) -> ControlChanMsg {
    slog::warn!(logger, "Could not open the data connection for {}: {:?}", command, err);
    ControlChanMsg::CommandChannelReply(Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection"))
}

/// Runs the server side of the TLS handshake on a data connection. A handshake that does not end within
/// `timeout` fails with [`std::io::ErrorKind::TimedOut`], so that a client that connects and never
/// completes it gets its 425 rather than a 150 that nothing follows. Returns `None` once ABOR arrives,
/// which a client that aborts the transfer may send without ever ending the handshake, so that the
/// transfer is answered with 426 at once.
async fn tls_handshake(
    socket: TcpStream,
    acceptor: TlsAcceptor,
    timeout: Duration,
    abort: &mut AbortSubscription,
) -> std::io::Result<Option<tokio_rustls::server::TlsStream<TcpStream>>> {
    tokio::select! {
        // An ABOR that has already arrived aborts the transfer without a handshake.
        biased;
        () = abort.requested() => Ok(None),
        accepted = tokio::time::timeout(timeout, acceptor.accept(socket)) => match accepted {
            Ok(tls_stream) => tls_stream.map(Some),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("the TLS handshake did not end within {}", HumanDuration(timeout)),
            )),
        },
    }
}

/// The answer to a transfer that ABOR aborted before the storage backend was called for it, such as
/// during its data connection's TLS handshake.
fn aborted_before_start(logger: &slog::Logger, command: &str, path: &std::path::Path) -> ControlChanMsg {
    slog::info!(logger, "{} {:?} aborted by the client before the transfer started", command, path);
    ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
}

/// Waits on a data connection for its transfer command, up to [`COMMAND_TIMEOUT`]. Gives up as soon as
/// no command can come any more: the channel closes once the client has set up another data
/// connection, or has sent ABOR, before sending one.
async fn wait_for_command(logger: &slog::Logger, cmd_rx: &mut Receiver<QueuedCommand>) -> Option<QueuedCommand> {
    tokio::select! {
        queued = cmd_rx.recv() => queued,
        () = tokio::time::sleep(COMMAND_TIMEOUT) => {
            slog::warn!(logger, "Data channel connection timed out");
            cmd_rx.close();
            // A command sent as the wait ran out is registered as the session's transfer, so it still runs.
            cmd_rx.try_recv().ok()
        }
    }
}

impl<Storage, User> DataCommandExecutor<Storage, User>
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    /// Runs the transfer command and hands its final reply to the control loop, which ends the transfer
    /// as it writes the reply and then answers each ABOR the transfer received.
    async fn execute(mut self, queued: QueuedCommand) {
        let QueuedCommand {
            command,
            mut abort,
            cwd,
            data_tls,
            shutdown_hold,
        } = queued;
        // The client may have changed directory or protection level since it opened the data connection.
        // The TLS handshake on the data connection waits for the command, so it follows the command's
        // protection level too.
        self.cwd = cwd;
        if !data_tls {
            self.ftps_mode = FtpsConfig::Off;
        }
        let p = command.path().unwrap_or_default();
        slog::debug!(self.logger, "Data channel command received: {:?}", command; "path" => p);
        let control_msg_tx = self.control_msg_tx.clone();
        let logger = self.logger.clone();
        // The backend call an aborted transfer before this one left running ends, or is cancelled, before
        // this transfer calls the backend. An ABOR meanwhile aborts this transfer without calling the
        // backend at all.
        let settled = self.aborted_calls.settle(&logger, &mut abort).await;
        let reply = match settled {
            Settled::Done => self.execute_command(command, shutdown_hold, &mut abort).await,
            Settled::Aborted => {
                slog::info!(logger, "Transfer {:?} aborted by the client before it started", command);
                ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
            }
        };
        end_transfer(&control_msg_tx, &logger, abort.id(), reply).await;
    }

    /// Runs the transfer command and tells what to answer it with. A download or a listing holds
    /// `shutdown_hold` until it returns, which is at once on a shutdown: the end of the control loop cuts
    /// it short. Only an upload whose reader reached EOF keeps it past that, until `put` returns.
    #[tracing_attributes::instrument]
    async fn execute_command(self, cmd: DataChanCmd, shutdown_hold: Option<shutdown::Hold>, abort: &mut AbortSubscription) -> ControlChanMsg {
        match cmd {
            DataChanCmd::Retr { path, start_pos } => self.exec_retr(path, start_pos, abort).await,
            DataChanCmd::Stor { path, start_pos } => self.exec_stor(path, start_pos, shutdown_hold, abort).await,
            DataChanCmd::Appe { path } => self.exec_appe(path, shutdown_hold, abort).await,
            DataChanCmd::List { path, .. } => self.exec_list_variant(path, ListCommand::List, abort).await,
            DataChanCmd::Nlst { path } => self.exec_list_variant(path, ListCommand::Nlst, abort).await,
            DataChanCmd::Mlsd { path } => self.exec_mlsd(path, abort).await,
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_retr(self, path: String, start_pos: u64, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.cwd.join(path);
        let output = Self::writer(self.socket, self.ftps_mode, "retr", self.tls_handshake_timeout, abort).await;
        let output = match output {
            Ok(Some(output)) => output,
            Ok(None) => {
                if start_pos == 0 {
                    metrics::inc_transferred("retr", "client-interrupted");
                }
                return aborted_before_start(&self.logger, "RETR", &path);
            }
            Err(err) => return data_connection_failed(&self.logger, "RETR", err),
        };

        let start_time = Instant::now();
        let stall = StallWatch::new(self.stall_timeout);
        let (mut output, closer) = abortable_writer(output, stall.clone());
        let (storage, user, get_path, logger) = (Arc::clone(&self.storage), Arc::clone(&self.user), path.clone(), self.logger.clone());
        // The shutdown runs under ABOR and the stall watch too: a TLS close_notify can wait on a client
        // that reads no more.
        let get = async move {
            let result = storage.get_into((*user).as_ref().unwrap(), get_path, start_pos, &mut output).await;
            shutdown_output(&mut output, &logger, "RETR").await;
            result
        };
        let sent = until_sent_or_cut(get, closer, abort, &stall, &self.aborted_calls).await;
        let result = match sent {
            Ok(result) => result,
            Err(cut) => {
                // only register transfer errors for a single file transfer once
                if start_pos == 0 {
                    metrics::inc_transferred("retr", cut.metric());
                }
                return cut_short(&self.logger, cut, "RETR", &path, start_time.elapsed(), &stall, None);
            }
        };

        let duration = start_time.elapsed();
        match result {
            Ok(bytes_copied) => {
                slog::info!(
                    self.logger,
                    "Successful RETR {:?}; Duration {}; Bytes copied {}; Transfer speed {}; start_pos={}",
                    &path,
                    HumanDuration(duration),
                    HumanBytes(bytes_copied),
                    TransferSpeed(bytes_copied as f64 / duration.as_secs_f64()),
                    start_pos,
                );

                // only register transfer of a single file transfer
                if start_pos == 0 {
                    metrics::inc_transferred("retr", "success");
                }

                ControlChanMsg::SentData {
                    bytes: bytes_copied,
                    path: path.to_string_lossy().to_string(),
                }
            }
            Err(err) => {
                let io_error_kind = err.get_io_error().map(|e| e.kind());

                if io_error_kind == Some(std::io::ErrorKind::BrokenPipe) {
                    if start_pos == 0 {
                        slog::warn!(
                            self.logger,
                            "Client halted RETR transfer (BrokenPipe). Certain FTP clients may do this to download file sections separately, in which case RESTarts may occur and will be logged at DEBUG level. Refer to your FTP client's documentation if this causes issues. Path {:?}; Duration {} (number of bytes copied unknown).",
                            &path,
                            HumanDuration(duration)
                        );
                    } else {
                        slog::debug!(
                            self.logger,
                            "RETR transfer stopped by client (BrokenPipe). Remember, this could be standard for some FTP clients. Path {:?}; Duration {} (number of bytes copied unknown); start_pos {}",
                            &path,
                            HumanDuration(duration),
                            start_pos
                        );
                    }
                } else {
                    slog::warn!(
                        self.logger,
                        "Error during RETR {:?} transfer after {}: {:?}; start_pos={}",
                        &path,
                        HumanDuration(duration),
                        err,
                        start_pos
                    );
                }

                // only register transfer errors for a single file transfer once
                if start_pos == 0 {
                    categorize_and_register_error(&self.logger, &err, "retr");
                }

                ControlChanMsg::StorageError(err)
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_stor(self, path: String, start_pos: u64, shutdown_hold: Option<shutdown::Hold>, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.cwd.join(path);

        let input = Self::reader(self.socket, self.ftps_mode, "stor", self.tls_handshake_timeout, abort).await;
        let input = match input {
            Ok(Some(input)) => input,
            Ok(None) => {
                if start_pos == 0 {
                    metrics::inc_transferred("stor", "client-interrupted");
                }
                return aborted_before_start(&self.logger, "STOR", &path);
            }
            Err(err) => return data_connection_failed(&self.logger, "STOR", err),
        };
        let start_time = Instant::now();
        let stall = StallWatch::new(self.stall_timeout);
        let cut = Arc::new(OnceLock::new());
        let (input, cutter) = abortable_reader(input, Arc::clone(&cut), stall.clone());
        let put = Self::put(&self.storage, &self.user, input, path.clone(), start_pos);
        let put_result = until_complete_or_cut(put, cutter, shutdown_hold, abort, &stall, &self.logger).await;
        let duration = start_time.elapsed();
        let put_result = match put_result {
            Ok(put_result) => put_result,
            // The backend still held the upload when the grace after the cut ran out, and was cancelled.
            Err(cut) => {
                if start_pos == 0 {
                    metrics::inc_transferred("stor", cut.metric());
                }
                return cut_short(&self.logger, cut, "STOR", &path, duration, &stall, None);
            }
        };

        match (cut.get().copied(), put_result) {
            // The backend's reader failed on ABOR or a stall, so the upload ended abnormally, whatever the
            // backend made of it.
            (Some(cut), result) => {
                // only register transfer errors for a single file transfer once
                if start_pos == 0 {
                    metrics::inc_transferred("stor", cut.metric());
                }
                cut_short(&self.logger, cut, "STOR", &path, duration, &stall, Some(&result))
            }
            (None, Ok(bytes)) => {
                slog::info!(
                    self.logger,
                    "Successful STOR {:?}; Duration {}; Bytes copied {}; Transfer speed {}; start_pos={}",
                    &path,
                    HumanDuration(duration),
                    HumanBytes(bytes),
                    TransferSpeed(bytes as f64 / duration.as_secs_f64()),
                    start_pos,
                );

                // only register transfer of a single file transfer
                if start_pos == 0 {
                    metrics::inc_transferred("stor", "success");
                }

                ControlChanMsg::WrittenData {
                    bytes,
                    path: path.to_string_lossy().to_string(),
                }
            }
            (None, Err(err)) => {
                slog::warn!(self.logger, "Error during STOR transfer after {}: {:?}", HumanDuration(duration), err);

                // only register transfer errors for a single file transfer once
                if start_pos == 0 {
                    categorize_and_register_error(&self.logger, &err, "stor");
                }

                ControlChanMsg::StorageError(err)
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_appe(self, path: String, shutdown_hold: Option<shutdown::Hold>, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.cwd.join(&path);

        // Append at the current file size, or at 0 when the file does not exist. Any other failure
        // ends the command before data is read: starting at 0 would overwrite the file. The lookup runs
        // under ABOR and the stall watch, as the backend call of the rest of the transfer does: a backend
        // that holds it would otherwise hold the session, with the ABOR unanswered. One cut short is kept
        // for the next transfer to settle, as an aborted download's call is.
        let lookup_started = Instant::now();
        let stall = StallWatch::new(self.stall_timeout);
        let (storage, user, size_path) = (Arc::clone(&self.storage), Arc::clone(&self.user), path.clone());
        let size = async move { storage.metadata((*user).as_ref().unwrap(), size_path).await.map(|meta| meta.len()) };
        let size = match until_done_or_cut(size, abort, &stall).await {
            Ok(size) => size,
            Err((cut, looking_up)) => {
                self.aborted_calls.keep(AbortedBackendCall::new(looking_up));
                metrics::inc_transferred("appe", cut.metric());
                return cut_short(&self.logger, cut, "APPE", &path, lookup_started.elapsed(), &stall, None);
            }
        };
        let start_pos = match size {
            Ok(len) => len,
            Err(err) if err.kind() == ErrorKind::PermanentFileNotAvailable => 0,
            Err(err) => {
                slog::warn!(self.logger, "Could not get the size of {:?} to APPE to: {:?}", &path, err);
                categorize_and_register_error(&self.logger, &err, "appe");
                return ControlChanMsg::StorageError(err);
            }
        };

        let input = Self::reader(self.socket, self.ftps_mode, "appe", self.tls_handshake_timeout, abort).await;
        let input = match input {
            Ok(Some(input)) => input,
            Ok(None) => {
                metrics::inc_transferred("appe", "client-interrupted");
                return aborted_before_start(&self.logger, "APPE", &path);
            }
            Err(err) => return data_connection_failed(&self.logger, "APPE", err),
        };
        let start_time = Instant::now();
        let stall = StallWatch::new(self.stall_timeout);
        let cut = Arc::new(OnceLock::new());
        let (input, cutter) = abortable_reader(input, Arc::clone(&cut), stall.clone());
        let put = Self::put(&self.storage, &self.user, input, path.clone(), start_pos);
        let put_result = until_complete_or_cut(put, cutter, shutdown_hold, abort, &stall, &self.logger).await;
        let duration = start_time.elapsed();
        let put_result = match put_result {
            Ok(put_result) => put_result,
            // The backend still held the upload when the grace after the cut ran out, and was cancelled.
            Err(cut) => {
                metrics::inc_transferred("appe", cut.metric());
                return cut_short(&self.logger, cut, "APPE", &path, duration, &stall, None);
            }
        };

        match (cut.get().copied(), put_result) {
            // The backend's reader failed on ABOR or a stall, so the upload ended abnormally, whatever the
            // backend made of it.
            (Some(cut), result) => {
                metrics::inc_transferred("appe", cut.metric());
                cut_short(&self.logger, cut, "APPE", &path, duration, &stall, Some(&result))
            }
            (None, Ok(bytes)) => {
                slog::info!(
                    self.logger,
                    "Successful APPE {:?}; Duration {}; Bytes copied {}; Transfer speed {}; start_pos={}",
                    &path,
                    HumanDuration(duration),
                    HumanBytes(bytes),
                    TransferSpeed(bytes as f64 / duration.as_secs_f64()),
                    start_pos,
                );

                metrics::inc_transferred("appe", "success");

                ControlChanMsg::WrittenData {
                    bytes,
                    path: path.to_string_lossy().to_string(),
                }
            }
            (None, Err(err)) => {
                slog::warn!(self.logger, "Error during APPE transfer after {}: {:?}", HumanDuration(duration), err);

                categorize_and_register_error(&self.logger, &err, "appe");

                ControlChanMsg::StorageError(err)
            }
        }
    }

    /// Runs LIST or NLST.
    #[tracing_attributes::instrument]
    async fn exec_list_variant(self, path: Option<String>, command: ListCommand, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.resolve_path(path);
        let output = Self::writer(self.socket, self.ftps_mode.clone(), command.as_lower_str(), self.tls_handshake_timeout, abort).await;
        let output = match output {
            Ok(Some(output)) => output,
            Ok(None) => {
                metrics::inc_transferred(command.as_lower_str(), "client-interrupted");
                return aborted_before_start(&self.logger, command.as_str(), &path);
            }
            Err(err) => return data_connection_failed(&self.logger, command.as_str(), err),
        };

        let start_time = Instant::now();
        let stall = StallWatch::new(self.stall_timeout);
        let (mut output, closer) = abortable_writer(output, stall.clone());
        let (storage, user, list_path, logger) = (Arc::clone(&self.storage), Arc::clone(&self.user), path.clone(), self.logger.clone());
        // The shutdown runs under ABOR and the stall watch too: a TLS close_notify can wait on a client
        // that reads no more.
        let list = async move {
            let listed = match command {
                ListCommand::List => storage.list_fmt((*user).as_ref().unwrap(), list_path).await,
                ListCommand::Nlst => storage.nlst((*user).as_ref().unwrap(), list_path).await.map_err(nlst_failure),
            };
            match listed {
                Ok(mut cursor) => {
                    let sent = tokio::io::copy(&mut cursor, &mut output).await;
                    shutdown_output(&mut output, &logger, command.as_str()).await;
                    Ok(sent)
                }
                Err(err) => Err(err),
            }
        };
        let listed = until_sent_or_cut(list, closer, abort, &stall, &self.aborted_calls).await;
        let list_result = match listed {
            Ok(list_result) => list_result,
            Err(cut) => {
                metrics::inc_transferred(command.as_lower_str(), cut.metric());
                return cut_short(&self.logger, cut, command.as_str(), &path, start_time.elapsed(), &stall, None);
            }
        };

        match list_result {
            Ok(result) => {
                let duration = start_time.elapsed();

                match result {
                    Ok(bytes) => {
                        slog::info!(
                            self.logger,
                            "Successful {} {:?}; Duration {}; Bytes copied {}; Transfer speed {}",
                            command.as_str(),
                            path,
                            HumanDuration(duration),
                            HumanBytes(bytes),
                            TransferSpeed(bytes as f64 / duration.as_secs_f64()),
                        );
                        metrics::inc_transferred(command.as_lower_str(), "success");
                        ControlChanMsg::DirectorySuccessfullyListed
                    }
                    // The 150 is out, so the listing ends abnormally, as an aborted one does.
                    Err(e) => {
                        let duration = start_time.elapsed();
                        slog::warn!(
                            self.logger,
                            "Failed to send directory list for path {:?} ({} command) after {}: {:?}",
                            path,
                            command.as_str(),
                            HumanDuration(duration),
                            e,
                        );

                        let err = Error::from(e);
                        categorize_and_register_error(&self.logger, &err, command.as_lower_str());
                        ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
                    }
                }
            }
            Err(err) => {
                let duration = start_time.elapsed();

                slog::warn!(
                    self.logger,
                    "Failed to retrieve directory list for path {:?} ({} command) from storage backend after {}: {:?}",
                    path,
                    command.as_str(),
                    HumanDuration(duration),
                    err,
                );

                categorize_and_register_error(&self.logger, &err, command.as_lower_str());

                ControlChanMsg::StorageError(err)
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_mlsd(self, path: Option<String>, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.resolve_path(path);
        let output = Self::writer(self.socket, self.ftps_mode.clone(), "mlsd", self.tls_handshake_timeout, abort).await;
        let output = match output {
            Ok(Some(output)) => output,
            Ok(None) => {
                metrics::inc_transferred("mlsd", "client-interrupted");
                return aborted_before_start(&self.logger, "MLSD", &path);
            }
            Err(err) => return data_connection_failed(&self.logger, "MLSD", err),
        };

        let start_time = Instant::now();
        let stall = StallWatch::new(self.stall_timeout);
        let (mut output, closer) = abortable_writer(output, stall.clone());
        let (storage, user, list_path, logger) = (Arc::clone(&self.storage), Arc::clone(&self.user), path.clone(), self.logger.clone());
        // The shutdown runs under ABOR and the stall watch too: a TLS close_notify can wait on a client
        // that reads no more.
        let list = async move {
            let listed = storage.list((*user).as_ref().unwrap(), list_path).await;
            match listed {
                Ok(files) => {
                    let mut buffer = String::new();
                    for file_info in files {
                        let filename = file_info
                            .path
                            .as_path()
                            .components()
                            .next_back()
                            .map(|component| component.as_os_str().to_string_lossy())
                            .unwrap_or("unknown".into());

                        let facts_str = crate::server::controlchan::commands::mlst::format_facts(&file_info.metadata);
                        let line = format!("{} {}", facts_str, filename);
                        buffer.push_str(&line);
                        buffer.push_str("\r\n");
                    }

                    // Send the formatted data
                    let mut input = std::io::Cursor::new(buffer.into_bytes());
                    let sent = tokio::io::copy(&mut input, &mut output).await;
                    shutdown_output(&mut output, &logger, "MLSD").await;
                    Ok(sent)
                }
                Err(err) => Err(err),
            }
        };
        let listed = until_sent_or_cut(list, closer, abort, &stall, &self.aborted_calls).await;
        let list_result = match listed {
            Ok(list_result) => list_result,
            Err(cut) => {
                metrics::inc_transferred("mlsd", cut.metric());
                return cut_short(&self.logger, cut, "MLSD", &path, start_time.elapsed(), &stall, None);
            }
        };

        match list_result {
            Ok(result) => {
                let duration = start_time.elapsed();

                match result {
                    Ok(bytes) => {
                        slog::info!(
                            self.logger,
                            "Successful MLSD {:?}; Duration {}; Bytes copied {}; Transfer speed {}",
                            path,
                            HumanDuration(duration),
                            HumanBytes(bytes),
                            TransferSpeed(bytes as f64 / duration.as_secs_f64())
                        );

                        metrics::inc_transferred("mlsd", "success");

                        ControlChanMsg::DirectorySuccessfullyListed
                    }
                    // The 150 is out, so the listing ends abnormally, as an aborted one does.
                    Err(err) => {
                        slog::warn!(
                            self.logger,
                            "Failed to copy MLSD data to client after {}. Error: {:?}",
                            HumanDuration(duration),
                            err
                        );
                        ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
                    }
                }
            }
            Err(err) => {
                let duration = start_time.elapsed();
                slog::warn!(
                    self.logger,
                    "Failed to retrieve directory list for path {:?} (MLSD command) from storage backend after {}: {:?}",
                    path,
                    HumanDuration(duration),
                    err,
                );

                categorize_and_register_error(&self.logger, &err, "mlsd");

                ControlChanMsg::StorageError(err)
            }
        }
    }

    /// The backend's `put` of `input` to `path` at `start_pos`, owning what it needs, so that it can run in a
    /// task of its own.
    fn put(
        storage: &Arc<Storage>,
        user: &Arc<Option<User>>,
        input: AbortableReader<Box<dyn AsyncRead + Send + Unpin + Sync>>,
        path: PathBuf,
        start_pos: u64,
    ) -> impl Future<Output = Result<u64, Error>> + Send + 'static {
        let (storage, user) = (Arc::clone(storage), Arc::clone(user));
        async move { storage.put((*user).as_ref().unwrap(), input, path, start_pos).await }
    }

    /// The data connection to send to, once the TLS handshake on it, if any, has succeeded within
    /// `handshake_timeout`. `None` if ABOR arrived first.
    #[tracing_attributes::instrument]
    async fn writer(
        socket: TcpStream,
        ftps_mode: FtpsConfig,
        command: &'static str,
        handshake_timeout: Duration,
        abort: &mut AbortSubscription,
    ) -> std::io::Result<Option<DataWriter>> {
        match ftps_mode {
            FtpsConfig::Off => Ok(Some(Box::new(MeasuringWriter::new(socket, command)))),
            FtpsConfig::Building { .. } => panic!("Illegal state"),
            FtpsConfig::On { tls_config } => {
                let tls_stream = tls_handshake(socket, tls_config.into(), handshake_timeout, abort).await?;
                Ok(tls_stream.map(|tls_stream| Box::new(MeasuringWriter::new(tls_stream, command)) as DataWriter))
            }
        }
    }

    /// The data connection to receive from, once the TLS handshake on it, if any, has succeeded within
    /// `handshake_timeout`. `None` if ABOR arrived first, before the handshake, during it, or, on a
    /// plain data connection, since the transfer started, such as while APPE read the file's size.
    ///
    /// An upload so aborted never reaches the backend's `put`. A backend may cut the file down as it
    /// opens it for writing, before it reads a byte (unftp-sbe-fs sets its length to the offset), so a
    /// `put` called after ABOR, whose first read fails, would leave nothing of the file it replaced.
    #[tracing_attributes::instrument]
    async fn reader(
        socket: TcpStream,
        ftps_mode: FtpsConfig,
        command: &'static str,
        handshake_timeout: Duration,
        abort: &mut AbortSubscription,
    ) -> std::io::Result<Option<Box<dyn AsyncRead + Send + Unpin + Sync>>> {
        let input: Box<dyn AsyncRead + Send + Unpin + Sync> = match ftps_mode {
            FtpsConfig::Off => Box::new(MeasuringReader::new(socket, command)),
            FtpsConfig::Building { .. } => panic!("Illegal state"),
            FtpsConfig::On { tls_config } => {
                let tls_stream = tls_handshake(socket, tls_config.into(), handshake_timeout, abort).await?;
                match tls_stream {
                    Some(tls_stream) => Box::new(MeasuringReader::new(tls_stream, command)),
                    None => return Ok(None),
                }
            }
        };
        if abort.is_requested() {
            return Ok(None);
        }
        Ok(Some(input))
    }

    fn resolve_path(&self, path: Option<String>) -> PathBuf {
        match path {
            Some(path) => {
                if path == "." {
                    self.cwd.clone()
                } else {
                    self.cwd.join(path)
                }
            }
            None => self.cwd.clone(),
        }
    }
}

/// Gives up on a data connection the client did not open in time, or opened from an address the session
/// does not accept, as [`Session::give_up_data_connection`] does, and has the control loop write the 425
/// of a transfer command that waited for it, unless the reply to a command the loop reads meanwhile
/// writes it first. The control loop is told from a task of its own, so that the caller, which may hold
/// the session or serve other sessions, does not wait for it. Tells if it gave up on anything.
pub(crate) fn give_up_data_connection<Storage, User>(logger: &slog::Logger, session: &mut Session<Storage, User>, data_conn: Option<u64>) -> bool
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    let gave_up = session.give_up_data_connection(data_conn);
    if gave_up == GaveUp::QueuedTransfer
        && let Some(control_msg_tx) = session.control_msg_tx.clone()
    {
        let logger = logger.clone();
        tokio::spawn(async move {
            let sent = control_msg_tx.send(ControlChanMsg::PendingReplies).await;
            if sent.is_err() {
                slog::debug!(logger, "The control loop ended before it could answer a transfer that got no data connection");
            }
        });
    }
    gave_up != GaveUp::Nothing
}

/// Starts processing for the data connection. This will spawn a new async task that will wait for
/// a command from the control channel after which it will start to process the specified socket
/// that is connected to the client.
///
/// logger: logger set up with needed context for use by the data channel.
/// session_arc: the user session that is also shared with the control channel.
/// socket: the data socket we'll be working with.
/// data_conn: the id of the data connection the socket was accepted for, if the caller knows it. A
/// socket accepted for a data connection the client has since replaced is closed.
#[tracing_attributes::instrument]
pub async fn spawn_processing<Storage, User>(logger: slog::Logger, session_arc: SharedSession<Storage, User>, mut socket: TcpStream, data_conn: Option<u64>)
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    // We introduce a block scope here to keep the lock on the session minimal. We basically copy the needed info
    // out and then unlock.

    let (command_executor, mut data_cmd_rx) = {
        let mut session = session_arc.lock().await;

        match socket.peer_addr() {
            Ok(datachan_addr) => {
                // Canonical, so that a client on an IPv4-mapped IPv6 control connection, which PORT
                // connects to over IPv4, keeps its data connection.
                let controlchan_ip = session.source.ip().to_canonical();
                if controlchan_ip != datachan_addr.ip().to_canonical() {
                    let closed = socket.shutdown().await;
                    if let Err(err) = closed {
                        slog::error!(
                            logger,
                            "Couldn't close datachannel for IP ({}) that does not match the IP({}) of the control channel: {:?}",
                            datachan_addr.ip(),
                            controlchan_ip,
                            err
                        )
                    } else {
                        slog::warn!(
                            logger,
                            "Closing datachannel for IP ({}) that does not match the IP({}) of the control channel.",
                            datachan_addr.ip(),
                            controlchan_ip
                        )
                    }
                    // The port took this connection in place of the client's, which cannot connect to it
                    // any more: a passive listener accepts one connection, and the switchboard forgets
                    // the port once it has handed a connection over.
                    give_up_data_connection(&logger, &mut session, data_conn);
                    return;
                }
            }
            Err(err) => {
                slog::error!(logger, "Couldn't determine data channel address: {:?}", err);
                give_up_data_connection(&logger, &mut session, data_conn);
                return;
            }
        }

        let username = session.username.as_ref().cloned().unwrap_or_else(|| String::from("unknown"));
        let logger = logger.new(slog::o!("username" => username));
        let control_msg_tx: Sender<ControlChanMsg> = match session.control_msg_tx {
            Some(ref tx) => tx.clone(),
            None => {
                slog::error!(logger, "Control loop message sender expected to be set up. Aborting data loop.");
                // A transfer command waiting for this connection gets its 425 rather than nothing.
                give_up_data_connection(&logger, &mut session, data_conn);
                return;
            }
        };
        if data_conn.is_some_and(|id| id != session.data_conn_id) {
            slog::warn!(logger, "Closing a data connection to a data port the client has since replaced");
            return;
        }
        let data_cmd_rx = match session.data_cmd_rx.take() {
            Some(rx) => rx,
            None => {
                // Such as one opened after an ABOR.
                slog::warn!(logger, "Closing a data connection that no command waits for");
                return;
            }
        };
        // A transfer command that waited for this data connection is now in progress.
        if let Some(transfer) = session.transfer.as_mut() {
            transfer.connected = true;
        }
        // The working directory and protection level are the command's, set as it is executed. The user
        // stays the one logged in: a session cannot switch user.
        let command_executor = DataCommandExecutor {
            user: session.user.clone(),
            socket,
            control_msg_tx,
            storage: Arc::clone(&session.storage),
            cwd: PathBuf::new(),
            ftps_mode: session.ftps_config.clone(),
            tls_handshake_timeout: session.data_timeouts.tls_handshake,
            stall_timeout: session.data_timeouts.stall,
            logger,
            aborted_calls: session.aborted_calls.clone(),
        };

        (command_executor, data_cmd_rx)
    };

    tokio::spawn(async move {
        let logger = command_executor.logger.clone();
        let control_msg_tx = command_executor.control_msg_tx.clone();
        let queued = wait_for_command(&logger, &mut data_cmd_rx).await;
        // Without a command, dropping the executor closes the data connection.
        let Some(queued) = queued else {
            return;
        };
        let id = queued.abort.id();
        // The transfer runs in a task of its own, so that a panic in it ends only that task, and is
        // answered here.
        let transfer = tokio::spawn(command_executor.execute(queued));
        let ended = transfer.await;
        // The task sends the end of the transfer as its last step, so a task that failed has not sent
        // it. Without this 451, the client would wait for the reply forever, and the session would take
        // the transfer for one still in progress.
        if let Err(err) = ended {
            slog::error!(logger, "The data channel failed during a transfer: {:?}", err);
            let reply = Reply::new(ReplyCode::LocalError, "Requested action aborted: local error in processing");
            end_transfer(&control_msg_tx, &logger, id, ControlChanMsg::CommandChannelReply(reply)).await;
        }
    });
}

use std::time::Duration;

struct HumanDuration(Duration);

impl fmt::Display for HumanDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_secs = self.0.as_secs();

        let hours = total_secs / 3600;
        let minutes = (total_secs % 3600) / 60;
        let seconds = total_secs % 60;
        let millis = self.0.subsec_millis();

        if hours > 0 {
            write!(f, "{}h {}m {}s {}ms", hours, minutes, seconds, millis)
        } else if minutes > 0 {
            write!(f, "{}m {}s {}ms", minutes, seconds, millis)
        } else if seconds > 0 {
            write!(f, "{}s {}ms", seconds, millis)
        } else {
            write!(f, "{}ms", millis)
        }
    }
}

struct HumanBytes(u64);

impl fmt::Display for HumanBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const KIB: u64 = 1024;
        const MIB: u64 = KIB * 1024;
        const GIB: u64 = MIB * 1024;
        const TIB: u64 = GIB * 1024;

        if self.0 >= TIB {
            write!(f, "{:.2} TiB", (self.0 as f64) / (TIB as f64))
        } else if self.0 >= GIB {
            write!(f, "{:.2} GiB", (self.0 as f64) / (GIB as f64))
        } else if self.0 >= MIB {
            write!(f, "{:.2} MiB", (self.0 as f64) / (MIB as f64))
        } else if self.0 >= KIB {
            write!(f, "{:.2} KiB", (self.0 as f64) / (KIB as f64))
        } else {
            write!(f, "{} B", self.0)
        }
    }
}

struct TransferSpeed(f64);

impl fmt::Display for TransferSpeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kb_per_second = self.0 / 1024.0;
        if kb_per_second < 1.0 {
            return write!(f, "{:.2} B/s", self.0);
        }

        let mb_per_second = kb_per_second / 1024.0;
        if mb_per_second < 1.0 {
            return write!(f, "{:.2} KB/s", kb_per_second);
        }

        let gb_per_second = mb_per_second / 1024.0;
        if gb_per_second < 1.0 {
            return write!(f, "{:.2} MB/s", mb_per_second);
        }

        write!(f, "{:.2} GB/s", gb_per_second)
    }
}

// Collapse the StorageError kind into a client-error, server-error or unknown-error.
// The PermissionDenied is seperated because it depends on specifics whether it is a server or client error
// Unknown errors should not happen but need to be handled
fn categorize_and_register_error(logger: &slog::Logger, err: &Error, command: &'static str) {
    match err.kind() {
        ErrorKind::PermanentFileNotAvailable => metrics::inc_transferred(command, "client-error"),
        ErrorKind::TransientFileNotAvailable | ErrorKind::LocalError => metrics::inc_transferred(command, "server-error"),
        ErrorKind::PermissionDenied => metrics::inc_transferred(command, "permission-error"),
        ErrorKind::ConnectionClosed => {
            if let Some(io_error) = err.get_io_error() {
                match io_error.kind() {
                    std::io::ErrorKind::ConnectionReset => metrics::inc_transferred(command, "client-interrupted"),
                    std::io::ErrorKind::BrokenPipe => {
                        // Clients like Cyberduck appear to close the connection prematurely for chunked downloading, generating many "errors"
                        if command != "retr" {
                            metrics::inc_transferred(command, "client-interrupted");
                        }
                    }
                    std::io::ErrorKind::ConnectionAborted => metrics::inc_transferred(command, "network-error"), // Could be a network issue
                    _ => {
                        slog::debug!(logger, "Unmapped ConnectionClosed io error: {:?}", io_error);
                        metrics::inc_transferred(command, "server-error")
                    }
                }
            }
        }
        _ => {
            slog::debug!(logger, "Unmapped error: {:?}", err);
            metrics::inc_transferred(command, "unknown-error")
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ListCommand {
    List,
    Nlst,
}

impl ListCommand {
    fn as_str(&self) -> &'static str {
        match self {
            ListCommand::List => "LIST",
            ListCommand::Nlst => "NLST",
        }
    }
    fn as_lower_str(&self) -> &'static str {
        match self {
            ListCommand::List => "list",
            ListCommand::Nlst => "nlst",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ABORTED_CALL_GRACE, AbortedBackendCall, AbortedBackendCalls, CancelAbortedCallOnExit, Cut, ReaderCutter, Settled, StallWatch, abortable_reader,
        abortable_writer, nlst_failure, until_complete_or_cut, until_sent_or_cut, wait_for_command,
    };
    use crate::server::chancomms::{DataChanCmd, QueuedCommand, transfer_handle};
    use crate::storage::{Error, ErrorKind};
    use std::sync::Arc;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};

    const PATIENCE: Duration = Duration::from_secs(5);

    #[test]
    fn an_nlst_refused_by_the_backend_keeps_the_backends_kind() {
        let refused = std::io::Error::other(Error::from(ErrorKind::ExceededStorageAllocationError));
        assert_eq!(nlst_failure(refused).kind(), ErrorKind::ExceededStorageAllocationError);
        let permission = std::io::Error::other(Error::from(ErrorKind::PermissionDenied));
        assert_eq!(nlst_failure(permission).kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn an_nlst_failing_otherwise_is_550_directory_not_available() {
        let failed = std::io::Error::from(std::io::ErrorKind::Other);
        assert_eq!(nlst_failure(failed).kind(), ErrorKind::PermanentDirectoryNotAvailable);
        let worded = std::io::Error::other("the backend is down");
        assert_eq!(nlst_failure(worded).kind(), ErrorKind::PermanentDirectoryNotAvailable);
    }

    fn queued_retr() -> QueuedCommand {
        let (_handle, abort) = transfer_handle(1, true);
        let command = DataChanCmd::Retr {
            path: "file.txt".to_owned(),
            start_pos: 0,
        };
        QueuedCommand {
            command,
            abort,
            cwd: "/".into(),
            data_tls: false,
            shutdown_hold: None,
        }
    }

    // A data connection whose channel closed, since the client set up another one or sent ABOR, can get no
    // command any more, so it stops waiting for one rather than holding the data connection open until it
    // times out.
    #[tokio::test(flavor = "current_thread")]
    async fn a_data_connection_stops_waiting_once_no_command_can_come() {
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let (tx, mut rx) = mpsc::channel(1);
        drop(tx);
        let waited = tokio::time::timeout(PATIENCE, wait_for_command(&logger, &mut rx)).await;
        assert!(matches!(waited, Ok(None)), "still waiting for a command");

        let (tx, mut rx) = mpsc::channel(1);
        tx.send(queued_retr()).await.unwrap();
        drop(tx);
        let waited = tokio::time::timeout(PATIENCE, wait_for_command(&logger, &mut rx)).await;
        let command = waited.expect("still waiting for a command").map(|queued| queued.command);
        assert_eq!(command, Some(queued_retr().command), "a command sent before the channel closed is received");
    }

    // ABOR fails a write that waits on a full data connection at once: closing the connection wakes the
    // task writing, which would otherwise wait for room that never comes. The writing task signals once
    // the connection is full, and on a single-threaded runtime the test runs again only once that task's
    // write is pending.
    #[tokio::test(flavor = "current_thread")]
    async fn abor_fails_a_write_waiting_on_a_full_data_connection() {
        let (connection, _client) = tokio::io::duplex(8);
        let (mut writer, closer) = abortable_writer(Box::new(connection), StallWatch::new(PATIENCE));
        let (full, filled) = oneshot::channel();
        let writing = tokio::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut writer, &[0; 8]).await.unwrap();
            full.send(()).unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut writer, &[0; 1]).await
        });
        filled.await.unwrap();

        closer.close(Cut::Abor);
        let written = tokio::time::timeout(PATIENCE, writing).await.expect("the write still waits").unwrap();
        assert_eq!(written.map_err(|err| err.kind()), Err(std::io::ErrorKind::ConnectionAborted));
    }

    const STALL: Duration = Duration::from_millis(100);

    // A download whose client reads no more is cut short once no byte has moved for the stall timeout: the
    // data connection is closed, the backend's write waiting on it fails with TimedOut, and the transfer is
    // told it stalled, whatever the backend makes of the failed write. The backend's call is kept for the
    // next transfer, as after ABOR.
    #[tokio::test(flavor = "current_thread")]
    async fn a_download_whose_client_reads_no_more_is_cut_short_as_stalled() {
        let (connection, _client) = tokio::io::duplex(8);
        let stall = StallWatch::new(STALL);
        let (mut writer, closer) = abortable_writer(Box::new(connection), stall.clone());
        let (written_tx, written) = oneshot::channel();
        let send = async move {
            let wrote = tokio::io::AsyncWriteExt::write_all(&mut writer, &[0; 9]).await;
            written_tx.send(wrote.map_err(|err| err.kind())).unwrap();
        };
        let (_handle, mut abort) = transfer_handle(1, true);
        let calls = AbortedBackendCalls::default();

        let sent = tokio::time::timeout(PATIENCE, until_sent_or_cut(send, closer, &mut abort, &stall, &calls)).await;
        assert_eq!(sent.expect("the stalled download was not cut short"), Err(Cut::Stalled));
        let written = tokio::time::timeout(PATIENCE, written).await.expect("the backend's write still waits");
        assert_eq!(written.unwrap(), Err(std::io::ErrorKind::TimedOut));
    }

    // An upload whose client sends nothing is cut short once the stall timeout runs out: the backend's read
    // fails with TimedOut, and the reader tells the transfer it stalled.
    #[tokio::test(flavor = "current_thread")]
    async fn an_upload_whose_client_sends_nothing_is_cut_short_as_stalled() {
        let (connection, _client) = tokio::io::duplex(8);
        let stall = StallWatch::new(STALL);
        let cut = Arc::new(OnceLock::new());
        let (mut input, cutter) = abortable_reader(connection, Arc::clone(&cut), stall.clone());
        let put = async move {
            let mut buffer = Vec::new();
            let read = tokio::io::AsyncReadExt::read_to_end(&mut input, &mut buffer).await;
            read.map_err(|err| err.kind())
        };
        let (_handle, mut abort) = transfer_handle(1, true);
        let logger = slog::Logger::root(slog::Discard, slog::o!());

        let put_result = tokio::time::timeout(PATIENCE, until_complete_or_cut(put, cutter, None, &mut abort, &stall, &logger)).await;
        assert_eq!(put_result.expect("the stalled upload was not cut short"), Ok(Err(std::io::ErrorKind::TimedOut)));
        assert_eq!(cut.get(), Some(&Cut::Stalled));
    }

    // An upload whose reader has returned EOF is whole: ABOR that arrives before the backend reads once more
    // (a framing layer, `read_to_end` after `read_exact`) finds EOF again, not ConnectionAborted, and does
    // not mark the upload cut short, so it is answered by what `put` returns rather than with 426.
    #[tokio::test(flavor = "current_thread")]
    async fn abor_after_the_upload_reached_eof_cuts_nothing_short() {
        let (connection, mut client) = tokio::io::duplex(8);
        let cut = Arc::new(OnceLock::new());
        let (mut input, cutter) = abortable_reader(connection, Arc::clone(&cut), StallWatch::new(PATIENCE));
        tokio::io::AsyncWriteExt::write_all(&mut client, b"file").await.unwrap();
        drop(client);

        let mut buffer = Vec::new();
        let read = tokio::io::AsyncReadExt::read_to_end(&mut input, &mut buffer).await;
        assert_eq!(read.map_err(|err| err.kind()), Ok(4));
        assert!(!cutter.cut(Cut::Abor), "ABOR cut short an upload whose reader had returned EOF");
        let read = tokio::io::AsyncReadExt::read(&mut input, &mut [0; 8]).await;
        assert_eq!(read.map_err(|err| err.kind()), Ok(0));
        assert_eq!(cut.get(), None);
    }

    /// Keeps the messages logged at warning level.
    #[derive(Clone, Default)]
    struct Warnings(Arc<std::sync::Mutex<Vec<String>>>);

    impl Warnings {
        fn taken(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl slog::Drain for Warnings {
        type Ok = ();
        type Err = slog::Never;

        fn log(&self, record: &slog::Record<'_>, _values: &slog::OwnedKVList) -> Result<(), slog::Never> {
            if record.level() == slog::Level::Warning {
                self.0.lock().unwrap().push(record.msg().to_string());
            }
            Ok(())
        }
    }

    // A backend that hangs while it stores an upload read to its end holds the session's transfer, and a
    // graceful shutdown, for as long as it hangs, since the call is never cancelled: once ABOR has come and
    // the call runs past the grace a cut upload gets, a warning says so, and the call is still waited for.
    #[tokio::test(flavor = "current_thread")]
    async fn a_commit_hanging_past_the_grace_after_abor_is_warned_of() {
        let (connection, mut client) = tokio::io::duplex(8);
        let stall = StallWatch::new(PATIENCE);
        let (mut input, cutter) = abortable_reader(connection, Arc::new(OnceLock::new()), stall.clone());
        let (read_to_eof, eof_read) = oneshot::channel();
        let (release, released) = oneshot::channel::<()>();
        let put = async move {
            let mut buffer = Vec::new();
            let read = tokio::io::AsyncReadExt::read_to_end(&mut input, &mut buffer).await;
            read_to_eof.send(()).unwrap();
            released.await.unwrap();
            read.map_err(|err| err.kind())
        };
        tokio::io::AsyncWriteExt::write_all(&mut client, b"file").await.unwrap();
        drop(client);
        let (handle, mut abort) = transfer_handle(1, true);
        let warnings = Warnings::default();
        let logger = slog::Logger::root(warnings.clone(), slog::o!());
        let waiting = until_complete_or_cut(put, cutter, None, &mut abort, &stall, &logger);
        tokio::pin!(waiting);

        tokio::select! {
            put_result = &mut waiting => panic!("the upload ended before it was released: {put_result:?}"),
            read = eof_read => read.unwrap(),
        }
        handle.abort();
        let early = tokio::time::timeout(ABORTED_CALL_GRACE - Duration::from_millis(500), &mut waiting).await;
        assert!(early.is_err(), "the commit ended before it was released: {early:?}");
        assert_eq!(warnings.taken(), Vec::<String>::new(), "warned of a commit within the grace");
        let late = tokio::time::timeout(Duration::from_secs(1), &mut waiting).await;
        assert!(late.is_err(), "the commit ended before it was released: {late:?}");
        let warned = warnings.taken();
        assert_eq!(warned.len(), 1, "not warned once of a commit past the grace: {warned:?}");
        release.send(()).unwrap();
        let put_result = tokio::time::timeout(PATIENCE, waiting).await;
        assert_eq!(put_result.expect("the released commit did not end"), Ok(Ok(4)));
    }

    /// A data connection at its end that cuts its upload short, through the cutter it is handed, as it is
    /// polled for the EOF it then returns: ABOR arriving while the read that finds EOF runs.
    struct CutAsEofIsRead(Arc<std::sync::Mutex<Option<ReaderCutter>>>);

    impl tokio::io::AsyncRead for CutAsEofIsRead {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let cutter = self.0.lock().unwrap().take();
            if let Some(cutter) = cutter {
                assert!(cutter.cut(Cut::Abor), "a cut before EOF cut nothing short");
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    // The cut and EOF at the same moment: ABOR taken while the read that finds EOF runs comes first, so
    // the transfer, answering 426 for the cut, and the backend agree. The read fails for the cut rather
    // than return EOF, and so does every later one.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cut_taken_while_the_eof_is_read_fails_that_read() {
        let slot = Arc::new(std::sync::Mutex::new(None));
        let cut = Arc::new(OnceLock::new());
        let (mut input, cutter) = abortable_reader(CutAsEofIsRead(Arc::clone(&slot)), Arc::clone(&cut), StallWatch::new(PATIENCE));
        *slot.lock().unwrap() = Some(cutter);

        let read = tokio::io::AsyncReadExt::read(&mut input, &mut [0; 8]).await;
        assert_eq!(read.map_err(|err| err.kind()), Err(std::io::ErrorKind::ConnectionAborted));
        assert_eq!(cut.get(), Some(&Cut::Abor));
        let read = tokio::io::AsyncReadExt::read(&mut input, &mut [0; 8]).await;
        assert_eq!(read.map_err(|err| err.kind()), Err(std::io::ErrorKind::ConnectionAborted));
    }

    // A read into a buffer with no room returns nothing without being EOF: the connection answers it at once
    // whether or not data is still to come. A backend that polls so before the data has arrived reads the
    // whole upload afterwards, rather than a truncated one stored and answered 226.
    #[tokio::test(flavor = "current_thread")]
    async fn a_read_with_no_room_before_the_data_arrives_is_not_eof() {
        let (connection, mut client) = tokio::io::duplex(8);
        let cut = Arc::new(OnceLock::new());
        let (mut input, _cutter) = abortable_reader(connection, Arc::clone(&cut), StallWatch::new(PATIENCE));
        let polled = std::future::poll_fn(|cx| {
            let mut no_room = tokio::io::ReadBuf::new(&mut []);
            tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut input), cx, &mut no_room)
        })
        .await;
        assert_eq!(polled.map_err(|err| err.kind()), Ok(()));

        tokio::io::AsyncWriteExt::write_all(&mut client, b"file").await.unwrap();
        drop(client);
        let mut buffer = Vec::new();
        let read = tokio::io::AsyncReadExt::read_to_end(&mut input, &mut buffer).await;
        assert_eq!(read.map_err(|err| err.kind()), Ok(4));
        assert_eq!(buffer, b"file");
        assert_eq!(cut.get(), None);
    }

    // A stall timeout beyond what the clock counts, such as Duration::MAX, never stalls, rather than
    // overflowing the clock.
    #[test]
    fn a_stall_timeout_beyond_the_clock_never_stalls() {
        assert_eq!(StallWatch::new(Duration::MAX).deadline(), None);
    }

    // The backend call an aborted transfer left running is waited for, not cancelled, when it ends within
    // the grace: a backend that ends on its failed write gets to clean up before the next transfer.
    #[tokio::test(flavor = "current_thread")]
    async fn the_next_transfer_waits_for_an_aborted_call_that_ends_within_the_grace() {
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let (release, released) = oneshot::channel::<()>();
        let ended = Arc::new(AtomicBool::new(false));
        let call = tokio::spawn({
            let ended = Arc::clone(&ended);
            async move {
                released.await.unwrap();
                ended.store(true, Ordering::Relaxed);
            }
        });
        let calls = AbortedBackendCalls::default();
        calls.keep(AbortedBackendCall::new(call));
        let (_handle, mut abort) = transfer_handle(2, true);

        let settled = tokio::time::timeout(PATIENCE, async {
            tokio::join!(calls.settle(&logger, &mut abort), async { release.send(()).unwrap() })
        })
        .await;
        let (settled, ()) = settled.expect("the call was not settled in time");
        assert_eq!(settled, Settled::Done);
        assert!(ended.load(Ordering::Relaxed), "the call was cancelled rather than waited for");
    }

    // ABOR for a transfer that waits for the backend call of an aborted one is answered at once, not once
    // that call ends or its grace runs out. The call is kept again with the deadline it had, so a client
    // that aborts transfer after transfer does not extend its grace, and the next transfer settles it.
    #[tokio::test(flavor = "current_thread")]
    async fn abor_while_waiting_for_an_aborted_call_keeps_the_call_and_its_deadline() {
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let call = AbortedBackendCall::new(tokio::spawn(std::future::pending::<()>()));
        let deadline = call.deadline;
        let calls = AbortedBackendCalls::default();
        calls.keep(call);
        let (handle, mut abort) = transfer_handle(2, true);

        let settled = tokio::time::timeout(ABORTED_CALL_GRACE / 2, async {
            tokio::join!(calls.settle(&logger, &mut abort), async { handle.abort() })
        })
        .await;
        let (settled, ()) = settled.expect("the ABOR waited for the aborted call");
        assert_eq!(settled, Settled::Aborted);
        let kept = calls.take().expect("the aborted call was not kept again");
        assert!(!kept.cancel.is_finished(), "the aborted call was cancelled");
        assert_eq!(kept.deadline, deadline, "the aborted call got a new grace");
    }

    // A call kept once the control loop has ended is cancelled at once: the transfer the loop's end aborts
    // keeps its call only after the loop is gone, and with no transfer left to settle it, it would run until
    // the session itself is freed, which a task holding the session (a PORT still connecting) delays.
    #[tokio::test(flavor = "current_thread")]
    async fn a_call_kept_after_the_control_loop_ended_is_cancelled_at_once() {
        let calls = AbortedBackendCalls::default();
        drop(CancelAbortedCallOnExit(calls.clone()));
        let call = tokio::spawn(std::future::pending::<()>());
        let cancel = call.abort_handle();

        calls.keep(AbortedBackendCall::new(call));
        assert!(calls.take().is_none(), "the call was kept after the control loop ended");
        let cancelled = tokio::time::timeout(PATIENCE, async {
            while !cancel.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(cancelled.is_ok(), "the call kept after the control loop ended still runs");
    }
}
