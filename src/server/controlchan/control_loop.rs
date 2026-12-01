use crate::server::switchboard::SocketAddrPair;
use crate::{
    auth::{AuthenticationPipeline, UserDetail},
    metrics::MetricsMiddleware,
    notification::{DataListener, PresenceListener},
    options::ActivePassiveMode,
    server::{
        Event, Session, SessionState,
        chancomms::{ControlChanMsg, SwitchboardMessage, SwitchboardSender},
        controlchan::{
            Reply, ReplyCode,
            active_passive::ActivePassiveEnforcerMiddleware,
            auth::AuthMiddleware,
            codecs::FtpCodec,
            command::Command,
            commands::{self, AuthParam, passive_common::ClosePassiveListenerOnExit},
            error::ControlChanError,
            error::ControlChanErrorKind,
            ftps::{FtpsControlChanEnforcerMiddleware, FtpsDataChanEnforcerMiddleware},
            handler::{CommandContext, CommandHandler},
            log::LoggingMiddleware,
            middleware::ControlChanMiddleware,
            notify::EventDispatcherMiddleware,
        },
        datachan::{CancelAbortedCallOnExit, DataTimeouts, abor_reply},
        failed_logins::FailedLoginsCache,
        ftpserver::options::{FtpsRequired, PassiveHost, SiteCommandHandler, SiteMd5},
        session::SharedSession,
        shutdown,
        tls::FtpsConfig,
    },
    storage::{Error, ErrorKind, Metadata, StorageBackend},
};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use rustls::ServerConnection;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    ops::RangeInclusive,
    pin::Pin,
    sync::{Arc, PoisonError},
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{
        Mutex,
        mpsc::{Receiver, Sender, channel},
        oneshot,
    },
    task::JoinHandle,
    time::Instant,
};
use tokio_util::codec::{Decoder, Framed};

trait AsyncReadAsyncWriteSendUnpin: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadAsyncWriteSendUnpin for T {}

type ControlChannel = Framed<Box<dyn AsyncReadAsyncWriteSendUnpin>, FtpCodec>;

/// The control connection's TCP stream, read until the socket would block.
///
/// A client may send ABOR as TCP urgent data. Linux ends a read just before the urgent byte when
/// it has read bytes in front of it, so a line sent urgent in one piece (Python's ftplib sends
/// `ABOR\r\n` so) arrives in two reads. Tokio's own read takes a short read for a drained socket
/// and waits for the next readiness event; when the urgent byte is the last one the client sent,
/// that event never comes and ABOR is never answered. This stream keeps reading while the socket
/// has bytes, so a short read costs one more read instead of a stall.
///
/// It records in `progress` when the socket last accepted bytes written to it, which bounds a write of
/// replies by the time it makes no progress rather than by its length. It sits under TLS, so that the
/// bytes counted are the ones the client's reads make room for, after the upgrade too.
struct ControlStream {
    stream: TcpStream,
    progress: WriteProgress,
}

/// When the control connection's socket last accepted bytes written to it.
#[derive(Clone)]
struct WriteProgress(Arc<std::sync::Mutex<Instant>>);

impl WriteProgress {
    fn new() -> Self {
        WriteProgress(Arc::new(std::sync::Mutex::new(Instant::now())))
    }

    fn last(&self) -> Instant {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the progress a write's result shows: some bytes accepted.
    fn record(&self, written: &Poll<io::Result<usize>>) {
        if matches!(written, Poll::Ready(Ok(n)) if *n > 0) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        }
    }
}

/// Writes `replies` to the control connection, giving up once the write has made no progress, the socket
/// accepting none of its bytes, for `stall`. `None` when it gave up.
///
/// A client that stops reading its control connection blocks the write once the socket's buffers are full.
/// The loop reads nothing and runs no idle timer during the write, and a passive port's wait starts only
/// once its reply is written, so without a bound such a session, and its passive port, would stay open for
/// good. The bound is on the time without progress, not on the write's length: a client that reads a long
/// reply, such as a listing sent over the control connection, slowly but steadily is not cut off.
async fn write_replies<S>(sink: &mut S, replies: impl Iterator<Item = Reply>, progress: &WriteProgress, stall: Duration) -> Option<Result<(), S::Error>>
where
    S: futures_util::Sink<Reply> + Unpin,
{
    let started = Instant::now();
    let mut replies = futures_util::stream::iter(replies.map(Ok));
    let mut send = std::pin::pin!(sink.send_all(&mut replies));
    let mut sent = tokio::time::timeout_at(started + stall, &mut send).await;
    while sent.is_err() {
        let deadline = progress.last().max(started) + stall;
        if deadline <= Instant::now() {
            return None;
        }
        sent = tokio::time::timeout_at(deadline, &mut send).await;
    }
    sent.ok()
}

impl AsyncRead for ControlStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let stream = &self.get_mut().stream;
        let mut read: io::Result<usize> = Err(io::ErrorKind::WouldBlock.into());
        while matches!(&read, Err(err) if err.kind() == io::ErrorKind::WouldBlock) {
            ready!(stream.poll_read_ready(cx))?;
            read = stream.try_read(buf.initialize_unfilled());
        }
        buf.advance(read?);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ControlStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.progress.record(&written);
        written
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.progress.record(&written);
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Runs the server side of the TLS handshake on the control connection after the 234 reply to
/// `AUTH TLS`. Returns the secured connection and the client's certificate chain, if it sent one.
///
/// Bytes the client sent after the `AUTH TLS` line that the codec has already read (the start of
/// the handshake, sent together with the command) are handed to the TLS acceptor, not dropped.
async fn accept_tls(
    channel: ControlChannel,
    ftps_config: &FtpsConfig,
) -> std::io::Result<(Box<dyn AsyncReadAsyncWriteSendUnpin>, Option<Vec<unftp_core::auth::ClientCert>>)> {
    let acceptor: tokio_rustls::TlsAcceptor = match ftps_config {
        FtpsConfig::On { tls_config } => tls_config.clone().into(),
        _ => panic!("Could not create TLS acceptor. Illegal program state"),
    };
    let parts = channel.into_parts();
    if parts.read_buf.is_empty() {
        Ok(secured(acceptor.accept(parts.io).await?))
    } else {
        let (read, write) = tokio::io::split(parts.io);
        let io = tokio::io::join(std::io::Cursor::new(parts.read_buf).chain(read), write);
        Ok(secured(acceptor.accept(io).await?))
    }
}

fn secured<IO>(stream: tokio_rustls::server::TlsStream<IO>) -> (Box<dyn AsyncReadAsyncWriteSendUnpin>, Option<Vec<unftp_core::auth::ClientCert>>)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let connection: &ServerConnection = stream.get_ref().1;
    let cert_chain = connection
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| unftp_core::auth::ClientCert(c.as_ref().to_vec())).collect());
    (Box::new(stream), cert_chain)
}

#[derive(Debug, Clone)]
pub struct Config<Storage, User>
where
    Storage: StorageBackend<User>,
    User: UserDetail,
{
    pub storage: Storage,
    pub greeting: &'static str,
    pub help_text: Option<Arc<[String]>>,
    pub auth_pipeline: Arc<AuthenticationPipeline<User>>,
    pub passive_ports: RangeInclusive<u16>,
    pub passive_host: PassiveHost,
    pub ftps_config: FtpsConfig,
    pub collect_metrics: bool,
    pub idle_session_timeout: Duration,
    pub data_timeouts: DataTimeouts,
    pub ftps_control_handshake_timeout: Duration,
    pub logger: slog::Logger,
    pub ftps_required_control_chan: FtpsRequired,
    pub ftps_required_data_chan: FtpsRequired,
    pub site_md5: SiteMd5,
    pub site_handlers: Arc<HashMap<String, Arc<dyn SiteCommandHandler<Storage, User>>>>,
    pub data_listener: Arc<dyn DataListener>,
    pub presence_listener: Arc<dyn PresenceListener>,
    pub active_passive_mode: ActivePassiveMode,
    pub binder: Arc<std::sync::Mutex<Option<Box<dyn crate::options::Binder>>>>,
}

/// Does TCP processing when an FTP client connects
#[tracing_attributes::instrument]
pub(crate) async fn spawn<Storage, User>(
    config: Config<Storage, User>,
    tcp_stream: TcpStream,
    control_connection: Option<SocketAddrPair>,
    switchboard_msg_tx: Option<SwitchboardSender<Storage, User>>,
    mut shutdown: shutdown::Listener,
    failed_logins: Option<Arc<FailedLoginsCache>>,
) -> Result<JoinHandle<()>, ControlChanError>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    let Config {
        storage,
        auth_pipeline,
        passive_ports,
        passive_host,
        ftps_config,
        ftps_required_control_chan,
        ftps_required_data_chan,
        collect_metrics,
        idle_session_timeout,
        data_timeouts,
        ftps_control_handshake_timeout,
        logger,
        site_md5: sitemd5,
        site_handlers,
        help_text,
        data_listener,
        presence_listener,
        active_passive_mode,
        binder,
        ..
    } = config;

    let tls_configured = matches!(ftps_config, FtpsConfig::On { .. });
    let storage_features = storage.supported_features();
    let (control_msg_tx, mut control_msg_rx): (Sender<ControlChanMsg>, Receiver<ControlChanMsg>) = channel(1);
    let local_addr = tcp_stream.local_addr()?;
    let mut session: Session<Storage, User> = Session::new(Arc::new(storage), tcp_stream.peer_addr()?)
        .ftps(ftps_config.clone())
        .metrics(collect_metrics)
        .control_msg_tx(control_msg_tx.clone())
        .data_timeouts(data_timeouts)
        .control_connection(control_connection)
        .failed_logins(failed_logins)
        .shutdown_hold(shutdown.hold());
    if let Some(b) = binder.lock().unwrap().take() {
        session = session.binder(b);
    }

    let mut logger = logger.new(
        slog::o!("trace-id" => format!("{}", session.trace_id), "source" => format!("{}", session.control_connection.map(|p| p.source).unwrap_or(session.source))),
    );

    // A client may send ABOR as TCP urgent data: Python's ftplib sends the whole `ABOR\r\n` urgent,
    // lftp the DM byte of the Telnet Synch before it. Without SO_OOBINLINE the receiving stack takes
    // the last urgent byte out of the stream (Linux does), which leaves ABOR without its '\n' or a
    // stray IAC before it. With it, the bytes stay in order in the stream (RFC 6093 asks for this),
    // where the codec reads the line and drops the Telnet commands.
    let oob_inline = socket2::SockRef::from(&tcp_stream).set_out_of_band_inline(true);
    if let Err(err) = oob_inline {
        slog::warn!(logger, "Could not keep urgent data in the control connection's stream: {}", err);
    }

    let aborted_calls = session.aborted_calls.clone();
    let passive_listener = session.passive_listener.clone();
    let shared_session: SharedSession<Storage, User> = Arc::new(Mutex::new(session));

    let event_chain = PrimaryEventHandler {
        logger: logger.clone(),
        session: shared_session.clone(),
        auth_pipeline: auth_pipeline.clone(),
        tls_configured,
        passive_ports,
        passive_host,
        tx_control_chan: control_msg_tx,
        local_addr,
        storage_features,
        tx_proxy_loop: switchboard_msg_tx.clone(),
        sitemd5,
        site_handlers,
        help_text,
    };

    let event_chain = EventDispatcherMiddleware::new(data_listener, presence_listener, event_chain);

    let event_chain = ActivePassiveEnforcerMiddleware {
        mode: active_passive_mode,
        next: event_chain,
    };

    let event_chain = AuthMiddleware {
        session: shared_session.clone(),
        next: event_chain,
    };

    let event_chain = FtpsControlChanEnforcerMiddleware {
        session: shared_session.clone(),
        ftps_requirement: ftps_required_control_chan,
        next: event_chain,
    };

    let event_chain = FtpsDataChanEnforcerMiddleware {
        session: shared_session.clone(),
        ftps_requirement: ftps_required_data_chan,
        next: event_chain,
    };

    let event_chain = LoggingMiddleware {
        logger: logger.clone(),
        sequence_nr: 0,
        next: event_chain,
    };

    let mut event_chain = MetricsMiddleware {
        collect_metrics,
        next: event_chain,
    };

    let codec = FtpCodec::new();
    let write_progress = WriteProgress::new();
    let control_stream = ControlStream {
        stream: tcp_stream,
        progress: write_progress.clone(),
    };
    let cmd_and_reply_stream: Framed<Box<dyn AsyncReadAsyncWriteSendUnpin>, FtpCodec> = codec.framed(Box::new(control_stream));
    let (mut reply_sink, mut command_source) = cmd_and_reply_stream.split();

    reply_sink.send(Reply::new(ReplyCode::ServiceReady, config.greeting)).await?;
    reply_sink.flush().await?;

    let jh = tokio::spawn(async move {
        // The control channel event loop
        slog::info!(logger, "Starting control loop");
        let _cancel_aborted_call = CancelAbortedCallOnExit(aborted_calls);
        // Dropped in the reverse order: the session's transfer is ended first, then its passive port closed.
        let _close_passive_listener = ClosePassiveListenerOnExit(passive_listener);
        let _abort_transfer = AbortTransferOnExit(shared_session.clone());
        // The commands read while a transfer is in progress that would be answered before the transfer,
        // out of the order the client sent them in, in the order they were read. They wait here until the
        // transfer's final reply is written, and are then handled one a round, as if read then; the end of
        // the control connection read behind them waits its turn too. The control connection is read on
        // meanwhile, so that an ABOR or a STAT sent behind them is answered at once, until
        // `HELD_COMMANDS` wait or the last one read is one after which nothing more is read.
        let mut held: VecDeque<Result<Event, ControlChanError>> = VecDeque::new();
        // The replies to a command read while a transfer command waited for its data connection, when the
        // client opened the connection while the command was handled. They are written after the
        // transfer's final reply and the ABORs' 226, as if the command had been read during the transfer,
        // and before the replies to the commands held meanwhile, which were read after it. A command whose
        // handler answers later, through the control channel's messages (SIZE, MDTM and the like), is
        // caught as its reply arrives: every command read during a transfer but ABOR and STAT without a
        // path waits for the transfer's end, and those two are answered by their handlers, so a reply that
        // arrives as a message during a transfer belongs to a command read before the transfer started.
        // For one read while the transfer command waited for its data connection, that is the order the
        // client sent them in. One the client sent before the transfer command, such as a slow SIZE
        // pipelined with a RETR, should be answered before the 150, and is answered after the 226 instead.
        let mut replies_after_transfer: Vec<Reply> = Vec::new();
        // Told once the replies held in `replies_after_transfer` are written, as `Session::reply_written`
        // is once the reply it was left for is.
        let mut told_after_transfer: Vec<oneshot::Sender<()>> = Vec::new();
        // The messages the last command's handler left for the loop in the session, handled one a round
        // before anything else, as a message the handler had sent through the control channel would be.
        let mut handler_msgs: VecDeque<ControlChanMsg> = VecDeque::new();
        loop {
            let handler_msg = handler_msgs.pop_front();
            // The transfer that waited for its data connection as the command handled in this round was read.
            let mut queued_at_read: Option<u64> = None;
            // The first held command, once it waits for the session's transfer no more.
            let mut released: Option<Result<Event, ControlChanError>> = None;
            if handler_msg.is_none() && !held.is_empty() {
                let session = shared_session.lock().await;
                let release = held.front().is_some_and(|first| !held_for_the_transfer(&session, first));
                if release {
                    released = held.pop_front();
                    queued_at_read = session.queued_transfer_id();
                }
            }
            let incoming = if handler_msg.is_some() {
                handler_msg.map(|msg| Ok(Event::InternalMsg(msg)))
            } else if released.is_some() {
                released
            } else {
                let mut timeout_delay = Box::pin(tokio::time::sleep(idle_session_timeout));
                let read_on = held.len() < HELD_COMMANDS && !held.back().is_some_and(ends_reading);
                tokio::select! {
                    // A transfer's reply already waiting goes out before a command read at the same
                    // moment is handled, as the command may well have been sent after the reply's
                    // transfer ended.
                    biased;
                    Some(msg) = control_msg_rx.recv() => Some(Ok(Event::InternalMsg(msg))),
                    cmd = command_source.next(), if read_on => {
                        match cmd {
                            Some(cmd_result) => {
                                let incoming = cmd_result.flatten().map(Event::Command);
                                let session = shared_session.lock().await;
                                // Held when commands read before it are, too, so that it keeps its place, but
                                // for ABOR and STAT while the transfer holds the commands back.
                                let hold = match transfer_holds_commands(&session, &held) {
                                    true => !answered_during_a_transfer(&session, &incoming),
                                    false => !held.is_empty() || held_for_the_transfer(&session, &incoming),
                                };
                                if hold {
                                    held.push_back(incoming);
                                    None
                                } else {
                                    queued_at_read = session.queued_transfer_id();
                                    Some(incoming)
                                }
                            }
                            None if held.is_empty() => {
                                slog::info!(logger, "Control connection was closed.");
                                Some(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop)))
                            }
                            // A client may send QUIT during a transfer and close its end of the control
                            // connection at once, waiting for the replies: the session ends once the
                            // commands held before the end have been answered.
                            None => {
                                slog::info!(logger, "Control connection was closed; answering the commands held until the transfer ends first.");
                                held.push_back(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop)));
                                None
                            }
                        }
                    },
                    _ = &mut timeout_delay => {
                        let session = shared_session.lock().await;
                        // A QUIT waiting for a transfer still waiting for its data connection is no idle
                        // session either: the transfer gets its 425 once that wait runs out, then the QUIT
                        // its 221.
                        match transfer_holds_commands(&session, &held) {
                            true => None,
                            false => Some(Err(ControlChanError::new(ControlChanErrorKind::ControlChannelTimeout)))
                        }
                    },
                    _ = shutdown.listen() => {
                        slog::info!(logger, "Closing open control connection because of shutdown signal");
                        // The loop ends at once, aborting a transfer in progress as any end of the control
                        // connection does. An upload already read to its end is not cut short by that: its
                        // transfer's shutdown hold keeps the shutdown waiting, within its grace period, until
                        // the backend has stored it. Any other transfer is cut short, so waiting for it here
                        // would only hold the shutdown up.
                        Some(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop)))
                    }
                }
            };
            // A transfer ends, as far as the session is concerned, as its final reply is written, and the
            // ABORs it received are answered right after that reply (RFC 959, section 4.1.3), so that no
            // command is handled in between.
            let (incoming, replies_after, told_after, transfer_reply) = match incoming {
                Some(Ok(Event::InternalMsg(ControlChanMsg::TransferEnded { id, reply }))) => {
                    let ended = shared_session.lock().await.end_transfer(id);
                    let mut replies_after = vec![abor_reply(); ended.unwrap_or(0)];
                    let mut told_after = Vec::new();
                    if ended.is_some() {
                        replies_after.append(&mut replies_after_transfer);
                        told_after.append(&mut told_after_transfer);
                    }
                    (Some(Ok(Event::InternalMsg(*reply))), replies_after, told_after, true)
                }
                incoming => (incoming, Vec::new(), Vec::new(), false),
            };
            match incoming {
                None => {} // Loop again
                Some(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop))) => {
                    let _ = event_chain.handle(Event::InternalMsg(ControlChanMsg::ExitControlLoop)).await;
                    if let Some(tx) = switchboard_msg_tx
                        && let Err(err) = tx.send(SwitchboardMessage::CloseDataPortCommand(shared_session.clone())).await
                    {
                        slog::warn!(logger, "Could not send CloseDataPortCommand to channel: {}", err);
                        return;
                    };
                    slog::debug!(logger, "Exiting control loop");
                    return;
                }
                Some(Ok(event)) => {
                    if let Event::Command(Command::User { username }) = &event {
                        let s: String = String::from_utf8_lossy(username).into();
                        logger = logger.new(slog::o!("username" => s));
                    }

                    let auth_tls = matches!(event, Event::Command(Command::Auth { protocol: AuthParam::Tls }));
                    // ABOR and STAT without a path are answered during a transfer anyway, and the TLS
                    // handshake follows the reply to AUTH TLS at once.
                    let answered_anyway = auth_tls || matches!(event, Event::Command(Command::Abor | Command::Stat { path: None }));
                    let waits_for_transfer = queued_at_read.filter(|_| !answered_anyway);
                    let late_reply = !transfer_reply && matches!(event, Event::InternalMsg(_));

                    // TODO: Handle Event::InternalMsg(InternalMsg::PlaintextControlChannel)

                    let handle_result = match event_chain.handle(event).await {
                        Err(e) => Err(e),
                        Ok(reply) => {
                            let start_tls = auth_tls
                                && matches!(
                                    reply,
                                    Reply::CodeAndMsg {
                                        code: ReplyCode::AuthOkayNoDataNeeded,
                                        ..
                                    }
                                );
                            let (replies_first, replies_owed_after, told, after_transfer) = {
                                let mut session = shared_session.lock().await;
                                let connected_since = waits_for_transfer.is_some() && session.transfer_in_progress_id() == waits_for_transfer;
                                let after_transfer = connected_since || (late_reply && session.transfer_in_progress());
                                handler_msgs.extend(session.loop_msgs.drain(..));
                                let told = std::mem::take(&mut session.reply_written).into_iter().chain(told_after);
                                let (replies_first, replies_owed_after) = session.take_replies_around();
                                (replies_first, replies_owed_after, told, after_transfer)
                            };
                            let replies = replies_first
                                .into_iter()
                                .chain(std::iter::once(reply))
                                .chain(replies_owed_after)
                                .chain(replies_after);
                            // A handler's `Session::when_reply_written` is told only here, after its reply is
                            // written, and for a reply held until the transfer ends, only once that is written
                            // too: a passive port's wait runs from then. No test tells this from a signal given
                            // as the handler returns. A reply is held only when the client opens a transfer's
                            // data connection while the PASV or EPSV is handled, a race a test cannot set up;
                            // for a reply written at once, a signal given before the write would come only the
                            // write's duration early, too little for a test to see. The unit tests of the
                            // passive commands pin that the wait runs from the signal, not when it is given.
                            if after_transfer {
                                replies_after_transfer.extend(replies);
                                told_after_transfer.extend(told);
                                Ok(start_tls)
                            } else {
                                // A session whose client reads none of its replies for the idle session
                                // timeout ends, and its passive port with it.
                                let sent = write_replies(&mut reply_sink, replies, &write_progress, idle_session_timeout).await;
                                let Some(sent) = sent else {
                                    slog::warn!(
                                        logger,
                                        "Closing control connection: the client read none of the replies for {:?}",
                                        idle_session_timeout
                                    );
                                    return;
                                };
                                for written in told {
                                    // A passive port whose wait has ended listens no more.
                                    let _ = written.send(());
                                }
                                sent.map(|()| start_tls)
                            }
                        }
                    };

                    match handle_result {
                        Err(chan_err) => {
                            slog::warn!(logger, "Event handler chain error: {:?}. Closing control connection", chan_err);
                            return;
                        }
                        Ok(false) => {}
                        Ok(true) => {
                            // The 234 reply to AUTH TLS is out and the client starts the TLS
                            // handshake right after reading it, so TLS starts here, before
                            // anything else is read from the plain connection.
                            slog::info!(logger, "Upgrading control channel to TLS");
                            let channel = reply_sink.reunite(command_source).expect("halves of the same control channel");
                            // Bounded: no command is read during the handshake, so nothing else would end
                            // the session of a client that never ends it.
                            let accepted = tokio::time::timeout(ftps_control_handshake_timeout, accept_tls(channel, &ftps_config)).await;
                            let (io, cert_chain) = match accepted {
                                Ok(Ok(accepted)) => accepted,
                                Ok(Err(err)) => {
                                    slog::warn!(logger, "Closing control channel. Could not upgrade to TLS: {}", err);
                                    return;
                                }
                                Err(_) => {
                                    slog::warn!(
                                        logger,
                                        "Closing control channel. The TLS handshake after AUTH TLS did not end within {:?}",
                                        ftps_control_handshake_timeout
                                    );
                                    return;
                                }
                            };
                            if cert_chain.is_some() {
                                shared_session.lock().await.cert_chain = cert_chain;
                            }
                            let (sink, src) = FtpCodec::new().framed(io).split();
                            reply_sink = sink;
                            command_source = src;

                            if let Err(chan_err) = event_chain.handle(Event::InternalMsg(ControlChanMsg::SecureControlChannel)).await {
                                slog::warn!(logger, "Event handler chain error: {:?}. Closing control connection", chan_err);
                                return;
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    let (reply, close_connection) = handle_control_channel_error(logger.clone(), e);
                    // Replies owed to earlier commands, such as the 425 of a transfer whose data
                    // connection never opened, keep their place ahead of this one.
                    let replies_first = std::mem::take(&mut shared_session.lock().await.replies_first);
                    let replies = replies_first.into_iter().chain(std::iter::once(reply));
                    let result = write_replies(&mut reply_sink, replies, &write_progress, idle_session_timeout).await;
                    if !matches!(result, Some(Ok(()))) {
                        slog::warn!(logger, "Could not send error reply to client");
                        return;
                    }
                    if close_connection {
                        return;
                    }
                }
            }
        }
    });

    Ok(jh)
}

/// Ends the session's transfer as the control loop ends, whichever way it ends: QUIT, the end of the control
/// connection, the idle timeout, an error that closes the connection, a failed handler, the server's
/// shutdown, or a panic. See [`Session::abort_transfer_on_exit`].
struct AbortTransferOnExit<Storage, User>(SharedSession<Storage, User>)
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata;

impl<Storage, User> Drop for AbortTransferOnExit<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    fn drop(&mut self) {
        let locked = self.0.try_lock();
        if let Ok(mut session) = locked {
            session.abort_transfer_on_exit();
            return;
        }
        // Another task holds the session for a moment, such as a data connection being taken up: the
        // transfer is ended once it lets go. A runtime that is gone takes the session's tasks with it.
        let session = Arc::clone(&self.0);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { session.lock().await.abort_transfer_on_exit() });
        }
    }
}

/// Tells if a command read while a transfer is in progress is handled at once rather than after the
/// transfer: ABOR, and STAT without a path, which RFC 959 (section 4.1.3) lets the client send during a
/// transfer to learn its status. Any other reply sent then would come before the transfer's final reply,
/// where a client reading replies in order takes it for that final reply. That holds for STAT with a
/// path too, the listing RFC 959 gives "between file transfers", for NOOP, a keep-alive whose reply does
/// not matter while the transfer itself keeps the connection busy, and for QUIT, after which the
/// connection is to stay open for the transfer's reply (RFC 959, section 4.1.1). ABOR and STAT are
/// answered at once behind held commands too, ahead of them: the ABOR's 226 follows the 426 of the
/// transfer it aborts, and the replies to the commands held before it come after that.
///
/// Only the first ABOR of a transfer goes ahead. One behind it waits for the transfer's end like any other
/// command and is then answered as an ABOR with no transfer in progress, still with one 226 of its own in
/// the order it was sent. Counted for the transfer instead, each would cost the session a reply kept until
/// the transfer ends, and a client that streams ABOR while the backend finishes an upload would grow that
/// without bound; held, they fill `HELD_COMMANDS` and the control connection is read no further.
fn answered_during_a_transfer<Storage, User>(session: &Session<Storage, User>, incoming: &Result<Event, ControlChanError>) -> bool
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    match incoming {
        Ok(Event::Command(Command::Abor)) => session.transfer.as_ref().is_none_or(|transfer| transfer.aborts() == 0),
        Ok(Event::Command(Command::Stat { path: None })) => true,
        _ => false,
    }
}

/// The most commands read during a transfer that wait for its end. Once that many wait, the control
/// connection is read no further until the transfer has ended and they are handled: a client that keeps
/// sending fills its connection's buffers, not the server's memory. An ABOR it sends behind them is read
/// only then, and finds no transfer to abort. A client that pipelines a few commands behind a transfer,
/// such as the PASV of its next transfer, stays well below it.
const HELD_COMMANDS: usize = 16;

/// Tells if nothing is to be read behind `held`, a command held until the transfer ends: the end of the
/// control connection, an error whose reply closes it, and AUTH, which the client's TLS handshake follows
/// once it is answered.
fn ends_reading(held: &Result<Event, ControlChanError>) -> bool {
    match held {
        Ok(Event::Command(Command::Auth { .. })) | Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop)) => true,
        Ok(_) => false,
        Err(err) => closes_connection(err),
    }
}

/// Tells if `incoming`, a command read or held, is to wait for the session's transfer to end: any but ABOR
/// and STAT without a path while the transfer is in progress ([`answered_during_a_transfer`]), and QUIT
/// while a transfer command waits for its data connection too.
///
/// RFC 959, section 4.1.1: QUIT "terminates a USER and if file transfer is not in progress, the server
/// closes the control connection. If file transfer is in progress, the connection will remain open for
/// result response and the server will then close it." A transfer command answered with 150 has been
/// accepted, and a client may well send QUIT right behind it, before it opens the data connection, or
/// before the server's PORT connection opens; a QUIT held during an earlier transfer is released right
/// behind the next transfer command held with it, before the client can open that command's data
/// connection. The QUIT waits for that transfer to run and end, or for its data connection to be given
/// up, with 425, as the client does not open it in time.
fn held_for_the_transfer<Storage, User>(session: &Session<Storage, User>, incoming: &Result<Event, ControlChanError>) -> bool
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    match incoming {
        Ok(Event::Command(Command::Quit)) => session.transfer.is_some(),
        incoming => session.transfer_in_progress() && !answered_during_a_transfer(session, incoming),
    }
}

/// Tells if the session's transfer holds back every command read now but ABOR and STAT without a path:
/// while it is in progress, and while its command waits for the data connection with a QUIT waiting for
/// it first in `held`. ABOR then aborts the transfer the QUIT waits for, at once. The idle timeout does not
/// run meanwhile.
fn transfer_holds_commands<Storage, User>(session: &Session<Storage, User>, held: &VecDeque<Result<Event, ControlChanError>>) -> bool
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    let quit_waits = held.front().is_some_and(|first| matches!(first, Ok(Event::Command(Command::Quit))));
    session.transfer_in_progress() || (quit_waits && session.queued_transfer_id().is_some())
}

/// The reply to a storage backend's error: its kind's code, with the text the backend set
/// (`Error::with_reply_text`), else the kind's fixed text.
pub(crate) fn storage_error_reply(error: &Error) -> Reply {
    let (code, fixed) = match error.kind() {
        ErrorKind::ExceededStorageAllocationError => (ReplyCode::ExceededStorageAllocation, "Exceeded storage allocation"),
        ErrorKind::FileNameNotAllowedError => (ReplyCode::BadFileName, "File name not allowed"),
        ErrorKind::InsufficientStorageSpaceError => (ReplyCode::OutOfSpace, "Insufficient storage space"),
        ErrorKind::LocalError => (ReplyCode::LocalError, "Local error"),
        ErrorKind::PageTypeUnknown => (ReplyCode::PageTypeUnknown, "Page type unknown"),
        ErrorKind::TransientFileNotAvailable => (ReplyCode::TransientFileError, "File not found"),
        ErrorKind::PermanentFileNotAvailable => (ReplyCode::FileError, "File not found"),
        ErrorKind::PermanentDirectoryNotAvailable => (ReplyCode::FileError, "Directory not found"),
        ErrorKind::PermanentDirectoryNotEmpty => (ReplyCode::FileError, "Directory not empty"),
        ErrorKind::PermissionDenied => (ReplyCode::FileError, "Permission denied"),
        ErrorKind::CommandNotImplemented => (ReplyCode::CommandNotImplemented, "Command not implemented"),
        ErrorKind::ConnectionClosed => (ReplyCode::ConnectionClosed, "Connection closed"),
    };
    Reply::new(code, error.reply_text().unwrap_or(fixed))
}

// gets the reply to be sent to the client and tells if the connection should be closed.
fn handle_control_channel_error(logger: slog::Logger, error: ControlChanError) -> (Reply, bool) {
    slog::warn!(logger, "Control channel error: {:?}", error);
    let reply = match error.kind() {
        ControlChanErrorKind::UnknownCommand { .. } => Reply::new(ReplyCode::CommandSyntaxError, "Command not implemented"),
        ControlChanErrorKind::Utf8Error => Reply::new(ReplyCode::CommandSyntaxError, "Invalid UTF8 in command"),
        ControlChanErrorKind::InvalidCommand => Reply::new(ReplyCode::ParameterSyntaxError, "Invalid Parameter"),
        ControlChanErrorKind::CommandLineTooLong => Reply::new(ReplyCode::CommandSyntaxError, "Command line too long"),
        // RFC 959, section 4.2: "421 Service not available, closing control connection. This may be a
        // reply to any command if the service knows it must shut down." 221 is the reply to QUIT.
        ControlChanErrorKind::ControlChannelTimeout => Reply::new(ReplyCode::ServiceNotAvailable, "Session timed out. Closing control connection"),
        _ => Reply::new(ReplyCode::LocalError, "Unknown internal server error, please try again later"),
    };
    (reply, closes_connection(&error))
}

/// Tells if the reply to `error` closes the control connection: every error's does but an unknown command's
/// and an invalid parameter's.
fn closes_connection(error: &ControlChanError) -> bool {
    !matches!(error.kind(), ControlChanErrorKind::UnknownCommand { .. } | ControlChanErrorKind::InvalidCommand)
}

#[derive(Debug)]
struct PrimaryEventHandler<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    logger: slog::Logger,
    session: SharedSession<Storage, User>,
    auth_pipeline: Arc<AuthenticationPipeline<User>>,
    tls_configured: bool,
    passive_ports: RangeInclusive<u16>,
    passive_host: PassiveHost,
    tx_control_chan: Sender<ControlChanMsg>,
    local_addr: SocketAddr,
    storage_features: u32,
    tx_proxy_loop: Option<SwitchboardSender<Storage, User>>,
    sitemd5: SiteMd5,
    site_handlers: Arc<HashMap<String, Arc<dyn SiteCommandHandler<Storage, User>>>>,
    help_text: Option<Arc<[String]>>,
}

impl<Storage, User> PrimaryEventHandler<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    #[tracing_attributes::instrument]
    async fn handle_internal_msg(&self, msg: ControlChanMsg) -> Result<Reply, ControlChanError> {
        use self::ControlChanMsg::*;
        use SessionState::*;

        match msg {
            NotFound => Ok(Reply::new(ReplyCode::FileError, "File not found")),
            PermissionDenied => Ok(Reply::new(ReplyCode::FileError, "Permision denied")),
            SentData { .. } => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Successfully sent")),
            ConnectionReset => Ok(Reply::new(ReplyCode::ConnectionClosed, "Datachannel unexpectedly closed")),
            WrittenData { .. } => Ok(Reply::new(ReplyCode::ClosingDataConnection, "File successfully written")),
            DataConnectionClosedAfterStor => Ok(Reply::new(ReplyCode::FileActionOkay, "unFTP holds your data for you")),
            DirectorySuccessfullyListed => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Listed the directory")),
            DirectoryListFailure => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Failed to list the directory")),
            CwdSuccess => Ok(Reply::new(ReplyCode::FileActionOkay, "Successfully changed working directory")),
            DelFileSuccess { .. } | RmDirSuccess { .. } => Ok(Reply::new(ReplyCode::FileActionOkay, "Successfully removed")),
            DelFail => Ok(Reply::new(ReplyCode::TransientFileError, "Failed to delete the file")),
            ExitControlLoop => Ok(Reply::none()),
            SecureControlChannel => {
                let mut session = self.session.lock().await;
                session.cmd_tls = true;
                Ok(Reply::none())
            }
            PlaintextControlChannel => {
                let mut session = self.session.lock().await;
                session.cmd_tls = false;
                Ok(Reply::none())
            }
            MkDirSuccess { path } => Ok(Reply::new_with_string(ReplyCode::DirCreated, path)),
            MkdirFail => Ok(Reply::new(ReplyCode::FileError, "Failed to create directory")),
            RenameSuccess { .. } => Ok(Reply::new(ReplyCode::FileActionOkay, "Renamed")),
            AuthSuccess { .. } => {
                let mut session = self.session.lock().await;
                session.state = WaitCmd;
                Ok(Reply::new(ReplyCode::UserLoggedIn, "User logged in, proceed"))
            }
            AuthFailed => {
                let mut session = self.session.lock().await;
                session.state = New; // According to RFC 959, a PASS command MUST precede a USER command
                Ok(Reply::new(ReplyCode::NotLoggedIn, "Authentication failed"))
            }
            StorageError(error_type) => Ok(storage_error_reply(&error_type)),
            CommandChannelReply(reply) => Ok(reply),
            // The control loop takes the transfer's reply out of it before the event chain sees it.
            TransferEnded { .. } => Ok(Reply::none()),
            // The control loop writes the session's replies_first ahead of this reply.
            PendingReplies => Ok(Reply::none()),
        }
    }

    #[tracing_attributes::instrument]
    async fn handle_command(&self, cmd: Command) -> Result<Reply, ControlChanError> {
        let args = CommandContext {
            parsed_command: cmd.clone(),
            session: self.session.clone(),
            auth_pipeline: self.auth_pipeline.clone(),
            tls_configured: self.tls_configured,
            passive_ports: self.passive_ports.clone(),
            passive_host: self.passive_host.clone(),
            tx_control_chan: self.tx_control_chan.clone(),
            local_addr: self.local_addr,
            storage_features: self.storage_features,
            tx_prebound_loop: self.tx_proxy_loop.clone(),
            logger: self.logger.clone(),
            sitemd5: self.sitemd5,
            site_handlers: self.site_handlers.clone(),
        };

        let handler: Box<dyn CommandHandler<Storage, User>> = match cmd {
            Command::User { username } => Box::new(commands::User::new(username)),
            Command::Pass { password } => Box::new(commands::Pass::new(password)),
            Command::Syst => Box::new(commands::Syst),
            Command::Stat { path } => Box::new(commands::Stat::new(path)),
            Command::Acct { .. } => Box::new(commands::Acct),
            Command::Type => Box::new(commands::Type),
            Command::Stru { structure } => Box::new(commands::Stru::new(structure)),
            Command::Mode { mode } => Box::new(commands::Mode::new(mode)),
            Command::Help => Box::new(commands::Help::new(self.help_text.clone())),
            Command::Noop => Box::new(commands::Noop),
            Command::Pasv => Box::new(commands::Pasv::new()),
            Command::Epsv => Box::new(commands::Epsv::new()),
            Command::Port { addr } => Box::new(commands::Port::new(addr)),
            Command::Retr { .. } => Box::new(commands::Retr),
            Command::Stor { .. } => Box::new(commands::Stor),
            Command::List { .. } => Box::new(commands::List),
            Command::Nlst { .. } => Box::new(commands::Nlst),
            Command::Feat => Box::new(commands::Feat),
            Command::Pwd => Box::new(commands::Pwd),
            Command::Cwd { path } => Box::new(commands::Cwd::new(path)),
            Command::Cdup => Box::new(commands::Cdup),
            Command::Opts { option } => Box::new(commands::Opts::new(option)),
            Command::Dele { path } => Box::new(commands::Dele::new(path)),
            Command::Rmd { path } => Box::new(commands::Rmd::new(path)),
            Command::Quit => Box::new(commands::Quit),
            Command::Mkd { path } => Box::new(commands::Mkd::new(path)),
            Command::Allo { .. } => Box::new(commands::Allo),
            Command::Abor => Box::new(commands::Abor),
            Command::Stou => Box::new(commands::Stou),
            Command::Rnfr { file } => Box::new(commands::Rnfr::new(file)),
            Command::Rnto { file } => Box::new(commands::Rnto::new(file)),
            Command::Auth { protocol } => Box::new(commands::Auth::new(protocol)),
            Command::Pbsz {} => Box::new(commands::Pbsz),
            Command::Ccc => Box::new(commands::Ccc),
            Command::Prot { param } => Box::new(commands::Prot::new(param)),
            Command::Size { file } => Box::new(commands::Size::new(file)),
            Command::Rest { offset } => Box::new(commands::Rest::new(offset)),
            Command::Mdtm { file } => Box::new(commands::Mdtm::new(file)),
            Command::Md5 { file } => Box::new(commands::Md5::new(file)),
            Command::Mlst { path } => Box::new(commands::Mlst::new(path)),
            Command::Mlsd { .. } => Box::new(commands::Mlsd),
            Command::Appe { .. } => Box::new(commands::Appe),
            Command::Site { command, arguments } => Box::new(commands::Site::new(command, arguments)),
            Command::Other { .. } => return Ok(Reply::new(ReplyCode::CommandSyntaxError, "Command not implemented")),
        };

        handler.handle(args).await
    }
}

#[async_trait]
impl<Storage, User> ControlChanMiddleware for PrimaryEventHandler<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    async fn handle(&mut self, event: Event) -> Result<Reply, ControlChanError> {
        match event {
            Event::Command(cmd) => self.handle_command(cmd).await,
            Event::InternalMsg(msg) => self.handle_internal_msg(msg).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::storage_error_reply;
    use crate::server::controlchan::{Reply, ReplyCode};
    use crate::storage::{Error, ErrorKind};

    #[test]
    fn a_storage_error_is_answered_with_the_text_its_backend_set() {
        let locked = Error::from(ErrorKind::TransientFileNotAvailable).with_reply_text("locked by Olga");
        assert_eq!(storage_error_reply(&locked), Reply::new(ReplyCode::TransientFileError, "locked by Olga"));
        let bare = Error::from(ErrorKind::TransientFileNotAvailable);
        assert_eq!(storage_error_reply(&bare), Reply::new(ReplyCode::TransientFileError, "File not found"));
    }
}
