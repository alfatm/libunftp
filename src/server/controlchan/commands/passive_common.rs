//! Contains shared code for the PASV and EPSV commands.

use crate::{
    auth::UserDetail,
    server::{
        ControlChanErrorKind, ControlChanMsg,
        chancomms::{PortAllocationError, QueuedCommand, SwitchboardMessage, SwitchboardSender},
        controlchan::{Reply, ReplyCode, error::ControlChanError, handler::CommandContext},
        datachan,
        session::SharedSession,
        switchboard::ports_from,
    },
    storage::{Metadata, StorageBackend},
};
use async_trait::async_trait;
use std::{
    fmt::{self, Debug},
    io,
    net::SocketAddr,
    ops::RangeInclusive,
    sync::{Arc, MutexGuard, PoisonError},
    task::{Poll, ready},
    time::Duration,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{
    mpsc::{Receiver, Sender, channel},
    oneshot,
};
use tokio::task::AbortHandle;

const BIND_RETRIES: u8 = 10;

/// The port a session's last `PASV` or `EPSV` listens on in the legacy listener mode, or the connection its
/// last `PORT` is opening to the client, shared by the session, the task that waits for the client, and
/// the control loop, which closes it as it ends.
///
/// A session holds at most one: the `PASV`, `EPSV` or `PORT` that sets up the next data connection closes
/// it, as does the end of the session. A `PASV` or `EPSV` closes it before it binds the next port, so that
/// a range of a single port serves each of a session's `PASV` in turn. Closing drops the listener at once,
/// under the slot's lock, so that the port is closed before the client is told of the next one or reads
/// the end of its control connection, and ends the task that waits on it, or the one still connecting to
/// the client. Without this, every port a session replaced stayed bound until its wait ran out, and a
/// client sending `PASV` in a loop kept the whole range bound; a client sending `PORT` in a loop to a port
/// of its own that drops the server's SYN had the server hold a socket for each until its wait ran out, as
/// many as the process may open.
#[derive(Clone, Default)]
pub(crate) struct PassiveListener(Arc<std::sync::Mutex<Option<Listening>>>);

struct Listening {
    // The id of the data connection the listener was opened for.
    data_conn: u64,
    // None for a `PORT`, whose task connects to the client rather than waits on a port.
    listener: Option<TcpListener>,
    // The task waiting for the client on the listener, or connecting to it, once spawned.
    task: Option<AbortHandle>,
}

impl Debug for PassiveListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let data_conn = self.lock().as_ref().map(|listening| listening.data_conn);
        f.debug_struct("PassiveListener").field("data_conn", &data_conn).finish()
    }
}

impl PassiveListener {
    fn lock(&self) -> MutexGuard<'_, Option<Listening>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes the listener, if one is open, and ends the task waiting on it. Returns the id of the data
    /// connection it was opened for: the task that would have given that connection up once its wait ran
    /// out is ended with it.
    pub(crate) fn close(&self) -> Option<u64> {
        let closed = self.lock().take();
        let data_conn = closed.as_ref().map(|listening| listening.data_conn);
        Self::end(closed);
        data_conn
    }

    fn end(closed: Option<Listening>) {
        if let Some(task) = closed.as_ref().and_then(|listening| listening.task.as_ref()) {
            task.abort();
        }
        drop(closed);
    }

    /// Holds `listener`, opened for the data connection `data_conn`, in place of the one held before.
    fn open(&self, data_conn: u64, listener: TcpListener) {
        self.hold(data_conn, Some(listener));
    }

    /// Holds the place of the connection a `PORT` opens to the client for the data connection `data_conn`,
    /// in place of the listener or connection held before, so that the next data connection or the end of
    /// the session ends the task opening it, once that task is recorded with [`Self::waited_on_by`].
    pub(crate) fn connect(&self, data_conn: u64) {
        self.hold(data_conn, None);
    }

    fn hold(&self, data_conn: u64, listener: Option<TcpListener>) {
        let replaced = self.lock().replace(Listening {
            data_conn,
            listener,
            task: None,
        });
        Self::end(replaced);
    }

    /// Records `task` as the one waiting on the listener of `data_conn`, or connecting for it, unless that
    /// has been closed since, in which case the task finds it closed, or has ended, by itself.
    pub(crate) fn waited_on_by(&self, data_conn: u64, task: AbortHandle) {
        let mut held = self.lock();
        if let Some(listening) = held.as_mut().filter(|listening| listening.data_conn == data_conn) {
            listening.task = Some(task);
        }
    }

    /// Waits for the client to connect to the listener of `data_conn`, which is closed as it accepts the
    /// connection: a passive port takes one. `None` once that listener is closed or replaced.
    async fn accept(&self, data_conn: u64) -> Option<io::Result<TcpStream>> {
        std::future::poll_fn(|cx| {
            let mut held = self.lock();
            let listener = held
                .as_ref()
                .filter(|listening| listening.data_conn == data_conn)
                .and_then(|listening| listening.listener.as_ref());
            let Some(listener) = listener else {
                return Poll::Ready(None);
            };
            let accepted = ready!(listener.poll_accept(cx));
            *held = None;
            Poll::Ready(Some(accepted.map(|(socket, _)| socket)))
        })
        .await
    }

    /// Closes the listener of `data_conn` from the task waiting on it, or forgets the connection the task
    /// was opening once it is open or given up, unless it has been replaced.
    pub(crate) fn close_own(&self, data_conn: u64) {
        let mut held = self.lock();
        if held.as_ref().is_some_and(|listening| listening.data_conn == data_conn) {
            *held = None;
        }
    }
}

/// Closes the session's passive listener as the control loop ends, whichever way it ends: a listener whose
/// reply was never written would otherwise wait for its client from then on.
pub(crate) struct ClosePassiveListenerOnExit(pub(crate) PassiveListener);

impl Drop for ClosePassiveListenerOnExit {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[async_trait]
pub(crate) trait LegacyReplyProducer<Storage, User>: Send + Sync + Debug
where
    Storage: StorageBackend<User> + 'static,
    User: UserDetail + 'static,
{
    async fn build_reply(&self, args: &CommandContext<Storage, User>, port: u16) -> Result<Reply, ControlChanError>;
}

/// Binds a socket to a port of `passive_ports`, trying up to [`BIND_RETRIES`] of them from a random one on,
/// each once. The ports are counted as [`ports_from`] counts them, so that a range ending at 65535 and a
/// range of a single port work, and an empty range, its end below its start, fails rather than panics.
#[tracing_attributes::instrument]
pub(crate) fn try_port_range(local_addr: SocketAddr, passive_ports: RangeInclusive<u16>) -> io::Result<TcpSocket> {
    let ip = local_addr.ip();
    let random_u32 = {
        let mut data = [0; 4];
        getrandom::fill(&mut data).expect("Error generating random port");
        u32::from_ne_bytes(data)
    };

    let mut socket: io::Result<TcpSocket> = Err(io::Error::new(io::ErrorKind::InvalidInput, "The passive port range is empty"));
    for port in ports_from(&passive_ports, random_u32).take(usize::from(BIND_RETRIES)) {
        let s = match ip {
            std::net::IpAddr::V4(_) => TcpSocket::new_v4()?,
            std::net::IpAddr::V6(_) => TcpSocket::new_v6()?,
        };
        s.set_reuseaddr(true)?;
        let bound = s.bind(std::net::SocketAddr::new(ip, port));
        socket = bound.map(|()| s);
        if socket.is_ok() {
            break;
        }
    }

    socket
}

// modifies the session by adding channels that are used to communicate with the data connection
// processing loop.
//
// The new data connection replaces the one set up before it, which the client has given up on: a
// data connection opened earlier and still waiting for its command ends, as its channel closes, and
// a transfer command still waiting for the earlier one to be opened is answered with 425 (RFC 959,
// section 5.4, lists it among the replies that may follow the 150), before the reply of the command
// that replaced its data connection. A transfer in progress is left alone, so that it runs to its end
// and ABOR still reaches it. The passive port of the replaced data connection is closed, so that a late
// connection to it is refused.
//
// Returns the id of the new data connection, which a connection accepted for it is checked against.
#[tracing_attributes::instrument]
pub(crate) async fn setup_inter_loop_comms<S, U>(session: SharedSession<S, U>, control_loop_tx: Sender<ControlChanMsg>) -> u64
where
    U: UserDetail + 'static,
    S: StorageBackend<U> + 'static,
    S::Metadata: Metadata,
{
    let (cmd_tx, cmd_rx): (Sender<QueuedCommand>, Receiver<QueuedCommand>) = channel(1);

    let mut session = session.lock().await;
    session.passive_listener.close();
    let cancelled = session.cancel_queued_transfer();
    if cancelled {
        let reply = Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection");
        session.replies_first.push(reply);
    }
    session.data_cmd_tx = Some(cmd_tx);
    session.data_cmd_rx = Some(cmd_rx);
    session.data_conn_id = session.data_conn_id.wrapping_add(1);
    session.control_msg_tx = Some(control_loop_tx);
    session.data_conn_id
}

/// Waits `timeout` from when the client is told of its passive port: `told` completes once the reply that
/// names the port is written. The client cannot connect before it has read that reply, which the control
/// loop holds back until the transfer in progress ends when the PASV or EPSV was read as the transfer's
/// data connection opened. A wait counted from the command would run out during a long transfer, and the
/// client find the port closed when it is told of it. A `told` dropped untold, as the control loop ends,
/// starts the wait at once.
async fn wait_from_reply(told: oneshot::Receiver<()>, timeout: Duration) {
    // Told or dropped, the reply is out or never will be.
    let _ = told.await;
    tokio::time::sleep(timeout).await;
}

// For legacy mode we choose a data port here and start listening on it while letting the control
// channel know (via method return) what the address is that the client should connect to.
#[tracing_attributes::instrument]
pub(crate) async fn handle_legacy_mode<S, U, T>(cmd: &T, args: CommandContext<S, U>) -> Result<Reply, ControlChanError>
where
    U: UserDetail + 'static,
    S: StorageBackend<U> + 'static,
    S::Metadata: Metadata,
    T: LegacyReplyProducer<S, U>,
{
    let (socket, accept_timeout, replaced) = {
        let mut session = args.session.lock().await;
        // The port the session holds is closed before the next one is bound, so that it is free for this
        // command: in a range of one port, the second PASV of a session would otherwise find it taken.
        let replaced = session.passive_listener.close();
        let socket = match session.binder {
            Some(ref mut binder) => binder.bind(args.local_addr.ip(), args.passive_ports.clone()).await,
            _ => try_port_range(args.local_addr, args.passive_ports.clone()),
        };
        (socket, session.data_timeouts.passive_accept, replaced)
    };
    let opened = match socket {
        Err(_) => Ok(None),
        Ok(socket) => listen_and_reply(cmd, &args, socket).await.map(Some),
    };
    let positive = matches!(&opened, Ok(Some((_, reply))) if reply.is_positive());
    if !positive && let Some(data_conn) = replaced {
        // Closing the replaced port ended the task that would have given up its data connection once its
        // wait ran out, and no new data connection replaces it: a transfer command waiting for it is
        // answered 425 here instead.
        datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
    }
    let (listener, reply) = match opened? {
        None => return Ok(Reply::new(ReplyCode::CantOpenDataConnection, "No data connection established")),
        Some(opened) => opened,
    };
    if reply.is_positive() {
        let data_conn = setup_inter_loop_comms(args.session.clone(), args.tx_control_chan.clone()).await;
        let (told, passive_listener) = {
            let mut session = args.session.lock().await;
            session.passive_listener.open(data_conn, listener);
            (session.when_reply_written(), session.passive_listener.clone())
        };
        // Open the data connection in a new task and process it.
        // We cannot await this since we first need to let the client know where to connect :-)
        let waiting = passive_listener.clone();
        let task = tokio::spawn(async move {
            // Timeout if the client doesn't connect to the socket in a while, to avoid leaving the socket hanging open permanently.
            // Either way the listener is closed, so a transfer command waiting for it gets its 425.
            let accepted = tokio::select! {
                accepted = waiting.accept(data_conn) => accepted,
                () = wait_from_reply(told, accept_timeout) => None,
            };
            match accepted {
                Some(Ok(socket)) => datachan::spawn_processing(args.logger, args.session, socket, Some(data_conn)).await,
                Some(Err(e)) => {
                    slog::error!(args.logger, "Error waiting for data connection: {}", e);
                    datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
                }
                // The wait ran out, or the listener was closed for the data connection that replaced this
                // one, which giving up leaves alone.
                None => {
                    waiting.close_own(data_conn);
                    let gave_up = datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
                    if gave_up {
                        slog::warn!(args.logger, "Client did not connect to data port in time");
                    }
                }
            }
        });
        passive_listener.waited_on_by(data_conn, task.abort_handle());
    }

    Ok(reply)
}

/// Listens on `socket`, bound for a passive port, and builds the reply that names its port.
async fn listen_and_reply<S, U, T>(cmd: &T, args: &CommandContext<S, U>, socket: TcpSocket) -> Result<(TcpListener, Reply), ControlChanError>
where
    U: UserDetail + 'static,
    S: StorageBackend<U> + 'static,
    S::Metadata: Metadata,
    T: LegacyReplyProducer<S, U>,
{
    let listener = socket.listen(1024)?;
    let port = listener.local_addr()?.port();
    let reply = cmd.build_reply(args, port).await?;
    Ok((listener, reply))
}

// For delegated mode, we prepare the session and let the listener loop know (via channel) that it
// should choose a data port and check for connections on it.
#[tracing_attributes::instrument]
pub(crate) async fn handle_delegated_mode<S, U>(args: CommandContext<S, U>, tx: SwitchboardSender<S, U>) -> Result<Reply, ControlChanError>
where
    U: UserDetail + 'static,
    S: StorageBackend<U> + 'static,
    S::Metadata: Metadata,
{
    // The data connection is set up first, and the switchboard reserves the port for its id: a connection
    // to a port is handed over with the id it was reserved for, and the session closes one whose data
    // connection it has replaced since, by PORT or by this PASV, or given up on. The port's key is only the
    // client's address, which every client behind the same NAT shares, and a reservation outlives the data
    // connection it was made for until the session's next PASV or its end. The client learns of the new
    // port only from this reply.
    let data_conn = setup_inter_loop_comms(args.session.clone(), args.tx_control_chan.clone()).await;
    let (oneshot_tx, oneshot_rx) = oneshot::channel::<Result<Reply, PortAllocationError>>();
    let sent = tx
        .send(SwitchboardMessage::AssignDataPortCommand(args.session.clone(), data_conn, oneshot_tx))
        .await;
    let allocated = match sent {
        Ok(()) => oneshot_rx.await,
        Err(_) => {
            datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
            return Err(ControlChanErrorKind::InternalServerError.into());
        }
    };
    let reply = match allocated {
        Ok(Ok(reply)) => reply,
        Ok(Err(_)) => Reply::new(ReplyCode::CantOpenDataConnection, "Could not allocate passive port"),
        Err(_) => Reply::new(ReplyCode::CantOpenDataConnection, "Internal error: Channel closed"),
    };
    if !reply.is_positive() {
        // No port waits for the data connection, so a transfer command sent next gets 425 at once.
        datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
        return Ok(reply);
    }

    let (accept_timeout, told) = {
        let mut session = args.session.lock().await;
        (session.data_timeouts.passive_accept, session.when_reply_written())
    };
    // The switchboard hands the connection over when the client opens it; this only gives up on it once
    // the wait runs out, as the legacy mode's listener does. It does not keep the session alive.
    let (session, logger) = (Arc::downgrade(&args.session), args.logger);
    tokio::spawn(async move {
        wait_from_reply(told, accept_timeout).await;
        let Some(session) = session.upgrade() else {
            return;
        };
        let gave_up = datachan::give_up_data_connection(&logger, &mut *session.lock().await, Some(data_conn));
        if gave_up {
            slog::warn!(logger, "Client did not connect to data port in time");
        }
    });
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::{try_port_range, wait_from_reply};
    use std::time::Duration;
    use tokio::sync::oneshot;
    use tokio::time::Instant;

    const WAIT: Duration = Duration::from_millis(100);

    // A passive port waits for its client from when the reply that names the port is written, not from the
    // PASV: here the reply is held back for three times the wait, as one held until a transfer ends is, and
    // the wait runs its whole length once the reply is out.
    #[tokio::test(flavor = "current_thread")]
    async fn a_passive_port_waits_for_its_client_from_when_the_client_is_told_of_it() {
        let (tell, told) = oneshot::channel();
        let mut wait = std::pin::pin!(wait_from_reply(told, WAIT));
        let before_told = tokio::time::timeout(WAIT * 3, &mut wait).await;
        assert!(before_told.is_err(), "the wait ran out before the client was told of the port");

        tell.send(()).unwrap();
        let told_at = Instant::now();
        let after_told = tokio::time::timeout(WAIT * 10, &mut wait).await;
        after_told.expect("the wait did not run out once the client was told of the port");
        assert!(told_at.elapsed() >= WAIT, "the wait ran out before it had lasted from the reply");
    }

    // A reply that is never written, as when the session ends, starts the wait at once, so that the port is
    // not left open for good.
    #[tokio::test(flavor = "current_thread")]
    async fn a_passive_port_whose_reply_is_never_written_waits_from_then() {
        let (tell, told) = oneshot::channel::<()>();
        drop(tell);
        let waited = tokio::time::timeout(WAIT * 10, wait_from_reply(told, WAIT)).await;
        waited.expect("the wait never ran out");
    }

    const LOOPBACK: &str = "127.0.0.1:21";

    // A range ending at the last port is counted without overflowing: the size of 0..=65535 is beyond what a
    // u16 holds, and the port picked from a range ending at 65535 may be that last one.
    #[test]
    fn a_passive_range_ending_at_the_last_port_is_bound_without_overflowing() {
        let bound = try_port_range(LOOPBACK.parse().unwrap(), 0..=u16::MAX);
        assert!(bound.is_ok(), "no port of the full range was bound: {bound:?}");
        let last = try_port_range(LOOPBACK.parse().unwrap(), u16::MAX..=u16::MAX).unwrap();
        assert_eq!(last.local_addr().unwrap().port(), u16::MAX);
    }

    // A range of a single port binds that port, and an empty range, its end below its start, fails rather
    // than panicking on its size.
    #[test]
    fn a_single_port_range_binds_its_port_and_an_empty_one_fails() {
        let single = try_port_range(LOOPBACK.parse().unwrap(), 2199..=2199).unwrap();
        assert_eq!(single.local_addr().unwrap().port(), 2199);
        let empty = try_port_range(LOOPBACK.parse().unwrap(), std::ops::RangeInclusive::new(2199, 2198));
        assert_eq!(empty.map(|_| ()).map_err(|err| err.kind()), Err(std::io::ErrorKind::InvalidInput));
    }
}
