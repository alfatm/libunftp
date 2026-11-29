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
use std::{fmt::Debug, io, net::SocketAddr, ops::RangeInclusive, sync::Arc, time::Duration};
use tokio::net::TcpSocket;
use tokio::sync::{
    mpsc::{Receiver, Sender, channel},
    oneshot,
};

const BIND_RETRIES: u8 = 10;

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
// and ABOR still reaches it.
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
    let (listener, accept_timeout) = {
        let mut session = args.session.lock().await;
        let listener = match session.binder {
            Some(ref mut binder) => binder.bind(args.local_addr.ip(), args.passive_ports.clone()).await,
            _ => try_port_range(args.local_addr, args.passive_ports.clone()),
        };
        (listener, session.data_timeouts.passive_accept)
    };
    let listener = match listener {
        Err(_) => return Ok(Reply::new(ReplyCode::CantOpenDataConnection, "No data connection established")),
        Ok(l) => l,
    };
    let listener = listener.listen(1024)?;

    let port = listener.local_addr()?.port();

    let reply = cmd.build_reply(&args, port).await?;
    if reply.is_positive() {
        let data_conn = setup_inter_loop_comms(args.session.clone(), args.tx_control_chan.clone()).await;
        let told = args.session.lock().await.when_reply_written();
        // Open the data connection in a new task and process it.
        // We cannot await this since we first need to let the client know where to connect :-)
        tokio::spawn(async move {
            // Timeout if the client doesn't connect to the socket in a while, to avoid leaving the socket hanging open permanently.
            // Either way the listener is closed, so a transfer command waiting for it gets its 425.
            let accepted = tokio::select! {
                accepted = listener.accept() => Some(accepted),
                () = wait_from_reply(told, accept_timeout) => None,
            };
            match accepted {
                Some(Ok((socket, _socket_addr))) => datachan::spawn_processing(args.logger, args.session, socket, Some(data_conn)).await,
                Some(Err(e)) => {
                    slog::error!(args.logger, "Error waiting for data connection: {}", e);
                    datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
                }
                None => {
                    let gave_up = datachan::give_up_data_connection(&args.logger, &mut *args.session.lock().await, Some(data_conn));
                    if gave_up {
                        slog::warn!(args.logger, "Client did not connect to data port in time");
                    }
                }
            }
        });
    }

    Ok(reply)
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
    let (oneshot_tx, oneshot_rx) = oneshot::channel::<Result<Reply, PortAllocationError>>();

    tx.send(SwitchboardMessage::AssignDataPortCommand(args.session.clone(), oneshot_tx))
        .await
        .map_err(|_| ControlChanErrorKind::InternalServerError)?;

    match oneshot_rx.await {
        Ok(Ok(reply)) => {
            // Set up only now that the switchboard has moved the session to its new port, so that a
            // connection the client opens late to the old one, which the switchboard dispatches until
            // then, does not take the new data connection's place. The client learns of the new port
            // only from this reply.
            if reply.is_positive() {
                let data_conn = setup_inter_loop_comms(args.session.clone(), args.tx_control_chan).await;
                let (accept_timeout, told) = {
                    let mut session = args.session.lock().await;
                    (session.data_timeouts.passive_accept, session.when_reply_written())
                };
                // The switchboard hands the connection over when the client opens it; this only gives
                // up on it once the wait runs out, as the legacy mode's listener does. It does not keep
                // the session alive.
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
            }
            Ok(reply)
        }
        Ok(Err(_)) => Ok(Reply::new(ReplyCode::CantOpenDataConnection, "Could not allocate passive port")),
        Err(_) => Ok(Reply::new(ReplyCode::CantOpenDataConnection, "Internal error: Channel closed")),
    }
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
