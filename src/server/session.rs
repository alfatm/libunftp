//! The session module implements per-connection session handling and currently also
//! implements the handling for the *data* channel.

use super::{chancomms::ControlChanMsg, tls::FtpsConfig};
use crate::metrics;
use crate::server::chancomms::{self, DataChanCmd, QueuedCommand, TransferHandle};
use crate::server::controlchan::commands::passive_common::PassiveListener;
use crate::server::controlchan::{Reply, ReplyCode};
use crate::server::datachan::{AbortedBackendCalls, DataTimeouts};
use crate::server::failed_logins::FailedLoginsCache;
use crate::server::shutdown;
use crate::server::switchboard::SocketAddrPair;
use crate::server::switchboard::SwitchboardKey;
use std::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::mpsc::{Receiver, Sender, error::TrySendError};
use tokio::sync::oneshot;
use unftp_core::auth::UserDetail;
use unftp_core::storage::{Metadata, StorageBackend};

// TraceId is an identifier used to correlate logs statements together.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct TraceId(u64);

impl TraceId {
    pub fn new() -> Self {
        let mut id = [0; 8];
        // For now keep it simple. Later we may need something more sophisticated
        getrandom::fill(&mut id).expect("Error generating random TraceId");

        TraceId(u64::from_ne_bytes(id))
    }
}

impl std::fmt::Display for TraceId {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl std::fmt::Debug for TraceId {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum SessionState {
    New,
    WaitPass,
    WaitCmd,
}

// The session shared via an asynchronous lock
pub type SharedSession<S, U> = Arc<tokio::sync::Mutex<Session<S, U>>>;

// This is where we keep the state for an ftp session.
#[derive(Debug)]
pub struct Session<Storage, User>
where
    Storage: StorageBackend<User>,
    Storage::Metadata: Metadata,
    User: UserDetail,
{
    // I guess this can be called session_id but for now we only use it to have traceability in our
    // logs. Rename it if you use it for more than than but then also make sure the TraceId
    // implementation makes sense.
    pub trace_id: TraceId,
    // This is extra information about a user like account details.
    pub user: Arc<Option<User>>,
    // The username used to log in. None if not logged in.
    pub username: Option<String>,
    // The storage back-end instance.
    pub storage: Arc<Storage>,
    // The control loop uses this to send a transfer command to the data connection the client set up
    // last. Taken by the transfer command.
    pub data_cmd_tx: Option<Sender<QueuedCommand>>,
    // The data loop of that data connection receives its command from this. Taken once the client
    // opens the data connection.
    pub data_cmd_rx: Option<Receiver<QueuedCommand>>,
    // The id of that data connection, so that a connection the client opens late to a passive port it
    // has since replaced is not taken for it.
    pub data_conn_id: u64,
    // How long a passive data port waits for the client and how long a data connection's TLS handshake
    // may take.
    pub(crate) data_timeouts: DataTimeouts,
    // The transfer command handed to a data connection and not yet answered with its final reply.
    pub transfer: Option<TransferHandle>,
    // The id of the last transfer handed to a data connection.
    last_transfer_id: u64,
    // Replies a command handler owes to an earlier command, such as the 426 of a transfer ABOR cancels.
    // The control loop writes them, in order, right before the handler's own reply.
    pub(crate) replies_first: Vec<Reply>,
    // Replies owed to the command being handled itself, which the control loop writes right after the
    // handler's own reply: the 425 of a transfer command whose data connection another task gave up on
    // before the loop took the command's 150 to write it.
    replies_after: Vec<Reply>,
    // True from the moment a transfer command is queued until the control loop takes that command's
    // reply to write it. A reply owed to the transfer meanwhile follows that reply rather than going
    // ahead of it.
    transfer_reply_untaken: bool,
    // Messages a command handler leaves for the control loop, which handles them, in order, right after
    // the handler's reply and before anything else. A handler runs in the control loop's own task, so it
    // does not send them through the control channel: with another task's reply already in the channel's
    // one slot, the send would wait for the loop to receive, and the loop waits for the handler.
    pub(crate) loop_msgs: Vec<ControlChanMsg>,
    // Told once the reply of the command being handled is written. The control loop takes them with the
    // handler's reply and tells them as it writes that reply, after the transfer's final reply for a reply
    // it holds until the transfer ends. One dropped untold, as the control loop ends, tells its waiter that
    // the reply is out or never will be.
    pub(crate) reply_written: Vec<oneshot::Sender<()>>,
    // The storage backend call a download or a listing that ABOR aborted left running. The next transfer
    // waits for it, up to a grace, before calling the backend, and the control loop cancels it as it ends.
    pub(crate) aborted_calls: AbortedBackendCalls,
    // The passive port the last PASV or EPSV opened in the legacy listener mode, or the connection the last
    // PORT is opening, closed when the next data connection is set up and as the control loop ends.
    pub(crate) passive_listener: PassiveListener,
    // This may not be needed here...
    pub control_msg_tx: Option<Sender<ControlChanMsg>>,
    // A hold on the server's graceful shutdown, taken from the control loop's listener and handed to each
    // transfer queued, so that an upload read to its end keeps the shutdown waiting until its backend call
    // returns. Dropped as the control loop ends, so that a session that outlives its loop holds nothing.
    pub(crate) shutdown_hold: Option<shutdown::Hold>,
    // The socket address of the client on the control channel
    pub source: SocketAddr,
    // The control connection over the proxy protocol
    pub(crate) control_connection: Option<SocketAddrPair>,
    // Points to the key of the active data connection
    pub(crate) switchboard_active_datachan: Option<SwitchboardKey>,
    // Current working directory
    pub cwd: std::path::PathBuf,
    // After a RNFR command this will hold the source path used by the RNTO command.
    pub rename_from: Option<PathBuf>,
    // This may need some work...
    pub state: SessionState,
    // Tells if FTPS/TLS security is available to the session or not. The variables cmd_tls and
    // data_tls tells if the channels are actually encrypted or not.
    pub ftps_config: FtpsConfig,
    // True if the command channel is in secure mode at the moment. Changed by AUTH and CCC commands.
    pub cmd_tls: bool,
    // True if the data channel is in secure mode at the moment. Changed by the PROT command.
    pub data_tls: bool,
    // True if metrics for prometheus are updated.
    pub collect_metrics: bool,
    // The starting byte for a STOR or RETR command. Set by the _Restart of Interrupted Transfer (REST)_
    // command to support resume functionality.
    pub start_pos: u64,
    // The client certificate chain if it was received.
    pub cert_chain: Option<Vec<unftp_core::auth::ClientCert>>,
    // The failed logins cache can monitor successive failed logins and apply a policy to deter brute force attacks.
    pub failed_logins: Option<Arc<FailedLoginsCache>>,
    // An optional functor that can bind a socket
    pub binder: Option<Box<dyn crate::options::Binder>>,
}

impl<Storage, User> Session<Storage, User>
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    pub(super) fn new(storage: Arc<Storage>, source: SocketAddr) -> Self {
        Session {
            trace_id: TraceId::new(),
            user: Arc::new(None),
            username: None,
            storage,
            data_cmd_tx: None,
            data_cmd_rx: None,
            data_conn_id: 0,
            data_timeouts: DataTimeouts::default(),
            transfer: None,
            last_transfer_id: 0,
            replies_first: Vec::new(),
            replies_after: Vec::new(),
            transfer_reply_untaken: false,
            loop_msgs: Vec::new(),
            reply_written: Vec::new(),
            aborted_calls: AbortedBackendCalls::default(),
            passive_listener: PassiveListener::default(),
            control_msg_tx: None,
            shutdown_hold: None,
            source,
            control_connection: None,
            switchboard_active_datachan: None,
            cwd: "/".into(),
            rename_from: None,
            state: SessionState::New,
            ftps_config: FtpsConfig::Off,
            cmd_tls: false,
            data_tls: false,
            collect_metrics: false,
            start_pos: 0,
            cert_chain: None,
            failed_logins: None,
            binder: None,
        }
    }

    pub fn ftps(mut self, mode: FtpsConfig) -> Self {
        self.ftps_config = mode;
        self
    }

    pub fn metrics(mut self, collect_metrics: bool) -> Self {
        if collect_metrics {
            metrics::inc_session();
        }
        self.collect_metrics = collect_metrics;
        self
    }

    pub fn binder(mut self, binder: Box<dyn crate::options::Binder>) -> Self {
        self.binder = Some(binder);
        self
    }

    pub fn control_msg_tx(mut self, sender: Sender<ControlChanMsg>) -> Self {
        self.control_msg_tx = Some(sender);
        self
    }

    pub(crate) fn data_timeouts(mut self, timeouts: DataTimeouts) -> Self {
        self.data_timeouts = timeouts;
        self
    }

    // control_connection provides the switchboard with connection info to allocate a passive port
    pub(crate) fn control_connection(mut self, conn: Option<SocketAddrPair>) -> Self {
        self.control_connection = conn;
        self
    }

    pub fn failed_logins(mut self, failed_logins: Option<Arc<FailedLoginsCache>>) -> Self {
        self.failed_logins = failed_logins;
        self
    }

    pub(crate) fn shutdown_hold(mut self, hold: Option<shutdown::Hold>) -> Self {
        self.shutdown_hold = hold;
        self
    }

    /// Tells if a transfer command was handed to a data connection that is open, that is, if a transfer
    /// is in progress. The control channel does not time out then, and holds back the commands that
    /// would be answered before the transfer.
    pub fn transfer_in_progress(&self) -> bool {
        self.transfer.as_ref().is_some_and(|transfer| transfer.connected)
    }

    /// The id of the transfer whose data connection is open, if any.
    pub fn transfer_in_progress_id(&self) -> Option<u64> {
        self.transfer.as_ref().filter(|transfer| transfer.connected).map(TransferHandle::id)
    }

    /// The id of the transfer command that waits for a data connection the client has not opened yet,
    /// if any.
    pub fn queued_transfer_id(&self) -> Option<u64> {
        self.transfer.as_ref().filter(|transfer| !transfer.connected).map(TransferHandle::id)
    }

    /// Completes once the reply of the command being handled is written, or once it never will be, as
    /// the control loop ends: called from the command's handler, before it returns that reply. The loop
    /// tells it after the write, after the transfer's replies for a reply it holds until the transfer ends;
    /// no test reaches the difference from telling it as the handler returns, as the loop says where it
    /// tells it.
    pub(crate) fn when_reply_written(&mut self) -> oneshot::Receiver<()> {
        let (written, when_written) = oneshot::channel();
        self.reply_written.push(written);
        when_written
    }

    /// Hands `command` to the data connection `tx` sends to and registers it as the session's transfer,
    /// so that ABOR can reach it. Nothing is registered if the data connection is gone.
    pub fn queue_transfer(&mut self, tx: &Sender<QueuedCommand>, command: DataChanCmd) -> Result<(), TrySendError<QueuedCommand>> {
        let id = self.last_transfer_id.wrapping_add(1);
        // The data loop takes the receiver from the session once the client opens the data connection.
        let connected = self.data_cmd_rx.is_none();
        let (handle, abort) = chancomms::transfer_handle(id, connected);
        let (cwd, data_tls, shutdown_hold) = (self.cwd.clone(), self.data_tls, self.shutdown_hold.clone());
        tx.try_send(QueuedCommand {
            command,
            abort,
            cwd,
            data_tls,
            shutdown_hold,
        })?;
        self.last_transfer_id = id;
        self.transfer = Some(handle);
        self.transfer_reply_untaken = true;
        Ok(())
    }

    /// Takes the replies the control loop writes around the reply of the command just handled, which it
    /// takes along with them: those owed to earlier commands, written before that reply, and those owed
    /// to the command itself, written after it. A reply owed later to a transfer the command queued is
    /// from then on one owed to an earlier command.
    pub(crate) fn take_replies_around(&mut self) -> (Vec<Reply>, Vec<Reply>) {
        self.transfer_reply_untaken = false;
        (std::mem::take(&mut self.replies_first), std::mem::take(&mut self.replies_after))
    }

    /// Ends the transfer `id`, if it is still the session's transfer, and tells how many ABORs it has to
    /// answer. The control loop calls it as it writes the transfer's final reply.
    pub fn end_transfer(&mut self, id: u64) -> Option<usize> {
        if self.transfer.as_ref().is_none_or(|transfer| transfer.id() != id) {
            return None;
        }
        self.transfer.take().map(|transfer| transfer.aborts())
    }

    /// Drops a transfer command that waits for a data connection the client has not opened, along with
    /// the receiver it waits in, so that the data connection is closed if the client opens it later.
    /// Tells if there was one.
    pub fn cancel_queued_transfer(&mut self) -> bool {
        if self.transfer.as_ref().is_none_or(|transfer| transfer.connected) {
            return false;
        }
        self.transfer = None;
        self.data_cmd_rx = None;
        true
    }

    /// Ends the session's transfer as its control loop ends: a transfer command still waiting for its data
    /// connection is cancelled, so that the connection is closed if the client opens it later, and a
    /// transfer in progress is aborted as by ABOR. RFC 959 (section 4.1.1, QUIT) has an unexpected close of
    /// the control connection take the effective action of an abort; with no one to answer, a transfer left
    /// to run would hold the backend, and a data port still listening keeps the session alive. An upload
    /// already read to its end is complete, so the abort no more cuts it short than ABOR does: its backend
    /// call stores it, with no one left to answer, and keeps a graceful shutdown waiting for it through
    /// the hold its transfer took. The session's own hold goes with its loop.
    pub(crate) fn abort_transfer_on_exit(&mut self) {
        self.shutdown_hold = None;
        let cancelled = self.cancel_queued_transfer();
        if !cancelled && let Some(transfer) = self.transfer.as_ref() {
            transfer.abort();
        }
    }

    /// Gives up on the data connection `data_conn`, or on the session's last one if `None`, which the
    /// client did not open in time or opened from an address the session does not accept, unless the
    /// client has opened it or set up another one since. A transfer command waiting for it is cancelled
    /// and owes its 425 (RFC 959, section 5.4, lists it among the replies that may follow the 150) in
    /// `replies_first`, or in `replies_after` while the control loop has not taken the command's 150
    /// yet: called from another task, this may run between the transfer command's handler and the
    /// loop's write of its reply, and a 425 written ahead of the 150 would leave the 150 to be read as
    /// the reply to the client's next command. A transfer command sent later finds no data connection
    /// and is answered 425 at once, rather than with a 150 that nothing follows.
    pub(crate) fn give_up_data_connection(&mut self, data_conn: Option<u64>) -> GaveUp {
        if data_conn.is_some_and(|id| id != self.data_conn_id) || self.data_cmd_rx.is_none() {
            return GaveUp::Nothing;
        }
        let cancelled = self.cancel_queued_transfer();
        self.data_cmd_tx = None;
        self.data_cmd_rx = None;
        if !cancelled {
            return GaveUp::DataConnection;
        }
        let reply = Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection");
        match self.transfer_reply_untaken {
            true => self.replies_after.push(reply),
            false => self.replies_first.push(reply),
        }
        GaveUp::QueuedTransfer
    }
}

/// What [`Session::give_up_data_connection`] gave up on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GaveUp {
    /// Nothing: the client has opened the data connection, or set up another one, since.
    Nothing,
    /// The data connection, which no transfer command waited for.
    DataConnection,
    /// The data connection and the transfer command that waited for it, whose 425 is in `replies_first`
    /// or `replies_after`.
    QueuedTransfer,
}

impl<Storage, User> Drop for Session<Storage, User>
where
    Storage: StorageBackend<User>,
    Storage::Metadata: Metadata,
    User: UserDetail,
{
    fn drop(&mut self) {
        if self.collect_metrics {
            // Decrease the sessions metrics gauge when the session goes out of scope.
            metrics::dec_session();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GaveUp, Session};
    use crate::server::chancomms::DataChanCmd;
    use crate::server::controlchan::{Reply, ReplyCode};
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use unftp_core::auth::DefaultUser;
    use unftp_sbe_fs::Filesystem;

    type TestSession = Session<Filesystem, DefaultUser>;

    fn session() -> TestSession {
        Session::new(Arc::new(Filesystem::new(std::env::temp_dir()).unwrap()), "127.0.0.1:2121".parse().unwrap())
    }

    /// Sets up the data connection `id`, as PASV does.
    fn set_up_data_connection(session: &mut TestSession, id: u64) {
        let (tx, rx) = mpsc::channel(1);
        session.data_cmd_tx = Some(tx);
        session.data_cmd_rx = Some(rx);
        session.data_conn_id = id;
    }

    /// Hands a RETR to the session's data connection, as RETR does.
    fn queue_retr(session: &mut TestSession) {
        let tx = session.data_cmd_tx.take().unwrap();
        let command = DataChanCmd::Retr {
            path: "file.txt".to_owned(),
            start_pos: 0,
        };
        session.queue_transfer(&tx, command).unwrap();
    }

    // The wait for the data connection that a later PASV replaced runs out first. It must leave the
    // transfer command waiting for the later data connection alone, and that one's own wait answers it.
    #[test]
    fn giving_up_a_replaced_data_connection_leaves_the_transfer_of_the_next_one_alone() {
        let mut session = session();
        set_up_data_connection(&mut session, 1);
        set_up_data_connection(&mut session, 2);
        queue_retr(&mut session);
        // The control loop writes the RETR's 150.
        assert_eq!(session.take_replies_around(), (Vec::new(), Vec::new()));

        assert_eq!(session.give_up_data_connection(Some(1)), GaveUp::Nothing);
        assert!(session.queued_transfer_id().is_some(), "the transfer of the next data connection was cancelled");
        assert!(session.data_cmd_rx.is_some(), "the next data connection was dropped");
        assert!(session.replies_first.is_empty());

        assert_eq!(session.give_up_data_connection(Some(2)), GaveUp::QueuedTransfer);
        assert_eq!(session.queued_transfer_id(), None);
        assert!(session.data_cmd_rx.is_none(), "a late connection would still find the transfer command");
        assert_eq!(
            session.replies_first,
            [Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection")]
        );
    }

    // The wait for a data connection may give up on it from its own task between the transfer command's
    // handler, which queued the command and answers 150, and the control loop's taking of that 150 to
    // write it. The 425 is the transfer's final reply, so it follows the 150; written ahead of it, the
    // 150 would be read as the reply to the client's next command. Once the 150 is taken, a 425 owed
    // later goes ahead of the reply to whatever command the loop handles next.
    #[test]
    fn giving_up_before_the_transfer_commands_reply_is_taken_answers_after_it() {
        let cant_open = Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection");
        let mut session = session();
        set_up_data_connection(&mut session, 1);
        queue_retr(&mut session);

        assert_eq!(session.give_up_data_connection(Some(1)), GaveUp::QueuedTransfer);
        assert_eq!(
            session.take_replies_around(),
            (Vec::new(), vec![cant_open.clone()]),
            "the 425 would go ahead of the 150"
        );

        set_up_data_connection(&mut session, 2);
        queue_retr(&mut session);
        assert_eq!(session.take_replies_around(), (Vec::new(), Vec::new()));
        assert_eq!(session.give_up_data_connection(Some(2)), GaveUp::QueuedTransfer);
        assert_eq!(
            session.take_replies_around(),
            (vec![cant_open], Vec::new()),
            "the 425 would follow a later reply"
        );
    }

    // A data connection no transfer command was sent for is forgotten, so that the next transfer command
    // finds none and is answered 425 at once rather than handed to a data port that is gone.
    #[test]
    fn giving_up_a_data_connection_without_a_command_forgets_it() {
        let mut session = session();
        set_up_data_connection(&mut session, 1);

        assert_eq!(session.give_up_data_connection(Some(1)), GaveUp::DataConnection);
        assert!(session.data_cmd_tx.is_none(), "the next transfer command would be handed to the data port");
        assert!(session.data_cmd_rx.is_none());
        assert!(session.replies_first.is_empty(), "nothing waited for a reply");
    }

    // A data connection the client has opened waits for its transfer command, which the wait for the
    // connection, running out afterwards, must not take from it.
    #[test]
    fn giving_up_an_opened_data_connection_leaves_it_alone() {
        let mut session = session();
        set_up_data_connection(&mut session, 1);
        let opened = session.data_cmd_rx.take();

        assert_eq!(session.give_up_data_connection(Some(1)), GaveUp::Nothing);
        assert!(session.data_cmd_tx.is_some(), "the opened data connection lost its transfer command's way in");
        drop(opened);
    }
}
