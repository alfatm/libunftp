//! Contains code pertaining to the communication between the data and control channels.
#![cfg_attr(not(feature = "proxy_protocol"), allow(dead_code, unused_imports))]

use super::session::SharedSession;
use super::shutdown;
use crate::{
    auth::UserDetail,
    server::controlchan::Reply,
    server::session::TraceId,
    storage::{self, StorageBackend},
};
use std::fmt;
use std::path::PathBuf;
use thiserror::Error;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::{oneshot, watch};

/// A transfer command on its way to the data connection, with the transfer's subscription to ABOR and the
/// session state the transfer runs in. That state is taken as the client gives the command: a client may
/// open the data connection first and then change directory or protection level before the command.
#[derive(Debug)]
pub struct QueuedCommand {
    pub command: DataChanCmd,
    pub abort: AbortSubscription,
    /// The working directory the command's path is relative to.
    pub cwd: PathBuf,
    /// Tells if the data connection is secured with TLS, as `PROT P` asked.
    pub data_tls: bool,
    /// Keeps the server's graceful shutdown waiting while an upload's backend call stores what it has read
    /// to its end; `None` once the session's control loop has ended.
    pub shutdown_hold: Option<shutdown::Hold>,
}

/// The session's handle on a transfer command, from the moment it is handed to a data connection until
/// the control loop writes the transfer's final reply. ABOR reaches the transfer through it. A command
/// still waiting for its data connection is dropped with its handle by `Session::cancel_queued_transfer`,
/// when ABOR or a new data connection gives up on it, or as the control loop ends. While the data
/// connection is open, the control loop holds back every command but ABOR and STAT without a path, so no
/// second transfer command can take the handle's place.
#[derive(Debug)]
pub struct TransferHandle {
    id: u64,
    /// False while the data connection the command waits for is not open yet.
    pub connected: bool,
    /// The number of ABORs received for the transfer.
    aborts: watch::Sender<usize>,
}

/// What a transfer sees of the ABORs sent for it. An upload, a download or a listing can each wait on
/// [`AbortSubscription::requested`] while it moves data.
#[derive(Debug)]
pub struct AbortSubscription {
    id: u64,
    aborts: watch::Receiver<usize>,
}

/// A handle on the transfer `id` and the transfer's subscription to its ABORs.
pub fn transfer_handle(id: u64, connected: bool) -> (TransferHandle, AbortSubscription) {
    let (aborts, subscription) = watch::channel(0);
    (TransferHandle { id, connected, aborts }, AbortSubscription { id, aborts: subscription })
}

impl TransferHandle {
    /// The transfer this handle belongs to.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Asks the transfer to abort: for the first ABOR read during the transfer, or as the control loop
    /// ends. The control loop answers each abort counted with a 226 right after the transfer's final reply;
    /// an ABOR read behind the first waits for the transfer's end and is answered as one with no transfer.
    pub fn abort(&self) {
        self.aborts.send_modify(|aborts| *aborts += 1);
    }

    /// The number of ABORs received for the transfer.
    pub fn aborts(&self) -> usize {
        *self.aborts.borrow()
    }
}

impl AbortSubscription {
    /// The transfer this subscription belongs to.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Completes once an ABOR has been counted for the transfer, at once if one already has been, even
    /// after the session has dropped the transfer's handle. Never completes if the handle is dropped
    /// with no ABOR counted, since none can reach the transfer then.
    pub async fn requested(&mut self) {
        let requested = self.aborts.wait_for(|aborts| *aborts > 0).await.is_ok();
        if !requested {
            std::future::pending::<()>().await;
        }
    }

    /// Tells if an ABOR has been counted for the transfer by now.
    pub fn is_requested(&self) -> bool {
        *self.aborts.borrow() > 0
    }
}

#[derive(PartialEq, Eq, Debug)]
pub enum DataChanCmd {
    Retr {
        /// The path to the file the client would like to retrieve.
        path: String,
        /// The offset set by a `REST` command right before this one, or 0.
        start_pos: u64,
    },
    Stor {
        /// The path to the file the client would like to store.
        path: String,
        /// The offset set by a `REST` command right before this one, or 0.
        start_pos: u64,
    },
    Appe {
        /// The path to the file the client would like to append to.
        path: String,
    },
    List {
        /// Arguments passed along with the list command.
        options: Option<String>,
        /// The path of the file/directory the clients wants to list
        path: Option<String>,
    },
    Nlst {
        /// The path of the file/directory the clients wants to list.
        path: Option<String>,
    },
    Mlsd {
        /// The path of the directory the clients wants to list.
        path: Option<String>,
    },
}

impl DataChanCmd {
    /// Returns the path the command pertains to
    pub fn path(&self) -> Option<String> {
        match self {
            DataChanCmd::Retr { path, .. } => Some(path.clone()),
            DataChanCmd::Stor { path, .. } => Some(path.clone()),
            DataChanCmd::Appe { path, .. } => Some(path.clone()),
            DataChanCmd::List { path, .. } => path.clone(),
            DataChanCmd::Mlsd { path } => path.clone(),
            DataChanCmd::Nlst { path } => path.clone(),
        }
    }
}

/// Messages that can be sent to the control channel loop.
#[derive(Debug)]
#[allow(dead_code)]
pub enum ControlChanMsg {
    /// Permission Denied
    PermissionDenied,
    /// File not found
    NotFound,
    /// Data was successfully sent to the client during a GET
    SentData {
        /// The path as specified by the client
        path: String,
        /// The number of bytes transferred
        bytes: u64,
    },
    /// We've written the data from the client to the StorageBackend
    WrittenData {
        /// The path as specified by the client
        path: String,
        /// The number of bytes transferred
        bytes: u64,
    },
    /// Data connection was unexpectedly closed
    ConnectionReset,
    /// Data connection was closed on purpose or not on purpose. We don't know, but that is FTP
    DataConnectionClosedAfterStor,
    /// Listed the directory successfully
    DirectorySuccessfullyListed,
    /// Failed to list the directory contents
    DirectoryListFailure,
    /// Successfully cwd
    CwdSuccess,
    /// File successfully deleted
    DelFileSuccess {
        /// The path as specified by the client
        path: String,
    },
    /// File successfully deleted
    RmDirSuccess {
        /// The path as specified by the client
        path: String,
    },
    /// File successfully deleted
    RenameSuccess {
        /// The old path as specified by the client
        old_path: String,
        /// The new path as specified by the client
        new_path: String,
    },
    /// Failed to delete file
    DelFail,
    /// Quit the client connection
    ExitControlLoop,
    /// Successfully created directory
    MkDirSuccess { path: String },
    /// Failed to crate directory
    MkdirFail,
    /// Authentication successful
    AuthSuccess { username: String, trace_id: TraceId },
    /// Authentication failed
    AuthFailed,
    /// Sent to switch the control channel to TLS/SSL mode.
    SecureControlChannel,
    /// Sent to switch the control channel from TLS/SSL mode back to plaintext.
    PlaintextControlChannel,
    /// Errors coming from the storage backend
    StorageError(storage::Error),
    /// Reply on the command channel
    CommandChannelReply(Reply),
    /// The transfer `id` is over and `reply` is its final reply. The control loop ends the session's
    /// transfer as it writes the reply, then answers each ABOR the transfer received, so that no
    /// command is read in between that would find the transfer still in progress or answer an ABOR
    /// before it.
    TransferEnded { id: u64, reply: Box<ControlChanMsg> },
    /// A task other than a command handler has left replies in the session's `replies_first`, such as
    /// the 425 of a transfer command whose data connection the client never opened. The control loop
    /// writes them as it handles this message, unless the reply to a command it read in the meantime has
    /// written them first, so that they keep their place before any reply that follows them.
    PendingReplies,
}

impl fmt::Display for ControlChanMsg {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// An error that occurred during port allocation
#[derive(Error, Debug)]
#[error("Could not allocate port")]
pub struct PortAllocationError;

// ProxyLoopMsg is sent to the proxy loop when proxy protocol mode is enabled. See the
// Server::proxy_protocol_mode and Server::listen_proxy_protocol_mode methods.
#[derive(Debug)]
pub(crate) enum SwitchboardMessage<Storage, User>
where
    Storage: StorageBackend<User>,
    User: UserDetail,
{
    /// Command to assign a data port to a session, for its data connection of the given id
    AssignDataPortCommand(SharedSession<Storage, User>, u64, oneshot::Sender<Result<Reply, PortAllocationError>>),
    /// Command to clean up an active data channel (used when exiting the control loop)
    CloseDataPortCommand(SharedSession<Storage, User>),
}

pub(crate) type SwitchboardSender<Storage, User> = Sender<SwitchboardMessage<Storage, User>>;
pub(crate) type SwitchboardReceiver<Storage, User> = Receiver<SwitchboardMessage<Storage, User>>;
