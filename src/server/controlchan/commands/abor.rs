//! The RFC 959 Abort (`ABOR`) command
//
// This command tells the server to abort the previous FTP
// service command and any associated transfer of data. The
// abort command may require "special action", as discussed in
// the Section on FTP Commands, to force recognition by the
// server.  No action is to be taken if the previous command
// has been completed (including data transfer).  The control
// connection is not to be closed by the server, but the data
// connection must be closed.

use crate::server::chancomms::send_replies_later;
use crate::server::controlchan::{
    Reply, ReplyCode,
    error::ControlChanError,
    handler::{CommandContext, CommandHandler},
};
use crate::server::datachan::{abor_reply, transfer_aborted_reply};
use async_trait::async_trait;
use unftp_core::auth::UserDetail;
use unftp_core::storage::{Metadata, StorageBackend};

#[derive(Debug)]
pub struct Abor;

#[async_trait]
impl<Storage, User> CommandHandler<Storage, User> for Abor
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    #[tracing_attributes::instrument]
    async fn handle(&self, args: CommandContext<Storage, User>) -> Result<Reply, ControlChanError> {
        let mut session = args.session.lock().await;
        // A transfer command whose data connection the client has not opened yet never starts. It ends
        // abnormally, so it gets a 426 before the ABOR's 226 (RFC 959, section 4.1.3), and the data
        // connection is closed if the client opens it later. Both replies go through the control channel,
        // where the data channel would have sent them.
        let cancelled = session.cancel_queued_transfer();
        if cancelled {
            send_replies_later(args.tx_control_chan, args.logger, vec![transfer_aborted_reply(), abor_reply()]);
            return Ok(Reply::none());
        }
        if let Some(transfer) = session.transfer.as_ref() {
            // ABOR is answered after the transfer it aborts (RFC 959, section 4.1.3), so the data channel
            // answers it once it has sent the transfer's final reply.
            transfer.abort();
            return Ok(Reply::none());
        }
        // With no transfer in progress, the data connection is closed (RFC 959, section 4.1.3): the data
        // loop waiting on it for a command ends once its channel closes, and one the client opens later
        // finds no command to wait for.
        let data_connection = session.data_cmd_tx.take();
        session.data_cmd_rx = None;
        match data_connection {
            Some(_) => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Closed data channel")),
            None => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Data channel already closed")),
        }
    }
}
