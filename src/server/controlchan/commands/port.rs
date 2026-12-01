//! The RFC 959 Data Port (`PORT`) command
//
// The argument is a HOST-PORT specification for the data port
// to be used in data connection.  There are defaults for both
// the user and server data ports, and under normal
// circumstances this command and its reply are not needed.  If
// this command is used, the argument is the concatenation of a
// 32-bit internet host address and a 16-bit TCP port address.
// This address information is broken into 8-bit fields and the
// value of each field is transmitted as a decimal number (in
// character string representation).  The fields are separated
// by commas.  A port command would be:
//
// PORT h1,h2,h3,h4,p1,p2
//
// where h1 is the high order 8 bits of the internet host
// address.

use crate::{
    auth::UserDetail,
    server::{
        controlchan::commands::passive_common,
        controlchan::{
            Reply, ReplyCode,
            error::ControlChanError,
            handler::{CommandContext, CommandHandler},
        },
        datachan,
    },
    storage::{Metadata, StorageBackend},
};
use async_trait::async_trait;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use tokio::net::TcpStream;

#[derive(Debug)]
pub struct Port {
    addr: String,
}

impl Port {
    pub fn new(addr: String) -> Self {
        Port { addr }
    }
}

#[async_trait]
impl<Storage, User> CommandHandler<Storage, User> for Port
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    #[tracing_attributes::instrument]
    async fn handle(&self, args: CommandContext<Storage, User>) -> Result<Reply, ControlChanError> {
        let CommandContext {
            logger,
            tx_control_chan: tx,
            session,
            ..
        } = args;

        let bytes: Vec<u8> = self.addr.split(',').map(|x| x.parse::<u8>()).filter_map(Result::ok).collect();
        if bytes.len() != 6 {
            return Ok(Reply::new(ReplyCode::ParameterSyntaxError, "Invalid address format"));
        }
        let port = ((bytes[4] as u16) << 8) | bytes[5] as u16;
        let addr = SocketAddrV4::new(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]), port);

        // In proxy protocol mode the control connection's peer is the proxy, and the client's address is
        // the one the proxy reported for it. Behind a proxy the data channel takes only connections from
        // the proxy's address, as passive ones arrive, so an active-mode connection, made to the client
        // itself, would be closed as soon as it is open: the PORT is refused rather than answered 200
        // for a transfer that cannot run. 502, as when active mode is not enabled.
        let (client, behind_proxy, connect_timeout) = {
            let session = session.lock().await;
            let client = session.control_connection.map_or(session.source, |pair| pair.source);
            (client, client != session.source, session.data_timeouts.passive_accept)
        };
        if behind_proxy {
            slog::warn!(logger, "Refusing PORT to {} from {}, a client behind a proxy", addr, client);
            return Ok(Reply::new(ReplyCode::CommandNotImplemented, "Active mode is not available behind a proxy"));
        }

        // A data connection to another host than the client's is the FTP bounce attack (RFC 2577,
        // section 3): the server would connect wherever the client names, a port scan or a relay on its
        // behalf. The data channel refuses such a connection anyway, so refusing the PORT tells the
        // client at once, before the server connects anywhere. 500, as vsftpd, ProFTPD and Pure-FTPd
        // answer it; RFC 959 lists it among PORT's replies. Canonical, so that a client on an
        // IPv4-mapped IPv6 control connection may name its IPv4 address.
        let client_ip = client.ip().to_canonical();
        if client_ip != IpAddr::V4(*addr.ip()) {
            slog::warn!(logger, "Refusing PORT to {}, which is not the client's address {}", addr, client_ip);
            return Ok(Reply::new(ReplyCode::CommandSyntaxError, "Illegal PORT command: not the client's address"));
        }

        // A data connection to a port below 1024 lets the client send a privileged service on its own
        // address, or one its NAT forwards there, the bytes of a file it uploaded: the bounce attack aimed
        // at the client's side (RFC 2577, section 3, recommends refusing such a port). 500 for the same
        // reasons as above, as vsftpd and ProFTPD answer it.
        if addr.port() < 1024 {
            slog::warn!(logger, "Refusing PORT to {}, a privileged port", addr);
            return Ok(Reply::new(ReplyCode::CommandSyntaxError, "Illegal PORT command: privileged port"));
        }

        // The connection is made in a task of its own, as a passive port's is accepted: a client whose
        // firewall drops the server's SYN would otherwise hold the control loop, which runs this handler,
        // for as long as the system retries it, minutes on Linux. It is bounded by the passive accept
        // timeout, the time a data connection may take to open, and one that fails or runs out of it is
        // given up as a passive port the client never connects to: a transfer command waiting for it gets
        // 425, the replies RFC 959 (section 5.4) lists after the 150, and one sent after it gets 425 at
        // once. 425 is no reply to PORT itself in RFC 959, and vsftpd and ProFTPD too connect only after
        // they answer it.
        //
        // The session holds the task in its passive listener's slot, so that the PASV, EPSV or PORT that
        // sets up the next data connection, or the end of the session, ends it and closes its socket: a
        // client sending PORT in a loop to a port of its own that drops the SYN would otherwise have the
        // server hold a socket for each until its wait ran out. A transfer command waiting for the
        // connection so ended gets its 425 from the command that replaced it.
        let data_conn = passive_common::setup_inter_loop_comms(session.clone(), tx).await;
        let connecting = {
            let session = session.lock().await;
            session.passive_listener.connect(data_conn);
            session.passive_listener.clone()
        };
        let own_slot = connecting.clone();
        let task = tokio::spawn(async move {
            let connected = tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await;
            own_slot.close_own(data_conn);
            let failed = match connected {
                Ok(Ok(stream)) => return datachan::spawn_processing(logger, session, stream, Some(data_conn)).await,
                Ok(Err(err)) => err,
                Err(_) => io::Error::new(io::ErrorKind::TimedOut, "the connection did not open within the passive accept timeout"),
            };
            slog::warn!(logger, "Could not connect to client {} for active mode: {}", addr, failed);
            datachan::give_up_data_connection(&logger, &mut *session.lock().await, Some(data_conn));
        });
        connecting.waited_on_by(data_conn, task.abort_handle());

        Ok(Reply::new(ReplyCode::CommandOkay, "PORT command successful"))
    }
}
