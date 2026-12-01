use async_trait::async_trait;

use crate::{
    auth::UserDetail,
    server::{
        Command, ControlChanErrorKind, Event, Reply, ReplyCode, controlchan::commands::ProtParam, controlchan::error::ControlChanError,
        controlchan::middleware::ControlChanMiddleware, ftpserver::options::FtpsRequired, session::SharedSession,
    },
    storage::{Metadata, StorageBackend},
};

// Middleware that enforces FTPS on the control channel according to the specified setting/requirement.
pub struct FtpsControlChanEnforcerMiddleware<Storage, User, Next>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    Next: ControlChanMiddleware,
{
    pub session: SharedSession<Storage, User>,
    pub ftps_requirement: FtpsRequired,
    pub next: Next,
}

#[async_trait]
impl<Storage, User, Next> ControlChanMiddleware for FtpsControlChanEnforcerMiddleware<Storage, User, Next>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    Next: ControlChanMiddleware,
{
    async fn handle(&mut self, event: Event) -> Result<Reply, ControlChanError> {
        match (self.ftps_requirement, event) {
            (FtpsRequired::None, event) => self.next.handle(event).await,
            (FtpsRequired::All, event) => match event {
                Event::Command(Command::Ccc) => Ok(Reply::new(ReplyCode::FtpsRequired, "Cannot downgrade connection, TLS enforced.")),
                Event::Command(Command::User { .. }) | Event::Command(Command::Pass { .. }) => {
                    let is_tls = async {
                        let session = self.session.lock().await;
                        session.cmd_tls
                    }
                    .await;
                    match is_tls {
                        true => self.next.handle(event).await,
                        false => Ok(Reply::new(ReplyCode::FtpsRequired, "A TLS connection is required on the control channel")),
                    }
                }
                _ => self.next.handle(event).await,
            },
            (FtpsRequired::Accounts, event) => {
                let (is_tls, username) = async {
                    let session = self.session.lock().await;
                    (session.cmd_tls, session.username.clone())
                }
                .await;
                match (is_tls, event) {
                    (true, event) => self.next.handle(event).await,
                    (false, Event::Command(Command::User { username })) => {
                        if is_anonymous_user(&username[..])? {
                            self.next.handle(Event::Command(Command::User { username })).await
                        } else {
                            Ok(Reply::new(ReplyCode::FtpsRequired, "A TLS connection is required on the control channel"))
                        }
                    }
                    (false, Event::Command(Command::Pass { password })) => {
                        match username {
                            None => {
                                // Should not happen, username should have already been provided.
                                Err(ControlChanError::new(ControlChanErrorKind::IllegalState))
                            }
                            Some(username) => {
                                if is_anonymous_user(username)? {
                                    self.next.handle(Event::Command(Command::Pass { password })).await
                                } else {
                                    Ok(Reply::new(ReplyCode::FtpsRequired, "A TLS connection is required on the control channel"))
                                }
                            }
                        }
                    }
                    (false, event) => self.next.handle(event).await,
                }
            }
        }
    }
}

// Middleware that enforces FTPS on the data channel according to the specified setting/requirement.
pub struct FtpsDataChanEnforcerMiddleware<Storage, User, Next>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    Next: ControlChanMiddleware,
{
    pub session: SharedSession<Storage, User>,
    pub ftps_requirement: FtpsRequired,
    pub next: Next,
}

#[async_trait]
impl<Storage, User, Next> ControlChanMiddleware for FtpsDataChanEnforcerMiddleware<Storage, User, Next>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    Next: ControlChanMiddleware,
{
    async fn handle(&mut self, event: Event) -> Result<Reply, ControlChanError> {
        let prot_c = matches!(event, Event::Command(Command::Prot { param: ProtParam::Clear }));
        let guarded = prot_c || matches!(event, Event::Command(ref command) if uses_data_channel(command));
        if self.ftps_requirement == FtpsRequired::None || !guarded {
            return self.next.handle(event).await;
        }
        let (data_tls, username) = {
            let session = self.session.lock().await;
            (session.data_tls, session.username.clone())
        };
        // With `Accounts`, anonymous users may move data in the clear. A client that has not named a user
        // yet goes on too: it can set up no data connection before it logs in, and PROT C then still
        // leaves each later data command to this check.
        if self.ftps_requirement == FtpsRequired::Accounts {
            let exempt = match username {
                Some(username) => is_anonymous_user(username)?,
                None => true,
            };
            if exempt {
                return self.next.handle(event).await;
            }
        }
        // RFC 2228, section 3, lists 534 "Request denied for policy reasons" among PROT's replies.
        // As CCC is refused on the control channel, a client cannot lower the data channel's
        // protection the policy requires, rather than learn of it only at its next transfer.
        if prot_c {
            return Ok(Reply::new(ReplyCode::FtpsRequired, "Cannot downgrade the data channel, TLS enforced."));
        }
        // Only PROT P protects the data channel: a TLS control channel leaves the data in the clear.
        if data_tls {
            return self.next.handle(event).await;
        }
        if matches!(event, Event::Command(ref command) if transfers(command)) {
            // A REST offset applies to the transfer command right after it (RFC 959, section 4.1.3), and an
            // accepted RETR, STOR, STOU or APPE consumes it whether or not the transfer starts. A refused
            // transfer command consumes it too, or the client's next transfer would start at an offset given
            // for another.
            self.session.lock().await.start_pos = 0;
            // RFC 4217, section 10.2: the transfer commands "may be rejected before any 1xx message due to
            // an incorrect PROT setting. [...] The reply to indicate that the PROT setting is incorrect is
            // '521 data connection cannot be opened with this PROT setting'".
            return Ok(Reply::new(
                ReplyCode::ProtSettingRefused,
                "Data connection cannot be opened with this PROT setting",
            ));
        }
        Ok(Reply::new(ReplyCode::FtpsRequired, "A TLS connection is required on the data channel"))
    }
}

/// Tells if `command` sets up a data connection or moves data over one. Where data TLS is required, each
/// such command is refused unless `PROT P` is in force as it is given: the transfer commands too, so that
/// no order of commands moves data in the clear, whatever the protection level was as the data connection
/// was set up.
fn uses_data_channel(command: &Command) -> bool {
    matches!(command, Command::Pasv | Command::Epsv | Command::Port { .. }) || transfers(command)
}

/// Tells if `command` moves data over the data connection.
fn transfers(command: &Command) -> bool {
    matches!(
        command,
        Command::Retr { .. } | Command::Stor { .. } | Command::Stou | Command::Appe { .. } | Command::List { .. } | Command::Nlst { .. } | Command::Mlsd { .. }
    )
}

fn is_anonymous_user(username: impl AsRef<[u8]>) -> Result<bool, std::str::Utf8Error> {
    let username_str = std::str::from_utf8(username.as_ref())?;
    Ok(username_str == "anonymous")
}

#[cfg(test)]
mod tests {
    use super::FtpsDataChanEnforcerMiddleware;
    use crate::server::controlchan::{Reply, ReplyCode, error::ControlChanError, middleware::ControlChanMiddleware};
    use crate::server::ftpserver::options::FtpsRequired;
    use crate::server::session::Session;
    use crate::server::{Command, Event};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use tokio::sync::Mutex;
    use unftp_core::auth::DefaultUser;
    use unftp_sbe_fs::Filesystem;

    fn handled(_event: Event) -> Pin<Box<dyn Future<Output = Result<Reply, ControlChanError>> + Send>> {
        Box::pin(async { Ok(Reply::new(ReplyCode::CommandOkay, "handled")) })
    }

    fn transfer_commands() -> Vec<Command> {
        let path = || "f".to_owned();
        vec![
            Command::Retr { path: path() },
            Command::Stor { path: path() },
            Command::Stou,
            Command::Appe { path: path() },
            Command::List { options: None, path: None },
            Command::Nlst { path: None },
            Command::Mlsd { path: None },
        ]
    }

    // With data TLS required, a transfer command is refused whenever PROT P is not in force as it is given,
    // whatever the protection level was as its data connection was set up, and goes on once it is.
    #[tokio::test(flavor = "current_thread")]
    async fn transfer_commands_need_prot_p_where_data_tls_is_required() {
        let storage = Arc::new(Filesystem::new(std::env::temp_dir()).unwrap());
        let session: Session<Filesystem, DefaultUser> = Session::new(storage, "127.0.0.1:2121".parse().unwrap());
        let session = Arc::new(Mutex::new(session));
        let mut middleware = FtpsDataChanEnforcerMiddleware {
            session: Arc::clone(&session),
            ftps_requirement: FtpsRequired::All,
            next: handled,
        };
        let refused = Reply::new(ReplyCode::ProtSettingRefused, "Data connection cannot be opened with this PROT setting");
        let passed = Reply::new(ReplyCode::CommandOkay, "handled");

        for command in transfer_commands() {
            let reply = middleware.handle(Event::Command(command.clone())).await.unwrap();
            assert_eq!(reply, refused, "{command:?} without PROT P");
        }
        session.lock().await.data_tls = true;
        for command in transfer_commands() {
            let reply = middleware.handle(Event::Command(command.clone())).await.unwrap();
            assert_eq!(reply, passed, "{command:?} under PROT P");
        }
    }
}
