//! Contains code pertaining to the FTP *data* channel

use super::{chancomms::ControlChanMsg, tls::FtpsConfig};
use crate::server::controlchan::{Reply, ReplyCode};
use crate::server::session::SharedSession;
use crate::{
    auth::UserDetail,
    storage::{Error, ErrorKind, Metadata, StorageBackend},
};

use crate::server::chancomms::{AbortSubscription, DataChanCmd, QueuedCommand};
use std::sync::atomic::{AtomicBool, Ordering};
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
    pub cwd: PathBuf,
    pub ftps_mode: FtpsConfig,
    pub logger: slog::Logger,
}

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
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

/// The reader a storage backend consumes for STOR and APPE.
///
/// Once ABOR arrives, the next read closes the data connection and fails with
/// [`std::io::ErrorKind::ConnectionAborted`], as does every read after it, rather than reaching EOF, so
/// that a backend can tell an aborted upload from a finished one. `aborted` tells if a read failed that
/// way.
struct AbortableReader<R> {
    reader: Option<R>,
    abort_rx: Option<oneshot::Receiver<()>>,
    aborted: Arc<AtomicBool>,
}

impl<R> AbortableReader<R> {
    fn new(reader: R, abort_rx: oneshot::Receiver<()>, aborted: Arc<AtomicBool>) -> AbortableReader<R> {
        Self {
            reader: Some(reader),
            abort_rx: Some(abort_rx),
            aborted,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for AbortableReader<R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(abort_rx) = this.abort_rx.as_mut() {
            let abort = Pin::new(abort_rx).poll(cx);
            if let Poll::Ready(received) = abort {
                this.abort_rx = None;
                if received.is_ok() {
                    // Dropping the reader closes the data connection.
                    this.reader = None;
                }
            }
        }
        match this.reader.as_mut() {
            Some(reader) => Pin::new(reader).poll_read(cx, buf),
            None => {
                this.aborted.store(true, Ordering::Relaxed);
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "transfer aborted by ABOR")))
            }
        }
    }
}

/// Waits for `put`, an upload reading from an [`AbortableReader`]. If ABOR arrives first, tells the
/// reader through `abort_tx` and still waits for the backend to return.
async fn until_complete_or_aborted<F: Future>(put: F, abort_tx: oneshot::Sender<()>, abort: &mut AbortSubscription) -> F::Output {
    let mut put = std::pin::pin!(put);
    tokio::select! {
        // When the upload is done and ABOR is waiting too, the upload keeps its result, and the ABOR gets
        // only its 226.
        biased;
        result = &mut put => result,
        () = abort.requested() => {
            let _ = abort_tx.send(());
            put.await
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

async fn send_reply(tx: &Sender<ControlChanMsg>, logger: &slog::Logger, reply: Reply) {
    let sent = tx.send(ControlChanMsg::CommandChannelReply(reply)).await;
    if let Err(err) = sent {
        slog::warn!(logger, "Could not send a reply to the control channel: {:?}", err);
    }
}

/// The answer to a transfer command whose data connection could not be set up, such as one on which the
/// client's TLS handshake failed. RFC 959 section 5.4 lists 425 among the replies that may follow the
/// 150 of a transfer command.
fn data_connection_failed(logger: &slog::Logger, command: &str, err: std::io::Error) -> ControlChanMsg {
    slog::warn!(logger, "Could not open the data connection for {}: {:?}", command, err);
    ControlChanMsg::CommandChannelReply(Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection"))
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
    /// Runs the transfer command and answers it. The transfer ends, as far as the session is concerned,
    /// before its final reply goes out, so that a command the client sends once it has read the reply
    /// finds no transfer in progress. Each ABOR received for the transfer is answered after that reply.
    async fn execute(self, queued: QueuedCommand, session_arc: SharedSession<Storage, User>) {
        let QueuedCommand { command, mut abort } = queued;
        let p = command.path().unwrap_or_default();
        slog::debug!(self.logger, "Data channel command received: {:?}", command; "path" => p);
        let control_msg_tx = self.control_msg_tx.clone();
        let logger = self.logger.clone();
        let reply = self.execute_command(command, &mut abort).await;
        let aborts = session_arc.lock().await.end_transfer(abort.id()).unwrap_or(0);
        if let Some(reply) = reply {
            let sent = control_msg_tx.send(reply).await;
            if let Err(err) = sent {
                slog::warn!(logger, "Could not send the reply to the transfer to the control channel: {:?}", err);
            }
        }
        for _ in 0..aborts {
            send_reply(&control_msg_tx, &logger, abor_reply()).await;
        }
    }

    /// Runs the transfer command and tells what to answer it with, if anything.
    #[tracing_attributes::instrument]
    async fn execute_command(self, cmd: DataChanCmd, abort: &mut AbortSubscription) -> Option<ControlChanMsg> {
        match cmd {
            DataChanCmd::Retr { path, start_pos } => Some(self.exec_retr(path, start_pos).await),
            DataChanCmd::Stor { path, start_pos } => Some(self.exec_stor(path, start_pos, abort).await),
            DataChanCmd::Appe { path } => Some(self.exec_appe(path, abort).await),
            DataChanCmd::List { path, .. } => self.exec_list_variant(path, ListCommand::List).await,
            DataChanCmd::Nlst { path } => self.exec_list_variant(path, ListCommand::Nlst).await,
            DataChanCmd::Mlsd { path } => Some(self.exec_mlsd(path).await),
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_retr(self, path: String, start_pos: u64) -> ControlChanMsg {
        let path = self.cwd.join(path);
        let output = Self::writer(self.socket, self.ftps_mode, "retr").await;
        let mut output = match output {
            Ok(output) => output,
            Err(err) => return data_connection_failed(&self.logger, "RETR", err),
        };

        let start_time = Instant::now();
        let result = self
            .storage
            .get_into((*self.user).as_ref().unwrap(), path.clone(), start_pos, &mut output)
            .await;

        if let Err(err) = output.shutdown().await {
            match err.kind() {
                std::io::ErrorKind::BrokenPipe => {
                    slog::debug!(self.logger, "Output stream was already closed by peer after RETR: {:?}", err);
                }
                std::io::ErrorKind::NotConnected => {
                    slog::debug!(self.logger, "Output stream was already closed after RETR: {:?}", err);
                }
                _ => slog::warn!(self.logger, "Could not shutdown output stream after RETR: {:?}", err),
            }
        }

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
    async fn exec_stor(self, path: String, start_pos: u64, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.cwd.join(path);

        let input = Self::reader(self.socket, self.ftps_mode, "stor").await;
        let input = match input {
            Ok(input) => input,
            Err(err) => return data_connection_failed(&self.logger, "STOR", err),
        };
        let start_time = Instant::now();
        let (abort_tx, abort_rx) = oneshot::channel();
        let aborted = Arc::new(AtomicBool::new(false));
        let input = AbortableReader::new(input, abort_rx, Arc::clone(&aborted));
        let put = self.storage.put((*self.user).as_ref().unwrap(), input, path.clone(), start_pos);
        let put_result = until_complete_or_aborted(put, abort_tx, abort).await;
        let duration = start_time.elapsed();

        match put_result {
            // The backend's reader failed on ABOR, so the upload ended abnormally, whatever the backend made of it.
            result if aborted.load(Ordering::Relaxed) => {
                slog::info!(
                    self.logger,
                    "STOR {:?} aborted by the client after {}; the storage backend returned {:?}",
                    &path,
                    HumanDuration(duration),
                    result
                );
                // only register transfer errors for a single file transfer once
                if start_pos == 0 {
                    metrics::inc_transferred("stor", "client-interrupted");
                }
                ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
            }
            Ok(bytes) => {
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
            Err(err) => {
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
    async fn exec_appe(self, path: String, abort: &mut AbortSubscription) -> ControlChanMsg {
        let path = self.cwd.join(&path);

        // Append at the current file size, or at 0 when the file does not exist. Any other failure
        // ends the command before data is read: starting at 0 would overwrite the file.
        let metadata = self.storage.metadata((*self.user).as_ref().unwrap(), &path).await;
        let start_pos = match metadata {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == ErrorKind::PermanentFileNotAvailable => 0,
            Err(err) => {
                slog::warn!(self.logger, "Could not get the size of {:?} to APPE to: {:?}", &path, err);
                categorize_and_register_error(&self.logger, &err, "appe");
                return ControlChanMsg::StorageError(err);
            }
        };

        let input = Self::reader(self.socket, self.ftps_mode, "appe").await;
        let input = match input {
            Ok(input) => input,
            Err(err) => return data_connection_failed(&self.logger, "APPE", err),
        };
        let start_time = Instant::now();
        let (abort_tx, abort_rx) = oneshot::channel();
        let aborted = Arc::new(AtomicBool::new(false));
        let input = AbortableReader::new(input, abort_rx, Arc::clone(&aborted));
        let put = self.storage.put((*self.user).as_ref().unwrap(), input, path.clone(), start_pos);
        let put_result = until_complete_or_aborted(put, abort_tx, abort).await;
        let duration = start_time.elapsed();

        match put_result {
            // The backend's reader failed on ABOR, so the upload ended abnormally, whatever the backend made of it.
            result if aborted.load(Ordering::Relaxed) => {
                slog::info!(
                    self.logger,
                    "APPE {:?} aborted by the client after {}; the storage backend returned {:?}",
                    &path,
                    HumanDuration(duration),
                    result
                );
                metrics::inc_transferred("appe", "client-interrupted");
                ControlChanMsg::CommandChannelReply(transfer_aborted_reply())
            }
            Ok(bytes) => {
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
            Err(err) => {
                slog::warn!(self.logger, "Error during APPE transfer after {}: {:?}", HumanDuration(duration), err);

                categorize_and_register_error(&self.logger, &err, "appe");

                ControlChanMsg::StorageError(err)
            }
        }
    }

    /// Runs LIST or NLST. A listing that could not be sent in full is not answered.
    #[tracing_attributes::instrument]
    async fn exec_list_variant(self, path: Option<String>, command: ListCommand) -> Option<ControlChanMsg> {
        let path = self.resolve_path(path);
        let output = Self::writer(self.socket, self.ftps_mode.clone(), command.as_lower_str()).await;
        let mut output = match output {
            Ok(output) => output,
            Err(err) => return Some(data_connection_failed(&self.logger, command.as_str(), err)),
        };

        let start_time = Instant::now();

        let list_result = match command {
            ListCommand::List => self.storage.list_fmt((*self.user).as_ref().unwrap(), path.clone()).await,
            ListCommand::Nlst => self.storage.nlst((*self.user).as_ref().unwrap(), path.clone()).await.map_err(nlst_failure),
        };

        match list_result {
            Ok(cursor) => {
                slog::debug!(self.logger, "Copying future for {}", command.as_str());
                let mut input = cursor;
                let result = tokio::io::copy(&mut input, &mut output).await;

                if let Err(err) = output.shutdown().await {
                    match err.kind() {
                        std::io::ErrorKind::BrokenPipe => {
                            slog::debug!(self.logger, "Output stream was already closed by peer after {}: {:?}", command.as_str(), err);
                        }
                        std::io::ErrorKind::NotConnected => {
                            slog::debug!(self.logger, "Output stream was already closed after {}: {:?}", command.as_str(), err);
                        }
                        _ => slog::warn!(self.logger, "Could not shutdown output stream after {}: {:?}", command.as_str(), err),
                    }
                }
                let duration = start_time.elapsed();

                match result {
                    Ok(bytes) => {
                        slog::info!(
                            self.logger,
                            "Successful LIST {:?}; Duration {}; Bytes copied {}; Transfer speed {}",
                            path,
                            HumanDuration(duration),
                            HumanBytes(bytes),
                            TransferSpeed(bytes as f64 / duration.as_secs_f64()),
                        );
                        metrics::inc_transferred(command.as_lower_str(), "success");
                        Some(ControlChanMsg::DirectorySuccessfullyListed)
                    }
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
                        None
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

                Some(ControlChanMsg::StorageError(err))
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_mlsd(self, path: Option<String>) -> ControlChanMsg {
        let path = self.resolve_path(path);
        let output = Self::writer(self.socket, self.ftps_mode.clone(), "mlsd").await;
        let mut output = match output {
            Ok(output) => output,
            Err(err) => return data_connection_failed(&self.logger, "MLSD", err),
        };

        let start_time = Instant::now();

        let list_result = self.storage.list((*self.user).as_ref().unwrap(), path.clone()).await;

        match list_result {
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
                let result = tokio::io::copy(&mut input, &mut output).await;

                if let Err(err) = output.shutdown().await {
                    match err.kind() {
                        std::io::ErrorKind::BrokenPipe => {
                            slog::debug!(self.logger, "Output stream was already closed by peer after MLSD: {:?}", err);
                        }
                        std::io::ErrorKind::NotConnected => {
                            slog::debug!(self.logger, "Output stream was already closed after MLSD: {:?}", err);
                        }
                        _ => slog::warn!(self.logger, "Could not shutdown output stream after MLSD: {:?}", err),
                    }
                }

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
                    Err(err) => {
                        slog::warn!(
                            self.logger,
                            "Failed to copy MLSD data to client after {}. Error: {:?}",
                            HumanDuration(duration),
                            err
                        );
                        ControlChanMsg::WriteFailed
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

    /// The data connection to send to, once the TLS handshake on it, if any, has succeeded.
    #[tracing_attributes::instrument]
    async fn writer(socket: TcpStream, ftps_mode: FtpsConfig, command: &'static str) -> std::io::Result<Box<dyn AsyncWrite + Send + Unpin + Sync>> {
        match ftps_mode {
            FtpsConfig::Off => Ok(Box::new(MeasuringWriter::new(socket, command))),
            FtpsConfig::Building { .. } => panic!("Illegal state"),
            FtpsConfig::On { tls_config } => {
                let acceptor: TlsAcceptor = tls_config.into();
                let tls_stream = acceptor.accept(socket).await?;
                Ok(Box::new(MeasuringWriter::new(tls_stream, command)))
            }
        }
    }

    /// The data connection to receive from, once the TLS handshake on it, if any, has succeeded.
    #[tracing_attributes::instrument]
    async fn reader(socket: TcpStream, ftps_mode: FtpsConfig, command: &'static str) -> std::io::Result<Box<dyn AsyncRead + Send + Unpin + Sync>> {
        match ftps_mode {
            FtpsConfig::Off => Ok(Box::new(MeasuringReader::new(socket, command))),
            FtpsConfig::Building { .. } => panic!("Illegal state"),
            FtpsConfig::On { tls_config } => {
                let acceptor: TlsAcceptor = tls_config.into();
                let tls_stream = acceptor.accept(socket).await?;
                Ok(Box::new(MeasuringReader::new(tls_stream, command)))
            }
        }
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
                let controlchan_ip = session.source.ip();
                if controlchan_ip != datachan_addr.ip() {
                    if let Err(err) = socket.shutdown().await {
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
                    return;
                }
            }
            Err(err) => {
                slog::error!(logger, "Couldn't determine data channel address: {:?}", err);
                return;
            }
        }

        let username = session.username.as_ref().cloned().unwrap_or_else(|| String::from("unknown"));
        let logger = logger.new(slog::o!("username" => username));
        let control_msg_tx: Sender<ControlChanMsg> = match session.control_msg_tx {
            Some(ref tx) => tx.clone(),
            None => {
                slog::error!(logger, "Control loop message sender expected to be set up. Aborting data loop.");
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
        let ftps_mode = if session.data_tls { session.ftps_config.clone() } else { FtpsConfig::Off };
        let command_executor = DataCommandExecutor {
            user: session.user.clone(),
            socket,
            control_msg_tx,
            storage: Arc::clone(&session.storage),
            cwd: session.cwd.clone(),
            ftps_mode,
            logger,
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
        let transfer = tokio::spawn(command_executor.execute(queued, Arc::clone(&session_arc)));
        let ended = transfer.await;
        if let Err(err) = ended {
            slog::error!(logger, "The data channel failed during a transfer: {:?}", err);
            answer_failed_transfer(&session_arc, id, &control_msg_tx, &logger).await;
        }
    });
}

/// Answers the transfer `id`, whose data channel task failed, with 451, and the ABORs it received with
/// their 226, unless it had already sent its final reply. The client would otherwise wait for the reply
/// forever, and the session would take the transfer for one still in progress.
async fn answer_failed_transfer<Storage, User>(session_arc: &SharedSession<Storage, User>, id: u64, tx: &Sender<ControlChanMsg>, logger: &slog::Logger)
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    let aborts = session_arc.lock().await.end_transfer(id);
    let Some(aborts) = aborts else {
        return;
    };
    send_reply(
        tx,
        logger,
        Reply::new(ReplyCode::LocalError, "Requested action aborted: local error in processing"),
    )
    .await;
    for _ in 0..aborts {
        send_reply(tx, logger, abor_reply()).await;
    }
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

#[derive(Debug)]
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
    use super::{nlst_failure, wait_for_command};
    use crate::server::chancomms::{DataChanCmd, QueuedCommand, transfer_handle};
    use crate::storage::{Error, ErrorKind};
    use std::time::Duration;
    use tokio::sync::mpsc;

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
        QueuedCommand { command, abort }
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
}
