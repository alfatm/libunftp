//! Contains code pertaining to the FTP *data* channel

use super::{
    chancomms::{ControlChanMsg, DataChanMsg},
    tls::FtpsConfig,
};
use crate::server::controlchan::{Reply, ReplyCode};
use crate::server::session::SharedSession;
use crate::{
    auth::UserDetail,
    storage::{Error, ErrorKind, Metadata, StorageBackend},
};

use crate::server::chancomms::DataChanCmd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{path::PathBuf, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::metrics;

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
    pub data_cmd_rx: Option<Receiver<DataChanCmd>>,
    pub data_abort_rx: Option<Receiver<()>>,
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

/// Waits for `put`, an upload reading from an [`AbortableReader`]. If ABOR arrives on `data_abort_rx`
/// first, tells the reader through `abort_tx` and still waits for the backend to return. The flag tells
/// if ABOR arrived.
async fn until_complete_or_aborted<F: Future>(put: F, abort_tx: oneshot::Sender<()>, data_abort_rx: &mut Receiver<()>) -> (F::Output, bool) {
    let mut put = std::pin::pin!(put);
    tokio::select! {
        // When the upload is done and ABOR is waiting too, the upload keeps its result, and the ABOR finds
        // nothing in progress.
        biased;
        result = &mut put => (result, false),
        Some(()) = data_abort_rx.recv() => {
            let _ = abort_tx.send(());
            (put.await, true)
        }
    }
}

/// The reply to ABOR. It follows the reply to the transfer that ABOR aborted, if any (RFC 959,
/// section 4.1.3).
fn abor_reply() -> Reply {
    Reply::new(ReplyCode::ClosingDataConnection, "Closed data channel")
}

/// The reply to a transfer that ABOR aborted (RFC 959, section 4.1.3).
fn transfer_aborted_reply() -> Reply {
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

/// Answers a transfer command whose data connection could not be set up, such as one on which the
/// client's TLS handshake failed. RFC 959 section 5.4 lists 425 among the replies that may follow the
/// 150 of a transfer command.
async fn data_connection_failed(tx: &Sender<ControlChanMsg>, logger: &slog::Logger, command: &str, err: std::io::Error) {
    slog::warn!(logger, "Could not open the data connection for {}: {:?}", command, err);
    send_reply(tx, logger, Reply::new(ReplyCode::CantOpenDataConnection, "Can't open data connection")).await;
}

impl<Storage, User> DataCommandExecutor<Storage, User>
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    async fn execute(mut self, session_arc: SharedSession<Storage, User>) {
        let mut data_cmd_rx = self.data_cmd_rx.take().unwrap();
        let mut data_abort_rx = self.data_abort_rx.take().unwrap();
        let control_msg_tx = self.control_msg_tx.clone();
        let logger = self.logger.clone();
        let mut timeout_delay = Box::pin(tokio::time::sleep(std::time::Duration::from_secs(5 * 60)));
        // TODO: Use configured timeout
        tokio::select! {
            // When a command and the ABOR that follows it are both waiting, the command runs, and the ABOR
            // then aborts it rather than replacing it.
            biased;
            Some(command) = data_cmd_rx.recv() => {
                self.handle_incoming(DataChanMsg::ExternalCommand(command), &mut data_abort_rx).await;
            },
            Some(_) = data_abort_rx.recv() => {
                self.handle_incoming(DataChanMsg::Abort, &mut data_abort_rx).await;
            },
            _ = &mut timeout_delay => {
                slog::warn!(self.logger, "Data channel connection timed out");
            }
        };
        // An ABOR that the command did not take finds nothing in progress, and only gets a 226 (RFC 959,
        // section 4.1.3). Once the channel is closed, the ABOR handler answers any later ABOR itself.
        data_abort_rx.close();
        while let Some(()) = data_abort_rx.recv().await {
            send_reply(&control_msg_tx, &logger, abor_reply()).await;
        }
        let mut session = session_arc.lock().await;
        session.data_busy = false;
    }

    #[tracing_attributes::instrument]
    async fn handle_incoming(self, incoming: DataChanMsg, data_abort_rx: &mut Receiver<()>) {
        match incoming {
            DataChanMsg::Abort => {
                slog::info!(self.logger, "Data channel abort received");
                send_reply(&self.control_msg_tx, &self.logger, abor_reply()).await;
            }
            DataChanMsg::ExternalCommand(command) => {
                let p = command.path().unwrap_or_default();
                slog::debug!(self.logger, "Data channel command received: {:?}", command; "path" => p);
                self.execute_command(command, data_abort_rx).await;
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn execute_command(self, cmd: DataChanCmd, data_abort_rx: &mut Receiver<()>) {
        match cmd {
            DataChanCmd::Retr { path, start_pos } => {
                self.exec_retr(path, start_pos).await;
            }
            DataChanCmd::Stor { path, start_pos } => {
                self.exec_stor(path, start_pos, data_abort_rx).await;
            }
            DataChanCmd::Appe { path } => {
                self.exec_appe(path, data_abort_rx).await;
            }
            DataChanCmd::List { path, .. } => {
                self.exec_list_variant(path, ListCommand::List).await;
            }
            DataChanCmd::Nlst { path } => {
                self.exec_list_variant(path, ListCommand::Nlst).await;
            }
            DataChanCmd::Mlsd { path } => {
                self.exec_mlsd(path).await;
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_retr(self, path: String, start_pos: u64) {
        let path = self.cwd.join(path);
        let tx: Sender<ControlChanMsg> = self.control_msg_tx.clone();
        let output = Self::writer(self.socket, self.ftps_mode, "retr").await;
        let mut output = match output {
            Ok(output) => output,
            Err(err) => return data_connection_failed(&tx, &self.logger, "RETR", err).await,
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

                if let Err(err) = tx
                    .send(ControlChanMsg::SentData {
                        bytes: bytes_copied,
                        path: path.to_string_lossy().to_string(),
                    })
                    .await
                {
                    slog::error!(self.logger, "Could not notify control channel of successful RETR: {:?}", err);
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

                if let Err(err) = tx.send(ControlChanMsg::StorageError(err)).await {
                    slog::warn!(self.logger, "Could not notify control channel of error with RETR: {:?}", err);
                }
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_stor(self, path: String, start_pos: u64, data_abort_rx: &mut Receiver<()>) {
        let path = self.cwd.join(path);
        let tx = self.control_msg_tx.clone();

        let input = Self::reader(self.socket, self.ftps_mode, "stor").await;
        let input = match input {
            Ok(input) => input,
            Err(err) => return data_connection_failed(&tx, &self.logger, "STOR", err).await,
        };
        let start_time = Instant::now();
        let (abort_tx, abort_rx) = oneshot::channel();
        let aborted = Arc::new(AtomicBool::new(false));
        let input = AbortableReader::new(input, abort_rx, Arc::clone(&aborted));
        let put = self.storage.put((*self.user).as_ref().unwrap(), input, path.clone(), start_pos);
        let (put_result, abor_received) = until_complete_or_aborted(put, abort_tx, data_abort_rx).await;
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
                send_reply(&tx, &self.logger, transfer_aborted_reply()).await;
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

                if let Err(err) = tx
                    .send(ControlChanMsg::WrittenData {
                        bytes,
                        path: path.to_string_lossy().to_string(),
                    })
                    .await
                {
                    slog::error!(self.logger, "Could not notify control channel of successful STOR: {:?}", err);
                }
            }
            Err(err) => {
                slog::warn!(self.logger, "Error during STOR transfer after {}: {:?}", HumanDuration(duration), err);

                // only register transfer errors for a single file transfer once
                if start_pos == 0 {
                    categorize_and_register_error(&self.logger, &err, "stor");
                }

                if let Err(err) = tx.send(ControlChanMsg::StorageError(err)).await {
                    slog::error!(self.logger, "Could not notify control channel of error with STOR: {:?}", err);
                }
            }
        }

        if abor_received {
            send_reply(&tx, &self.logger, abor_reply()).await;
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_appe(self, path: String, data_abort_rx: &mut Receiver<()>) {
        let path = self.cwd.join(&path);
        let tx = self.control_msg_tx.clone();

        // Append at the current file size, or at 0 when the file does not exist. Any other failure
        // ends the command before data is read: starting at 0 would overwrite the file.
        let metadata = self.storage.metadata((*self.user).as_ref().unwrap(), &path).await;
        let start_pos = match metadata {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == ErrorKind::PermanentFileNotAvailable => 0,
            Err(err) => {
                slog::warn!(self.logger, "Could not get the size of {:?} to APPE to: {:?}", &path, err);
                categorize_and_register_error(&self.logger, &err, "appe");
                let sent = tx.send(ControlChanMsg::StorageError(err)).await;
                if let Err(err) = sent {
                    slog::error!(self.logger, "Could not notify control channel of error with APPE: {:?}", err);
                }
                return;
            }
        };

        let input = Self::reader(self.socket, self.ftps_mode, "appe").await;
        let input = match input {
            Ok(input) => input,
            Err(err) => return data_connection_failed(&tx, &self.logger, "APPE", err).await,
        };
        let start_time = Instant::now();
        let (abort_tx, abort_rx) = oneshot::channel();
        let aborted = Arc::new(AtomicBool::new(false));
        let input = AbortableReader::new(input, abort_rx, Arc::clone(&aborted));
        let put = self.storage.put((*self.user).as_ref().unwrap(), input, path.clone(), start_pos);
        let (put_result, abor_received) = until_complete_or_aborted(put, abort_tx, data_abort_rx).await;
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
                send_reply(&tx, &self.logger, transfer_aborted_reply()).await;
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

                if let Err(err) = tx
                    .send(ControlChanMsg::WrittenData {
                        bytes,
                        path: path.to_string_lossy().to_string(),
                    })
                    .await
                {
                    slog::error!(self.logger, "Could not notify control channel of successful APPE: {:?}", err);
                }
            }
            Err(err) => {
                slog::warn!(self.logger, "Error during APPE transfer after {}: {:?}", HumanDuration(duration), err);

                categorize_and_register_error(&self.logger, &err, "appe");

                if let Err(err) = tx.send(ControlChanMsg::StorageError(err)).await {
                    slog::error!(self.logger, "Could not notify control channel of error with APPE: {:?}", err);
                }
            }
        }

        if abor_received {
            send_reply(&tx, &self.logger, abor_reply()).await;
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_list_variant(self, path: Option<String>, command: ListCommand) {
        let path = self.resolve_path(path);
        let tx = self.control_msg_tx.clone();
        let output = Self::writer(self.socket, self.ftps_mode.clone(), command.as_lower_str()).await;
        let mut output = match output {
            Ok(output) => output,
            Err(err) => return data_connection_failed(&tx, &self.logger, command.as_str(), err).await,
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
                        if let Err(err) = tx.send(ControlChanMsg::DirectorySuccessfullyListed).await {
                            slog::error!(self.logger, "Could not notify control channel of error with {}: {:?}", command.as_str(), err);
                        }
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

                if let Err(err) = tx.send(ControlChanMsg::StorageError(err)).await {
                    slog::error!(self.logger, "Could not notify control channel of error with {}: {:?}", command.as_str(), err);
                }
            }
        }
    }

    #[tracing_attributes::instrument]
    async fn exec_mlsd(self, path: Option<String>) {
        let path = self.resolve_path(path);
        let tx = self.control_msg_tx.clone();
        let output = Self::writer(self.socket, self.ftps_mode.clone(), "mlsd").await;
        let mut output = match output {
            Ok(output) => output,
            Err(err) => return data_connection_failed(&tx, &self.logger, "MLSD", err).await,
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

                        if let Err(err) = tx.send(ControlChanMsg::DirectorySuccessfullyListed).await {
                            slog::error!(self.logger, "Could not notify control channel of successful MLSD: {:?}", err);
                        }
                    }
                    Err(err) => {
                        slog::warn!(
                            self.logger,
                            "Failed to copy MLSD data to client after {}. Error: {:?}",
                            HumanDuration(duration),
                            err
                        );
                        if let Err(err) = tx.send(ControlChanMsg::WriteFailed).await {
                            slog::error!(self.logger, "Could not notify control channel of failed MLSD: {:?}", err);
                        }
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

                if let Err(err) = tx.send(ControlChanMsg::StorageError(err)).await {
                    slog::error!(self.logger, "Could not notify control channel of error with MLSD: {:?}", err);
                }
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
#[tracing_attributes::instrument]
pub async fn spawn_processing<Storage, User>(logger: slog::Logger, session_arc: SharedSession<Storage, User>, mut socket: TcpStream)
where
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
    User: UserDetail + 'static,
{
    // We introduce a block scope here to keep the lock on the session minimal. We basically copy the needed info
    // out and then unlock.

    let command_executor = {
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
        let data_cmd_rx = match session.data_cmd_rx.take() {
            Some(rx) => rx,
            None => {
                slog::error!(logger, "Data loop command receiver expected to be set up. Aborting data loop.");
                return;
            }
        };
        let data_abort_rx = match session.data_abort_rx.take() {
            Some(rx) => rx,
            None => {
                slog::error!(logger, "Data loop abort receiver expected to be set up. Aborting data loop.");
                return;
            }
        };
        let ftps_mode = if session.data_tls { session.ftps_config.clone() } else { FtpsConfig::Off };
        let command_executor = DataCommandExecutor {
            user: session.user.clone(),
            socket,
            control_msg_tx,
            storage: Arc::clone(&session.storage),
            cwd: session.cwd.clone(),
            ftps_mode,
            logger,
            data_abort_rx: Some(data_abort_rx),
            data_cmd_rx: Some(data_cmd_rx),
        };

        // The control channel need to know if the data channel is busy so that it doesn't time out
        // while the session is still in progress.
        session.data_busy = true;

        command_executor
    };

    tokio::spawn(command_executor.execute(session_arc));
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
    use super::nlst_failure;
    use crate::storage::{Error, ErrorKind};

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
}
