#![allow(missing_docs)]

//! Data transfers as the storage backend sees them, and what a transfer leaves behind for the next one.
//!
//! These tests run against a storage backend whose behaviour is chosen by the file name, so a test can
//! make the backend fail at a precise point, watch what it reads, or hold a transfer until the test lets
//! it go.

pub mod common;

use async_trait::async_trait;
use common::{TestAuthenticator, tcp_pasv_connect};
use lazy_static::lazy_static;
use libunftp::ServerBuilder;
use libunftp::options::ActivePassiveMode;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::fmt::Debug;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;
use unftp_core::auth::DefaultUser;
use unftp_core::storage::{Error, ErrorKind, FEATURE_RESTART, Fileinfo, Metadata, Result, StorageBackend};

const ADDR: &str = "127.0.0.1:2157";

/// The same server with FTPS configured, for tests that secure the data connection.
const FTPS_ADDR: &str = "127.0.0.1:2158";
const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/server.pem");
const KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/server.key");
const CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/ca.pem");

/// The same server, closing a control connection idle for a second, and waiting [`IMPATIENT_ACCEPT`],
/// longer than that, for a client to connect to a passive port.
const IMPATIENT_ADDR: &str = "127.0.0.1:2159";
const IMPATIENT_ACCEPT: Duration = Duration::from_secs(2);

/// The FTPS server, waiting only [`HASTE`] for a client to connect to a passive port and for it to end
/// the TLS handshake on a data connection or on the control connection.
const HASTY_ADDR: &str = "127.0.0.1:2162";
const HASTE: Duration = Duration::from_millis(500);

/// The same server as at [`HASTY_ADDR`], without FTPS, in pooled listener mode: its passive ports listen
/// all the time, and the switchboard hands each connection to the session it belongs to. Active mode is on
/// too, so that a session may set its data connection up by PORT after a PASV.
const POOLED_ADDR: &str = "127.0.0.1:2163";
const POOLED_PASSIVE_PORTS: std::ops::RangeInclusive<u16> = 2180..=2182;

/// The server at [`POOLED_ADDR`] with a single passive port, which a session's own reservation holds, so
/// that its next `PASV` cannot allocate one.
const POOLED_SINGLE_ADDR: &str = "127.0.0.1:2183";
const POOLED_SINGLE_PASSIVE_PORT: std::ops::RangeInclusive<u16> = 2184..=2184;

/// The FTPS server, cutting short a transfer once no byte has moved on its data connection for [`STALL`].
const STALLING_ADDR: &str = "127.0.0.1:2172";
/// Long enough that a test pausing a tenth of it between bytes keeps a wide margin on a loaded machine.
const STALL: Duration = Duration::from_secs(1);

/// The same server as at [`ADDR`], listening dual-stack on every IPv6 address, which takes IPv4 clients
/// too: their control connections come from IPv4-mapped IPv6 addresses such as [`MAPPED_ADDR`].
const DUAL_STACK_ADDR: &str = "[::]:2173";
const MAPPED_ADDR: &str = "[::ffff:127.0.0.1]:2173";

/// The same server as at [`ADDR`], in proxy protocol mode: a test connects to it as the proxy would and
/// names the client's address in the PROXY header, as connecting to [`PROXIED_CONTROL_PORT`].
const PROXIED_ADDR: &str = "127.0.0.1:2174";
const PROXIED_CONTROL_PORT: u16 = 2121;

/// A server of its own, started by the test that shuts it down, given [`SHUTDOWN_GRACE`] to do so.
const SHUTDOWN_ADDR: &str = "127.0.0.1:2175";
/// Far longer than a test waits for the shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(60);

/// How long a test waits for a reply or an event before it fails.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long the server's next transfer waits for the backend call of an aborted one to end before it
/// cancels that call.
const ABORTED_CALL_GRACE: Duration = Duration::from_secs(5);

/// What every `RETR` serves. Each byte names its own offset, so the bytes received show where the read began.
const CONTENT: &str = "0123456789abcdef";

/// `put` refuses files whose name starts with this.
const REFUSED: &str = "refused";

/// `metadata` refuses files whose name starts with this; every other file does not exist.
const UNREADABLE: &str = "unreadable";

/// The backend reports to the [`probe`] of files whose name starts with this what it reads.
const WATCHED: &str = "watched";

/// Like [`WATCHED`], and the backend holds the transfer until the probe releases it: `put` once it has
/// read to EOF, `get_into` once it has sent the first half of [`CONTENT`], `list` before it lists anything
/// (it then lists [`HELD_ENTRIES`]), `cwd` before it changes into the directory.
const HELD: &str = "held";
const HELD_ENTRIES: [&str; 3] = ["first.txt", "second.txt", "third.txt"];

/// Like [`HELD`], and `get_into` and `put` panic once the probe releases them.
const PANICKING: &str = "held-panicking";

/// Like [`HELD`], and `put` reports [`Seen::Committed`] once the probe releases it.
const COMMITTING: &str = "held-committing";

/// Like [`WATCHED`], and once `put`'s reader fails, `put` holds until the probe releases it, reporting
/// [`Seen::Cancelled`] if it is dropped first: a backend that does not end an upload cut short.
const STUCK: &str = "stuck";

/// `metadata` of a file whose name starts with this reports to the [`probe`] that it was called, then
/// holds until the probe releases it, then finds no file: its error reports [`Seen::Answered`] once the
/// server is done with it.
const SLOW_METADATA: &str = "slow-metadata";

/// `RETR` of a file whose name starts with this sends bytes for as long as the client reads them.
const ENDLESS: &str = "endless";

/// `RETR` of a file whose name starts with this sends [`LARGE_LEN`] bytes: more than the loopback's socket
/// buffers hold, so the server writes for as long as the client takes to read them.
const LARGE: &str = "large";
const LARGE_LEN: u64 = 32 << 20;

/// Opens the data connection at `addr` and secures it with TLS. The server takes the handshake only once
/// it has the transfer command.
async fn tls_pasv_connect(addr: SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    let data = tcp_pasv_connect(addr).await.unwrap();
    let handshake = tls_connector().connect(ServerName::try_from("localhost").unwrap(), data);
    tokio::time::timeout(PATIENCE, handshake).await.expect("no TLS handshake in time").unwrap()
}

/// A TLS client that trusts the test server's certificate.
fn tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(CA).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// The client's end of a data connection that tells through `answered` when the server first sends
/// something, and from then on holds the client's writes until `release` fires. A TLS handshake through
/// it stops once the server has answered the client's hello, with the server waiting for the client's
/// last handshake message.
struct HeldAfterServerAnswers {
    stream: TcpStream,
    answered: Option<oneshot::Sender<()>>,
    release: Option<oneshot::Receiver<()>>,
}

impl AsyncRead for HeldAfterServerAnswers {
    fn poll_read(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            let answered = this.answered.take();
            if let Some(answered) = answered {
                // A test that no longer waits for the answer has dropped the receiver.
                let _ = answered.send(());
            }
        }
        polled
    }
}

impl AsyncWrite for HeldAfterServerAnswers {
    fn poll_write(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.answered.is_none()
            && let Some(release) = this.release.as_mut()
        {
            std::task::ready!(Pin::new(release).poll(cx)).unwrap();
            this.release = None;
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// What a [`probe`] reports of the backend's work on a file.
#[derive(Debug, PartialEq)]
enum Seen {
    /// `put` has read the first bytes, or `list` or `metadata` was called.
    Started,
    /// `put`'s reader ended: with the number of bytes read at EOF, or with the kind of the read error.
    Ended(std::result::Result<u64, std::io::ErrorKind>),
    /// `get_into` wrote the rest of a held download once released, or failed to, with the error's kind.
    Wrote(std::result::Result<(), std::io::ErrorKind>),
    /// A held transfer was polled again, so something woke the data channel while the backend held it.
    PolledWhileHeld,
    /// A held transfer was cancelled while the backend held it: its future was dropped.
    Cancelled,
    /// A held upload read to EOF ended once released, as it stores the upload.
    Committed,
    /// The server dropped the error a slow `metadata` returned, so it has made its reply of it.
    Answered,
}

/// The cause of the error a slow `metadata` returns. It reports [`Seen::Answered`] when dropped.
#[derive(Debug)]
struct ReportsAnswer(mpsc::UnboundedSender<Seen>);

impl std::fmt::Display for ReportsAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no such file")
    }
}

impl std::error::Error for ReportsAnswer {}

impl Drop for ReportsAnswer {
    fn drop(&mut self) {
        // A test that has ended no longer listens.
        let _ = self.0.send(Seen::Answered);
    }
}

struct Probe {
    seen: mpsc::UnboundedSender<Seen>,
    release: oneshot::Receiver<()>,
}

lazy_static! {
    static ref PROBES: std::sync::Mutex<HashMap<String, Probe>> = std::sync::Mutex::new(HashMap::new());
    /// The `start_pos` of the last `put` to each file name.
    static ref PUT_AT: std::sync::Mutex<HashMap<String, u64>> = std::sync::Mutex::new(HashMap::new());
}

#[derive(Debug)]
struct Meta {
    len: u64,
}

impl Metadata for Meta {
    fn len(&self) -> u64 {
        self.len
    }

    fn is_dir(&self) -> bool {
        false
    }

    fn is_file(&self) -> bool {
        true
    }

    fn is_symlink(&self) -> bool {
        false
    }

    fn modified(&self) -> Result<SystemTime> {
        Ok(SystemTime::UNIX_EPOCH)
    }

    fn gid(&self) -> u32 {
        0
    }

    fn uid(&self) -> u32 {
        0
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Watches the backend's work on the file `name`: returns what the backend reports, and the sender that
/// releases a transfer it holds.
fn probe(name: &str) -> (mpsc::UnboundedReceiver<Seen>, oneshot::Sender<()>) {
    let (seen, seen_rx) = mpsc::unbounded_channel();
    (seen_rx, probe_reporting_to(name, &seen))
}

/// Like [`probe`], with the backend reporting its work on `name` to `seen`, so that one receiver sees the
/// work on several files in the order the backend did it.
fn probe_reporting_to(name: &str, seen: &mpsc::UnboundedSender<Seen>) -> oneshot::Sender<()> {
    let (release_tx, release) = oneshot::channel();
    let seen = seen.clone();
    PROBES.lock().unwrap().insert(name.to_owned(), Probe { seen, release });
    release_tx
}

/// Reports [`Seen::Cancelled`] when dropped before [`ReportCancel::disarm`].
struct ReportCancel(Option<mpsc::UnboundedSender<Seen>>);

impl ReportCancel {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for ReportCancel {
    fn drop(&mut self) {
        // A test that has ended no longer listens, and a panic here could come while one unwinds.
        let seen = self.0.take();
        if let Some(seen) = seen {
            let _ = seen.send(Seen::Cancelled);
        }
    }
}

fn take_probe(path: &Path) -> Probe {
    let name = file_name(path);
    PROBES.lock().unwrap().remove(&name).unwrap_or_else(|| panic!("no probe for {name}"))
}

/// Tells if the backend has not started a transfer of the file `name`, whose probe is still registered.
fn untouched(name: &str) -> bool {
    PROBES.lock().unwrap().contains_key(name)
}

/// Waits until `release` fires, and reports to `seen` if it is polled more than once meanwhile.
async fn hold(release: oneshot::Receiver<()>, seen: &mpsc::UnboundedSender<Seen>) {
    let mut release = release;
    let mut polls = 0;
    std::future::poll_fn(|cx| {
        polls += 1;
        if polls == 2 {
            seen.send(Seen::PolledWhileHeld).unwrap();
        }
        Pin::new(&mut release).poll(cx)
    })
    .await
    .unwrap();
}

async fn next(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
    let next = tokio::time::timeout(PATIENCE, seen.recv()).await;
    next.expect("the backend reported nothing in time").unwrap()
}

#[derive(Debug)]
struct TestStorage;

#[async_trait]
impl StorageBackend<DefaultUser> for TestStorage {
    type Metadata = Meta;

    fn supported_features(&self) -> u32 {
        FEATURE_RESTART
    }

    async fn metadata<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<Self::Metadata> {
        let name = file_name(path.as_ref());
        if name.starts_with(UNREADABLE) {
            return Err(Error::from(ErrorKind::PermissionDenied));
        }
        if name.starts_with(SLOW_METADATA) {
            let probe = take_probe(path.as_ref());
            probe.seen.send(Seen::Started).unwrap();
            hold(probe.release, &probe.seen).await;
            return Err(Error::new(ErrorKind::PermanentFileNotAvailable, ReportsAnswer(probe.seen)));
        }
        Err(Error::from(ErrorKind::PermanentFileNotAvailable))
    }

    async fn list<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        let name = file_name(path.as_ref());
        if name.starts_with(HELD) {
            let probe = take_probe(path.as_ref());
            probe.seen.send(Seen::Started).unwrap();
            hold(probe.release, &probe.seen).await;
            let entry = |name: &&str| Fileinfo {
                path: PathBuf::from(name),
                metadata: Meta { len: 0 },
            };
            return Ok(HELD_ENTRIES.iter().map(entry).collect());
        }
        Ok(vec![])
    }

    async fn get_into<'a, P, W: ?Sized>(&self, user: &DefaultUser, path: P, start_pos: u64, output: &'a mut W) -> Result<u64>
    where
        W: AsyncWrite + Unpin + Sync + Send,
        P: AsRef<Path> + Send + Debug,
    {
        if !file_name(path.as_ref()).starts_with(HELD) {
            let mut reader = self.get(user, path, start_pos).await?;
            return Ok(tokio::io::copy(&mut reader, output).await?);
        }
        let probe = take_probe(path.as_ref());
        let (first, second) = CONTENT.split_at(CONTENT.len() / 2);
        output.write_all(first.as_bytes()).await?;
        output.flush().await?;
        let cancelled = ReportCancel(Some(probe.seen.clone()));
        hold(probe.release, &probe.seen).await;
        cancelled.disarm();
        if file_name(path.as_ref()).starts_with(PANICKING) {
            panic!("the test backend panics, as asked");
        }
        let written = output.write_all(second.as_bytes()).await;
        probe.seen.send(Seen::Wrote(written.as_ref().map(|_| ()).map_err(|err| err.kind()))).unwrap();
        written?;
        Ok(CONTENT.len() as u64)
    }

    async fn get<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P, start_pos: u64) -> Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        let name = file_name(path.as_ref());
        if name.starts_with(ENDLESS) {
            return Ok(Box::new(tokio::io::repeat(b'x')));
        }
        if name.starts_with(LARGE) {
            return Ok(Box::new(tokio::io::repeat(b'x').take(LARGE_LEN)));
        }
        let rest = CONTENT.as_bytes().get(start_pos as usize..).unwrap_or_default();
        Ok(Box::new(Cursor::new(rest.to_vec())))
    }

    async fn put<P: AsRef<Path> + Send + Debug, R: AsyncRead + Send + Sync + Unpin + 'static>(
        &self,
        _user: &DefaultUser,
        mut input: R,
        path: P,
        start_pos: u64,
    ) -> Result<u64> {
        let name = file_name(path.as_ref());
        PUT_AT.lock().unwrap().insert(name.clone(), start_pos);
        if name.starts_with(REFUSED) {
            return Err(Error::from(ErrorKind::PermissionDenied));
        }
        if !name.starts_with(WATCHED) && !name.starts_with(HELD) && !name.starts_with(STUCK) {
            return Ok(tokio::io::copy(&mut input, &mut tokio::io::sink()).await?);
        }
        let probe = take_probe(path.as_ref());
        let mut buffer = [0_u8; 1024];
        let mut total = 0_u64;
        let ended = loop {
            let read = input.read(&mut buffer).await;
            match read {
                Ok(0) => break Ok(total),
                Ok(n) => {
                    if total == 0 {
                        probe.seen.send(Seen::Started).unwrap();
                    }
                    total += n as u64;
                }
                Err(err) => break Err(err),
            }
        };
        probe.seen.send(Seen::Ended(ended.as_ref().map(|n| *n).map_err(|err| err.kind()))).unwrap();
        if name.starts_with(STUCK) && ended.is_err() {
            let cancelled = ReportCancel(Some(probe.seen.clone()));
            hold(probe.release, &probe.seen).await;
            cancelled.disarm();
            return Err(Error::from(ErrorKind::ConnectionClosed));
        }
        let total = ended.map_err(|err| Error::new(ErrorKind::ConnectionClosed, err))?;
        if name.starts_with(HELD) {
            let cancelled = ReportCancel(Some(probe.seen.clone()));
            hold(probe.release, &probe.seen).await;
            cancelled.disarm();
        }
        if name.starts_with(COMMITTING) {
            probe.seen.send(Seen::Committed).unwrap();
        }
        if name.starts_with(PANICKING) {
            panic!("the test backend panics, as asked");
        }
        Ok(total)
    }

    async fn del<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> Result<()> {
        Ok(())
    }

    async fn mkd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> Result<()> {
        Ok(())
    }

    async fn rename<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _from: P, _to: P) -> Result<()> {
        Ok(())
    }

    async fn rmd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> Result<()> {
        Ok(())
    }

    async fn cwd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<()> {
        if file_name(path.as_ref()).starts_with(HELD) {
            let probe = take_probe(path.as_ref());
            probe.seen.send(Seen::Started).unwrap();
            hold(probe.release, &probe.seen).await;
        }
        Ok(())
    }
}

async fn run_with_test_storage(addr: &'static str, ftps: bool, idle_session_timeout: Option<u64>, data_timeouts: Option<Duration>) {
    let mut builder = ServerBuilder::new(Box::new(|| TestStorage))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .active_passive_mode(ActivePassiveMode::ActiveAndPassive);
    if ftps {
        builder = builder.ftps(CERTS, KEY);
    }
    if let Some(secs) = idle_session_timeout {
        builder = builder.idle_session_timeout(secs);
    }
    if let Some(timeout) = data_timeouts {
        builder = builder
            .passive_accept_timeout(timeout)
            .ftps_data_handshake_timeout(timeout)
            .ftps_control_handshake_timeout(timeout);
    }
    let server = builder.build().unwrap();
    server.listen(addr).await.unwrap();
}

async fn run_pooled_with_test_storage(addr: &'static str, passive_ports: std::ops::RangeInclusive<u16>) {
    let server = ServerBuilder::new(Box::new(|| TestStorage))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .active_passive_mode(ActivePassiveMode::ActiveAndPassive)
        .passive_ports(passive_ports)
        .pooled_listener_mode()
        .passive_accept_timeout(HASTE)
        .build()
        .unwrap();
    server.listen(addr).await.unwrap();
}

async fn run_stalling_with_test_storage(addr: &'static str) {
    let server = ServerBuilder::new(Box::new(|| TestStorage))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .ftps(CERTS, KEY)
        .data_stall_timeout(STALL)
        .build()
        .unwrap();
    server.listen(addr).await.unwrap();
}

async fn run_proxied_with_test_storage(addr: &'static str) {
    let server = ServerBuilder::new(Box::new(|| TestStorage))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .active_passive_mode(ActivePassiveMode::ActiveAndPassive)
        .proxy_protocol_mode(PROXIED_CONTROL_PORT)
        .build()
        .unwrap();
    server.listen(addr).await.unwrap();
}

/// Starts the servers once, on a multi-threaded runtime of their own, so that the server's tasks run in
/// parallel whatever runtime the test that starts them uses, and outlive it.
fn initialize() {
    static SERVERS: Once = Once::new();
    SERVERS.call_once(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
        std::thread::spawn(move || {
            runtime.block_on(async {
                tokio::join!(
                    run_with_test_storage(ADDR, false, None, None),
                    run_with_test_storage(FTPS_ADDR, true, None, None),
                    run_with_test_storage(IMPATIENT_ADDR, false, Some(1), Some(IMPATIENT_ACCEPT)),
                    run_with_test_storage(HASTY_ADDR, true, None, Some(HASTE)),
                    run_pooled_with_test_storage(POOLED_ADDR, POOLED_PASSIVE_PORTS),
                    run_pooled_with_test_storage(POOLED_SINGLE_ADDR, POOLED_SINGLE_PASSIVE_PORT),
                    run_stalling_with_test_storage(STALLING_ADDR),
                    run_proxied_with_test_storage(PROXIED_ADDR),
                );
            })
        });
    });
}

/// A logged-in control connection that reads replies a line at a time.
struct Client {
    replies: BufReader<OwnedReadHalf>,
    commands: OwnedWriteHalf,
}

impl Client {
    async fn login() -> Client {
        Client::login_to(ADDR).await
    }

    async fn login_to(addr: &str) -> Client {
        Client::login_on(Client::connect(addr).await).await
    }

    /// Logs in to the proxy protocol server at `addr` as a proxy would for a client at `client`.
    async fn login_through_proxy(addr: &str, client: SocketAddr) -> Client {
        let mut stream = Client::connect(addr).await;
        let header = format!("PROXY TCP4 {} 127.0.0.1 {} {PROXIED_CONTROL_PORT}\r\n", client.ip(), client.port());
        stream.write_all(header.as_bytes()).await.unwrap();
        Client::login_on(stream).await
    }

    async fn connect(addr: &str) -> TcpStream {
        let mut connected = TcpStream::connect(addr).await;
        for _ in 0..3 {
            if connected.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::new(1, 0)).await;
            connected = TcpStream::connect(addr).await;
        }
        connected.unwrap_or_else(|err| panic!("could not connect to the test server: {err}"))
    }

    async fn login_on(stream: TcpStream) -> Client {
        let (replies, commands) = stream.into_split();
        let mut client = Client {
            replies: BufReader::new(replies),
            commands,
        };
        assert_eq!(client.reply().await, "220 Welcome test");
        client.command("USER test", "331 Password Required").await;
        client.command("PASS test", "230 User logged in, proceed").await;
        client
    }

    async fn send(&mut self, command: &str) {
        self.commands.write_all(format!("{command}\r\n").as_bytes()).await.unwrap();
    }

    /// The next reply line, without its line break.
    async fn reply(&mut self) -> String {
        let mut line = String::new();
        let read = tokio::time::timeout(PATIENCE, self.replies.read_line(&mut line)).await;
        read.expect("no reply in time").unwrap();
        line.trim_end_matches("\r\n").to_owned()
    }

    async fn command(&mut self, command: &str, expected: &str) {
        self.send(command).await;
        assert_eq!(self.reply().await, expected, "reply to {command}");
    }

    async fn pasv(&mut self) -> SocketAddr {
        self.send("PASV").await;
        self.pasv_reply().await
    }

    /// Reads the reply to a PASV and returns the address it names.
    async fn pasv_reply(&mut self) -> SocketAddr {
        let reply = self.reply().await;
        assert!(reply.starts_with("227 Entering Passive Mode"), "unexpected reply {reply:?}");
        let body = reply.split_once('(').and_then(|(_, rest)| rest.split_once(')')).unwrap().0;
        let nums: Vec<u8> = body.split(',').map(|s| s.trim().parse().unwrap()).collect();
        let port = u16::from(nums[4]) * 256 + u16::from(nums[5]);
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3])), port)
    }

    /// Sends STAT and reads its multi-line reply to the end.
    async fn stat(&mut self) {
        self.send("STAT").await;
        let first = self.reply().await;
        assert!(first.starts_with("211-"), "unexpected reply to STAT {first:?}");
        let mut line = self.reply().await;
        while !line.starts_with("211 ") {
            line = self.reply().await;
        }
    }
}

/// Listens for the data connection of an active-mode transfer, and returns the PORT command that names
/// the listener.
async fn active_listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, format!("PORT 127,0,0,1,{},{}", port >> 8, port & 0xff))
}

/// A listener for an active-mode transfer that never answers the server's connection, and the PORT command
/// that names it. Linux drops a SYN for a listener whose accept queue is full, and the connecting side
/// retries it for minutes, as when a firewall drops it: the queue is filled with connections that are kept
/// open, until one does not open in a moment.
async fn unanswering_listener() -> (TcpListener, Vec<TcpStream>, String) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    for _ in 0..16 {
        let connected = tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await;
        let Ok(connected) = connected else {
            let port = format!("PORT 127,0,0,1,{},{}", addr.port() >> 8, addr.port() & 0xff);
            return (listener, queued, port);
        };
        queued.push(connected.unwrap());
    }
    panic!("the listener's accept queue did not fill up");
}

/// Reads the replies to a transfer command up to its final one, past a 150 that may come first.
async fn final_reply(client: &mut Client) -> String {
    let reply = client.reply().await;
    match reply.starts_with("150 ") {
        true => client.reply().await,
        false => reply,
    }
}

async fn accept(listener: &TcpListener) -> TcpStream {
    tokio::time::timeout(PATIENCE, listener.accept())
        .await
        .expect("no data connection in time")
        .unwrap()
        .0
}

async fn read_to_end(mut data: impl AsyncRead + Unpin) -> String {
    let mut content = String::new();
    let read = tokio::time::timeout(PATIENCE, data.read_to_string(&mut content)).await;
    read.expect("the data connection was not closed in time").unwrap();
    content
}

// RFC 959 section 4.1.3: REST "shall be immediately followed by the appropriate FTP service command
// which shall cause file transfer to resume". When that transfer fails, the offset must not carry over
// to the next one.
#[tokio::test(flavor = "current_thread")]
async fn rest_offset_is_consumed_by_a_failed_transfer() {
    initialize();
    let mut client = Client::login().await;

    let addr = client.pasv().await;
    client.command("REST 10", "350 Restarting at 10. Now send STORE or RETRIEVE.").await;
    client.command(&format!("STOR {REFUSED}.txt"), "150 Ready to receive data").await;
    let data = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(client.reply().await, "550 Permission denied");
    drop(data);

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    let content = read_to_end(tcp_pasv_connect(addr).await.unwrap()).await;
    assert_eq!(content, CONTENT, "RETR after a failed restarted STOR must start at offset 0");
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A listing is a transfer command too: the REST before it ends with it, though a listing is sent whole,
// and the file transfer after it starts at offset 0.
#[tokio::test(flavor = "current_thread")]
async fn rest_offset_is_consumed_by_a_listing() {
    initialize();
    let mut client = Client::login().await;

    for listing in ["LIST", "NLST", "MLSD"] {
        let addr = client.pasv().await;
        client.command("REST 5", "350 Restarting at 5. Now send STORE or RETRIEVE.").await;
        client.command(listing, "150 Sending directory list").await;
        read_to_end(tcp_pasv_connect(addr).await.unwrap()).await;
        let done = client.reply().await;
        assert!(done.starts_with("226 "), "unexpected reply to {listing}: {done:?}");

        let addr = client.pasv().await;
        client.command("RETR content.txt", "150 Sending data").await;
        let content = read_to_end(tcp_pasv_connect(addr).await.unwrap()).await;
        assert_eq!(content, CONTENT, "RETR after REST and {listing} must start at offset 0");
        assert_eq!(client.reply().await, "226 Successfully sent");
    }
}

// A REST that follows a transfer command belongs to the next transfer, even when the data connection of
// the first one opens only after the REST.
#[tokio::test(flavor = "current_thread")]
async fn rest_after_a_transfer_command_does_not_apply_to_it() {
    initialize();
    let mut client = Client::login().await;

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    client.command("REST 5", "350 Restarting at 5. Now send STORE or RETRIEVE.").await;
    let content = read_to_end(tcp_pasv_connect(addr).await.unwrap()).await;
    assert_eq!(content, CONTENT, "a REST sent after RETR must not move the start of that RETR");
    assert_eq!(client.reply().await, "226 Successfully sent");

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    let content = read_to_end(tcp_pasv_connect(addr).await.unwrap()).await;
    assert_eq!(content, &CONTENT[5..], "the REST applies to the transfer after it");
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// RFC 959 section 4.1.3: on ABOR while a transfer is in progress, "the server aborts the FTP service
// in progress and closes the data connection, returning a 426 reply to indicate that the service
// request terminated abnormally. The server then sends a 226 reply". The backend must see the abort
// as a failed read, so that a client closing the data connection cleanly afterwards does not turn the
// aborted upload into a finished one.
#[tokio::test(flavor = "current_thread")]
async fn abor_fails_the_upload_the_backend_is_reading() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{WATCHED}-aborted.txt");
    let (mut seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"partial").await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);

    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(next(&mut seen).await, Seen::Ended(Err(std::io::ErrorKind::ConnectionAborted)));
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
}

/// Sends ABOR during a transfer, and returns once the server has counted it for the transfer: the STAT
/// sent behind it is answered at once, after the ABOR was handled.
async fn abor_counted(client: &mut Client) {
    client.send("ABOR\r\nSTAT").await;
    let status = client.reply().await;
    rest_of_status(client, status).await;
}

// RFC 959 section 4.1.3: ABOR aborts a download in progress as it aborts an upload. The data connection is
// closed and the download gets 426, then the ABOR 226, at once, although the backend holds the download
// and writes nothing meanwhile. The backend sees the abort as a failed write once it writes again, as it
// would see a client that hangs up, and can clean up.
#[tokio::test(flavor = "multi_thread")]
async fn abor_aborts_a_download_in_progress() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
    client.command("NOOP", "200 Successfully did nothing").await;

    release.send(()).unwrap();
    assert_eq!(next(&mut seen).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut seen).await, Seen::Wrote(Err(std::io::ErrorKind::ConnectionAborted)));
}

// ABOR aborts a listing in progress, LIST, NLST and MLSD alike: 426 for the listing, then 226 for the ABOR,
// without waiting for a backend that holds the listing.
#[tokio::test(flavor = "multi_thread")]
async fn abor_aborts_a_listing_in_progress() {
    initialize();
    let mut client = Client::login().await;

    for command in ["LIST", "NLST", "MLSD"] {
        let name = format!("{HELD}-listing-{command}");
        let (mut seen, release) = probe(&name);

        let addr = client.pasv().await;
        client.command(&format!("{command} {name}"), "150 Sending directory list").await;
        let data = tcp_pasv_connect(addr).await.unwrap();
        assert_eq!(next(&mut seen).await, Seen::Started, "the backend lists for {command}");

        client.send("ABOR").await;
        assert_eq!(client.reply().await, "426 Connection closed; transfer aborted", "reply to {command}");
        assert_eq!(client.reply().await, "226 Closed data channel");
        assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection of {command}");
        release.send(()).unwrap();
        assert_eq!(next(&mut seen).await, Seen::PolledWhileHeld);
    }
    client.command("NOOP", "200 Successfully did nothing").await;
}

// With no transfer in progress, ABOR gets a single 226: with no data connection, with one the client has
// not opened or that waits for a command, and after a transfer is done. The NOOP shows that no second
// reply follows. The data connection is closed (RFC 959, section 4.1.3), even one the client opens only
// after the ABOR.
#[tokio::test(flavor = "current_thread")]
async fn abor_with_no_transfer_gets_a_single_226() {
    initialize();
    let mut client = Client::login().await;

    client.command("ABOR", "226 Data channel already closed").await;
    client.command("NOOP", "200 Successfully did nothing").await;

    let addr = client.pasv().await;
    client.command("ABOR", "226 Closed data channel").await;
    client.command("NOOP", "200 Successfully did nothing").await;
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, "");

    let addr = client.pasv().await;
    let data = tcp_pasv_connect(addr).await.unwrap();
    client.command("ABOR", "226 Closed data channel").await;
    client.command("NOOP", "200 Successfully did nothing").await;
    assert_eq!(read_to_end(data).await, "");

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    client.send("ABOR").await;
    assert!(client.reply().await.starts_with("226 "));
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A listing the server fails to send after its 150, here because the client reset the data connection
// while the backend was still listing, ends abnormally: LIST, NLST and MLSD alike are answered with 426
// (RFC 959, section 4.1.3), so the client is not left waiting for a reply, and the session goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_that_fails_to_send_gets_426() {
    initialize();
    let mut client = Client::login().await;

    for command in ["LIST", "NLST", "MLSD"] {
        let name = format!("{HELD}-listing-reset-{command}");
        let (mut seen, release) = probe(&name);

        let addr = client.pasv().await;
        client.command(&format!("{command} {name}"), "150 Sending directory list").await;
        let data = tcp_pasv_connect(addr).await.unwrap();
        assert_eq!(next(&mut seen).await, Seen::Started, "the backend lists for {command}");
        // Closed with a zero linger, the connection is reset, so the server's write of the listing fails.
        // This relies on loopback delivering the RST within the close itself, before the release lets the
        // backend list, which Linux does every time. Were the RST to come late, the listing would go out
        // to the closed socket and the test fail loudly on a `226` instead of the `426`.
        data.set_zero_linger().unwrap();
        drop(data);
        release.send(()).unwrap();
        assert_eq!(client.reply().await, "426 Connection closed; transfer aborted", "reply to {command}");
    }
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A second ABOR sent right behind the one that aborts a download gets a 226 of its own, after the
// download's 426: counted for the transfer if it is read before the transfer ends, else answered as an
// ABOR with no transfer in progress.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_abor_during_a_download_gets_its_own_226() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-twice.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.send("ABOR\r\nABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert!(client.reply().await.starts_with("226 "));
    assert!(client.reply().await.starts_with("226 "));
    client.command("NOOP", "200 Successfully did nothing").await;
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");

    release.send(()).unwrap();
    assert_eq!(next(&mut seen).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut seen).await, Seen::Wrote(Err(std::io::ErrorKind::ConnectionAborted)));
}

/// Aborts the held download `name` the backend has started, and checks the replies to the ABOR.
async fn abort_held_download(client: &mut Client, name: &str) {
    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();
    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
}

// ABOR answers the client without waiting for the backend, so a backend that holds an aborted download
// without writing to it keeps running. The next transfer waits for it up to a grace, then cancels it, and
// only then calls the backend: a session runs at most one backend call for its transfer and one ending
// after an ABOR, however many transfers the client aborts, and a backend that serves one call at a time
// per session is free for the next transfer. The download and the listing report to one receiver, which
// sees the backend's work in the order it was done.
#[tokio::test(flavor = "multi_thread")]
async fn the_next_transfer_cancels_an_aborted_download_the_backend_still_holds() {
    initialize();
    let mut client = Client::login().await;
    let (reports, mut seen) = mpsc::unbounded_channel();
    let download = format!("{HELD}-download-never-released.txt");
    let _never_released = probe_reporting_to(&download, &reports);
    let listing = format!("{HELD}-listing-after-abor");
    let release_listing = probe_reporting_to(&listing, &reports);

    abort_held_download(&mut client, &download).await;
    let addr = client.pasv().await;
    client.command(&format!("LIST {listing}"), "150 Sending directory list").await;
    let listed = tcp_pasv_connect(addr).await.unwrap();
    let cancelled = tokio::time::timeout(ABORTED_CALL_GRACE + PATIENCE, seen.recv()).await;
    let cancelled = cancelled.expect("the held download was not cancelled in time");
    assert_eq!(cancelled, Some(Seen::Cancelled), "the held download ends before the listing starts");
    assert_eq!(next(&mut seen).await, Seen::Started, "the listing starts once the download is cancelled");

    release_listing.send(()).unwrap();
    read_to_end(listed).await;
    assert_eq!(client.reply().await, "226 Listed the directory");
}

// The backend call an aborted download left running ends with the session. The PASV keeps the session
// alive past its control loop, as its data port waits for a connection, so the call is cancelled as the
// control loop ends, not only once the session is gone.
#[tokio::test(flavor = "multi_thread")]
async fn quit_cancels_an_aborted_download_the_backend_still_holds() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-quit-after-abor.txt");
    let (mut seen, _never_released) = probe(&name);

    abort_held_download(&mut client, &name).await;
    client.pasv().await;
    client.command("QUIT", "221 Bye!").await;
    assert_eq!(next(&mut seen).await, Seen::Cancelled);
}

// ABOR for a transfer that waits for the backend call of an aborted download is answered at once with the
// 426 and the 226, not once that call's grace runs out, and the backend never sees the aborted transfer.
// The held call is still settled by the transfer after it. The listing's data connection is opened a
// round trip before the LIST is read, so that the LIST finds it taken and waits for the held call when
// the ABOR comes. Were the LIST read before the server took the connection, the ABOR would cancel it as
// a transfer waiting for its data connection, which answers at once too: the test then passes without
// the wait it is meant to cover.
#[tokio::test(flavor = "multi_thread")]
async fn abor_while_the_next_transfer_waits_for_an_aborted_call_is_answered_at_once() {
    initialize();
    let mut client = Client::login().await;
    let (reports, mut seen) = mpsc::unbounded_channel();
    let download = format!("{HELD}-download-held-past-abor.txt");
    let _never_released = probe_reporting_to(&download, &reports);
    let listing = format!("{HELD}-listing-aborted-while-waiting");
    let _listing_probe = probe_reporting_to(&listing, &reports);

    abort_held_download(&mut client, &download).await;
    let addr = client.pasv().await;
    let listed = tcp_pasv_connect(addr).await.unwrap();
    client.command("NOOP", "200 Successfully did nothing").await;
    client.command(&format!("LIST {listing}"), "150 Sending directory list").await;
    client.send("ABOR").await;
    let aborted = tokio::time::timeout(ABORTED_CALL_GRACE / 2, client.reply()).await;
    assert_eq!(
        aborted.expect("the ABOR waited for the aborted download"),
        "426 Connection closed; transfer aborted"
    );
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(read_to_end(listed).await, "", "ABOR closes the data connection");

    let addr = client.pasv().await;
    client.command("LIST empty", "150 Sending directory list").await;
    let listed = tcp_pasv_connect(addr).await.unwrap();
    let cancelled = tokio::time::timeout(ABORTED_CALL_GRACE + PATIENCE, seen.recv()).await;
    assert_eq!(cancelled.expect("the held download was not cancelled in time"), Some(Seen::Cancelled));
    assert_eq!(read_to_end(listed).await, "");
    assert_eq!(client.reply().await, "226 Listed the directory");
    assert!(untouched(&listing), "the backend saw the aborted listing");
}

// An ABOR right behind STOR aborts the upload whether it arrives before the server has taken the data
// connection the client opened or after: the 150 is followed by the 426 and the 226, and no other reply.
// The backend either never sees the upload or sees its read fail.
#[tokio::test(flavor = "multi_thread")]
async fn abor_right_after_stor_aborts_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{WATCHED}-aborted-at-once.txt");
    let (mut seen, _release) = probe(&name);

    let addr = client.pasv().await;
    let data = tcp_pasv_connect(addr).await.unwrap();
    client.send(&format!("STOR {name}\r\nABOR")).await;
    assert_eq!(client.reply().await, "150 Ready to receive data");
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    client.command("NOOP", "200 Successfully did nothing").await;
    if !untouched(&name) {
        assert_eq!(seen.try_recv().ok(), Some(Seen::Ended(Err(std::io::ErrorKind::ConnectionAborted))));
    }
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
}

// ABOR between the 150 of a transfer command and the opening of its data connection: the transfer never
// starts, and ends abnormally, so the 150 is followed at once by the 426 and the 226 (RFC 959, section
// 4.1.3), ahead of the reply to a command sent right behind the ABOR. The data connection the client
// opens afterwards is closed without the backend seeing the upload, and no other reply follows.
#[tokio::test(flavor = "multi_thread")]
async fn abor_before_the_data_connection_is_opened_cancels_the_transfer() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{WATCHED}-aborted-before-connect.txt");
    let (_seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    client.send("ABOR\r\nNOOP").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(client.reply().await, "200 Successfully did nothing");

    let data = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(read_to_end(data).await, "", "the data connection is closed");
    client.command("NOOP", "200 Successfully did nothing").await;
    assert!(untouched(&name), "the backend saw the aborted upload");
}

// APPE appends at the current size of the file, and starts a new file only when there is none. A
// failure to read the size is not a missing file: taking it for one would overwrite the file with
// the appended data alone.
#[tokio::test(flavor = "current_thread")]
async fn appe_fails_when_the_size_of_the_file_cannot_be_read() {
    initialize();
    let mut client = Client::login().await;

    let addr = client.pasv().await;
    client.command(&format!("APPE {UNREADABLE}.txt"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"appended").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(client.reply().await, "550 Permission denied");
    drop(data);
}

// RFC 959 lists no 425 among the replies to PASV, and a client may set up the data connection of its next
// transfer while the last one is still running: lftp, out of its sync mode, sends the next PASV without
// waiting for the 226. PASV, EPSV and PORT sent during a transfer are not refused, but answered after the
// transfer's final reply, in the order they were sent, where a client reading replies in order expects
// them; the data connection set up last carries the next transfer. STAT is still answered during the
// transfer (RFC 959, section 4.1.3).
#[tokio::test(flavor = "multi_thread")]
async fn pasv_epsv_and_port_during_a_transfer_are_answered_after_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-busy.txt");
    let (_seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.stat().await;
    let (active, port) = active_listener().await;
    client.send(&format!("PASV\r\nEPSV\r\n{port}")).await;
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    client.pasv_reply().await;
    let reply = client.reply().await;
    assert!(reply.starts_with("229 Entering Extended Passive Mode"), "unexpected reply {reply:?}");
    assert_eq!(client.reply().await, "200 PORT command successful");

    let active_data = accept(&active).await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(active_data).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// ABOR reaches an upload in progress (RFC 959, section 4.1.3), and a PASV sent right behind it is answered
// after the upload's 426 and the ABOR's 226.
#[tokio::test(flavor = "multi_thread")]
async fn a_pasv_behind_an_abor_during_an_upload_is_answered_after_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{WATCHED}-aborted-before-pasv.txt");
    let (mut seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"partial").await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);

    client.send("ABOR\r\nPASV").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    client.pasv_reply().await;
    assert_eq!(next(&mut seen).await, Seen::Ended(Err(std::io::ErrorKind::ConnectionAborted)));
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
}

// RFC 959, section 4.1.1: on QUIT during a transfer, "the connection will remain open for result response
// and the server will then close it". The transfer runs to its end and gets its reply, then the QUIT.
#[tokio::test(flavor = "multi_thread")]
async fn quit_during_a_transfer_is_answered_after_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-quit.txt");
    let (_seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.send("QUIT").await;
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert_eq!(client.reply().await, "221 Bye!");
}

// A command read while a transfer command waits for its data connection is answered at once, unless the
// client opens the data connection while the command is handled: the transfer is then in progress, and the
// command's reply waits for the transfer's final reply, as the reply to a command read during the transfer
// would. Here the backend holds MLST's metadata until the download has started. The control channel writes
// the replies of one command before it takes up the end of a transfer, so an MLST reply written at once
// would come first.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_handled_as_the_data_connection_opens_is_answered_after_the_transfer() {
    initialize();
    let mut client = Client::login().await;
    let download = format!("{HELD}-download-race.txt");
    let (_seen, release) = probe(&download);
    let looked_up = format!("{SLOW_METADATA}-race.txt");
    let (mut looking_up, release_lookup) = probe(&looked_up);

    let addr = client.pasv().await;
    client.command(&format!("RETR {download}"), "150 Sending data").await;
    client.send(&format!("MLST {looked_up}")).await;
    assert_eq!(next(&mut looking_up).await, Seen::Started);
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    release_lookup.send(()).unwrap();
    assert_eq!(next(&mut looking_up).await, Seen::PolledWhileHeld);
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert_eq!(client.reply().await, "550 File not found");
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A command whose handler answers from a task of its own, as SIZE does, read while a transfer command waits
// for its data connection, is answered after the transfer when its reply arrives while the transfer is in
// progress: the client opened the data connection while the backend looked the file up. The test learns that
// the server has made its reply of the backend's error before it lets the download end, so the reply would
// be written first if it were not held back.
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_from_its_own_task_arriving_during_a_transfer_is_written_after_it() {
    initialize();
    let mut client = Client::login().await;
    let download = format!("{HELD}-download-size-race.txt");
    let (_seen, release) = probe(&download);
    let looked_up = format!("{SLOW_METADATA}-size-race.txt");
    let (mut looking_up, release_lookup) = probe(&looked_up);

    let addr = client.pasv().await;
    client.command(&format!("RETR {download}"), "150 Sending data").await;
    client.send(&format!("SIZE {looked_up}")).await;
    assert_eq!(next(&mut looking_up).await, Seen::Started);
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    release_lookup.send(()).unwrap();
    assert_eq!(next(&mut looking_up).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut looking_up).await, Seen::Answered);
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert_eq!(client.reply().await, "550 File not found");
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A reply held back until the transfer ends does not keep the control connection from being read: here the
// reply to a SIZE sent before the RETR, whose slow lookup ends during the download, as when a client
// pipelines the two. An ABOR sent then aborts the download at once: its 426 and the ABOR's 226 come first,
// then SIZE's reply. The test learns that the server has made SIZE's reply, and so put it aside for after
// the transfer, before it sends the ABOR.
#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_a_reply_held_until_the_transfer_ends_aborts_it() {
    initialize();
    let mut client = Client::login().await;
    let download = format!("{HELD}-download-abor-behind-size.txt");
    let (mut seen, release) = probe(&download);
    let looked_up = format!("{SLOW_METADATA}-size-before-retr.txt");
    let (mut looking_up, release_lookup) = probe(&looked_up);

    let addr = client.pasv().await;
    client.send(&format!("SIZE {looked_up}")).await;
    assert_eq!(next(&mut looking_up).await, Seen::Started);
    client.command(&format!("RETR {download}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();
    release_lookup.send(()).unwrap();
    assert_eq!(next(&mut looking_up).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut looking_up).await, Seen::Answered);

    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(client.reply().await, "550 File not found");
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
    release.send(()).unwrap();
    assert_eq!(next(&mut seen).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut seen).await, Seen::Wrote(Err(std::io::ErrorKind::ConnectionAborted)));
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A command held until the transfer ends does not keep the control connection from being read either: an
// ABOR sent behind a PASV held during a download aborts the download at once. The download's 426 and the
// ABOR's 226 come first, then the PASV's 227, as the held PASV is handled once the transfer has ended, and
// its data connection carries the next transfer.
#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_a_command_held_until_the_transfer_ends_aborts_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-abor-behind-pasv.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.send("PASV\r\nABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    let next_addr = client.pasv_reply().await;
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
    release.send(()).unwrap();
    assert_eq!(next(&mut seen).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut seen).await, Seen::Wrote(Err(std::io::ErrorKind::ConnectionAborted)));

    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tcp_pasv_connect(next_addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// Sixteen commands wait for a transfer's end at most; behind them the control connection is not read until
// they are answered, so an ABOR sent behind sixteen NOOPs during a download is read only after it and finds
// no transfer: the download's 226, the NOOPs' 200s, then the ABOR's 226. The STAT among them is answered at
// once and waits for nothing, so the server has read the fifteen NOOPs before it when its 211 arrives, and
// the sixteenth NOOP and the ABOR, sent in the same write, are already in its buffer. A server that read on
// past the sixteenth would abort the download as it read the ABOR, before the test releases it.
#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_sixteen_held_commands_is_read_after_the_transfer() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-abor-behind-sixteen.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    let noops = ["NOOP"; 15].join("\r\n");
    client.send(&format!("{noops}\r\nSTAT\r\nNOOP\r\nABOR")).await;
    let mut status = client.reply().await;
    assert!(status.starts_with("211-"), "unexpected reply to STAT {status:?}");
    while !status.starts_with("211 ") {
        status = client.reply().await;
    }
    release.send(()).unwrap();
    assert_eq!(next(&mut seen).await, Seen::PolledWhileHeld);
    assert_eq!(next(&mut seen).await, Seen::Wrote(Ok(())));
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    for _ in 0..16 {
        assert_eq!(client.reply().await, "200 Successfully did nothing");
    }
    let abor = client.reply().await;
    assert!(abor.starts_with("226 "), "unexpected reply to ABOR {abor:?}");
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A client may send QUIT during a transfer and close its end of the control connection at once, waiting for
// the replies. The server reads on during the transfer, so it reads the end of the connection then too, and
// that end waits behind the QUIT: the transfer runs to its end and gets its reply, then the QUIT gets its own.
// The STAT between them is answered during the transfer, and the server reads the end right after it, while
// the test, which then lets the download end, is a round trip behind: a server that ended the session at the
// end of the connection would almost always have ended it before the download's reply.
#[tokio::test(flavor = "multi_thread")]
async fn quit_and_the_end_of_the_control_connection_during_a_transfer_are_answered_after_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-quit-and-close.txt");
    let (_seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.send("QUIT\r\nSTAT").await;
    client.commands.shutdown().await.unwrap();
    let mut status = client.reply().await;
    assert!(status.starts_with("211-"), "unexpected reply to STAT {status:?}");
    while !status.starts_with("211 ") {
        status = client.reply().await;
    }
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert_eq!(client.reply().await, "221 Bye!");
}

// A command whose handler runs in the control loop and answers through a message to it, as CWD does (and
// RMD, RNTO and QUIT), is answered even when another task's reply fills the control channel's one slot
// while the handler runs: were the handler to send its message through the channel, it would wait for the
// loop, which waits for the handler. A slow SIZE's reply is let go while CWD's backend call holds, and the
// test gives it a moment to reach the channel before it lets CWD end. The server sends it at once, so the
// test catches the deadlock unless the SIZE task takes longer than that moment. Which of the two replies
// comes first is not the claim.
#[tokio::test(flavor = "multi_thread")]
async fn cwd_is_answered_while_another_reply_fills_the_control_channel() {
    initialize();
    let mut client = Client::login().await;
    let looked_up = format!("{SLOW_METADATA}-beside-cwd.txt");
    let (mut looking_up, release_lookup) = probe(&looked_up);
    let dir = format!("{HELD}-cwd-beside-size");
    let (mut changing, release_cwd) = probe(&dir);

    client.send(&format!("SIZE {looked_up}")).await;
    assert_eq!(next(&mut looking_up).await, Seen::Started);
    client.send(&format!("CWD {dir}")).await;
    assert_eq!(next(&mut changing).await, Seen::Started);
    release_lookup.send(()).unwrap();
    assert_eq!(next(&mut looking_up).await, Seen::PolledWhileHeld);
    tokio::time::sleep(Duration::from_millis(200)).await;
    release_cwd.send(()).unwrap();

    let mut replies = [client.reply().await, client.reply().await];
    replies.sort();
    assert_eq!(replies, ["250 Successfully changed working directory", "550 File not found"]);
    client.command("NOOP", "200 Successfully did nothing").await;
}

// RFC 959, section 4.1.1: QUIT closes the session at once only "if file transfer is not in progress". A
// transfer command answered with 150 and still waiting for its data connection has been accepted, so the
// QUIT waits for it. Here the client never opens the data connection: the transfer gets its 425 once the
// passive port's wait runs out, then the QUIT its 221, and the backend never sees the transfer.
#[tokio::test(flavor = "multi_thread")]
async fn quit_waits_for_a_transfer_whose_data_connection_never_opens() {
    initialize();
    let mut client = Client::login_to(HASTY_ADDR).await;
    let name = format!("{HELD}-download-quit-early.txt");
    let (_seen, _release) = probe(&name);

    client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    client.send("QUIT").await;
    assert_eq!(client.reply().await, "425 Can't open data connection");
    assert_eq!(client.reply().await, "221 Bye!");
    assert!(untouched(&name), "the backend saw a download whose data connection never opened");
}

// The QUIT waiting so holds off the idle timeout, as the transfer in progress it waits for would: here the
// session's idle timeout is shorter than its passive port's wait, and still the transfer gets its 425 and
// the QUIT its 221, rather than the idle session's 421.
#[tokio::test(flavor = "multi_thread")]
async fn quit_waiting_for_a_transfer_holds_off_the_idle_timeout() {
    initialize();
    let mut client = Client::login_to(IMPATIENT_ADDR).await;
    let name = format!("{HELD}-download-quit-impatient.txt");
    let (_seen, _release) = probe(&name);

    client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    client.send("QUIT").await;
    assert_eq!(client.reply().await, "425 Can't open data connection");
    assert_eq!(client.reply().await, "221 Bye!");
    assert!(untouched(&name), "the backend saw a download whose data connection never opened");
}

// A NOOP sent during a transfer is answered after the transfer's final reply: answered at once, its 200 would
// come before the 226, where a client reading replies in order takes it for the transfer's reply.
#[tokio::test(flavor = "multi_thread")]
async fn noop_during_a_transfer_is_answered_after_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-noop.txt");
    let (_seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.stat().await;
    client.send("NOOP").await;
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert_eq!(client.reply().await, "200 Successfully did nothing");
}

// A transfer command that waits for a data connection the client then replaces with another one can never
// run. It is answered with 425 (RFC 959, section 5.4, lists it among the replies that may follow the 150)
// before the reply to the PASV that replaced its data connection, so that a client reading replies in order
// does not take the 227 for the transfer's reply. The new data connection carries the next transfer.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_whose_data_connection_a_pasv_replaced_gets_425() {
    initialize();
    let mut client = Client::login().await;

    client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    client.send("PASV").await;
    assert_eq!(client.reply().await, "425 Can't open data connection");
    let addr = client.pasv_reply().await;

    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A passive port a later PASV replaced is closed before the client is told of the new one, so a connection
// the client opens to it late is refused: it does not take the place of the data connection set up last,
// which carries the next transfer.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_connection_to_a_replaced_passive_port_is_closed() {
    initialize();
    let mut client = Client::login().await;

    let replaced = client.pasv().await;
    let addr = client.pasv().await;
    let late = TcpStream::connect(replaced).await.map(|_| ()).map_err(|err| err.kind());
    assert_eq!(late, Err(std::io::ErrorKind::ConnectionRefused), "the replaced port is closed");

    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A data connection the client opened and then replaced with another one, before sending a transfer
// command, can get no command any more. It is closed, rather than left open waiting for one. The server
// opens an active-mode data connection once it has answered the PORT, and takes it for the session right
// after it opens, so the NOOP's round trip lets it do so before the PASV that replaces it. Were the PASV
// handled first, the connection would be closed as one to a replaced data connection: the test then passes
// without the path it is meant to cover.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_connection_replaced_before_its_command_is_closed() {
    initialize();
    let mut client = Client::login().await;

    let (active, port) = active_listener().await;
    client.command(&port, "200 PORT command successful").await;
    let data = accept(&active).await;
    client.command("NOOP", "200 Successfully did nothing").await;
    client.pasv().await;
    assert_eq!(read_to_end(data).await, "", "the replaced data connection is closed");
}

// A data connection the client opened, with no transfer command for it, does not keep the control
// connection from timing out: only a transfer in progress does.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_data_connection_does_not_hold_off_the_idle_timeout() {
    initialize();
    let mut client = Client::login_to(IMPATIENT_ADDR).await;

    let addr = client.pasv().await;
    let _data = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(client.reply().await, "421 Session timed out. Closing control connection");
}

// The control connection does not time out while its transfer is in progress, however long the transfer
// takes. A session idle as long on the same server does: logged in after the busy session's last
// command, it times out after the busy session would have.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_does_not_time_out_while_its_transfer_is_in_progress() {
    initialize();
    let mut busy = Client::login_to(IMPATIENT_ADDR).await;
    let name = format!("{HELD}-download-long.txt");
    let (_seen, release) = probe(&name);

    let addr = busy.pasv().await;
    busy.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    let mut idle = Client::login_to(IMPATIENT_ADDR).await;
    assert_eq!(idle.reply().await, "421 Session timed out. Closing control connection");

    release.send(()).unwrap();
    read_to_end(data).await;
    assert_eq!(busy.reply().await, "226 Successfully sent");
}

// A transfer whose data channel panics ends without the reply it would have sent. It is answered with 451
// "Requested action aborted: local error in processing" (RFC 959, section 5.4, lists it among the replies
// that may follow the 150), a command sent during it is answered after that, and the session goes on with
// no transfer in progress, so a later ABOR is answered at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_whose_data_channel_panics_gets_451() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{PANICKING}-download.txt");
    let (_seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();
    client.stat().await;
    client.send("NOOP").await;

    release.send(()).unwrap();
    assert_eq!(client.reply().await, "451 Requested action aborted: local error in processing");
    assert_eq!(client.reply().await, "200 Successfully did nothing");
    assert_eq!(read_to_end(data).await, "", "the data connection is closed");
    client.command("ABOR", "226 Data channel already closed").await;
}

// An ABOR counted for a transfer whose backend then panics gets its 226 after the 451, as the ABORs a
// transfer received are answered after its final reply (RFC 959, section 4.1.3). The upload has been read
// to its end, so the ABOR does not abort it: the backend, holding the upload, panics once released.
#[tokio::test(flavor = "multi_thread")]
async fn an_abor_counted_before_the_backend_panics_is_answered_after_the_451() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{PANICKING}-upload.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"complete").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(8)));

    abor_counted(&mut client).await;
    release.send(()).unwrap();
    assert_eq!(client.reply().await, "451 Requested action aborted: local error in processing");
    assert_eq!(client.reply().await, "226 Closed data channel");
    client.command("ABOR", "226 Data channel already closed").await;
}

// A data connection whose TLS handshake fails cannot carry the transfer. RFC 959 section 5.4 lists 425
// "Can't open data connection" among the replies that may follow the 150 of a transfer command. The
// session keeps working, and its next data connection carries a transfer.
#[tokio::test(flavor = "current_thread")]
async fn failed_tls_handshake_on_the_data_connection_gets_425() {
    initialize();
    let mut client = Client::login_to(FTPS_ADDR).await;
    client.command("PBSZ 0", "200 OK").await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;

    let addr = client.pasv().await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"plain text, not a TLS handshake\r\n").await.unwrap();
    data.shutdown().await.unwrap();
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(client.reply().await, "425 Can't open data connection");
    drop(data);
    client.command("NOOP", "200 Successfully did nothing").await;

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tls_pasv_connect(addr).await).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A data connection whose client never starts the TLS handshake cannot carry the transfer either: once the
// handshake's timeout runs out, the transfer gets 425, as one whose handshake fails, rather than a 150 that
// nothing follows. The session keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_handshake_that_does_not_end_in_time_gets_425() {
    initialize();
    let mut client = Client::login_to(HASTY_ADDR).await;
    client.command("PBSZ 0", "200 OK").await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    let name = format!("{HELD}-download-handshake-timeout.txt");
    let (_seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let silent = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(client.reply().await, "425 Can't open data connection");
    assert_eq!(read_to_end(silent).await, "", "the data connection is closed");
    assert!(untouched(&name), "the backend saw a download whose data connection never opened");

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tls_pasv_connect(addr).await).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A client that sends AUTH TLS and then never starts the handshake has its control connection closed once
// the server's control handshake timeout runs out. The server reads no command during the handshake, and
// the idle session timeout does not run then, so the session used to stay open for good. A client that
// ends the handshake in time keeps its session, secured.
#[tokio::test(flavor = "multi_thread")]
async fn a_control_tls_handshake_that_does_not_end_in_time_closes_the_connection() {
    initialize();
    let mut silent = Client::login_to(HASTY_ADDR).await;
    silent.command("AUTH TLS", "234 Upgrading to TLS").await;
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(PATIENCE, silent.replies.read_to_end(&mut rest)).await;
    closed.expect("the control connection is still open").unwrap();

    let mut client = Client::login_to(HASTY_ADDR).await;
    client.command("AUTH TLS", "234 Upgrading to TLS").await;
    let stream = client.replies.into_inner().reunite(client.commands).unwrap();
    let handshake = tls_connector().connect(ServerName::try_from("localhost").unwrap(), stream);
    let secured = tokio::time::timeout(PATIENCE, handshake).await.expect("no TLS handshake in time").unwrap();
    let (replies, mut commands) = tokio::io::split(secured);
    commands.write_all(b"NOOP\r\n").await.unwrap();
    let mut reply = String::new();
    let read = tokio::time::timeout(PATIENCE, BufReader::new(replies).read_line(&mut reply)).await;
    read.expect("no reply in time").unwrap();
    assert_eq!(reply, "200 Successfully did nothing\r\n");
}

// A passive port the client does not connect to within the server's wait is closed, and the transfer
// command waiting for it gets 425 "Can't open data connection" (RFC 959, section 5.4, lists it among the
// replies that may follow the 150) rather than a 150 that nothing follows. The next transfer command,
// with no PASV before it, finds no data connection and gets 425 at once. The backend sees neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_command_whose_data_connection_is_not_opened_in_time_gets_425() {
    initialize();
    let mut client = Client::login_to(HASTY_ADDR).await;
    let name = format!("{HELD}-download-never-connected.txt");
    let (_seen, _release) = probe(&name);

    client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    assert_eq!(client.reply().await, "425 Can't open data connection");
    client.command(&format!("RETR {name}"), "425 No data connection established").await;
    assert!(untouched(&name), "the backend saw a download whose data connection never opened");

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A passive port whose wait ran out before any transfer command was sent for it is forgotten too: the
// transfer command sent afterwards gets 425 at once, not a 150 for a port nothing listens on any more. The
// test waits four times the server's wait before it sends the command; it fails rather than passes if the
// server's wait has not run out by then.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_command_after_its_passive_port_timed_out_gets_425_at_once() {
    initialize();
    let mut client = Client::login_to(HASTY_ADDR).await;

    client.pasv().await;
    tokio::time::sleep(HASTE * 4).await;
    client.command("RETR content.txt", "425 No data connection established").await;
}

// A data connection from another address than the control connection's is refused. It took the passive
// port's one connection, so the client cannot open the data connection any more, and the transfer command
// waiting for it gets 425 at once rather than nothing at all. Linux only: the other address is 127.0.0.2,
// which Linux routes to the loopback interface and macOS, by default, does not.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_whose_data_connection_comes_from_another_address_gets_425() {
    initialize();
    let mut client = Client::login().await;

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let stranger = tokio::time::timeout(PATIENCE, socket.connect(addr))
        .await
        .expect("no connection in time")
        .unwrap();
    assert_eq!(client.reply().await, "425 Can't open data connection");
    assert_eq!(read_to_end(stranger).await, "", "the connection from another address is closed");
}

// The server opens the data connection of a PORT in a task of its own, for up to the passive accept timeout,
// so a client whose port never answers the server's SYN, as behind a firewall that drops it, does not hold
// the session: the PORT is answered 200 at once, the transfer command after it gets 425 once the connection
// has not opened in time (at once if it comes after that), and the session goes on. The connection was made
// in the control loop with no time limit, which held the session, ABOR and the idle timeout included, for as
// long as the system retried the SYN. Linux only, for the full accept queue that drops the SYN.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn port_to_a_client_that_never_answers_gets_425_for_its_transfer() {
    initialize();
    let mut client = Client::login_to(HASTY_ADDR).await;
    let (_listener, _queued, port) = unanswering_listener().await;

    client.command(&port, "200 PORT command successful").await;
    client.send("RETR content.txt").await;
    let reply = final_reply(&mut client).await;
    assert!(reply.starts_with("425 "), "unexpected reply to the transfer {reply:?}");
    client.command("NOOP", "200 Successfully did nothing").await;
}

/// How many of this host's sockets are connecting to `127.0.0.1:port` with their SYN not yet answered, as
/// Linux lists them: the whole remote address in hex, its IPv4 address's bytes read in the host's byte
/// order (`0100007F` on x86), and the state 02, SYN_SENT. Another process's socket connecting to the same
/// port on another address is not counted.
#[cfg(target_os = "linux")]
fn connecting_to(port: u16) -> usize {
    let host = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let remote = format!("{host:08X}:{port:04X}");
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let syn_sent = |line: &&str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.get(2) == Some(&remote.as_str()) && fields.get(3) == Some(&"02")
    };
    table.lines().skip(1).filter(syn_sent).count()
}

/// Waits until `expected` sockets are connecting to `port`, as [`connecting_to`] counts them.
#[cfg(target_os = "linux")]
async fn until_connecting_to(port: u16, expected: usize) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while connecting_to(port) != expected {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} connections to {port}, not {expected}",
            connecting_to(port)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// A session has at most one active-mode connection in flight. The PORT, PASV or EPSV that sets up the next
// data connection, and the end of the session, end the one the last PORT was opening and close its socket.
// Each PORT used to start a connection that ran until the passive accept timeout, so a client sending PORT
// in a loop to a port of its own that drops the SYN had the server hold a socket for each, up to the file
// descriptors the process may open. The server here waits 15 seconds, past the test's patience. Linux
// only, for the full accept queue that drops the SYN and for the socket table.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_port_ends_the_connection_the_previous_one_was_opening() {
    initialize();
    let mut client = Client::login().await;
    let (listener, _queued, port) = unanswering_listener().await;
    let target = listener.local_addr().unwrap().port();

    for _ in 0..3 {
        client.command(&port, "200 PORT command successful").await;
        until_connecting_to(target, 1).await;
    }
    client.pasv().await;
    until_connecting_to(target, 0).await;

    client.command(&port, "200 PORT command successful").await;
    until_connecting_to(target, 1).await;
    drop(client);
    until_connecting_to(target, 0).await;
}

// A data connection the client refuses after PORT is given up as one that does not open in time: the PORT
// is answered 200, as it is before the server connects, and the transfer command 425. RFC 959 lists no 425
// among the replies to PORT, which got it. The refusal may land while the RETR is handled, and the 425 then
// still follows the RETR's 150, where it was once written ahead of it and the NOOP read the 150: that order
// is met here only now and then, and a unit test of the session pins it.
#[tokio::test(flavor = "multi_thread")]
async fn port_to_a_client_that_refuses_gets_425_for_its_transfer() {
    initialize();
    let mut client = Client::login().await;
    let (closed, port) = active_listener().await;
    drop(closed);

    client.command(&port, "200 PORT command successful").await;
    client.send("RETR content.txt").await;
    let reply = final_reply(&mut client).await;
    assert!(reply.starts_with("425 "), "unexpected reply to the transfer {reply:?}");
    client.command("NOOP", "200 Successfully did nothing").await;
}

// PORT naming another host than the client's is refused at once with 500 (RFC 2577, section 3: the FTP
// bounce attack), and the server connects nowhere: the listener at the other address finds no connection
// waiting once the reply is read, where the server used to connect before it answered 200. The session's
// next transfer command finds no data connection, and a PORT naming the client's own address still
// carries a transfer. Linux only, for 127.0.0.2 as above.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn port_to_another_host_is_refused_without_connecting() {
    initialize();
    let mut client = Client::login().await;
    let elsewhere = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = elsewhere.local_addr().unwrap().port();

    client
        .command(
            &format!("PORT 127,0,0,2,{},{}", port >> 8, port & 0xff),
            "500 Illegal PORT command: not the client's address",
        )
        .await;
    let connected = tokio::time::timeout(Duration::from_millis(200), elsewhere.accept()).await;
    assert!(connected.is_err(), "the server connected to the other host");
    client.command("RETR content.txt", "425 No data connection established").await;

    let (active, port) = active_listener().await;
    client.command(&port, "200 PORT command successful").await;
    let active_data = accept(&active).await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(active_data).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// PORT naming a port below 1024 is refused with 500 (RFC 2577, section 3: the server would carry the bytes
// the client chose to a privileged service on the client's side), and sets up no data connection: the
// transfer command after it gets 425 at once. 1023 is the last port refused, 1024 and 1025 are accepted.
#[tokio::test(flavor = "multi_thread")]
async fn port_to_a_privileged_port_is_refused() {
    initialize();
    let mut client = Client::login().await;

    client.command("PORT 127,0,0,1,0,25", "500 Illegal PORT command: privileged port").await;
    client.command("PORT 127,0,0,1,3,255", "500 Illegal PORT command: privileged port").await;
    client.command("RETR content.txt", "425 No data connection established").await;
    client.command("PORT 127,0,0,1,4,0", "200 PORT command successful").await;
    client.command("PORT 127,0,0,1,4,1", "200 PORT command successful").await;
}

// A dual-stack server sees an IPv4 client's control connection come from an IPv4-mapped IPv6 address. The
// client names its IPv4 address in PORT, which is its own: the PORT is answered 200, and the data
// connection the server opens to it over IPv4 carries the transfer. The server runs in this test alone,
// so that a host without IPv6 fails this test and not the others.
#[tokio::test(flavor = "multi_thread")]
async fn port_from_a_client_on_an_ipv4_mapped_address_carries_a_transfer() {
    tokio::spawn(run_with_test_storage(DUAL_STACK_ADDR, false, None, None));
    let mut client = Client::login_to(MAPPED_ADDR).await;

    let (active, port) = active_listener().await;
    client.command(&port, "200 PORT command successful").await;
    let active_data = accept(&active).await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(active_data).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// Behind a proxy the control connection comes from the proxy, and a PORT is refused with 502 without the
// server connecting anywhere, whether it names the client's address the proxy reported or the proxy's
// own: the data channel takes connections from the proxy's address alone, so the server would close
// the one it opened to the client. Linux only, for 127.0.0.2 as above.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn port_behind_a_proxy_is_refused_without_connecting() {
    initialize();
    let mut client = Client::login_through_proxy(PROXIED_ADDR, "127.0.0.2:40000".parse().unwrap()).await;

    let at_the_client = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = at_the_client.local_addr().unwrap().port();
    let (at_the_proxy, port_to_the_proxy) = active_listener().await;
    for (listener, command) in [
        (&at_the_client, format!("PORT 127,0,0,2,{},{}", port >> 8, port & 0xff)),
        (&at_the_proxy, port_to_the_proxy),
    ] {
        client.command(&command, "502 Active mode is not available behind a proxy").await;
        let connected = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(connected.is_err(), "the server connected for {command}");
    }
    client.command("NOOP", "200 Successfully did nothing").await;
}

// In pooled listener mode the passive ports listen all the time, and the session gives up on the port it
// was given once the server's wait runs out, as in the default mode: the transfer command waiting for it
// gets 425, and a connection the client opens to the port later is closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_pooled_passive_port_not_connected_to_in_time_gets_425() {
    initialize();
    let mut client = Client::login_to(POOLED_ADDR).await;

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(client.reply().await, "425 Can't open data connection");
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, "", "the late connection is closed");

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tcp_pasv_connect(addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// In pooled listener mode the switchboard hands a connection to a passive port to the session that reserved
// it, found by the port and the client's address, which every client behind the same NAT shares. A PORT
// after the PASV sets up the session's data connection elsewhere, and a connection to the passive port is
// then closed rather than handed the transfer, which waits for the PORT's connection: here one that never
// opens, so the transfer gets 425 once the wait runs out, and the next PORT carries a transfer. The
// reservation used to be handed over without the data connection it was made for, and the connection to the
// passive port got the file. Linux only, for the full accept queue that drops the SYN.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_pooled_passive_port_replaced_by_port_does_not_carry_its_transfer() {
    initialize();
    let mut client = Client::login_to(POOLED_ADDR).await;
    let (_listener, _queued, stalled) = unanswering_listener().await;

    let addr = client.pasv().await;
    client.command(&stalled, "200 PORT command successful").await;
    client.command("RETR content.txt", "150 Sending data").await;
    let neighbour = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(read_to_end(neighbour).await, "", "the connection to the replaced passive port is closed");
    assert_eq!(client.reply().await, "425 Can't open data connection");

    let (active, port) = active_listener().await;
    client.command(&port, "200 PORT command successful").await;
    let data = accept(&active).await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(data).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A pooled PASV sets up its data connection before it reserves a port, so a PASV that cannot allocate one
// gives that data connection up: the transfer command after it gets 425 at once. Kept, it would get 150 and
// wait for a connection no port is reserved for, until the session ends. The server has a single passive
// port, which the session's first PASV still holds when the second one asks.
#[tokio::test(flavor = "multi_thread")]
async fn a_pooled_pasv_that_cannot_allocate_a_port_leaves_no_data_connection() {
    initialize();
    let mut client = Client::login_to(POOLED_SINGLE_ADDR).await;

    client.pasv().await;
    client.command("PASV", "425 Could not allocate passive port").await;
    client.command("RETR content.txt", "425 No data connection established").await;
}

// ABOR read while the data connection's TLS handshake is in progress aborts the download before it
// starts: the download gets 426 and the ABOR 226 at once (RFC 959, section 4.1.3), without waiting for
// the handshake, and the backend never sees it. The client holds its last handshake message until it has
// both replies, which come long before the handshake's timeout. The download after it settles any backend
// call the aborted one left, so the backend has seen the aborted download by then if it was started at all.
#[tokio::test(flavor = "multi_thread")]
async fn abor_during_the_data_connections_tls_handshake_is_answered_at_once() {
    initialize();
    let mut client = Client::login_to(FTPS_ADDR).await;
    client.command("PBSZ 0", "200 OK").await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    let name = format!("{HELD}-download-aborted-in-handshake.txt");
    let (_seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let (answered, server_answered) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let data = HeldAfterServerAnswers {
        stream: tcp_pasv_connect(addr).await.unwrap(),
        answered: Some(answered),
        release: Some(released),
    };
    let handshake = tokio::spawn(tls_connector().connect(ServerName::try_from("localhost").unwrap(), data));
    tokio::time::timeout(PATIENCE, server_answered)
        .await
        .expect("the server did not answer the hello in time")
        .unwrap();
    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    release.send(()).unwrap();
    // The handshake ends in a closed connection: the server closed it on ABOR.
    let _ = tokio::time::timeout(PATIENCE, handshake).await.expect("the handshake did not end in time");

    let addr = client.pasv().await;
    client.command("RETR content.txt", "150 Sending data").await;
    assert_eq!(read_to_end(tls_pasv_connect(addr).await).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert!(untouched(&name), "the backend saw the download aborted during the handshake");
}

// The upload twin of the test above: ABOR read during the data connection's TLS handshake aborts the
// upload before the backend's put is called, rather than calling it with a reader that fails at once. The
// 426 is the aborted upload's final reply, written once its task has ended, so the backend has seen the
// upload by then if put was called for it at all. The upload after it shows the session goes on as usual.
#[tokio::test(flavor = "multi_thread")]
async fn abor_during_the_data_connections_tls_handshake_keeps_the_upload_from_the_backend() {
    initialize();
    let mut client = Client::login_to(FTPS_ADDR).await;
    client.command("PBSZ 0", "200 OK").await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    let name = format!("{HELD}-upload-aborted-in-handshake.txt");
    let (_seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let (answered, server_answered) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let data = HeldAfterServerAnswers {
        stream: tcp_pasv_connect(addr).await.unwrap(),
        answered: Some(answered),
        release: Some(released),
    };
    let handshake = tokio::spawn(tls_connector().connect(ServerName::try_from("localhost").unwrap(), data));
    tokio::time::timeout(PATIENCE, server_answered)
        .await
        .expect("the server did not answer the hello in time")
        .unwrap();
    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    release.send(()).unwrap();
    // The handshake ends in a closed connection: the server closed it on ABOR.
    let _ = tokio::time::timeout(PATIENCE, handshake).await.expect("the handshake did not end in time");

    let addr = client.pasv().await;
    client.command("STOR uploaded-after-abor.txt", "150 Ready to receive data").await;
    let mut data = tls_pasv_connect(addr).await;
    data.write_all(b"after").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(client.reply().await, "226 File successfully written");
    assert!(untouched(&name), "the backend saw the upload aborted during the handshake");
}

// An upload ABOR aborted before the backend's put was called never reaches put, on a plain data connection
// too: a backend may cut the file down as it opens it (unftp-sbe-fs does), before its first read fails, so
// put called after the ABOR would lose the file's content. The APPE's backend holds the size lookup it
// starts with, and the ABOR is answered with 426 and 226 at once, during that lookup, rather than once the
// backend answers it, which a backend that holds the lookup would never do. The lookup, let go afterwards,
// ends without the upload reaching put, and what it returned is dropped once the session ends. The data
// connection was opened before the APPE, so the transfer is in progress from the APPE on, and the ABOR is
// counted for it rather than cancelling a transfer waiting for its data connection.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_aborted_before_put_is_called_never_reaches_put() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{SLOW_METADATA}-appe-aborted.txt");
    let (mut looking_up, release_lookup) = probe(&name);

    let addr = client.pasv().await;
    let data = tcp_pasv_connect(addr).await.unwrap();
    client.command(&format!("APPE {name}"), "150 Ready to receive data").await;
    assert_eq!(next(&mut looking_up).await, Seen::Started);
    client.send("ABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(read_to_end(data).await, "", "ABOR closes the data connection");
    client.command("NOOP", "200 Successfully did nothing").await;
    release_lookup.send(()).unwrap();
    assert_eq!(next(&mut looking_up).await, Seen::PolledWhileHeld);
    client.command("QUIT", "221 Bye!").await;
    assert_eq!(next(&mut looking_up).await, Seen::Answered, "the lookup's result was kept past the session");
    assert_eq!(PUT_AT.lock().unwrap().get(&name), None, "put was called for the aborted upload");
}

// STOU stores a new file under a name the server picks, so a REST before it has nothing to resume, and
// the upload is written from offset 0. STOR after the same REST is handed the offset, and a STOR after the
// STOU is not: STOU consumed it.
#[tokio::test(flavor = "current_thread")]
async fn stou_after_rest_is_written_from_the_start() {
    initialize();
    let mut client = Client::login().await;

    let addr = client.pasv().await;
    client.command("REST 5", "350 Restarting at 5. Now send STORE or RETRIEVE.").await;
    client.command("STOR restarted.txt", "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"rest").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(client.reply().await, "226 File successfully written");
    assert_eq!(PUT_AT.lock().unwrap().get("restarted.txt"), Some(&5));

    let addr = client.pasv().await;
    client.command("REST 5", "350 Restarting at 5. Now send STORE or RETRIEVE.").await;
    client.send("STOU").await;
    let reply = client.reply().await;
    let name = reply
        .strip_prefix("150 ")
        .unwrap_or_else(|| panic!("unexpected reply to STOU {reply:?}"))
        .to_owned();
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"unique").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(client.reply().await, "226 File successfully written");
    assert_eq!(PUT_AT.lock().unwrap().get(&name), Some(&0), "STOU must not resume at the REST offset");

    let addr = client.pasv().await;
    client.command("STOR after-stou.txt", "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"plain").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(client.reply().await, "226 File successfully written");
    assert_eq!(
        PUT_AT.lock().unwrap().get("after-stou.txt"),
        Some(&0),
        "STOU consumes the REST offset, so the STOR after it starts at 0"
    );
}

const STALLED: &str = "426 Data connection stalled; transfer aborted";

/// Reads the data connection until the server closes it, and fails if it does not in time.
async fn drain(mut data: impl AsyncRead + Unpin) {
    let drained = tokio::time::timeout(PATIENCE, tokio::io::copy(&mut data, &mut tokio::io::sink())).await;
    // A TLS connection the server closes without close_notify ends with an error; it ends all the same.
    let _ = drained.expect("the data connection was not closed in time");
}

// A download whose client stops reading is cut short once no byte has moved on its data connection for the
// server's stall timeout: it gets 426 and its data connection is closed, rather than holding the transfer,
// and the session, open for good. The session goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_to_a_client_that_reads_no_more_gets_426() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;

    let addr = client.pasv().await;
    client.command(&format!("RETR {ENDLESS}.bin"), "150 Sending data").await;
    let data = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(client.reply().await, STALLED);
    drain(data).await;
    client.command("NOOP", "200 Successfully did nothing").await;
}

// The same under TLS: the stall is the TLS connection's, once its handshake is done.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_download_to_a_client_that_reads_no_more_gets_426() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;
    client.command("PBSZ 0", "200 OK").await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;

    let addr = client.pasv().await;
    client.command(&format!("RETR {ENDLESS}-tls.bin"), "150 Sending data").await;
    let data = tls_pasv_connect(addr).await;
    assert_eq!(client.reply().await, STALLED);
    drain(data).await;
    client.command("NOOP", "200 Successfully did nothing").await;
}

// An upload whose client connects and sends nothing is cut short too. The backend's read fails with
// TimedOut, and the transfer gets 426 whatever the backend makes of that failure: this one answers it as
// a closed connection.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_whose_client_sends_nothing_gets_426() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;
    let name = format!("{WATCHED}-silent-upload.txt");
    let (mut seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let data = tcp_pasv_connect(addr).await.unwrap();
    assert_eq!(client.reply().await, STALLED);
    assert_eq!(next(&mut seen).await, Seen::Ended(Err(std::io::ErrorKind::TimedOut)));
    assert_eq!(read_to_end(data).await, "", "the stalled data connection is closed");
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A listing the backend takes longer to start than the stall timeout is cut short as well, LIST, NLST and
// MLSD alike: no byte moved, whatever the reason. The backend's call is left to end once it is released,
// and the next listing waits for it, as after ABOR.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_the_backend_holds_past_the_stall_timeout_gets_426() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;

    for command in ["LIST", "NLST", "MLSD"] {
        let name = format!("{HELD}-stalled-listing-{command}");
        let (mut seen, release) = probe(&name);

        let addr = client.pasv().await;
        client.command(&format!("{command} {name}"), "150 Sending directory list").await;
        let data = tcp_pasv_connect(addr).await.unwrap();
        assert_eq!(next(&mut seen).await, Seen::Started, "the backend lists for {command}");
        assert_eq!(client.reply().await, STALLED, "reply to {command}");
        assert_eq!(read_to_end(data).await, "", "the stalled data connection of {command} is closed");
        release.send(()).unwrap();
    }
    client.command("NOOP", "200 Successfully did nothing").await;
}

// An upload whose client sends a byte at a time, each well within the stall timeout of the last, is not
// cut short however long it takes in all: four times the stall timeout here.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_upload_that_keeps_moving_is_not_cut_short() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;
    let name = format!("{WATCHED}-slow-upload.txt");
    let (mut seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    for _ in 0..40 {
        data.write_all(b"x").await.unwrap();
        tokio::time::sleep(STALL / 10).await;
    }
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(40)));
    assert_eq!(client.reply().await, "226 File successfully written");
}

// A stall is the data connection's: once the client has sent the whole upload and closed the data
// connection, the time the backend takes to store it is no stall, however long. The backend here commits
// for longer than the stall timeout and the grace after it together, and nothing cuts the commit short:
// a stall would wake it, which the probe reports, and then cancel it. The upload ends 226.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_the_backend_commits_past_the_stall_timeout_gets_226() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;
    let name = format!("{HELD}-slow-commit.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"complete").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(8)));
    let disturbed = tokio::time::timeout(STALL * 2 + ABORTED_CALL_GRACE, seen.recv()).await;
    assert!(disturbed.is_err(), "the commit was disturbed: {disturbed:?}");
    release.send(()).expect("the commit was cancelled");
    assert_eq!(client.reply().await, "226 File successfully written");
}

// A download whose client reads slowly but steadily is not cut short either: the client takes a megabyte
// at a time, pausing a tenth of the stall timeout in between, so the server, its socket buffers full,
// writes on for three times the stall timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_download_that_keeps_moving_is_not_cut_short() {
    initialize();
    let mut client = Client::login_to(STALLING_ADDR).await;

    let addr = client.pasv().await;
    client.command(&format!("RETR {LARGE}.bin"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut chunk = vec![0_u8; 1 << 20];
    for megabyte in 0..LARGE_LEN >> 20 {
        let read = tokio::time::timeout(PATIENCE, data.read_exact(&mut chunk)).await.expect("no data in time");
        read.unwrap_or_else(|err| panic!("the download ended within its megabyte {megabyte}: {err}"));
        tokio::time::sleep(STALL / 10).await;
    }
    assert_eq!(read_to_end(data).await, "", "the download is longer than it should be");
    assert_eq!(client.reply().await, "226 Successfully sent");
}

/// Reads the rest of a multi-line STAT reply whose first line is `first`.
async fn rest_of_status(client: &mut Client, first: String) {
    assert!(first.starts_with("211-"), "unexpected reply to STAT {first:?}");
    let mut line = client.reply().await;
    while !line.starts_with("211 ") {
        line = client.reply().await;
    }
}

// A client that streams ABOR while the backend commits an upload costs the session no more than the held
// commands: the first ABOR is counted for the transfer, and each one behind it waits for the transfer's
// end like any other command, so the control connection is read no further once sixteen wait. Every ABOR
// still gets one 226, in order: the first right after the upload's reply, the others as ABORs with no
// transfer. The STAT behind the first sixteen is answered at once and shows the server has read them;
// the STAT behind the cap is read only after the upload, so its reply follows the held ABORs' 226s.
#[tokio::test(flavor = "multi_thread")]
async fn abors_streamed_during_an_upload_wait_behind_the_first() {
    const FLOOD: usize = 4096;
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-upload-abor-flood.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"complete").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(8)));

    abor_counted(&mut client).await;
    let held = ["ABOR"; 15].join("\r\n");
    client.send(&format!("{held}\r\nSTAT")).await;
    let status = client.reply().await;
    rest_of_status(&mut client, status).await;
    let flood = ["ABOR"; FLOOD].join("\r\n");
    client.send(&format!("ABOR\r\nSTAT\r\n{flood}\r\nNOOP")).await;
    release.send(()).unwrap();

    assert_eq!(client.reply().await, "226 File successfully written");
    assert_eq!(client.reply().await, "226 Closed data channel", "reply to the first ABOR");
    for held in 0..16 {
        assert_eq!(client.reply().await, "226 Data channel already closed", "reply to held ABOR {held}");
    }
    let status = client.reply().await;
    rest_of_status(&mut client, status).await;
    for abor in 0..FLOOD {
        assert_eq!(client.reply().await, "226 Data channel already closed", "reply to ABOR {abor} behind the cap");
    }
    assert_eq!(client.reply().await, "200 Successfully did nothing");
}

// A backend that does not end an upload cut short by ABOR holds neither the transfer nor the session: the
// server waits for it only for the grace an aborted download gets, then cancels the call, and answers the
// upload with 426 and the ABOR with 226 only once the backend has dropped it. Told the upload failed, the
// client may delete the file or store another; an upload left to land afterwards would undo that.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_the_backend_holds_after_abor_is_answered_within_the_grace() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{STUCK}-upload-held-after-abor.txt");
    let (mut seen, _never_released) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"partial").await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);

    client.send("ABOR").await;
    assert_eq!(next(&mut seen).await, Seen::Ended(Err(std::io::ErrorKind::ConnectionAborted)));
    let mut aborted = String::new();
    let read = tokio::time::timeout(ABORTED_CALL_GRACE + PATIENCE, client.replies.read_line(&mut aborted)).await;
    read.expect("the upload was not answered within the grace").unwrap();
    assert_eq!(aborted, "426 Connection closed; transfer aborted\r\n");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(seen.try_recv(), Ok(Seen::Cancelled), "the upload's call outlived its 426");
    client.command("NOOP", "200 Successfully did nothing").await;
}

/// Longer than the grace a backend gets to end an upload cut short before it is cancelled.
const PAST_THE_GRACE: Duration = ABORTED_CALL_GRACE.saturating_add(Duration::from_secs(1));

/// Waits for a [`COMMITTING`] upload that nothing disturbed to end once released: the release wakes the
/// held call, which the probe reports as its second poll, and the call then ends, rather than being
/// cancelled.
async fn committed_once_released(seen: &mut mpsc::UnboundedReceiver<Seen>) {
    assert_eq!(next(seen).await, Seen::PolledWhileHeld, "the release did not wake the held commit");
    assert_eq!(next(seen).await, Seen::Committed);
}

// RFC 959 section 4.1.3: ABOR after the transfer has completed is answered 226, after the transfer's own
// reply. An upload the backend has read to its end is complete, however long the backend then takes to
// store it: ABOR neither cuts it short nor, past the grace a cut upload gets, cancels the call. The upload
// is answered by what `put` returns, the ABOR right after. Cancelled, a backend that stores in a task of
// its own would store the file after the client was told the upload failed, and one that stores inside
// `put` would stop halfway.
#[tokio::test(flavor = "multi_thread")]
async fn abor_during_a_commit_past_the_grace_waits_for_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{COMMITTING}-abor-past-the-grace.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"complete").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(8)));

    abor_counted(&mut client).await;
    let mut early = String::new();
    let answered = tokio::time::timeout(PAST_THE_GRACE, client.replies.read_line(&mut early)).await;
    assert!(answered.is_err(), "the upload was answered while the backend stored it: {early:?}");
    assert_eq!(seen.try_recv(), Err(mpsc::error::TryRecvError::Empty), "the commit was disturbed");
    release.send(()).expect("the commit was cancelled");
    committed_once_released(&mut seen).await;
    assert_eq!(client.reply().await, "226 File successfully written");
    assert_eq!(client.reply().await, "226 Closed data channel");
}

/// Reads the control connection to its end, which the server closes once its control loop has ended.
async fn closed_by_the_server(client: &mut Client) {
    let mut rest = String::new();
    let read = tokio::time::timeout(PATIENCE, client.replies.read_to_string(&mut rest)).await;
    read.expect("the server did not close the control connection in time").unwrap();
    assert_eq!(rest, "", "unexpected replies after the control connection closed");
}

// RFC 959, section 4.1.1: "An unexpected close on the control connection will cause the server to take the
// effective action of an abort (ABOR) and a logout (QUIT)." A transfer command still waiting for its data
// connection when the client closes the control connection never starts: its passive port is closed
// before the client reads the end of the control connection, so the data connection the client opens
// afterwards is refused, and the backend never sees an upload. A port left listening would let the upload
// run with no one to answer it.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_waiting_for_its_data_connection_ends_with_the_control_connection() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{WATCHED}-upload-after-control-closed.txt");
    let (_seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    client.commands.shutdown().await.unwrap();
    closed_by_the_server(&mut client).await;
    let late = TcpStream::connect(addr).await.map(|_| ()).map_err(|err| err.kind());
    assert_eq!(late, Err(std::io::ErrorKind::ConnectionRefused), "the passive port is still open");
    assert!(untouched(&name), "the backend saw an upload whose control connection was gone");
}

// The same for a transfer in progress: the end of the control connection aborts it, as ABOR would. The
// backend's read fails, and the data connection is closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_in_progress_is_aborted_by_the_end_of_the_control_connection() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{WATCHED}-upload-control-closed-during.txt");
    let (mut seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"partial").await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    client.commands.shutdown().await.unwrap();
    closed_by_the_server(&mut client).await;
    assert_eq!(next(&mut seen).await, Seen::Ended(Err(std::io::ErrorKind::ConnectionAborted)));
    assert_eq!(read_to_end(data).await, "", "the data connection is closed");
}

// An upload the backend has read to its end is complete, so the end of the control connection, which
// aborts a transfer as ABOR does, cuts it short no more than ABOR does: with no one left to answer, the
// backend still stores it, past the grace a cut upload gets, rather than be cancelled halfway.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_read_to_its_end_is_stored_after_the_control_connection_ends() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{COMMITTING}-control-closed.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"complete").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(8)));

    client.commands.shutdown().await.unwrap();
    closed_by_the_server(&mut client).await;
    let disturbed = tokio::time::timeout(PAST_THE_GRACE, seen.recv()).await;
    assert!(disturbed.is_err(), "the commit was disturbed: {disturbed:?}");
    release.send(()).expect("the commit was cancelled");
    committed_once_released(&mut seen).await;
}

// A graceful shutdown ends every control loop at once, which aborts a transfer in progress, but an upload
// the backend has read to its end is complete: the shutdown waits, within its grace period, for the backend
// to store it, rather than complete while the backend is halfway through, the host then exiting under it.
#[tokio::test(flavor = "multi_thread")]
async fn a_graceful_shutdown_waits_for_an_upload_read_to_its_end() {
    initialize();
    let (shut_down, shutdown_indicator) = oneshot::channel::<()>();
    let server = ServerBuilder::new(Box::new(|| TestStorage))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .shutdown_indicator(async move {
            // The test dropping the sender shuts the server down too.
            let _ = shutdown_indicator.await;
            libunftp::options::Shutdown::new().grace_period(SHUTDOWN_GRACE)
        })
        .build()
        .unwrap();
    let mut listening = tokio::spawn(server.listen(SHUTDOWN_ADDR));
    let mut client = Client::login_to(SHUTDOWN_ADDR).await;
    let name = format!("{COMMITTING}-graceful-shutdown.txt");
    let (mut seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"complete").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    assert_eq!(next(&mut seen).await, Seen::Ended(Ok(8)));

    shut_down.send(()).unwrap();
    closed_by_the_server(&mut client).await;
    let completed = tokio::time::timeout(PAST_THE_GRACE, &mut listening).await;
    assert!(completed.is_err(), "the shutdown completed while the backend stored the upload: {completed:?}");
    assert_eq!(seen.try_recv(), Err(mpsc::error::TryRecvError::Empty), "the commit was disturbed");
    release.send(()).expect("the commit was cancelled");
    committed_once_released(&mut seen).await;
    let completed = tokio::time::timeout(PATIENCE, listening).await;
    let listened = completed.expect("the shutdown did not complete once the upload was stored").unwrap();
    assert!(listened.is_ok(), "the shutdown did not complete gracefully: {listened:?}");
}

// A client may pipeline its next transfer and QUIT during a transfer: PASV, RETR and QUIT are all held
// until the download ends, then handled one after the other. The RETR is queued before the client can open
// the data connection the PASV's reply names, and the QUIT, handled right behind it, waits for that
// transfer as for one in progress (RFC 959, section 4.1.1): the second download runs and gets its 226
// before the 221.
#[tokio::test(flavor = "multi_thread")]
async fn quit_pipelined_behind_the_next_transfer_waits_for_it() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-before-pipelined-quit.txt");
    let (_seen, release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();

    client.send("PASV\r\nRETR content.txt\r\nQUIT").await;
    client.stat().await;
    release.send(()).unwrap();
    let rest = read_to_end(data).await;
    assert_eq!(format!("{}{rest}", std::str::from_utf8(&first).unwrap()), CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    let next_addr = client.pasv_reply().await;
    assert_eq!(client.reply().await, "150 Sending data");
    assert_eq!(read_to_end(tcp_pasv_connect(next_addr).await.unwrap()).await, CONTENT);
    assert_eq!(client.reply().await, "226 Successfully sent");
    assert_eq!(client.reply().await, "221 Bye!");
}

// ABOR sent behind a QUIT that waits for a transfer still waiting for its data connection is answered at
// once, as during a transfer: the transfer is cancelled with 426, the ABOR gets its 226, and the QUIT,
// with no transfer left to wait for, its 221. The session's end then closes the passive port before the
// control connection, so the data connection the client opens afterwards is refused.
#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_a_quit_waiting_for_a_transfer_cancels_the_transfer() {
    initialize();
    let mut client = Client::login().await;
    let name = format!("{HELD}-download-abor-behind-quit.txt");
    let (_seen, _release) = probe(&name);

    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    client.send("QUIT\r\nABOR").await;
    assert_eq!(client.reply().await, "426 Connection closed; transfer aborted");
    assert_eq!(client.reply().await, "226 Closed data channel");
    assert_eq!(client.reply().await, "221 Bye!");
    closed_by_the_server(&mut client).await;
    let late = TcpStream::connect(addr).await.map(|_| ()).map_err(|err| err.kind());
    assert_eq!(late, Err(std::io::ErrorKind::ConnectionRefused), "the passive port is still open");
    assert!(untouched(&name), "the backend saw the cancelled download");
}

// A graceful shutdown waits only for an upload's `put` after EOF. Anything else a session holds lets the
// shutdown go at once: a hold leaked anywhere would make every shutdown wait its whole grace. Each of the
// tests below runs a server of its own, on its own address, with a grace far longer than the wait it allows.
fn shutdown_test_server(addr: &'static str) -> (oneshot::Sender<()>, tokio::task::JoinHandle<std::result::Result<(), libunftp::ServerError>>) {
    let (shut_down, shutdown_indicator) = oneshot::channel::<()>();
    let server = ServerBuilder::new(Box::new(|| TestStorage))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .shutdown_indicator(async move {
            let _ = shutdown_indicator.await;
            libunftp::options::Shutdown::new().grace_period(SHUTDOWN_GRACE)
        })
        .build()
        .unwrap();
    (shut_down, tokio::spawn(server.listen(addr)))
}

async fn shutdown_completes_at_once(shut_down: oneshot::Sender<()>, listening: tokio::task::JoinHandle<std::result::Result<(), libunftp::ServerError>>) {
    shut_down.send(()).unwrap();
    let completed = tokio::time::timeout(Duration::from_secs(2), listening).await;
    let listened = completed.expect("the shutdown did not complete at once").unwrap();
    assert!(listened.is_ok(), "{listened:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_waits_for_no_idle_session_with_a_passive_port() {
    initialize();
    let (shut_down, listening) = shutdown_test_server("127.0.0.1:2176");
    let mut client = Client::login_to("127.0.0.1:2176").await;
    client.pasv().await;
    shutdown_completes_at_once(shut_down, listening).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_waits_for_no_stor_still_waiting_for_its_data_connection() {
    initialize();
    let (shut_down, listening) = shutdown_test_server("127.0.0.1:2177");
    let mut client = Client::login_to("127.0.0.1:2177").await;
    client.pasv().await;
    client.command("STOR shutdown-queued.txt", "150 Ready to receive data").await;
    shutdown_completes_at_once(shut_down, listening).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_waits_for_no_download_in_progress() {
    initialize();
    let (shut_down, listening) = shutdown_test_server("127.0.0.1:2178");
    let mut client = Client::login_to("127.0.0.1:2178").await;
    let name = format!("{HELD}-shutdown-download.txt");
    let (_seen, _never_released) = probe(&name);
    let addr = client.pasv().await;
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    let mut first = [0_u8; CONTENT.len() / 2];
    tokio::time::timeout(PATIENCE, data.read_exact(&mut first)).await.unwrap().unwrap();
    shutdown_completes_at_once(shut_down, listening).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_waits_for_no_upload_before_its_end() {
    initialize();
    let (shut_down, listening) = shutdown_test_server("127.0.0.1:2179");
    let mut client = Client::login_to("127.0.0.1:2179").await;
    let name = format!("{WATCHED}-shutdown-before-eof.txt");
    let (mut seen, _release) = probe(&name);
    let addr = client.pasv().await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    let mut data = tcp_pasv_connect(addr).await.unwrap();
    data.write_all(b"partial").await.unwrap();
    assert_eq!(next(&mut seen).await, Seen::Started);
    shutdown_completes_at_once(shut_down, listening).await;
}
