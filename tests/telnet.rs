#![allow(missing_docs)]

//! The control connection is a Telnet connection (RFC 959, section 4.1.3): Telnet commands a client
//! sends on it, in the clear or inside TLS, do not reach the command parser.

pub mod common;

use common::TestAuthenticator;
use libunftp::ServerBuilder;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use unftp_sbe_fs::Filesystem;

// Each test runs its own server on its own port: a server lives on the runtime of the test that
// started it.
const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/server.pem");
const KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/server.key");
const CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/ca.pem");

/// How long a test waits for a reply before it fails.
const PATIENCE: Duration = Duration::from_secs(5);

/// What lftp sends before ABOR: Telnet's Interrupt Process and Synch (IAC IP, IAC DM).
const INTERRUPT_AND_SYNCH: &[u8] = b"\xff\xf4\xff\xf2";

/// Starts a server at `addr`, with FTPS when `ftps` is set, and returns once it accepts connections.
async fn start_server(addr: &'static str, ftps: bool) {
    let root = std::env::temp_dir();
    let mut builder = ServerBuilder::new(Box::new(move || Filesystem::new(root.clone()).unwrap()))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test");
    if ftps {
        builder = builder.ftps(CERTS, KEY);
    }
    tokio::spawn(builder.build().unwrap().listen(addr));
    for _ in 0..50 {
        let connected = TcpStream::connect(addr).await;
        if connected.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the test server did not start on {addr}");
}

/// A control connection that reads replies a line at a time.
struct Client<S> {
    channel: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    async fn write(&mut self, bytes: &[u8]) {
        self.channel.get_mut().write_all(bytes).await.unwrap();
        self.channel.get_mut().flush().await.unwrap();
    }

    /// The next reply line, without its line break.
    async fn reply(&mut self) -> String {
        let mut line = String::new();
        let read = tokio::time::timeout(PATIENCE, self.channel.read_line(&mut line)).await;
        read.expect("no reply in time").unwrap();
        line.trim_end_matches("\r\n").to_owned()
    }

    async fn command(&mut self, command: &str, expected: &str) {
        self.write(format!("{command}\r\n").as_bytes()).await;
        assert_eq!(self.reply().await, expected, "reply to {command}");
    }

    async fn login(&mut self) {
        self.command("USER test", "331 Password Required").await;
        self.command("PASS test", "230 User logged in, proceed").await;
    }

    /// Sends ABOR behind Telnet's IP and Synch, and checks that ABOR is answered and that the
    /// connection then still takes commands.
    async fn abor_after_interrupt_and_synch(&mut self) {
        self.write(&[INTERRUPT_AND_SYNCH, b"ABOR\r\n"].concat()).await;
        let reply = self.reply().await;
        assert!(reply.starts_with("226 "), "reply to ABOR behind IAC IP IAC DM: {reply:?}");
        self.command("NOOP", "200 Successfully did nothing").await;
    }
}

async fn connect(addr: &str) -> Client<TcpStream> {
    let mut client = Client {
        channel: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    assert_eq!(client.reply().await, "220 Welcome test");
    client
}

#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_telnet_interrupt_and_synch_is_answered() {
    start_server("127.0.0.1:2165", false).await;
    let mut client = connect("127.0.0.1:2165").await;
    client.login().await;
    client.abor_after_interrupt_and_synch().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_telnet_interrupt_and_synch_is_answered_over_tls() {
    start_server("127.0.0.1:2166", true).await;
    let mut client = connect("127.0.0.1:2166").await;
    client.command("AUTH TLS", "234 Upgrading to TLS").await;

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(CA).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let tcp = client.channel.into_inner();
    let handshake = TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("localhost").unwrap(), tcp);
    let tls = tokio::time::timeout(PATIENCE, handshake).await.expect("no TLS handshake in time").unwrap();
    let mut client = Client { channel: BufReader::new(tls) };

    client.login().await;
    client.abor_after_interrupt_and_synch().await;
}

impl Client<TcpStream> {
    /// Sends `bytes` as TCP urgent data: the urgent pointer marks their last byte.
    fn write_urgent(&self, bytes: &[u8]) {
        let sent = socket2::SockRef::from(self.channel.get_ref()).send_out_of_band(bytes).unwrap();
        assert_eq!(sent, bytes.len(), "urgent bytes sent");
    }
}

// Python's ftplib `abort()` sends the whole `ABOR\r\n` as urgent data. Without SO_OOBINLINE on the
// server's socket, the '\n' the urgent pointer marks is taken out of the stream and ABOR is never
// answered.
#[tokio::test(flavor = "multi_thread")]
async fn abor_sent_as_urgent_data_is_answered() {
    start_server("127.0.0.1:2167", false).await;
    let mut client = connect("127.0.0.1:2167").await;
    client.login().await;

    client.write_urgent(b"ABOR\r\n");
    let reply = client.reply().await;
    assert!(reply.starts_with("226 "), "reply to an urgent ABOR: {reply:?}");
    client.command("NOOP", "200 Successfully did nothing").await;
}

// lftp sends IAC IP IAC in band, the Synch's DM byte as urgent data, then ABOR. Without SO_OOBINLINE
// the DM is taken out of the stream and the IAC before it eats the A of ABOR.
#[tokio::test(flavor = "multi_thread")]
async fn abor_behind_an_urgent_telnet_synch_is_answered() {
    start_server("127.0.0.1:2168", false).await;
    let mut client = connect("127.0.0.1:2168").await;
    client.login().await;

    let (in_band, urgent) = INTERRUPT_AND_SYNCH.split_at(3);
    client.write(in_band).await;
    client.write_urgent(urgent);
    client.write(b"ABOR\r\n").await;
    let reply = client.reply().await;
    assert!(reply.starts_with("226 "), "reply to ABOR behind an urgent Synch: {reply:?}");
    client.command("NOOP", "200 Successfully did nothing").await;
}
