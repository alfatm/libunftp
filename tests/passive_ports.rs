#![allow(missing_docs)]

//! What a session's passive ports hold in the legacy listener mode, as an internet-facing server with a
//! small passive port range sees it: a session holds one port at a time, whatever its client sends or
//! fails to read, and none once it has ended.

pub mod common;

use common::TestAuthenticator;
use libunftp::ServerBuilder;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::{Arc, Once};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use unftp_sbe_fs::Filesystem;

/// A server whose passive range holds two ports: a session that set up one can set up the next on the
/// other, and a second session finds a port only if the first holds no more than one.
const REPLACING_ADDR: &str = "127.0.0.1:2230";
const REPLACING_PORTS: RangeInclusive<u16> = 2231..=2232;

/// A server whose passive range holds one port, for the test that ends a session holding it.
const CLOSING_ADDR: &str = "127.0.0.1:2233";
const CLOSING_PORTS: RangeInclusive<u16> = 2234..=2234;

/// A server closing a session idle for a second, with a passive range of two ports, for the test whose
/// client reads no reply.
const DEAF_ADDR: &str = "127.0.0.1:2235";
const DEAF_PORTS: RangeInclusive<u16> = 2236..=2237;
const DEAF_IDLE_SECS: u64 = 1;

/// How long a test waits for a reply or an event before it fails.
const PATIENCE: Duration = Duration::from_secs(5);

async fn run(addr: &'static str, passive_ports: RangeInclusive<u16>, idle_session_secs: Option<u64>) {
    let root = std::env::temp_dir();
    let mut builder = ServerBuilder::new(Box::new(move || Filesystem::new(root.clone()).unwrap()))
        .authenticator(Arc::new(TestAuthenticator {}))
        .greeting("Welcome test")
        .passive_ports(passive_ports);
    if let Some(secs) = idle_session_secs {
        builder = builder.idle_session_timeout(secs);
    }
    let server = builder.build().unwrap();
    server.listen(addr).await.unwrap();
}

/// Starts the servers once, on a multi-threaded runtime of their own, so that they outlive the test that
/// starts them.
fn initialize() {
    static SERVERS: Once = Once::new();
    SERVERS.call_once(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        std::thread::spawn(move || {
            runtime.block_on(async {
                tokio::join!(
                    run(REPLACING_ADDR, REPLACING_PORTS, None),
                    run(CLOSING_ADDR, CLOSING_PORTS, None),
                    run(DEAF_ADDR, DEAF_PORTS, Some(DEAF_IDLE_SECS)),
                );
            })
        });
    });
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

/// A logged-in control connection that reads replies a line at a time.
struct Client {
    replies: BufReader<OwnedReadHalf>,
    commands: OwnedWriteHalf,
}

impl Client {
    async fn login(addr: &str) -> Client {
        Client::login_on(connect(addr).await).await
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

    /// Sends PASV and returns the address its reply names.
    async fn pasv(&mut self) -> SocketAddr {
        self.send("PASV").await;
        let reply = self.reply().await;
        assert!(reply.starts_with("227 Entering Passive Mode"), "unexpected reply {reply:?}");
        let body = reply.split_once('(').and_then(|(_, rest)| rest.split_once(')')).unwrap().0;
        let nums: Vec<u8> = body.split(',').map(|s| s.trim().parse().unwrap()).collect();
        let port = u16::from(nums[4]) * 256 + u16::from(nums[5]);
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3])), port)
    }
}

/// Asserts that nothing listens on `port` of the loopback any more.
async fn assert_refused(port: u16) {
    let connected = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await;
    let refused = connected.map(|_| ()).map_err(|err| err.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::ConnectionRefused), "port {port} still listens");
}

// Each PASV closes the port the one before it opened, before the client is told of the new one, so a
// session holds one port however often it sends PASV: every PASV finds a port in a range of two, a
// connection to a replaced port is refused, and a second session still gets the other port.
#[tokio::test(flavor = "current_thread")]
async fn a_session_holds_one_passive_port_however_many_pasv_it_sends() {
    initialize();
    let mut client = Client::login(REPLACING_ADDR).await;

    let mut ports = Vec::new();
    for _ in 0..10 {
        ports.push(client.pasv().await.port());
    }
    let last = *ports.last().unwrap();
    for &port in ports.iter().filter(|&&port| port != last) {
        assert_refused(port).await;
    }

    let mut other = Client::login(REPLACING_ADDR).await;
    assert_ne!(other.pasv().await.port(), last);
}

// A session's passive port is closed as the session ends, before the client reads the end of its
// control connection, rather than waiting for its client until the accept timeout runs out.
#[tokio::test(flavor = "current_thread")]
async fn a_passive_port_closes_with_its_session() {
    initialize();
    let mut client = Client::login(CLOSING_ADDR).await;

    let port = client.pasv().await.port();
    client.command("QUIT", "221 Bye!").await;
    let mut rest = String::new();
    let read = tokio::time::timeout(PATIENCE, client.replies.read_to_string(&mut rest)).await;
    read.expect("the control connection was not closed in time").unwrap();
    assert_eq!(rest, "");
    assert_refused(port).await;
}

// A client that reads no reply cannot hold a passive port for good. This one sends PASV after PASV without
// reading, with a small receive buffer, until the server's write of a 227 blocks on the full connection; the
// port that reply names would wait for its client only once the reply is written. The write is bounded by
// the idle session timeout: the server then closes the control connection, which the client's next write
// finds reset, and the session's port with it, so neither port of the range listens any more.
#[tokio::test(flavor = "current_thread")]
async fn a_client_that_reads_no_reply_cannot_hold_a_passive_port() {
    initialize();
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut connected = socket.connect(DEAF_ADDR.parse().unwrap()).await;
    for _ in 0..3 {
        if connected.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::new(1, 0)).await;
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        connected = socket.connect(DEAF_ADDR.parse().unwrap()).await;
    }
    let client = Client::login_on(connected.unwrap()).await;

    let Client { replies, mut commands } = client;
    let pasvs = "PASV\r\n".repeat(1000);
    let flood = tokio::spawn(async move { while commands.write_all(pasvs.as_bytes()).await.is_ok() {} });
    let bound = Duration::from_secs(DEAF_IDLE_SECS) + PATIENCE;
    let ended = tokio::time::timeout(bound, flood).await;
    ended.expect("the server kept the control connection of a client that reads no reply").unwrap();
    for port in DEAF_PORTS {
        assert_refused(port).await;
    }
    drop(replies);
}
