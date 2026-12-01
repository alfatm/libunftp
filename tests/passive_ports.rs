#![allow(missing_docs)]

//! What a session's passive ports hold in the legacy listener mode, as an internet-facing server with a
//! small passive port range sees it: a session holds one port at a time, whatever its client sends or
//! fails to read, and none once it has ended.
//!
//! Each test starts a server of its own, on a control port the system picks, in the test's own runtime:
//! nextest runs each test in a process of its own, and a server on a fixed address shared by the tests
//! would be bound by one process only, so that a client could reach another process's server. The passive
//! ranges are fixed, one per test, as the port a test checks must be the only one its server hands out.

pub mod common;

use common::TestAuthenticator;
use libunftp::ServerBuilder;
use libunftp::options::ActivePassiveMode;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use unftp_sbe_fs::Filesystem;

/// How long a test waits for a reply or an event before it fails.
const PATIENCE: Duration = Duration::from_secs(5);

/// The settings a test's server differs in.
#[derive(Clone)]
struct Settings {
    passive_ports: RangeInclusive<u16>,
    idle_session_secs: Option<u64>,
    help_text: Option<Vec<String>>,
    // Whether each session binds its passive ports through a [`FailingSecondBind`].
    second_bind_fails: bool,
}

impl Settings {
    fn passive_ports(passive_ports: RangeInclusive<u16>) -> Self {
        Settings {
            passive_ports,
            idle_session_secs: None,
            help_text: None,
            second_bind_fails: false,
        }
    }
}

/// Starts a server for the calling test, in its runtime, and returns its control address. The server
/// serves each control connection as `listen` does in the legacy listener mode, with active mode enabled
/// beside passive mode.
async fn serve(settings: Settings) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let settings = settings.clone();
            let root = std::env::temp_dir();
            let mut builder = ServerBuilder::new(Box::new(move || Filesystem::new(root.clone()).unwrap()))
                .authenticator(Arc::new(TestAuthenticator {}))
                .greeting("Welcome test")
                .active_passive_mode(ActivePassiveMode::ActiveAndPassive)
                .passive_ports(settings.passive_ports);
            if let Some(secs) = settings.idle_session_secs {
                builder = builder.idle_session_timeout(secs);
            }
            if let Some(lines) = settings.help_text {
                builder = builder.help_text(lines);
            }
            if settings.second_bind_fails {
                builder = builder.binder(FailingSecondBind::default());
            }
            tokio::spawn(builder.build().unwrap().service(stream));
        }
    });
    addr
}

/// Binds a session's first passive port to the first port of the range, and fails every bind after it,
/// as a binder whose port another process took in between would.
#[derive(Debug, Default)]
struct FailingSecondBind {
    binds: u32,
}

#[async_trait::async_trait]
impl libunftp::options::Binder for FailingSecondBind {
    async fn bind(&mut self, local_addr: IpAddr, passive_ports: RangeInclusive<u16>) -> std::io::Result<TcpSocket> {
        self.binds += 1;
        if self.binds > 1 {
            return Err(std::io::ErrorKind::AddrInUse.into());
        }
        let socket = TcpSocket::new_v4()?;
        socket.set_reuseaddr(true)?;
        socket.bind(SocketAddr::new(local_addr, *passive_ports.start()))?;
        Ok(socket)
    }
}

/// A logged-in control connection that reads replies a line at a time.
struct Client {
    replies: BufReader<OwnedReadHalf>,
    commands: OwnedWriteHalf,
}

impl Client {
    async fn login(addr: SocketAddr) -> Client {
        Client::login_on(TcpStream::connect(addr).await.unwrap()).await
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

    /// The next reply line, without its line break. Fails once the server has closed the connection.
    async fn reply(&mut self) -> String {
        let mut line = String::new();
        let read = tokio::time::timeout(PATIENCE, self.replies.read_line(&mut line)).await;
        let read = read.expect("no reply in time").unwrap();
        assert_ne!(read, 0, "the server closed the control connection");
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
    let addr = serve(Settings::passive_ports(2231..=2232)).await;
    let mut client = Client::login(addr).await;

    let mut ports = Vec::new();
    for _ in 0..10 {
        ports.push(client.pasv().await.port());
    }
    let last = *ports.last().unwrap();
    for &port in ports.iter().filter(|&&port| port != last) {
        assert_refused(port).await;
    }

    let mut other = Client::login(addr).await;
    assert_ne!(other.pasv().await.port(), last);
}

// A PASV closes the port the session holds before it binds the next one, so a range of a single port serves
// a session's second PASV: it is answered with that same port, which then carries the transfer.
#[tokio::test(flavor = "current_thread")]
async fn a_range_of_one_port_serves_a_sessions_second_pasv() {
    const PORT: u16 = 2238;
    const CONTENT: &str = "carried by the second PASV's port";
    let name = format!("libunftp-passive-ports-{}.txt", std::process::id());
    let file = std::env::temp_dir().join(&name);
    std::fs::write(&file, CONTENT).unwrap();
    let addr = serve(Settings::passive_ports(PORT..=PORT)).await;
    let mut client = Client::login(addr).await;

    assert_eq!(client.pasv().await.port(), PORT);
    let data_addr = client.pasv().await;
    assert_eq!(data_addr.port(), PORT);
    let mut data = TcpStream::connect(data_addr).await.unwrap();
    client.command(&format!("RETR {name}"), "150 Sending data").await;
    let mut received = String::new();
    let read = tokio::time::timeout(PATIENCE, data.read_to_string(&mut received)).await;
    read.expect("the transfer did not end in time").unwrap();
    assert_eq!(client.reply().await, "226 Successfully sent");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(received, CONTENT);
}

// The PORT that sets up the next data connection closes the passive port the PASV before it opened, as a
// PASV does: a connection to that port is refused, and the server connects to the address the PORT names.
#[tokio::test(flavor = "current_thread")]
async fn a_port_after_a_pasv_closes_the_passive_port() {
    let addr = serve(Settings::passive_ports(2240..=2240)).await;
    let mut client = Client::login(addr).await;
    let active = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let active_port = active.local_addr().unwrap().port();

    let passive_port = client.pasv().await.port();
    client
        .command(
            &format!("PORT 127,0,0,1,{},{}", active_port >> 8, active_port & 0xff),
            "200 PORT command successful",
        )
        .await;
    assert_refused(passive_port).await;
    let accepted = tokio::time::timeout(PATIENCE, active.accept()).await;
    accepted.expect("the server did not connect to the PORT address in time").unwrap();
}

// A PASV closes the port the session holds before it binds the next one, and with it the task that would
// have given up that port's data connection once its wait ran out. When the bind then fails, no new data
// connection replaces the old one, so the PASV gives it up itself: a RETR queued for it gets its 425, once,
// ahead of the PASV's own refusal, and the session goes on with no transfer left waiting.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_pasv_gives_up_the_transfer_waiting_for_the_port_it_closed() {
    const PORT: u16 = 2241;
    let addr = serve(Settings {
        second_bind_fails: true,
        ..Settings::passive_ports(PORT..=PORT)
    })
    .await;
    let mut client = Client::login(addr).await;

    assert_eq!(client.pasv().await.port(), PORT);
    client.command("RETR never-connected.txt", "150 Sending data").await;
    client.send("PASV").await;
    assert_eq!(client.reply().await, "425 Can't open data connection", "the RETR's reply");
    assert_eq!(client.reply().await, "425 No data connection established", "the PASV's reply");
    assert_refused(PORT).await;
    client.command("NOOP", "200 Successfully did nothing").await;
}

// A session's passive port is closed as the session ends, before the client reads the end of its
// control connection, rather than waiting for its client until the accept timeout runs out.
#[tokio::test(flavor = "current_thread")]
async fn a_passive_port_closes_with_its_session() {
    let addr = serve(Settings::passive_ports(2234..=2234)).await;
    let mut client = Client::login(addr).await;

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
// port that reply names would wait for its client only once the reply is written. Once the write has made
// no progress for the idle session timeout, the server closes the control connection, which the client's
// next write finds reset, and the session's port with it, so neither port of the range listens any more.
#[tokio::test(flavor = "current_thread")]
async fn a_client_that_reads_no_reply_cannot_hold_a_passive_port() {
    const PORTS: RangeInclusive<u16> = 2236..=2237;
    const IDLE_SECS: u64 = 1;
    let addr = serve(Settings {
        idle_session_secs: Some(IDLE_SECS),
        ..Settings::passive_ports(PORTS)
    })
    .await;
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let client = Client::login_on(socket.connect(addr).await.unwrap()).await;

    let Client { replies, mut commands } = client;
    let pasvs = "PASV\r\n".repeat(1000);
    let flood = tokio::spawn(async move { while commands.write_all(pasvs.as_bytes()).await.is_ok() {} });
    let bound = Duration::from_secs(IDLE_SECS) + PATIENCE;
    let ended = tokio::time::timeout(bound, flood).await;
    ended.expect("the server kept the control connection of a client that reads no reply").unwrap();
    for port in PORTS {
        assert_refused(port).await;
    }
    drop(replies);
}

// A write of replies is bounded by the time it makes no progress, not by its length: a client that reads a
// long reply slowly but steadily, over several times the idle session timeout, gets all of it, and its
// session goes on. The reply is a HELP text of some megabytes, beyond what the connection's buffers hold;
// the client reads it a piece at a time with a pause after each, as a client on a slow link would.
#[tokio::test(flavor = "current_thread")]
async fn a_slow_but_steady_reader_of_a_long_reply_is_not_cut_off() {
    const IDLE_SECS: u64 = 1;
    const LINES: usize = 100_000;
    const LINES_A_READ: usize = 200;
    const PAUSE: Duration = Duration::from_millis(5);
    let mut help_text = vec!["x".repeat(80); LINES - 1];
    help_text.push("the end".to_owned());
    let addr = serve(Settings {
        idle_session_secs: Some(IDLE_SECS),
        help_text: Some(help_text),
        ..Settings::passive_ports(2239..=2239)
    })
    .await;
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    let mut client = Client::login_on(socket.connect(addr).await.unwrap()).await;

    client.send("HELP").await;
    let started = tokio::time::Instant::now();
    let mut lines = vec![client.reply().await];
    while !lines.last().unwrap().starts_with("214 ") {
        if lines.len() % LINES_A_READ == 0 {
            tokio::time::sleep(PAUSE).await;
        }
        lines.push(client.reply().await);
    }
    let took = started.elapsed();
    assert_eq!(lines.len(), LINES);
    assert_eq!(lines.last().unwrap(), "214 the end");
    assert!(
        took > Duration::from_secs(2 * IDLE_SECS),
        "the reply took {took:?} to read, too little to tell a bound on progress from one on the write's length"
    );
    client.command("NOOP", "200 Successfully did nothing").await;
}
