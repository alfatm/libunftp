#![allow(missing_docs)]

//! The data connection's protection level and working directory, as the client sets them with `PROT`
//! (RFC 2228) and `CWD` (RFC 959) around the commands that set up a data connection and transfer over it.

use libunftp::ServerBuilder;
use libunftp::options::{ActivePassiveMode, FtpsRequired};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use unftp_sbe_fs::Filesystem;

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/server.pem");
const KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/server.key");
const CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ftps/ca.pem");

/// Each test runs a server of its own, on an address no other test uses: a test process runs one test, and
/// a server another process runs ends with that process. These servers require TLS on the control and the
/// data channels, as an FTPS-only install sets them up.
const EPSV_REFUSED_ADDR: &str = "127.0.0.1:2190";
const PROT_C_ADDR: &str = "127.0.0.1:2197";
const PROT_P_EPSV_ADDR: &str = "127.0.0.1:2198";
/// This one requires TLS on both channels for every user but `anonymous`.
const ACCOUNTS_ADDR: &str = "127.0.0.1:2200";
const REST_ADDR: &str = "127.0.0.1:2201";

/// These have FTPS available but not required, and a passive port of their own. A test can then tell when
/// the server has taken its data connection: the port refuses connections from then on.
const RETR_CWD_ADDR: &str = "127.0.0.1:2191";
const RETR_CWD_PASSIVE: RangeInclusive<u16> = 2192..=2192;
const STOR_CWD_ADDR: &str = "127.0.0.1:2193";
const STOR_CWD_PASSIVE: RangeInclusive<u16> = 2194..=2194;
const PROT_P_ADDR: &str = "127.0.0.1:2195";
const PROT_P_PASSIVE: RangeInclusive<u16> = 2196..=2196;

/// The reply to a transfer command given without PROT P where data TLS is required (RFC 4217, section 10.2).
const PROT_SETTING_REFUSED: &str = "521 Data connection cannot be opened with this PROT setting";

/// How long a test waits for a reply or an event before it fails.
const PATIENCE: Duration = Duration::from_secs(5);

/// What the file `f` holds in the directories `a` and `b` of the servers' root.
const IN_A: &str = "the file in a";
const IN_B: &str = "the file in b";

/// The servers' root, the same for every test process.
fn root() -> PathBuf {
    std::env::temp_dir().join("libunftp-data-tls")
}

/// Writes `content` to `dir/f`, through a rename, so that a server another test process runs never reads
/// the file half written.
fn put_file(dir: &str, content: &str) {
    let dir = root().join(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let scratch = dir.join(format!("f.{}", std::process::id()));
    std::fs::write(&scratch, content).unwrap();
    std::fs::rename(scratch, dir.join("f")).unwrap();
}

/// Starts a server at `addr`, on a runtime of its own that outlives the test that starts it.
fn serve(addr: &'static str, required: FtpsRequired, passive_ports: Option<RangeInclusive<u16>>) {
    static FILES: Once = Once::new();
    FILES.call_once(|| {
        put_file("a", IN_A);
        put_file("b", IN_B);
    });
    let mut builder = ServerBuilder::new(Box::new(|| Filesystem::new(root()).unwrap()))
        .greeting("Welcome test")
        .ftps(CERTS, KEY)
        .active_passive_mode(ActivePassiveMode::ActiveAndPassive)
        .ftps_required(required, required);
    if let Some(ports) = passive_ports {
        builder = builder.passive_ports(ports);
    }
    let server = builder.build().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    std::thread::spawn(move || runtime.block_on(server.listen(addr)).unwrap());
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

fn tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(CA).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn tls(stream: TcpStream) -> tokio_rustls::client::TlsStream<TcpStream> {
    let handshake = tls_connector().connect(ServerName::try_from("localhost").unwrap(), stream);
    tokio::time::timeout(PATIENCE, handshake).await.expect("no TLS handshake in time").unwrap()
}

async fn read_to_end(mut stream: impl AsyncRead + Unpin) -> String {
    let mut content = String::new();
    let read = tokio::time::timeout(PATIENCE, stream.read_to_string(&mut content)).await;
    read.expect("the data connection did not end in time").unwrap();
    content
}

/// A logged-in control connection that reads replies a line at a time.
struct Client {
    control: BufReader<Box<dyn Stream>>,
    server: SocketAddr,
}

impl Client {
    async fn connect(addr: &str) -> (TcpStream, SocketAddr) {
        let mut connected = TcpStream::connect(addr).await;
        let deadline = Instant::now() + PATIENCE;
        while connected.is_err() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
            connected = TcpStream::connect(addr).await;
        }
        let stream = connected.unwrap_or_else(|err| panic!("could not connect to the test server: {err}"));
        let server = stream.peer_addr().unwrap();
        (stream, server)
    }

    /// Logs in over a plain control connection.
    async fn login(addr: &str) -> Client {
        let (stream, server) = Client::connect(addr).await;
        let mut client = Client {
            control: BufReader::new(Box::new(stream)),
            server,
        };
        assert_eq!(client.reply().await, "220 Welcome test");
        client.log_in().await;
        client
    }

    /// Secures the control connection with `AUTH TLS`, then logs in.
    async fn login_over_tls(addr: &str) -> Client {
        let (stream, server) = Client::connect(addr).await;
        let mut plain = BufReader::new(stream);
        assert_eq!(read_reply(&mut plain).await, "220 Welcome test");
        plain.write_all(b"AUTH TLS\r\n").await.unwrap();
        assert_eq!(read_reply(&mut plain).await, "234 Upgrading to TLS");
        // Nothing follows the 234 until the handshake, so the reader holds nothing more.
        let mut client = Client {
            control: BufReader::new(Box::new(tls(plain.into_inner()).await)),
            server,
        };
        client.log_in().await;
        client
    }

    async fn log_in(&mut self) {
        self.command("USER test", "331 Password Required").await;
        self.command("PASS test", "230 User logged in, proceed").await;
        self.command("PBSZ 0", "200 OK").await;
    }

    async fn send(&mut self, command: &str) {
        self.control.write_all(format!("{command}\r\n").as_bytes()).await.unwrap();
        self.control.flush().await.unwrap();
    }

    /// The next reply line, without its line break.
    async fn reply(&mut self) -> String {
        read_reply(&mut self.control).await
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
        let nums: Vec<u16> = body.split(',').map(|s| s.trim().parse().unwrap()).collect();
        SocketAddr::new(self.server.ip(), nums[4] * 256 + nums[5])
    }

    /// Sends EPSV and returns the address its reply names (RFC 2428, section 3).
    async fn epsv(&mut self) -> SocketAddr {
        self.send("EPSV").await;
        let reply = self.reply().await;
        assert!(reply.starts_with("229 Entering Extended Passive Mode"), "unexpected reply {reply:?}");
        let port = reply.split("|||").nth(1).and_then(|rest| rest.split('|').next()).unwrap().parse().unwrap();
        SocketAddr::new(self.server.ip(), port)
    }
}

/// The next reply line on `control`, without its line break.
async fn read_reply(control: &mut (impl AsyncBufReadExt + Unpin)) -> String {
    let mut line = String::new();
    let read = tokio::time::timeout(PATIENCE, control.read_line(&mut line)).await;
    read.expect("no reply in time").unwrap();
    line.trim_end_matches("\r\n").to_owned()
}

/// Waits until the server has taken the data connection the client opened to the passive port `addr`:
/// the port's listener, the only one on it, closes once the server has done so, and refuses connections
/// from then on.
async fn wait_until_taken(addr: SocketAddr) {
    let deadline = Instant::now() + PATIENCE;
    while TcpStream::connect(addr).await.is_ok() {
        assert!(Instant::now() < deadline, "the server did not take the data connection to {addr} in time");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// With TLS required on the data channel, no command sets up a data connection while PROT P is not in
// force: EPSV and PORT are refused as PASV is, with 534 "Request denied for policy reasons" (RFC 2228,
// section 3), so that no transfer runs over a plain data connection. A transfer command is refused with 521,
// RFC 4217's reply for a PROT setting the server does not accept for it.
#[tokio::test(flavor = "current_thread")]
async fn epsv_and_port_without_prot_p_are_refused_where_data_tls_is_required() {
    serve(EPSV_REFUSED_ADDR, FtpsRequired::All, None);
    let mut client = Client::login_over_tls(EPSV_REFUSED_ADDR).await;
    let refused = "534 A TLS connection is required on the data channel";
    client.command("EPSV", refused).await;
    client.command("PORT 127,0,0,1,4,1", refused).await;
    client.command("PASV", refused).await;
    client.command("RETR /a/f", PROT_SETTING_REFUSED).await;
}

// With TLS required on the data channel for accounts, a user other than anonymous gets no data connection
// and no transfer while PROT P is not in force, even over a TLS control channel, which protects no data.
// Anonymous still moves data in the clear.
#[tokio::test(flavor = "current_thread")]
async fn accounts_need_prot_p_and_anonymous_does_not_where_data_tls_is_required_for_accounts() {
    serve(ACCOUNTS_ADDR, FtpsRequired::Accounts, None);
    let mut client = Client::login_over_tls(ACCOUNTS_ADDR).await;
    let refused = "534 A TLS connection is required on the data channel";
    client.command("EPSV", refused).await;
    client.command("PORT 127,0,0,1,4,1", refused).await;
    client.command("PASV", refused).await;
    client.command("RETR /a/f", PROT_SETTING_REFUSED).await;
    client.command("PROT C", "534 Cannot downgrade the data channel, TLS enforced.").await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    client.epsv().await;

    let (stream, server) = Client::connect(ACCOUNTS_ADDR).await;
    let mut anonymous = Client {
        control: BufReader::new(Box::new(stream)),
        server,
    };
    assert_eq!(anonymous.reply().await, "220 Welcome test");
    anonymous.command("USER anonymous", "331 Password Required").await;
    anonymous.command("PASS anonymous", "230 User logged in, proceed").await;
    let addr = anonymous.pasv().await;
    anonymous.command("RETR /a/f", "150 Sending data").await;
    let data = TcpStream::connect(addr).await.unwrap();
    assert_eq!(read_to_end(data).await, IN_A);
    assert_eq!(anonymous.reply().await, "226 Successfully sent");
}

// A REST offset applies only to the transfer command right after it (RFC 959, section 4.1.3), refused or
// not: a RETR refused for want of PROT P ends it, and the next RETR sends the whole file.
#[tokio::test(flavor = "current_thread")]
async fn a_transfer_refused_for_want_of_prot_p_ends_the_rest_offset() {
    serve(REST_ADDR, FtpsRequired::All, None);
    let mut client = Client::login_over_tls(REST_ADDR).await;
    client.command("REST 4", "350 Restarting at 4. Now send STORE or RETRIEVE.").await;
    client.command("RETR /a/f", PROT_SETTING_REFUSED).await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    let addr = client.epsv().await;
    client.command("RETR /a/f", "150 Sending data").await;
    let data = TcpStream::connect(addr).await.unwrap();
    assert_eq!(read_to_end(tls(data).await).await, IN_A);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// With TLS required on the data channel, the client cannot lower the protection level once PROT P is in
// force: PROT C is refused with 534, as CCC is on the control channel. A data connection the client opens
// after it is secured, and the transfer runs over TLS.
#[tokio::test(flavor = "current_thread")]
async fn prot_c_after_pasv_is_refused_where_data_tls_is_required() {
    serve(PROT_C_ADDR, FtpsRequired::All, None);
    let mut client = Client::login_over_tls(PROT_C_ADDR).await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    let addr = client.pasv().await;
    client.command("PROT C", "534 Cannot downgrade the data channel, TLS enforced.").await;
    let data = TcpStream::connect(addr).await.unwrap();
    client.command("RETR /a/f", "150 Sending data").await;
    assert_eq!(read_to_end(tls(data).await).await, IN_A);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// The FTPS-only path itself: PROT P, then EPSV, carries a download over TLS.
#[tokio::test(flavor = "current_thread")]
async fn prot_p_and_epsv_carry_a_download_where_data_tls_is_required() {
    serve(PROT_P_EPSV_ADDR, FtpsRequired::All, None);
    let mut client = Client::login_over_tls(PROT_P_EPSV_ADDR).await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    let addr = client.epsv().await;
    client.command("RETR /a/f", "150 Sending data").await;
    let data = TcpStream::connect(addr).await.unwrap();
    assert_eq!(read_to_end(tls(data).await).await, IN_A);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// A transfer runs in the working directory in force when the client gives the transfer command, not the one
// in force when it opened the data connection: RFC 959 resolves the command's pathname against the current
// directory, which CWD changed in between.
#[tokio::test(flavor = "current_thread")]
async fn retr_reads_from_the_directory_changed_to_after_the_data_connection_opened() {
    serve(RETR_CWD_ADDR, FtpsRequired::None, Some(RETR_CWD_PASSIVE));
    let mut client = Client::login(RETR_CWD_ADDR).await;
    client.command("CWD /a", "250 Successfully changed working directory").await;
    let addr = client.pasv().await;
    let data = TcpStream::connect(addr).await.unwrap();
    wait_until_taken(addr).await;
    client.command("CWD /b", "250 Successfully changed working directory").await;
    client.command("RETR f", "150 Sending data").await;
    assert_eq!(read_to_end(data).await, IN_B);
    assert_eq!(client.reply().await, "226 Successfully sent");
}

// The same for an upload: STOR writes into the directory changed to after the data connection opened.
#[tokio::test(flavor = "current_thread")]
async fn stor_writes_into_the_directory_changed_to_after_the_data_connection_opened() {
    let name = format!("stored-{}.txt", std::process::id());
    let (in_a, in_b) = (root().join("a").join(&name), root().join("b").join(&name));
    let _ = std::fs::remove_file(&in_a);
    let _ = std::fs::remove_file(&in_b);

    serve(STOR_CWD_ADDR, FtpsRequired::None, Some(STOR_CWD_PASSIVE));
    let mut client = Client::login(STOR_CWD_ADDR).await;
    client.command("CWD /a", "250 Successfully changed working directory").await;
    let addr = client.pasv().await;
    let mut data = TcpStream::connect(addr).await.unwrap();
    wait_until_taken(addr).await;
    client.command("CWD /b", "250 Successfully changed working directory").await;
    client.command(&format!("STOR {name}"), "150 Ready to receive data").await;
    data.write_all(b"uploaded").await.unwrap();
    data.shutdown().await.unwrap();
    assert_eq!(client.reply().await, "226 File successfully written");

    let stored = std::fs::read_to_string(&in_b);
    let misplaced = in_a.exists();
    let _ = std::fs::remove_file(&in_a);
    let _ = std::fs::remove_file(&in_b);
    assert_eq!(stored.ok().as_deref(), Some("uploaded"), "the upload is not in the directory changed to");
    assert!(!misplaced, "the upload went to the directory in force as the data connection opened");
}

// A data connection is never less protected than the transfer command was given under: PROT P after the
// data connection opened secures it, since the server takes the TLS handshake only once it has the command.
#[tokio::test(flavor = "current_thread")]
async fn prot_p_after_the_data_connection_opened_secures_the_transfer() {
    serve(PROT_P_ADDR, FtpsRequired::None, Some(PROT_P_PASSIVE));
    let mut client = Client::login(PROT_P_ADDR).await;
    let addr = client.pasv().await;
    let data = TcpStream::connect(addr).await.unwrap();
    wait_until_taken(addr).await;
    client.command("PROT P", "200 PROT OK. Securing data channel").await;
    client.command("RETR /a/f", "150 Sending data").await;
    assert_eq!(read_to_end(tls(data).await).await, IN_A);
    assert_eq!(client.reply().await, "226 Successfully sent");
}
