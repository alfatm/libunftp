#![allow(missing_docs)]

//! A storage backend's refusal as the FTP client sees it: the reply code of the refusal's kind, and the
//! text the backend set on it with `Error::with_reply_text`, whichever command and channel carried it.
//!
//! The backend here refuses by file name, and serves every other name, so each refusal is checked next
//! to the same command succeeding.

pub mod common;

use async_trait::async_trait;
use common::{TestAuthenticator, tcp_pasv_connect};
use libunftp::ServerBuilder;
use std::fmt::Debug;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use unftp_core::auth::DefaultUser;
use unftp_core::storage::{Error, ErrorKind, Fileinfo, Metadata, Result, StorageBackend};

const ADDR: &str = "127.0.0.1:2164";

/// How long a test waits for a reply or for the data connection to close before it fails.
const PATIENCE: Duration = Duration::from_secs(5);

/// `list` refuses directories whose name starts with this as too large to list.
const HUGE: &str = "huge";

/// The text the backend sets on its refusal of a [`HUGE`] directory.
const TOO_LARGE: &str = "too many entries to list";

/// `metadata`, `get` and `get_into` refuse files whose name starts with this as held by another client.
const LOCKED: &str = "locked";

/// The text the backend sets on its refusal of a [`LOCKED`] file.
const HOLDER: &str = "locked by Olga";

/// `get` serves files whose name starts with this through a reader that sends [`CONTENT`], then fails
/// with the refusal of a [`LOCKED`] file carried inside its I/O error, as when another client takes the
/// file during the download.
const SEIZED: &str = "seized";

/// The one entry every listing the backend does not refuse holds.
const ENTRY: &str = "entry.txt";

/// What `RETR` of a file the backend does not refuse receives.
const CONTENT: &str = "content";

#[derive(Debug)]
struct Meta;

impl Metadata for Meta {
    fn len(&self) -> u64 {
        CONTENT.len() as u64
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

fn named(path: &Path, prefix: &str) -> bool {
    path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(prefix))
}

fn locked() -> Error {
    Error::from(ErrorKind::TransientFileNotAvailable).with_reply_text(HOLDER)
}

/// A reader that fails every read with the refusal of a [`LOCKED`] file, carried inside the I/O error.
struct LockedReader;

impl AsyncRead for LockedReader {
    fn poll_read(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::Error::other(locked())))
    }
}

#[derive(Debug)]
struct RefusingStorage;

#[async_trait]
impl StorageBackend<DefaultUser> for RefusingStorage {
    type Metadata = Meta;

    fn supported_features(&self) -> u32 {
        0
    }

    async fn metadata<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<Self::Metadata> {
        if named(path.as_ref(), LOCKED) {
            return Err(locked());
        }
        Ok(Meta)
    }

    async fn list<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        if named(path.as_ref(), HUGE) {
            return Err(Error::from(ErrorKind::ExceededStorageAllocationError).with_reply_text(TOO_LARGE));
        }
        Ok(vec![Fileinfo {
            path: path.as_ref().join(ENTRY),
            metadata: Meta,
        }])
    }

    async fn get<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P, _start_pos: u64) -> Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        if named(path.as_ref(), LOCKED) {
            return Err(locked());
        }
        let content = Cursor::new(CONTENT.as_bytes().to_vec());
        if named(path.as_ref(), SEIZED) {
            return Ok(Box::new(content.chain(LockedReader)));
        }
        Ok(Box::new(content))
    }

    async fn put<P: AsRef<Path> + Send + Debug, R: AsyncRead + Send + Sync + Unpin + 'static>(
        &self,
        _user: &DefaultUser,
        _input: R,
        _path: P,
        _start_pos: u64,
    ) -> Result<u64> {
        Err(Error::from(ErrorKind::PermissionDenied))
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

    async fn cwd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> Result<()> {
        Ok(())
    }
}

/// Starts the server once, on a runtime of its own, so it outlives the runtime of the test that started it.
fn start_server() {
    static SERVER: Once = Once::new();
    SERVER.call_once(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let server = ServerBuilder::new(Box::new(|| RefusingStorage))
            .authenticator(Arc::new(TestAuthenticator {}))
            .greeting("Welcome test")
            .build()
            .unwrap();
        std::thread::Builder::new()
            .name("refusals-server".into())
            .spawn(move || runtime.block_on(server.listen(ADDR)).unwrap())
            .unwrap();
    });
}

/// A logged-in control connection that reads replies a line at a time.
struct Client {
    replies: BufReader<OwnedReadHalf>,
    commands: OwnedWriteHalf,
}

impl Client {
    async fn login() -> Client {
        start_server();
        let mut connected = TcpStream::connect(ADDR).await;
        for _ in 0..3 {
            if connected.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::new(1, 0)).await;
            connected = TcpStream::connect(ADDR).await;
        }
        let stream = connected.unwrap_or_else(|err| panic!("could not connect to the test server: {err}"));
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
        let reply = self.reply().await;
        assert!(reply.starts_with("227 Entering Passive Mode"), "unexpected reply {reply:?}");
        let body = reply.split_once('(').and_then(|(_, rest)| rest.split_once(')')).unwrap().0;
        let nums: Vec<u8> = body.split(',').map(|s| s.trim().parse().unwrap()).collect();
        let port = u16::from(nums[4]) * 256 + u16::from(nums[5]);
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3])), port)
    }

    /// Sends a transfer `command` on a fresh passive data connection: returns what the data connection
    /// carried and the final reply.
    async fn transfer(&mut self, command: &str) -> (String, String) {
        let addr = self.pasv().await;
        self.send(command).await;
        let preliminary = self.reply().await;
        assert!(preliminary.starts_with("150 "), "reply to {command}: {preliminary:?}");
        let mut data = tcp_pasv_connect(addr).await.unwrap();
        let mut received = String::new();
        let read = tokio::time::timeout(PATIENCE, data.read_to_string(&mut received)).await;
        read.expect("the data connection was not closed in time").unwrap();
        (received, self.reply().await)
    }
}

// The default `StorageBackend::nlst` builds on `list`; a refusal of `list` must reach the client with its
// own code and text, as it does for LIST, and not as the `550` lftp reads as an empty directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlst_of_a_directory_the_backend_refuses_answers_its_552() {
    let mut client = Client::login().await;

    let (listed, reply) = client.transfer("NLST dir").await;
    assert_eq!(listed, format!("{ENTRY}\r\n"));
    assert_eq!(reply, "226 Listed the directory");

    let (listed, reply) = client.transfer(&format!("NLST {HUGE}")).await;
    assert_eq!(listed, "");
    assert_eq!(reply, format!("552 {TOO_LARGE}"));
}

// LIST hands the backend's refusal of `list` to the client as it is, code and text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_of_a_directory_the_backend_refuses_answers_its_552() {
    let mut client = Client::login().await;

    let (listed, reply) = client.transfer("LIST dir").await;
    assert!(listed.ends_with(&format!(" {ENTRY}\r\n")), "unexpected listing {listed:?}");
    assert_eq!(reply, "226 Listed the directory");

    let (listed, reply) = client.transfer(&format!("LIST {HUGE}")).await;
    assert_eq!(listed, "");
    assert_eq!(reply, format!("552 {TOO_LARGE}"));
}

// A file another client holds is a transient refusal (`450`), and the backend's text names the holder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retr_of_a_file_the_backend_refuses_answers_its_code_and_text() {
    let mut client = Client::login().await;

    let (received, reply) = client.transfer("RETR free.txt").await;
    assert_eq!(received, CONTENT);
    assert_eq!(reply, "226 Successfully sent");

    let (received, reply) = client.transfer(&format!("RETR {LOCKED}.txt")).await;
    assert_eq!(received, "");
    assert_eq!(reply, format!("450 {HOLDER}"));
}

// A backend's reader can refuse only through an I/O error, so it carries its refusal inside one; the
// client is answered with that refusal's code and text, as when `get` refuses, not with `451 Local error`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retr_whose_reader_the_backend_refuses_answers_its_code_and_text() {
    let mut client = Client::login().await;

    let (received, reply) = client.transfer(&format!("RETR {SEIZED}.txt")).await;
    assert_eq!(received, CONTENT);
    assert_eq!(reply, format!("450 {HOLDER}"));
}

// MLST answers on the control channel; its refusal carries the backend's kind and text as RETR's does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mlst_of_a_file_the_backend_refuses_answers_its_code_and_text() {
    let mut client = Client::login().await;

    client.command("MLST free.txt", "250- Listing").await;
    let facts = client.reply().await;
    assert!(facts.starts_with(" type=file;"), "unexpected facts {facts:?}");
    assert_eq!(client.reply().await, "250 End");

    client.command(&format!("MLST {LOCKED}.txt"), &format!("450 {HOLDER}")).await;
}

// STAT with a path lists over the control channel; the backend's refusal of that listing keeps its kind
// and text, rather than turning into a `451` local error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stat_of_a_directory_the_backend_refuses_answers_its_552() {
    let mut client = Client::login().await;

    client.send("STAT dir").await;
    let listed = client.reply().await;
    assert!(listed.starts_with("200 ") && listed.ends_with(ENTRY), "unexpected reply {listed:?}");

    client.command(&format!("STAT {HUGE}"), &format!("552 {TOO_LARGE}")).await;
}
