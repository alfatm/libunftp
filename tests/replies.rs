#![allow(missing_docs)]

//! Replies on the control channel keep to their lines (RFC 959, section 4.2): text from outside the
//! server, such as a file name, cannot end a reply line early, and the replies built of several lines
//! keep their text.

use libunftp::ServerBuilder;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use unftp_sbe_fs::Filesystem;

/// A server whose root holds a directory with a file named after a forged reply.
const STAT_ADDR: &str = "127.0.0.1:2250";
/// A server on the filesystem backend with the default options.
const FEAT_ADDR: &str = "127.0.0.1:2251";

/// How long a test waits for each reply line.
const PATIENCE: Duration = Duration::from_secs(5);

/// A file name that Linux allows and that, cut at its line break, reads as a reply of its own.
#[cfg(unix)]
const FORGED: &str = "a\r\n200 ok";

/// A directory of its own under the system's temporary directory, removed when dropped.
struct Root(PathBuf);

impl Root {
    fn new() -> Root {
        let path = std::env::temp_dir().join(format!("libunftp-replies-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Root(path)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn serve(addr: &'static str, root: &Path) {
    let root = root.to_path_buf();
    let server = ServerBuilder::new(Box::new(move || Filesystem::new(root.clone()).unwrap()))
        .greeting("Welcome test")
        .build()
        .unwrap();
    tokio::spawn(server.listen(addr));
}

/// A logged-in control connection that reads replies a line at a time.
struct Client(BufReader<TcpStream>);

impl Client {
    async fn login(addr: &str) -> Client {
        let mut stream = None;
        for _ in 0..50 {
            if let Ok(connected) = TcpStream::connect(addr).await {
                stream = Some(connected);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut client = Client(BufReader::new(stream.expect("the server did not start")));
        assert_eq!(client.line().await, "220 Welcome test");
        client.command("USER anonymous", "331").await;
        client.command("PASS anonymous", "230").await;
        client
    }

    async fn send(&mut self, command: &str) {
        self.0.get_mut().write_all(format!("{command}\r\n").as_bytes()).await.unwrap();
    }

    /// The next line on the control connection, without its CRLF.
    async fn line(&mut self) -> String {
        let mut line = String::new();
        let read = tokio::time::timeout(PATIENCE, self.0.read_line(&mut line)).await;
        read.expect("no reply line in time").unwrap();
        line.strip_suffix("\r\n")
            .unwrap_or_else(|| panic!("a reply line without CRLF: {line:?}"))
            .to_string()
    }

    async fn command(&mut self, command: &str, code: &str) {
        self.send(command).await;
        let line = self.line().await;
        assert!(line.starts_with(code), "{command:?}: {line:?}");
    }

    /// The lines of the reply to `command`, up to its last, the one that starts with its code and a space.
    async fn reply(&mut self, command: &str, code: &str) -> Vec<String> {
        self.send(command).await;
        let mut lines = vec![self.line().await];
        while !lines.last().unwrap().starts_with(&format!("{code} ")) {
            assert!(lines.len() < 20, "no end to the reply to {command:?}: {lines:?}");
            lines.push(self.line().await);
        }
        lines
    }
}

// The listing STAT sends over the control channel carries the backend's file names. One with a line
// break in it is still one entry of the reply: the reply ends where the server ends it, and the next
// command gets its own.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn stat_of_a_directory_keeps_a_file_name_with_a_line_break_on_its_line() {
    let root = Root::new();
    std::fs::create_dir(root.0.join("listed")).unwrap();
    std::fs::write(root.0.join("listed").join(FORGED), b"").unwrap();
    std::fs::write(root.0.join("listed").join("plain"), b"").unwrap();
    serve(STAT_ADDR, &root.0);
    let mut client = Client::login(STAT_ADDR).await;

    let reply = client.reply("STAT listed", "200").await;
    assert_eq!(reply.len(), 2, "one line per entry: {reply:?}");
    assert!(reply.iter().any(|line| line.ends_with(" a\u{fffd}\u{fffd}200 ok")), "{reply:?}");
    assert!(reply.iter().any(|line| line.ends_with(" plain")), "{reply:?}");

    client.send("NOOP").await;
    assert_eq!(client.line().await, "200 Successfully did nothing", "the reply to the command after STAT");
}

// FEAT is a reply of several lines whose middle lines start with a space (RFC 2389, section 3.2).
#[tokio::test(flavor = "current_thread")]
async fn feat_reply_is_unchanged() {
    let root = Root::new();
    serve(FEAT_ADDR, &root.0);
    let mut client = Client::login(FEAT_ADDR).await;

    let reply = client.reply("FEAT", "211").await;
    assert_eq!(
        reply,
        [
            "211-Extensions supported:",
            " EPSV",
            " MDTM",
            " MLSD",
            " MLST",
            " REST STREAM",
            " SITE MD5",
            " SIZE",
            " UTF8",
            "211 END"
        ]
    );
}
