//! Defines the service provider interface for storage back-end implementors.

use super::error::{Error, ErrorKind};
use crate::auth::UserDetail;
use async_trait::async_trait;
use chrono::{
    Datelike,
    prelude::{DateTime, Utc},
};
use md5::{Digest, Md5};
use std::{
    fmt::{self, Debug, Formatter, Write},
    io,
    path::Path,
    result,
    time::SystemTime,
};
use tokio::io::AsyncReadExt;

/// Indicates that the backend supports FTP `REST` offsets for both `RETR` downloads and `STOR`
/// uploads. Implementations must honor nonzero offsets in [`StorageBackend::get`] and
/// [`StorageBackend::put`] before advertising this feature.
pub const FEATURE_RESTART: u32 = 0b0000_0001;
/// Indicates that the backend supports the FTP `SITE MD5` command.
pub const FEATURE_SITEMD5: u32 = 0b0000_0010;

/// Result type returned by storage backend operations.
pub type Result<T> = result::Result<T, Error>;

/// Represents the metadata of a _FTP File_
pub trait Metadata {
    /// Returns the length (size) of the file in bytes.
    fn len(&self) -> u64;

    /// Returns `self.len() == 0`.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns true if the path is a directory.
    fn is_dir(&self) -> bool;

    /// Returns true if the path is a file.
    fn is_file(&self) -> bool;

    /// Returns true if the path is a symbolic link.
    fn is_symlink(&self) -> bool;

    /// Returns the last modified time of the path.
    fn modified(&self) -> Result<SystemTime>;

    /// Returns the `gid` of the file.
    fn gid(&self) -> u32;

    /// Returns the `uid` of the file.
    fn uid(&self) -> u32;

    /// Returns the number of links to the file. The default implementation always returns `1`
    fn links(&self) -> u64 {
        1
    }

    /// Returns the Unix-style read, write, and execute permission bits for the path. The default
    /// displays as `rwxr-xr-x` (`0755`). Special permission bits are not represented by
    /// [`Permissions`]' display format.
    fn permissions(&self) -> Permissions {
        Permissions(0o7755)
    }

    /// If this is a symlink, return the path to its target
    fn readlink(&self) -> Option<&Path> {
        None
    }
}

/// Unix-style read, write, and execute permission bits used when formatting a file listing.
///
/// The value uses the conventional octal permission-bit layout. Its [`std::fmt::Display`] implementation
/// prints the user, group, and other `rwx` bits; special permission bits are ignored.
pub struct Permissions(
    /// The Unix-style permission bits.
    pub u32,
);

const PERM_READ: u32 = 0b100100100;
const PERM_WRITE: u32 = 0b010010010;
const PERM_EXEC: u32 = 0b001001001;
const PERM_USER: u32 = 0b111000000;
const PERM_GROUP: u32 = 0b000111000;
const PERM_OTHERS: u32 = 0b000000111;

impl std::fmt::Display for Permissions {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_char(if self.0 & PERM_USER & PERM_READ > 0 { 'r' } else { '-' })?;
        f.write_char(if self.0 & PERM_USER & PERM_WRITE > 0 { 'w' } else { '-' })?;
        f.write_char(if self.0 & PERM_USER & PERM_EXEC > 0 { 'x' } else { '-' })?;
        f.write_char(if self.0 & PERM_GROUP & PERM_READ > 0 { 'r' } else { '-' })?;
        f.write_char(if self.0 & PERM_GROUP & PERM_WRITE > 0 { 'w' } else { '-' })?;
        f.write_char(if self.0 & PERM_GROUP & PERM_EXEC > 0 { 'x' } else { '-' })?;
        f.write_char(if self.0 & PERM_OTHERS & PERM_READ > 0 { 'r' } else { '-' })?;
        f.write_char(if self.0 & PERM_OTHERS & PERM_WRITE > 0 { 'w' } else { '-' })?;
        f.write_char(if self.0 & PERM_OTHERS & PERM_EXEC > 0 { 'x' } else { '-' })?;
        Ok(())
    }
}

/// Fileinfo contains the path and `Metadata` of a file.
///
/// [`Metadata`]: crate::storage::Metadata
#[derive(Clone)]
pub struct Fileinfo<P, M>
where
    P: AsRef<Path>,
    M: Metadata,
{
    /// The full path to the file
    pub path: P,
    /// The file's metadata
    pub metadata: M,
}

impl<P, M> std::fmt::Display for Fileinfo<P, M>
where
    P: AsRef<Path>,
    M: Metadata,
{
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let modified: String = self
            .metadata
            .modified()
            .map(|modified| {
                let modified = DateTime::<Utc>::from(modified);
                let now = Utc::now();
                if modified.year() == now.year() {
                    modified.format("%b %d %H:%M").to_string()
                } else {
                    modified.format("%b %d %Y").to_string()
                }
            })
            .unwrap_or_else(|_| "--- -- --:--".to_string());
        let basename = self.path.as_ref().components().next_back();
        let path = match basename {
            Some(v) => v.as_os_str().to_string_lossy(),
            None => {
                return Err(std::fmt::Error);
            }
        };
        let perms = format!("{}", self.metadata.permissions());
        let link_target = if self.metadata.is_symlink() {
            match self.metadata.readlink() {
                Some(t) => format!(" -> {}", t.display()),
                None => {
                    // We ought to log an error here, but don't have access to the logger variable
                    "".to_string()
                }
            }
        } else {
            "".to_string()
        };
        write!(
            f,
            "{filetype}{permissions} {links:>12} {owner:>12} {group:>12} {size:#14} {modified:>12} {path}{link_target}",
            filetype = if self.metadata.is_dir() {
                "d"
            } else if self.metadata.is_symlink() {
                "l"
            } else {
                "-"
            },
            permissions = perms,
            links = self.metadata.links(),
            owner = self.metadata.uid(),
            group = self.metadata.gid(),
            size = self.metadata.len(),
            modified = modified,
            path = path,
        )
    }
}

/// Implement this trait to provide a custom FTP virtual filesystem, then register it when
/// constructing a server with [`libunftp::ServerBuilder`](https://docs.rs/libunftp/latest/libunftp/struct.ServerBuilder.html).
#[async_trait]
pub trait StorageBackend<User: UserDetail>: Send + Sync + Debug {
    /// The concrete type of the _metadata_ used by this storage backend.
    type Metadata: Metadata + Sync + Send;

    /// Restricts this backend instance using the authenticated user's details.
    ///
    /// Once restricted, it may never be unrestricted.
    fn enter(&mut self, _user_detail: &User) -> io::Result<()> {
        Ok(())
    }

    /// Implement to set the name of the storage back-end. By default it returns the type signature.
    fn name(&self) -> &str {
        std::any::type_name::<Self>()
    }

    /// Returns the optional features supported by this backend.
    ///
    /// Set the corresponding bits from the `FEATURE_*` constants. The default advertises no
    /// optional features.
    fn supported_features(&self) -> u32 {
        0
    }

    /// Returns metadata for the path, or an error if it cannot be accessed.
    ///
    /// Answer a path that does not exist with [`ErrorKind::PermanentFileNotAvailable`], and use
    /// that kind for nothing else. `APPE` reads the size of its file here to know where to append:
    /// it takes `PermanentFileNotAvailable` to mean that the file does not exist, and so writes
    /// from offset 0, replacing whatever is there; it refuses the upload on any other error. A
    /// backend that answers `PermanentFileNotAvailable` for a file it failed to read, or that the
    /// user may write but not read, has `APPE` overwrite that file from its first byte. Answer
    /// those with the kind that fits, such as [`ErrorKind::PermissionDenied`] or
    /// [`ErrorKind::LocalError`].
    ///
    /// [`Metadata`]: crate::storage::Metadata
    async fn metadata<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<Self::Metadata>;

    /// Returns the lowercase hexadecimal MD5 digest for the file at `path`.
    ///
    /// Whether or not you want to implement the md5 method yourself,
    /// or you want to let your StorageBackend make use of the below
    /// default implementation, you must still explicitly enable the
    /// `FEATURE_SITEMD5` via [`supported_features`](Self::supported_features).
    ///
    /// Return the 32-character lowercase hexadecimal digest, as printed by `md5sum`.
    async fn md5<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<String>
    where
        P: AsRef<Path> + Send + Debug,
    {
        let mut md5sum = Md5::new();
        let mut reader = self.get(user, path, 0).await?;
        let mut buffer = vec![0_u8; 1024 * 1024 * 10];

        while let Ok(n) = reader.read(&mut buffer[..]).await {
            if n == 0 {
                break;
            }
            md5sum.update(&buffer[0..n]);
        }

        Ok(md5sum.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Returns the entries in the directory at `path`.
    ///
    /// When the client aborts a `LIST`, `NLST` or `MLSD` with `ABOR`, the server answers it at once and
    /// does not use this method's result; before the session's next transfer, its call is awaited until
    /// 5 seconds after the `ABOR`, then cancelled (its future dropped); the session's control connection
    /// closing cancels it too. A listing that moves no byte on its data connection for the server's data
    /// stall timeout, the time this method takes included, ends the same way, answered `426`.
    async fn list<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<Vec<Fileinfo<std::path::PathBuf, Self::Metadata>>>
    where
        <Self as StorageBackend<User>>::Metadata: Metadata;

    /// Formats the directory entries using the long-listing format produced by [`Fileinfo`], with
    /// each entry followed by CRLF.
    ///
    /// Called for `LIST`; on `ABOR` its call is awaited and cancelled as [`list`](Self::list) describes.
    #[allow(clippy::type_complexity)]
    async fn list_fmt<P>(&self, user: &User, path: P) -> std::result::Result<std::io::Cursor<Vec<u8>>, Error>
    where
        P: AsRef<Path> + Send + Debug,
        Self::Metadata: Metadata + 'static,
    {
        let list = self.list(user, path).await?;

        let buffer = list.iter().fold(String::new(), |mut buf, fi| {
            let _ = write!(buf, "{}\r\n", fi);
            buf
        });

        let file_infos: Vec<u8> = buffer.into_bytes();

        Ok(std::io::Cursor::new(file_infos))
    }

    /// Returns each directory entry formatted using [`Fileinfo`].
    async fn list_vec<P>(&self, user: &User, path: P) -> std::result::Result<Vec<String>, Error>
    where
        P: AsRef<Path> + Send + Debug,
        Self::Metadata: Metadata + 'static,
    {
        let inlist = self.list(user, path).await?;
        let out = inlist.iter().map(|fi| fi.to_string()).collect::<Vec<String>>();

        Ok(out)
    }

    /// Returns an `NLST` listing containing only each entry's basename, with entries separated by
    /// CRLF. A storage error from [`list`](Self::list) is carried inside the I/O error, and the
    /// server answers `NLST` with that error's reply, as it answers `LIST`; any other I/O error is
    /// answered `550`. On `ABOR` its call is awaited and cancelled as [`list`](Self::list) describes.
    #[allow(clippy::type_complexity)]
    async fn nlst<P>(&self, user: &User, path: P) -> std::result::Result<std::io::Cursor<Vec<u8>>, std::io::Error>
    where
        P: AsRef<Path> + Send + Debug,
        Self::Metadata: Metadata + 'static,
    {
        let list = self.list(user, path).await.map_err(std::io::Error::other)?;

        let buffer = list.iter().fold(String::new(), |mut buf, fi| {
            let _ = write!(
                buf,
                "{}\r\n",
                fi.path.file_name().unwrap_or_else(|| std::ffi::OsStr::new("")).to_str().unwrap_or("")
            );
            buf
        });

        let file_infos: Vec<u8> = buffer.into_bytes();

        Ok(std::io::Cursor::new(file_infos))
    }

    /// Copies the file contents beginning at `start_pos` into `output` and returns the number of
    /// bytes copied. A nonzero offset is used for FTP `REST` only when this backend advertises
    /// [`FEATURE_RESTART`].
    ///
    /// When the client aborts the download with `ABOR`, the server closes the data connection and
    /// answers the client at once, without waiting for this method to return: from then on every
    /// write to `output` fails with [`std::io::ErrorKind::ConnectionAborted`], as a write fails when
    /// the client hangs up, and this method's result is not used. Before the session's next transfer,
    /// the call is awaited until 5 seconds after the `ABOR`, so that a backend ending on that failed
    /// write can clean up, then cancelled (its future dropped); the session's control connection
    /// closing cancels it too.
    ///
    /// A download that writes no byte to `output` for the server's data stall timeout ends the same
    /// way, answered `426` and its call awaited until 5 seconds after the stall, except that the writes
    /// fail with [`std::io::ErrorKind::TimedOut`]. The clock runs from the data connection's opening
    /// and from each write that takes bytes, so it counts the time the client takes to read, as when
    /// it stops reading, and the time this method takes before its first write or between two, such as
    /// to open a remote source or to wait on one.
    async fn get_into<'a, P, W: ?Sized>(&self, user: &User, path: P, start_pos: u64, output: &'a mut W) -> Result<u64>
    where
        W: tokio::io::AsyncWrite + Unpin + Sync + Send,
        P: AsRef<Path> + Send + Debug,
    {
        let mut reader = self.get(user, path, start_pos).await?;
        Ok(tokio::io::copy(&mut reader, output).await.map_err(Error::from)?)
    }

    /// Returns a reader for the file contents beginning at `start_pos`. A nonzero offset is used
    /// for FTP `REST` only when this backend advertises [`FEATURE_RESTART`].
    ///
    /// Read by the default [`get_into`](Self::get_into): on `ABOR`, the reader is dropped once the
    /// server's next write to the client fails, and a call that has not returned yet is cancelled as
    /// `get_into` describes. A read that fails with an I/O error carrying a storage error
    /// (`std::io::Error::other(error)`) is answered with that error's reply, its
    /// [reply text](Error::with_reply_text) included, as if `get` had returned it; any other failed
    /// read is answered by the I/O error's kind.
    async fn get<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P, start_pos: u64) -> Result<Box<dyn tokio::io::AsyncRead + Send + Sync + Unpin>>;

    /// Writes all bytes from `input` to `path`, beginning at `start_pos`, and returns the number of
    /// bytes written.
    ///
    /// `start_pos` is the offset at which the first byte read from `input` belongs. The bytes
    /// before it are kept, and the file ends at the last byte written: what the file held from
    /// `start_pos` on is discarded, so a resumed upload leaves no tail of the old file behind.
    ///
    /// - `STOR` and `STOU` pass 0: the file is created, or written over from its start.
    /// - `STOR` after `REST <n>` passes `n`. `REST` is accepted only when this backend advertises
    ///   [`FEATURE_RESTART`].
    /// - `APPE` passes the length [`metadata`](Self::metadata) reported for the file, or 0 when it
    ///   answered [`ErrorKind::PermanentFileNotAvailable`]. That length is read before the
    ///   transfer begins, so a write that lands on the file in between is not counted in it.
    ///   `APPE` is accepted whatever the backend advertises, so a backend that cannot write at a
    ///   nonzero offset must refuse one, for example with [`ErrorKind::CommandNotImplemented`],
    ///   rather than write from 0, which would replace the file.
    ///
    /// `input` reaches EOF when the client closes the data connection after the last byte. Over
    /// FTPS, EOF comes only with the client's TLS `close_notify`: a connection closed without it
    /// fails the read with [`std::io::ErrorKind::UnexpectedEof`], since the upload may have been
    /// cut short.
    ///
    /// A read that fails with [`std::io::ErrorKind::ConnectionAborted`] means that the transfer did
    /// not finish: the client sent `ABOR`, or the network aborted the connection. What was received
    /// before is not the whole file: a backend may keep it, as a partial file that a later `REST` and
    /// `STOR` resume, or discard it. After `ABOR` every later read fails the same way, and the server
    /// answers the upload with `426` whatever `put` returns. `ABOR` reaches the upload only through
    /// `input`, so one that arrives after `input` has reached EOF finds the upload finished, and the
    /// server answers it by what `put` returns: a read after EOF returns EOF again, whatever arrived
    /// in between, a stall included. An `ABOR` taken while the last read runs fails that read if it
    /// was taken before the read found EOF, and cuts nothing otherwise, so what the read returns and
    /// the server's reply agree.
    ///
    /// Once `input` has returned EOF, the server never cancels `put`: it waits for it however long
    /// it takes, answers the upload by what it returns, and an `ABOR` received meanwhile with `226`
    /// after that. When the control connection ends meanwhile, `put` still runs to its end, with no
    /// one left to answer. A graceful shutdown of the server waits for it too, for the shutdown's
    /// grace period at most: the server reports the shutdown complete only once `put` has returned.
    /// Past the grace, the server reports that the grace expired with `put` still running, and a host
    /// that then exits drops it halfway, as a cancel would (see below).
    ///
    /// After `ABOR` or a stall cut an upload short before its end, the server waits for `put` to
    /// return for 5 seconds at most. A call still running then is cancelled (its future dropped), and
    /// the upload is answered `426` once it is. The control connection ending cuts the upload short
    /// as `ABOR` does. Dropping the future recalls only the work done inside it: a write already
    /// handed to a blocking thread or a remote store can still land after the client has been told
    /// the upload failed, and may by then overwrite a file the client deleted or replaced. A backend
    /// that must never let that happen stages the upload apart from its target and publishes it with
    /// one final, atomic step (a rename, a commit) taken inside the future, and stops any task or
    /// thread of its own when the future is dropped. A call cancelled while it writes in place leaves
    /// under the target whatever it had written.
    ///
    /// A read that fails with [`std::io::ErrorKind::TimedOut`] means that no byte was read from
    /// `input` for the server's data stall timeout, and the server has closed the data connection.
    /// The clock runs from the data connection's opening and from each read that returns bytes, so
    /// it counts the time this method spends without reading, such as writing to a slow destination,
    /// as well as the time the client takes to send: bytes the client sent may still sit in the
    /// socket's buffer. The transfer did not finish, as after `ABOR`, and what was received may be kept
    /// or discarded alike: every later read fails with `TimedOut`, and the server answers the upload
    /// with `426` whatever `put` returns. The server tells `input` of the stall only, so the data
    /// connection closes at the next read, and the `426` waits for `put` to return. The clock stops
    /// once `input` has reached EOF: the time `put` then takes to finish its write is no stall,
    /// however long, and the server answers it by what `put` returns.
    ///
    /// A read that fails otherwise, as when the connection is reset, carries the data connection's
    /// error; return an error then, and the server answers with its kind's reply.
    async fn put<P: AsRef<Path> + Send + Debug, R: tokio::io::AsyncRead + Send + Sync + Unpin + 'static>(
        &self,
        user: &User,
        input: R,
        path: P,
        start_pos: u64,
    ) -> Result<u64>;

    /// Deletes the file at `path`.
    async fn del<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<()>;

    /// Creates a directory at `path`.
    async fn mkd<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<()>;

    /// Renames the entry at `from` to `to`.
    async fn rename<P: AsRef<Path> + Send + Debug>(&self, user: &User, from: P, to: P) -> Result<()>;

    /// Deletes the directory at `path`.
    async fn rmd<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<()>;

    /// Checks whether `path` can be used as the user's working directory.
    async fn cwd<P: AsRef<Path> + Send + Debug>(&self, user: &User, path: P) -> Result<()>;
}

/// Maps an I/O error to the storage error the client is answered with.
///
/// An I/O error that carries a storage error, as `std::io::Error::other(error)` makes one, becomes
/// that storage error, with its kind and its [reply text](Error::with_reply_text): the reader
/// [`get`](StorageBackend::get) returns, which can only fail with an I/O error, refuses that way, and
/// the client sees the same reply as when the backend returns the storage error itself.
///
/// The listing [`nlst`](StorageBackend::nlst) returns is not answered through this conversion: a
/// storage error carried in its I/O error is answered the same way, but any other failure is `550`
/// rather than mapped by its kind.
///
/// Any other I/O error is mapped by its kind: the permanent failures to their `5xx` kinds, the rest,
/// taken to be retryable, to [`ErrorKind::LocalError`] or, for a connection that was cut,
/// [`ErrorKind::ConnectionClosed`].
impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        let carried = err.downcast::<Error>();
        let err = match carried {
            Ok(refused) => return refused,
            Err(err) => err,
        };
        let kind = err.kind();
        let raw_os_error = err.raw_os_error();
        match (kind, raw_os_error) {
            (std::io::ErrorKind::NotFound, _) => Error::new(ErrorKind::PermanentFileNotAvailable, err),
            // Could also be a directory, but we don't know
            (std::io::ErrorKind::AlreadyExists, _) => Error::new(ErrorKind::PermanentFileNotAvailable, err),
            (std::io::ErrorKind::PermissionDenied, _) => Error::new(ErrorKind::PermissionDenied, err),
            // The below should be changed when the io_error_more issues are resolved (https://github.com/rust-lang/rust/issues/86442)
            // For each workaround, I mention the ErrorKind that can can replace it when stable
            // TODO: find a workaround for Windows
            // DirectoryNotEmpty
            #[cfg(unix)]
            (_, Some(libc::ENOTEMPTY)) => Error::new(ErrorKind::PermanentDirectoryNotEmpty, err),
            // NotADirectory
            #[cfg(unix)]
            (_, Some(libc::ENOTDIR)) => Error::new(ErrorKind::PermanentDirectoryNotAvailable, err),
            // IsADirectory, FileTooLarge, NotSeekable, InvalidFilename, FilesystemLoop
            #[cfg(unix)]
            (_, Some(libc::EISDIR) | Some(libc::EFBIG) | Some(libc::ESPIPE) | Some(libc::ENAMETOOLONG) | Some(libc::ELOOP)) => {
                Error::new(ErrorKind::PermanentFileNotAvailable, err)
            }
            // StorageFull
            #[cfg(unix)]
            (_, Some(libc::ENOSPC)) => Error::new(ErrorKind::InsufficientStorageSpaceError, err),
            // ReadOnlyFilesystem - Read-only filesystem can be considered a permission error
            #[cfg(unix)]
            (_, Some(libc::EROFS)) => Error::new(ErrorKind::PermissionDenied, err),
            // Retryable error: Client most likely forcefully aborted the connection or there was a network issue
            (std::io::ErrorKind::ConnectionReset, _) => Error::new(ErrorKind::ConnectionClosed, err),
            // Retryable error: Client most likely intentionally closed the connection
            (std::io::ErrorKind::BrokenPipe, _) => Error::new(ErrorKind::ConnectionClosed, err),
            // Retryable error: There was likely a network issue
            (std::io::ErrorKind::ConnectionAborted, _) => Error::new(ErrorKind::ConnectionClosed, err),
            // Other errors are assumed to be local transient problems, retryable for the client
            _ => Error::new(ErrorKind::LocalError, err),
        }
    }
}
