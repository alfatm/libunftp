use crate::BoxError;
use derive_more::Display;
use thiserror::Error;

/// An error returned by a storage backend.
///
/// Choose the [`ErrorKind`] carefully: the server uses it to select the FTP reply sent to the
/// client. The optional source error is retained for diagnostics.
#[derive(Debug, Error)]
#[error("storage error: {kind}")]
pub struct Error {
    kind: ErrorKind,
    #[source]
    source: Option<BoxError>,
    reply_text: Option<String>,
}

impl Error {
    /// Creates a storage error with an underlying cause.
    ///
    /// The server maps `kind` to an FTP reply; `error` is retained as the source for diagnostics.
    pub fn new<E>(kind: ErrorKind, error: E) -> Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Error {
            kind,
            source: Some(error.into()),
            reply_text: None,
        }
    }

    /// Sets the text of the reply the client is sent, in place of the fixed text of the kind's reply.
    /// The reply code is still the kind's. A control character in `text` (a CR or LF would end the
    /// reply line and let the rest pass for another reply) is sent as U+FFFD; a tab, which ends no
    /// line, is sent as it is.
    pub fn with_reply_text(mut self, text: impl Into<String>) -> Error {
        let text: String = text.into();
        self.reply_text = Some(text.chars().map(|c| if c.is_control() && c != '\t' { '\u{fffd}' } else { c }).collect());
        self
    }

    /// Returns the text set by [`with_reply_text`](Self::with_reply_text), if any.
    pub fn reply_text(&self) -> Option<&str> {
        self.reply_text.as_deref()
    }

    /// Returns the kind that determines how the server reports this failure to the FTP client.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Attempts to get a reference to the inner `std::io::Error` if there is one.
    pub fn get_io_error(&self) -> Option<&std::io::Error> {
        self.source.as_ref()?.downcast_ref::<std::io::Error>()
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Error {
        Error {
            kind,
            source: None,
            reply_text: None,
        }
    }
}

/// The `ErrorKind` variants that can be produced by the [`StorageBackend`] implementations.
///
/// [`StorageBackend`]: crate::storage::StorageBackend
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display)]
pub enum ErrorKind {
    /// Error that will cause an FTP reply code of 450 to be returned to the FTP client.
    /// Return this for a temporary failure that may succeed if retried, such as a file that is
    /// temporarily busy.
    #[display("450 Transient file not available")]
    TransientFileNotAvailable,
    /// Error that will cause an FTP reply code of 550 to be returned to the FTP client.
    /// Return this when retrying is not expected to help, such as when the requested file does not
    /// exist.
    #[display("550 Permanent file not available")]
    PermanentFileNotAvailable,
    /// Error that will cause an FTP reply code of 550 to be returned to the FTP client.
    /// Return this when retrying is not expected to help, such as when the requested directory does
    /// not exist.
    #[display("550 Permanent directory not available")]
    PermanentDirectoryNotAvailable,
    /// Error that will cause an FTP reply code of 550 to be returned to the FTP client.
    /// Return this when a directory cannot be removed because it is not empty.
    #[display("550 The directory is not empty")]
    PermanentDirectoryNotEmpty,
    /// Error that will cause an FTP reply code of 550 to be returned to the FTP client.
    /// Return this when the requested operation is denied by the storage backend's permissions.
    #[display("550 Permission denied")]
    PermissionDenied,
    /// Error that will cause an FTP reply code of 426 to be returned to the FTP client. It means the transfer was
    /// aborted, possibly by the client or because of a network issue
    #[display("426 Connection closed transfer aborted")]
    ConnectionClosed,
    /// Error that will cause an FTP reply code of 451 to be returned to the FTP client. It means
    /// the requested action was aborted due to a local error (internal storage back-end error) in
    /// processing.
    #[display("451 Local error")]
    LocalError,
    /// 551 Requested action aborted. Page type unknown.
    #[display("551 Page type unknown")]
    PageTypeUnknown,
    /// 452 Requested action not taken. Insufficient storage space in system.
    #[display("452 Insufficient storage space error")]
    InsufficientStorageSpaceError,
    /// 552 Requested file action aborted. Exceeded storage allocation (for current directory or
    /// dataset).
    #[display("552 Exceeded storage allocation error")]
    ExceededStorageAllocationError,
    /// Error that will cause an FTP reply code of 553 to be returned to the FTP client. It means
    /// the requested action was not taken due to an illegal file name.
    #[display("553 File name not allowed error")]
    FileNameNotAllowedError,
    /// Error that causes FTP reply code 502, indicating that the storage backend does not
    /// implement the requested command. For example, a backend that cannot remove directories may
    /// return this from its `StorageBackend::rmd` implementation.
    #[display("502 Command not implemented")]
    CommandNotImplemented,
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};

    #[test]
    fn a_reply_text_is_kept_on_one_line() {
        let named = Error::from(ErrorKind::TransientFileNotAvailable).with_reply_text("locked by Ayşe");
        assert_eq!(named.reply_text(), Some("locked by Ayşe"));
        let forged = Error::from(ErrorKind::TransientFileNotAvailable).with_reply_text("Olga\r\n226 Done");
        assert_eq!(forged.reply_text(), Some("Olga\u{fffd}\u{fffd}226 Done"));
        assert_eq!(Error::from(ErrorKind::LocalError).reply_text(), None);
    }

    // A backend whose reader must fail with an I/O error refuses by carrying its storage error inside it;
    // the conversion takes that error out, kind and text, rather than mapping the I/O error's own kind.
    #[test]
    fn a_storage_error_carried_in_an_io_error_keeps_its_kind_and_text() {
        let carried = std::io::Error::other(Error::from(ErrorKind::TransientFileNotAvailable).with_reply_text("locked by Ayşe"));
        let refused = Error::from(carried);
        assert_eq!(refused.kind(), ErrorKind::TransientFileNotAvailable);
        assert_eq!(refused.reply_text(), Some("locked by Ayşe"));

        let typed = std::io::Error::new(std::io::ErrorKind::NotFound, Error::from(ErrorKind::PermissionDenied));
        assert_eq!(Error::from(typed).kind(), ErrorKind::PermissionDenied);

        let worded = Error::from(std::io::Error::other("the backend is down"));
        assert_eq!(worded.kind(), ErrorKind::LocalError);
        assert_eq!(worded.reply_text(), None);
    }
}
