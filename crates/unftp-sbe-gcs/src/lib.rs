#![allow(clippy::unnecessary_wraps)]

//! A storage backend for [libunftp](https://github.com/Cloudinvoke/libunftp) that stores files
//! in [Google Cloud Storage](https://cloud.google.com/storage).
//!
//! # Usage
//!
//! Add the needed dependencies to Cargo.toml:
//!
//! ```toml
//! [dependencies]
//! libunftp = "0.25.1"
//! unftp-sbe-gcs = "0.3.2"
//! tokio = { version = "1", features = ["full"] }
//! ```
//!
//! And add to src/main.rs:
//!
//! ```no_run
//! use libunftp::ServerBuilder;
//! use unftp_sbe_gcs::{CloudStorage, options::AuthMethod};
//! use std::path::PathBuf;
//!
//! #[tokio::main]
//! pub async fn main() {
//!     let server = ServerBuilder::new(
//!         Box::new(move || CloudStorage::with_bucket_root("my-bucket", PathBuf::from("/unftp"), AuthMethod::WorkloadIdentity(None)))
//!       )
//!       .greeting("Welcome to my FTP server")
//!       .passive_ports(50000..=65535)
//!       .build()
//!       .unwrap();
//!
//!     server.listen("127.0.0.1:2121").await.unwrap();
//! }
//! ```
//!

// FIXME: error mapping from GCS/hyper is minimalistic, mostly PermanentError. Do proper mapping and better reporting (temporary failures too!)

mod gcs_client;
pub mod object_metadata;
pub mod options;
mod response_body;
mod workload_identity;

use async_trait::async_trait;
use gcs_client::GcsClient;
use object_metadata::ObjectMetadata;
use options::AuthMethod;
use std::{
    fmt::Debug,
    path::{Path, PathBuf},
};
use unftp_core::auth::UserDetail;
use unftp_core::storage::{Error, ErrorKind, Fileinfo, Metadata, StorageBackend};

/// A [`StorageBackend`] that stores files in Google Cloud Storage.
#[derive(Clone, Debug)]
pub struct CloudStorage {
    gcs: GcsClient,
}

impl CloudStorage {
    /// Creates a new Google Cloud Storage backend connected to the specified GCS `bucket`. The `auth`
    /// parameter specifies how libunftp will authenticate with GCS.
    pub fn new<Str, AuthHow>(bucket: Str, auth: AuthHow) -> Self
    where
        Str: Into<String>,
        AuthHow: Into<AuthMethod>,
    {
        Self::with_bucket_root(bucket.into(), PathBuf::new(), auth)
    }

    /// Creates a new Google Cloud Storage backend connected to the specified GCS `bucket`. The `auth`
    /// parameter specifies how libunftp will authenticate with GCS. Files will be placed and
    /// looked for in the specified `root` directory/prefix inside the bucket.
    pub fn with_bucket_root<Str, AuthHow>(bucket: Str, root: PathBuf, auth: AuthHow) -> Self
    where
        Str: Into<String>,
        AuthHow: Into<AuthMethod>,
    {
        Self::with_api_base(String::from("https://www.googleapis.com"), bucket.into(), root, auth)
    }

    /// Creates a new Google Cloud Storage backend connected to the specified GCS `bucket` using GCS API
    /// `base_url` for JSON API requests. Files will be placed and looked for in the specified
    /// `root` directory inside the bucket. The `auth` parameter specifies how libunftp will
    /// authenticate.
    pub fn with_api_base<Str, AuthHow>(base_url: Str, bucket: Str, root: PathBuf, auth: AuthHow) -> Self
    where
        Str: Into<String>,
        AuthHow: Into<AuthMethod>,
    {
        Self {
            gcs: GcsClient::new(base_url.into(), bucket.into(), root, auth),
        }
    }
}

#[async_trait]
impl<User: UserDetail> StorageBackend<User> for CloudStorage {
    type Metadata = ObjectMetadata;

    fn supported_features(&self) -> u32 {
        unftp_core::storage::FEATURE_SITEMD5
    }

    #[tracing_attributes::instrument]
    async fn metadata<P>(&self, _user: &User, path: P) -> Result<Self::Metadata, Error>
    where
        P: AsRef<Path> + Send + Debug,
    {
        self.gcs.item(path).await?.to_metadata()
    }

    async fn md5<P: AsRef<Path> + Send + Debug>(&self, _user: &User, path: P) -> Result<String, Error>
    where
        P: AsRef<Path> + Send + Debug,
    {
        self.gcs.item(path).await?.to_md5()
    }

    #[tracing_attributes::instrument]
    async fn list<P>(&self, _user: &User, path: P) -> Result<Vec<Fileinfo<PathBuf, Self::Metadata>>, Error>
    where
        P: AsRef<Path> + Send + Debug,
        <Self as StorageBackend<User>>::Metadata: Metadata,
    {
        let path_buf = path.as_ref().to_path_buf();
        let mut resp = self.gcs.list(&path_buf, None).await?;
        let mut next_token: Option<String>;

        next_token = resp.next_token();
        let mut dirlist = resp.list()?;
        while let Some(token) = next_token {
            resp = self.gcs.list(&path_buf, Some(token)).await?;
            next_token = resp.next_token();
            dirlist.extend(resp.list()?);
        }
        Ok(dirlist)
    }

    async fn get_into<'a, P, W: ?Sized>(&self, user: &User, path: P, start_pos: u64, output: &'a mut W) -> Result<u64, Error>
    where
        W: tokio::io::AsyncWrite + Unpin + Sync + Send,
        P: AsRef<Path> + Send + Debug,
    {
        let mut reader = self.get(user, path, start_pos).await?;
        Ok(tokio::io::copy(&mut reader, output).await?)
    }

    async fn get<P>(&self, _user: &User, path: P, start_pos: u64) -> Result<Box<dyn tokio::io::AsyncRead + Send + Sync + Unpin>, Error>
    where
        P: AsRef<Path> + Send + Debug,
    {
        self.gcs.get(path, start_pos).await
    }

    async fn put<P, B>(&self, _user: &User, reader: B, path: P, start_pos: u64) -> Result<u64, Error>
    where
        P: AsRef<Path> + Send + Debug,
        B: tokio::io::AsyncRead + Send + Sync + Unpin + 'static,
    {
        // An upload replaces the whole object, so one meant to land at an offset (APPE to an object
        // that has bytes; REST is not advertised) would leave the object holding only the new bytes.
        if start_pos > 0 {
            return Err(Error::from(ErrorKind::CommandNotImplemented).with_reply_text("Cannot write at an offset into a Google Cloud Storage object"));
        }
        let item = self.gcs.upload(path, reader).await?;

        Ok(item.to_metadata()?.len())
    }

    #[tracing_attributes::instrument]
    async fn del<P>(&self, _user: &User, path: P) -> Result<(), Error>
    where
        P: AsRef<Path> + Send + Debug,
    {
        self.gcs.delete(path).await
    }

    #[tracing_attributes::instrument]
    async fn mkd<P: AsRef<Path> + Send + Debug>(&self, _user: &User, path: P) -> Result<(), Error> {
        self.gcs.mkd(path).await
    }

    #[tracing_attributes::instrument]
    async fn rename<P: AsRef<Path> + Send + Debug>(&self, _user: &User, _from: P, _to: P) -> Result<(), Error> {
        // TODO: implement this
        Err(Error::from(ErrorKind::CommandNotImplemented))
    }

    #[tracing_attributes::instrument]
    async fn rmd<P: AsRef<Path> + Send + Debug>(&self, _user: &User, path: P) -> Result<(), Error> {
        // first call is only to figure out if the directory is actually empty or not
        let path: PathBuf = path.as_ref().into();
        let dir_empty_resp = self.gcs.dir_empty(&path).await?;

        if !dir_empty_resp.dir_exists() {
            return Err(Error::from(ErrorKind::PermanentDirectoryNotAvailable));
        }

        if !dir_empty_resp.dir_empty() {
            return Err(Error::from(ErrorKind::PermanentDirectoryNotEmpty));
        }

        self.gcs.rmd(path).await
    }

    #[tracing_attributes::instrument]
    async fn cwd<P>(&self, _user: &User, path: P) -> Result<(), Error>
    where
        P: AsRef<Path> + Send + Debug,
    {
        if GcsClient::path_is_root(&path) {
            Ok(())
        } else {
            let dir_empty_resp = self.gcs.dir_empty(path).await?;

            if !dir_empty_resp.dir_exists() {
                Err(Error::from(ErrorKind::PermanentDirectoryNotAvailable))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unftp_core::auth::DefaultUser;

    // An upload replaces the whole object, so APPE, which passes the object's length as the offset, would
    // leave only the appended bytes. A write at an offset is refused before any request is made; the API
    // base points at a closed port, so a request would fail with another kind.
    #[tokio::test]
    async fn put_at_an_offset_is_refused() {
        let storage = CloudStorage::with_api_base("http://127.0.0.1:1", "bucket", PathBuf::new(), AuthMethod::None);

        let refused = storage.put(&DefaultUser, b"appended".as_ref(), "kept.txt", 4).await.unwrap_err();

        assert_eq!(refused.kind(), ErrorKind::CommandNotImplemented);
        assert_eq!(refused.reply_text(), Some("Cannot write at an offset into a Google Cloud Storage object"));
    }

    // Answers every HTTP request made to the returned address with `status` and an empty body.
    async fn answer_every_request_with(status: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    // Read the whole request first: closing a socket with unread bytes resets the connection,
                    // which the client would see as a transport failure rather than as this answer.
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request_is_whole(&request) {
                        let read = stream.read(&mut chunk).await.unwrap();
                        assert!(read > 0, "the client closed the connection before the request was whole");
                        request.extend_from_slice(&chunk[..read]);
                    }
                    let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                    stream.write_all(answer.as_bytes()).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
        });
        addr
    }

    fn request_is_whole(request: &[u8]) -> bool {
        let text = String::from_utf8_lossy(request);
        let Some(head_len) = text.find("\r\n\r\n") else {
            return false;
        };
        let body_len = text[..head_len]
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
        request.len() >= head_len + 4 + body_len
    }

    // A fresh RSA key as a PKCS#8 PEM. It is made at run time rather than kept in the repository, where
    // secret scanners flag any PEM private key, and a key once committed stays in history for good. The PEM
    // label is spliced in, so the source holds no BEGIN line those scanners would match either.
    fn throwaway_rsa_key_pem() -> String {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::rsa::{KeyPair, KeySize};
        use base64::Engine;

        const LABEL: &str = "PRIVATE KEY";
        let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der = key.as_der().unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let mut pem = format!("-----BEGIN {LABEL}-----\n");
        for line in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {LABEL}-----\n"));
        pem
    }

    // A service account key whose token requests go to `token_endpoint`. The private key is a throwaway
    // made for this test only: the token request has to be signed before it is sent.
    fn service_account_key(token_endpoint: std::net::SocketAddr) -> AuthMethod {
        let key = serde_json::json!({
            "type": "service_account",
            "client_email": "unftp-test@example.iam.gserviceaccount.com",
            "private_key": throwaway_rsa_key_pem(),
            "token_uri": format!("http://{token_endpoint}/token"),
        });
        AuthMethod::ServiceAccountKey(serde_json::to_vec(&key).unwrap())
    }

    // APPE uploads from offset 0 when `metadata` answers `PermanentFileNotAvailable`, so that kind is for an
    // object GCS answers 404 for, and for nothing else.
    #[tokio::test]
    async fn an_object_gcs_answers_404_for_is_not_available() {
        let gcs = answer_every_request_with("404 Not Found").await;
        let storage = CloudStorage::with_api_base(format!("http://{gcs}"), String::from("bucket"), PathBuf::new(), AuthMethod::None);

        let missing = storage.metadata(&DefaultUser, "missing.txt").await.unwrap_err();

        assert_eq!(missing.kind(), ErrorKind::PermanentFileNotAvailable);
    }

    // A failed token fetch says nothing about the object. Read as a missing object, it had APPE upload the
    // appended bytes from offset 0 once a later fetch worked, replacing the object. The token endpoint here
    // answers 404, as GCS would for the object: only the object's 404 means a missing object.
    #[tokio::test]
    async fn a_refused_token_fetch_is_not_a_missing_object() {
        let server = answer_every_request_with("404 Not Found").await;
        let storage = CloudStorage::with_api_base(format!("http://{server}"), String::from("bucket"), PathBuf::new(), service_account_key(server));

        let refused = storage.metadata(&DefaultUser, "kept.txt").await.unwrap_err();

        assert_eq!(refused.kind(), ErrorKind::LocalError, "{refused:?}");
    }

    // A token endpoint that cannot be reached is a transient failure, as GCS itself unreachable is.
    #[tokio::test]
    async fn an_unreachable_token_endpoint_is_transient() {
        let closed = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let gcs = answer_every_request_with("404 Not Found").await;
        let storage = CloudStorage::with_api_base(format!("http://{gcs}"), String::from("bucket"), PathBuf::new(), service_account_key(closed));

        let refused = storage.metadata(&DefaultUser, "kept.txt").await.unwrap_err();

        assert_eq!(refused.kind(), ErrorKind::TransientFileNotAvailable, "{refused:?}");
    }
}
