# Changelog

### Unreleased

- libunftp: End a `REST` offset with `LIST`, `NLST` and `MLSD` too, as `RETR`, `STOR`, `STOU` and `APPE` end it,
  whether or not the listing starts. A `REST` applies to the transfer command right after it (RFC 959, section
  4.1.3), but only the file transfers cleared it, so `REST 100`, `LIST`, `RETR f` started the download at byte 100.
- libunftp: Send a control character in a reply line's text as U+FFFD, in every reply, single-line or multi-line; a
  tab, which ends no line, passes. A file name with a CR or LF in it (Linux allows `a\r\n200 ok`) listed by
  `STAT <path>` ended the reply line early, and the rest passed for a reply of its own, which the client matched to
  its next command. The same holds for a `Reply` from a custom `SITE` handler and any other reply text: a line break
  inside it is no longer sent; a reply of several lines is a `Reply::MultiLine` with one item per line. A greeting
  with a CR or LF in it is refused by `ServerBuilder::build`, as `help_text` already was.
- libunftp: In pooled listener mode, hand a connection to a passive port over only to the data connection the port
  was reserved for. A reservation outlived its data connection until the session's next `PASV`, so after `PASV` and
  then `PORT`, a connection to the passive port from the client's address, which any client behind the same NAT
  shares, took the transfer meant for the `PORT`'s connection. Such a connection is now closed. A `PASV` that cannot
  allocate a port now also ends the data connection set up before it, opened or not, and the transfer command after
  it gets `425` at once.
- libunftp: Keep at most one active-mode connection in flight per session. The `PORT`, `PASV` or `EPSV` that sets up
  the next data connection, and the end of the session, now end the connection the last `PORT` was opening and close
  its socket; a transfer command waiting for it gets `425`, once. Each `PORT` used to start a connection that ran
  until the passive accept timeout, so a client sending `PORT` in a loop to a port of its own that drops the
  server's SYN had the server hold a socket for each, until the process ran out of file descriptors.
- libunftp: Refuse `PORT` to a port below 1024 with `500`, as RFC 2577 (section 3) recommends and vsftpd and ProFTPD
  do. With active mode on, a client could have the server send the bytes of a file it chose to a privileged service
  on the client's address, or one its NAT forwards there.
- unftp-sbe-fs: Refuse a write at an offset through a symbolic link in the open itself, which no longer follows a
  link in the path's last component. The check was a look at the path before an open that followed links, so a
  link swapped in between had the write land in its target at the offset taken from another file's length. The
  refusal is still `550` "Cannot write at an offset through a symbolic link", a link in a directory above is still
  followed, and a write from offset 0 through a link still writes its target. Adds a dependency on `cap-fs-ext`.
- unftp-sbe-fs: Refuse a write at an offset past the file's end, or into a file that is not there, with `550`
  "Cannot write past the end of the file" (or the missing file's `550`), and leave the file as it was. `APPE`
  writes at the length it read before the transfer, so a file cut short or removed meanwhile by another session was
  padded with zeros up to that length, or created afresh full of zeros, before the appended bytes; a `REST` past the
  end followed by `STOR` grew the file to the `REST` offset the same way, so `REST 1000000000` made a 1 GB sparse
  file. RFC 3659 answers a `REST` past the end with `554`, which no storage error kind maps to yet.
- unftp-sbe-gcs: Refuse a path that is not valid UTF-8 with `553` "file name not allowed" rather than `550` "file
  not available": GCS object names are UTF-8, so such a name is refused as a name, not answered as a missing object.
- unftp-sbe-gcs: Report a failure to get an access token, by service account key or by Workload Identity, as
  `450` when the token endpoint cannot be reached and `451` otherwise, never as `550` "file not available". `APPE`
  takes that reply from `metadata` for a missing object and uploads from offset 0, so a token fetch that failed
  there and worked for the upload replaced the object with the appended bytes alone. Only a `404` from GCS for the
  object now reads as a missing file.
- libunftp: With FTPS required on the data channel, refuse `EPSV` and `PORT` without `PROT P` with `534`, as `PASV`
  was, and refuse `RETR`, `STOR`, `STOU`, `APPE`, `LIST`, `NLST` and `MLSD` whenever `PROT P` is not in force, with
  `521` "data connection cannot be opened with this PROT setting" (RFC 4217, section 10.2), the new
  `ReplyCode::ProtSettingRefused`. `PROT C` is refused with `534` too (RFC 2228 lists it for a policy refusal), as
  `CCC` is on the control channel. A client could move data in the clear through `EPSV` or `PORT`, or with `PROT C`
  sent between `PASV` and opening the data connection. This holds for every user with `FtpsRequired::All`, and for
  every user but `anonymous` with `FtpsRequired::Accounts`, which before checked only `PASV`, and let it through on a
  TLS control channel without `PROT P`. `Accounts` now looks only at `PROT P`: a user on a plain control channel who
  sends `PROT P` (accepted whenever TLS is configured) is let through, where before it was refused. A transfer command
  so refused ends a `REST` offset, as an accepted one does, rather than leave it to the next transfer.
- libunftp: Run a transfer in the working directory and under the protection level in force when its command was
  given. A client that opened the data connection and then sent `CWD` or `PROT` had its transfer read or write in the
  directory, and with the protection, in force when the data connection opened.
- unftp-core: `From<std::io::Error> for Error` takes out a storage error carried inside the I/O error
  (`std::io::Error::other(error)`), with its kind and reply text, instead of mapping the I/O error's kind. A
  backend whose `get` reader refused mid-download with such an error was answered `451 Local error` on `RETR`
  while `NLST` gave its own reply; the same refusal now reads the same on every command. A backend that relied
  on the old mapping of such an error gets the carried error's reply instead.
- libunftp: Keep an upload finished once its reader has returned EOF. A backend that read again after EOF, as a
  framing layer or a `read_to_end` after a `read_exact` does, got `ConnectionAborted` when `ABOR` or a data stall
  came in between, and the whole upload was answered `426` as if cut short. Such a read now returns EOF again.
  Neither `ABOR` nor the end of the control connection cancels the backend's `put` once its reader has returned
  EOF: the server waits for it however long it takes, answers the upload by what it returns, and an `ABOR` sent
  meanwhile with `226` after that. An `ABOR` during a commit longer than 5 seconds used to cancel the call and
  answer `426`, so a backend that stored the file in a task of its own kept it while the client was told the
  upload failed, and one that stored it inside `put` was stopped halfway. A graceful shutdown waits for such a
  `put` too, within its grace period: `Server::listen` returns `Ok` only once the call has returned, and past the
  grace returns its shutdown error with the call still running, which a host that then exits drops halfway. It
  used to report the shutdown complete at once, while the backend was still storing the file.
- libunftp: Hold an `ABOR` sent behind the first one of a transfer until the transfer ends, like any other command,
  and answer it then as an `ABOR` with no transfer in progress. Each used to be counted for a `226` kept until the
  transfer's end, so a client streaming `ABOR` while the backend finished an upload grew the session's memory
  without bound; now the cap on held commands stops reading the control connection.
- libunftp: Wait for a backend's `put` after `ABOR` or a data stall cut an upload short before its end only for the
  grace an aborted download gets (5 seconds), then cancel the call (drop its future) and, once it is dropped,
  answer the upload with `426` and the `ABOR` with `226`. The server stops waiting then; what the backend does
  inside the dropped future is recalled with it, but a write it already handed to a thread or a remote store may
  still land, so the `put` documentation now tells a backend to stage an upload and publish it in one atomic step.
  A `put` that never returned held the session forever, with the `ABOR` unanswered and the idle timeout off.
  `APPE`'s size lookup runs under `ABOR` and the stall timeout too, so an `ABOR` sent during it is answered at once.
- libunftp: End a session's transfer whenever its control connection ends, not only on `QUIT`: on the client's
  close, the idle timeout, a closing error, a failed handler or the server's shutdown, a transfer command still
  waiting for its data connection is cancelled and a transfer in progress is aborted, as RFC 959 has an unexpected
  close do; the backend call of a download or a listing so aborted is cancelled at once, that of an upload cut
  short before its end after the grace `ABOR` gives it, and that of an upload read to its end never. A data
  connection the client opened afterwards to a passive port still ran the upload with no one to answer it.
- libunftp: Decode the control connection as Telnet (RFC 854): drop Telnet commands, option negotiation and subnegotiation,
  and read a doubled `0xFF` as one byte. lftp's default `IAC IP IAC DM` before `ABOR` is now answered instead of
  closing the connection with `500`. A lone `0xFF` before a byte that is no Telnet command stays in the command's
  text with that byte.
- libunftp: Set `SO_OOBINLINE` on control connections and read them until the socket would block, so an `ABOR` sent as
  urgent data (Python's `ftplib`, lftp's Synch) keeps all its bytes and is answered.
- libunftp: Reject a command line whose text exceeds 8192 bytes with `500` and close the connection, also when its newline
  arrives in the same read; previously only a buffered line without a newline was rejected. The text is counted
  without its line ending, so the same text is accepted with `\r\n` as with `\n`, and the bytes of Telnet
  subnegotiations dropped from the line count toward it.
- unftp-core: Document what `StorageBackend::put` receives: the meaning of `start_pos` for `STOR`,
  `REST` and `APPE`, that the file ends at the last byte written, the `ConnectionAborted` read error
  that tells an unfinished upload (`ABOR`, or a network abort) from a finished one, whose bytes a
  backend may keep, as a partial file a later `REST` resumes, or discard, and the
  `UnexpectedEof` an FTPS upload closed without TLS `close_notify` ends with. Document that `StorageBackend::metadata` answers a missing file with
  `PermanentFileNotAvailable` and nothing else, because `APPE` writes from offset 0 on that kind.
- unftp-sbe-fs: `metadata` answers `PermanentFileNotAvailable` only for a path that names nothing;
  a permission error is `PermissionDenied`, a name too long for the filesystem
  `FileNameNotAllowedError` and any other failure `LocalError`. Every failure used to read as a
  missing file, so `APPE` to a file whose size could not be read overwrote it. `SIZE`, `MDTM` and
  `RNFR` now answer by the real cause (`550 Permission denied`, `553 File name not allowed`,
  `451 Local error`) where they all answered `550 File not found`.
- unftp-sbe-fs: Refuse `APPE` and a `REST` upload through a symbolic link with `550`. The offset
  came from the link's own length, so the write cut the target file down to that length. A `STOR`
  through a link still writes its target.
- unftp-sbe-gcs: Refuse `APPE` to an object that has bytes with `502 Cannot write at an offset into
  a Google Cloud Storage object`. An upload replaces the whole object, so the object was left
  holding only the appended bytes.
- libunftp: `STOU` after `REST` writes its new file from offset 0. It passed the `REST` offset to the
  backend, which wrote the upload at that offset into a new, zero-filled file.
- libunftp: Answer `ABOR` sent after a transfer command but before its data connection is opened with `426`, then
  `226`, and cancel the transfer: a data connection the client opens for it afterwards is closed.
- libunftp: Answer a transfer command still waiting for its data connection with `425` when a later `PASV`, `EPSV`
  or `PORT` replaces that data connection, before the reply to the command that replaced it.
- libunftp: Close the data connection on `ABOR` when no transfer is in progress.
- libunftp: Close a connection the client opens late to a passive port that a later `PASV` or `EPSV` replaced,
  rather than taking it for the new data connection.
- libunftp: Close a data connection that waits for its transfer command once the client replaces it with another.
- libunftp: Answer a transfer whose data channel panics with `451`, rather than leaving the client waiting for its
  reply.
- libunftp: Hold off the idle session timeout only while a transfer's data connection is open, not while an opened
  data connection waits for a command.
- libunftp: While a transfer's data connection is open, answer only `ABOR` and `STAT` without a path at once; any
  other command, `NOOP`, `QUIT`, `PASV`, `EPSV`, `PORT` and `STAT` with a path (a listing RFC 959 gives between
  transfers) included, is answered after the transfer's final reply, in the order the client sent it. The control
  connection is read on meanwhile, so an `ABOR` sent behind such a command, or behind the reply of a command sent
  before the transfer that arrives during it (a slow `SIZE` pipelined with a `RETR`), aborts the transfer at once.
  `ABOR` and `STAT` without a path are answered ahead of the commands held so and of the replies held for after the
  transfer, out of the order the client sent them in: `PASV` then `ABOR` during a download gets `426`, `226`, then
  `227`. RFC 959 (section 5.4) has a client wait for each reply before its next command, and makes `ABOR`, `STAT`
  and `QUIT` the commands it may send during a transfer; a client that pipelines behind a transfer anyway gets the
  abort it asks for rather than having it wait behind commands that cannot run until the transfer ends. Up to 16
  commands wait so; behind them the connection is read only once the transfer has ended and they are answered, so
  a client that keeps sending fills its connection's buffers rather than the server's memory, and an `ABOR` it
  sends behind them finds no transfer to abort. A client that closes the control connection behind a `QUIT` still
  gets the transfer's reply and the `221`.
- libunftp: `ABOR` aborts a running `RETR`, `LIST`, `NLST` or `MLSD` as it aborts an upload: the data connection is
  closed, the transfer is answered with `426` and the `ABOR` with `226` (RFC 959, section 4.1.3), at once. The
  transfer's own `226` used to come, before the `ABOR`'s, only once the backend had sent everything. The client is
  not kept waiting for the backend: its next write fails with `ConnectionAborted`, as when the client hangs up. The
  session's next transfer waits for that backend call to end, until 5 seconds after the `ABOR`, before it calls the
  backend, then cancels it, and the end of the control connection cancels it too, so a session runs at most one
  backend call left over from an `ABOR`, however many transfers its client aborts. An `ABOR` of the next transfer
  while it waits is answered at once, and that transfer never calls the backend; nor does one whose `ABOR` came
  during its data connection's TLS handshake.
- unftp-core: Document what `StorageBackend::get_into`, `get` and `list` see when the client aborts the transfer.
- libunftp: Answer a `LIST`, `NLST` or `MLSD` whose listing cannot be sent in full after its `150`, such as one whose
  client closed the data connection, with `426 Connection closed; transfer aborted`. `LIST` and `NLST` sent no final
  reply, which left the client waiting, and `MLSD` answered `450`.
- libunftp: Answer a command read while a transfer command waits for its data connection after the transfer's final
  reply when the client opens the data connection while the command is handled, as a command read during the
  transfer is; it was answered at once, ahead of the transfer's reply (a `227` to `PASV` before the `226`). A command
  whose reply comes from a task of its own (`SIZE`, `MDTM`, `MD5`, `DELE`, `MKD`, `RNFR` and the like) is caught when
  that reply arrives during the transfer. `ABOR` and `STAT` without a path are still answered at once.
- libunftp: `QUIT` sent while a transfer command waits for its data connection waits for that transfer, as during a
  transfer (RFC 959, section 4.1.1): the transfer runs once the data connection opens, or gets `425` once its wait
  runs out, and the `221` follows its reply; the idle timeout does not close the session meanwhile. `ABOR` sent
  behind such a `QUIT` cancels the transfer at once. A `QUIT` pipelined behind the next transfer command during a
  transfer used to cancel that next transfer with `426`.
- libunftp: Close an idle session with `421 Session timed out. Closing control connection` (RFC 959, section 4.2),
  rather than with `221`, the reply to `QUIT`.
- libunftp: Answer `CWD`, `RMD`, `RNTO` and `QUIT` when the reply of a command answered from a task of its own
  (`SIZE`, `MDTM`, `DELE` and the like) or the end of a transfer reaches the control loop as they are handled. The
  session hung for good then: their handlers sent their outcome to the control loop through its one-slot channel
  from inside the loop, which waited for room only the loop itself could make.
- libunftp: Add `ServerBuilder::passive_accept_timeout`, how long a passive data port waits for the client to
  connect (15 seconds, as it was fixed before), and `ServerBuilder::ftps_data_handshake_timeout`, how long the TLS
  handshake on a data connection may take (15 seconds).
- libunftp: Answer a transfer whose data connection does not end its TLS handshake within
  `ftps_data_handshake_timeout` with `425 Can't open data connection`. The handshake had no time limit, so a client
  that connected and sent nothing left the transfer at its `150` for good, and the session never timed out.
- libunftp: Answer `ABOR` during a data connection's TLS handshake at once, with `426` for the transfer and `226`;
  they came only once the handshake ended. An upload aborted so no longer reaches the storage backend's `put`
  (`APPE` still reads the file's size with `metadata` first, before the handshake).
- libunftp: An upload `ABOR` aborted before the storage backend's `put` was called, on a plain data connection
  too, such as one aborted while `APPE` read the file's size, never reaches `put`: it is answered with `426` and
  `226`, and the file is left as it was. `put` was called with a reader that failed at once, and a backend that
  cuts the file down as it opens it, as unftp-sbe-fs does, lost the file's content to a `STOR` the client had
  aborted.
- libunftp: Answer a transfer command with `425 Can't open data connection` after its `150` when the client does
  not connect to the passive port within `passive_accept_timeout`, when accepting the connection fails, or when
  the port's connection comes from another address than the control connection's and is refused. The transfer
  got no final reply at all. A transfer command sent after the port's wait ran out, with no `PASV` or `EPSV`
  before it, is answered `425` at once rather than with a `150` that nothing followed.
- libunftp: In the pooled listener mode, a passive port waits `passive_accept_timeout` for the client too; it
  waited for as long as the session lasted.
- libunftp: A passive port's wait for the client, `passive_accept_timeout`, runs from when the reply that names the
  port is written. A `PASV` or `EPSV` read as a transfer's data connection opened is answered after the transfer,
  and its wait ran from the command: during a transfer longer than the wait, the port closed before the client
  learned of it, and the client's next transfer got `425`.
- libunftp: In the legacy listener mode, a session holds at most one passive port. The `PASV`, `EPSV` or `PORT`
  that sets up the next data connection closes the port the last `PASV` or `EPSV` opened before it is answered,
  and the end of the session closes it too, so a late connection to a replaced port is refused. A `PASV` or `EPSV`
  closes it before it binds its own, so a passive range of a single port serves each `PASV` of a session. Each
  replaced port stayed bound until its wait ran out, so one client sending `PASV` in a loop could keep the whole
  passive range bound, and every other session got `425`.
- libunftp: Close the control connection of a client that reads none of its replies for the idle session timeout,
  once the connection's buffers are full: a write of replies that the connection accepts no byte of for that long
  ends the session. The time counts from the last bytes accepted, so a client that reads a long reply slowly but
  steadily is not cut off. The write waited for good, and with it the session and its passive port: the idle
  timer does not run during a write, and the port's wait starts once its reply is written. A port whose reply its
  client does not read is now held for at most the idle session timeout plus `passive_accept_timeout`. A client
  that keeps reading a long reply written ahead of the port's, however slowly, keeps its one port and its session
  for as long as it reads.
- libunftp: In the pooled listener mode, a passive port range of a single port works, and the last port of a range
  is handed out too. A single port divided by zero, which panicked the listener, and the search for a free port
  never reached the range's last port.
- libunftp: `PASV` and `EPSV` work with a passive port range of every port, `0..=65535`, and answer one with no
  port, its end below its start, with `425`: the size of either range overflowed, which panicked the command's
  handler and ended the session. A port that cannot be bound is no longer tried twice for one command.
- libunftp: Refuse `PORT` to another host than the client's with `500 Illegal PORT command: not the client's address`
  (RFC 2577, section 3), as vsftpd and ProFTPD do, without connecting to it. The server connected, answered
  `200 PORT command successful`, then closed the connection, so the client learned of the refusal only from its
  transfer's failure. A client on an IPv4-mapped IPv6 control connection keeps the data connection `PORT` opens.
- libunftp: Answer `PORT` with `200` before connecting to the client, and give the connection up once it has not
  opened within `passive_accept_timeout`, as a passive port the client never connects to: the transfer command
  waiting for it gets `425 Can't open data connection`, one sent after it `425` at once. The connection was made
  inside the control loop with no time limit, so a client whose firewall drops the server's SYN froze the session,
  `ABOR` and the idle timeout included, for as long as the system retried, about two minutes on Linux. A
  connection the client refuses is answered the same way, where `PORT` itself was answered `425`, which RFC 959
  does not list among its replies.
- libunftp: Write the `425` of a transfer command whose data connection is given up on (refused, timed out, or opened
  from another address) after the command's `150`, also when the server gives up while it is handling the command.
  The `425` could be written ahead of the `150`, which the client then read as the reply to its next command.
- libunftp: In proxy protocol mode, refuse `PORT` with `502 Active mode is not available behind a proxy`, without
  connecting anywhere. The data channel takes connections from the proxy's address alone, so a connection made to
  the client itself is closed at once. `PORT` was checked against the proxy's address: one naming the client was
  refused as another host, one naming the proxy's host was answered `200` and connected there.
- libunftp: Add `ServerBuilder::ftps_control_handshake_timeout`, how long the TLS handshake on the control
  connection after `AUTH TLS` may take (15 seconds). A client that does not end it in time has its control
  connection closed; one that sent `AUTH TLS` and then nothing kept its session open for good, as the idle session
  timeout does not run during the handshake.
- libunftp: Add `ServerBuilder::data_stall_timeout`, how long a transfer may go on with no byte moving on its data
  connection, in either direction (5 minutes, vsftpd's `data_connection_timeout`; `Duration::MAX` turns it off).
  The time the storage backend takes without writing or reading, such as to build a listing or to open a remote
  source, counts as a stall. A `RETR`, `LIST`, `NLST` or `MLSD` that stalls, under TLS too, is answered
  `426 Data connection stalled; transfer aborted` and its data connection closed at once. A `STOR`, `APPE` or
  `STOU` that stalls has its data connection closed at the backend's next read, which fails, and gets the same
  `426` once the backend returns, whatever it makes of the failure. An upload stops counting once the backend has
  read it to EOF: the time the backend then takes to store it is no stall, however long, and nothing cuts it
  short, `ABOR` and the end of the session included. A download whose client stopped reading, or an
  upload whose client sent nothing, held the transfer, and the session, open for good, since a transfer in
  progress holds off the idle session timeout.
- unftp-core: Document that a stalled transfer's reads in `StorageBackend::put`, and writes in `get_into`, fail
  with `TimedOut`, that the time the backend spends without reading or writing counts toward the stall until `put`
  has read `input` to EOF, and that the server answers it with `426` whatever the backend returns.
- unftp-core: Add `Error::with_reply_text`, the text of the reply a storage error is answered with; the reply code
  stays its kind's. Every storage error was answered with its kind's fixed text, so a backend could not say why it
  refused: a file another client holds locked read `File not found`, without the holder. A control character in the
  text, a CR or LF that would end the reply line and pass the rest off as another reply, is sent as U+FFFD.
- libunftp: Answer `NLST` with the storage backend's own refusal, its code and its text, as `LIST` is. Every failed
  `NLST` was answered `550`, which lftp reads as an empty directory for an `NLST` without a path, so a directory the
  backend refused to list (`552`) read as an empty one; a backend's `451` now reaches the client as `451`. The
  default `StorageBackend::nlst` keeps the storage error inside the I/O error it returns.
- libunftp: Answer `MLST` and `STAT` with a path with the storage backend's own refusal, its code and its text.
  `MLST` answered every refusal with `550`, so a file another client holds locked read as not found, and `STAT`
  with a path answered every refusal of its listing with `451`, which a client retries.

### libunftp 0.25.1

- [#607](https://github.com/Cloudinvoke/libunftp/pull/607) Keep the control connection open after
  an invalid command parameter receives a `501` reply.
- [#609](https://github.com/Cloudinvoke/libunftp/pull/609) Add `ServerBuilder::help_text` to
  customize the multiline `HELP` reply. Reject carriage returns and line feeds within each
  configured line at build time.
- Update compatible dependencies (`bytes`, `nix`, and `uuid`).

### libunftp 0.25.0

- [#602](https://github.com/Cloudinvoke/libunftp/pull/602) Move libunftp and unFTP from bol.com to [CloudInvoke](https://github.com/Cloudinvoke).
  The GitHub repository is now [Cloudinvoke/libunftp](https://github.com/Cloudinvoke/libunftp).
- **BREAKING**: [#604](https://github.com/Cloudinvoke/libunftp/pull/604) Add the current directory,
  client IP, and trace ID to custom `SITE` command contexts. `SiteCommandContext` is now
  `#[non_exhaustive]`, so code constructing it with a struct literal must use
  `SiteCommandContext::new` instead.
- [#606](https://github.com/Cloudinvoke/libunftp/pull/606) Start TLS on the control channel right after the
  `234` reply to `AUTH TLS`, so a client that sends its ClientHello at once is no longer answered in plain text
  ([#605](https://github.com/Cloudinvoke/libunftp/issues/605)).
- Reject buffered command lines exceeding 8192 bytes without a newline, replying with `500` and closing the connection.
- Reject oversized PROXY protocol headers without panicking and time out incomplete headers after five seconds.
- Depend on `unftp-core` 0.1.1 and update dependencies.
- Fix README links, logo rendering, and examples.

### unftp-auth-jsonfile 0.4.1, unftp-auth-pam 0.3.1, unftp-auth-rest 0.3.2, unftp-sbe-fs 0.4.1, unftp-sbe-gcs 0.3.2

- Depend on `unftp-core` 0.1.1 and update dependencies.
- [#601](https://github.com/bolcom/libunftp/pull/601) Upgrade `base64` to 0.23.1 for the JSON-file
  authenticator, and the filesystem backend's test dependencies to `nix` 0.31.3
  and `rstest` 0.28.0.
- Expand backend READMEs, correct documentation links and examples, and clarify JSON-file
  certificate matching and PBKDF2 salt generation.

### unftp-core 0.1.1

- [#601](https://github.com/bolcom/libunftp/pull/601) Upgrade `unftp-core`'s `md-5` dependency to 0.11.0 while preserving
  the default storage implementation's 32-character lowercase hexadecimal MD5 output.
- [#595](https://github.com/bolcom/libunftp/pull/595) Clarify authentication and storage contracts,
  correct rustdoc links, and improve the README in `unftp-core`. Public trait signatures are unchanged.
- [#602](https://github.com/Cloudinvoke/libunftp/pull/602) Update repository and author metadata, and use an absolute URL for the README logo so it displays on crates.io.
- Explain prominently that backend implementers should use `unftp-core`.

### unftp-auth-rest v0.3.1

- [#592](https://github.com/bolcom/libunftp/pull/592) Require patched `rustls-webpki` 0.103.16 or later
  to reject compromised eMudhra intermediate CA keys
  ([RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382)).
- Upgrade dependencies, including `regex` 1.13.1.

### unftp-sbe-gcs v0.3.1

- [#592](https://github.com/bolcom/libunftp/pull/592) Require patched `rustls-webpki` 0.103.16 or later
  to reject compromised eMudhra intermediate CA keys
  ([RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382)).
- [#601](https://github.com/bolcom/libunftp/pull/601) Upgrade `base64` to 0.23.1 and other dependencies.

### libunftp 0.24.0

- [#583](https://github.com/bolcom/libunftp/pull/583) Document custom `SITE` commands in the README,
  list `unftp-site-hash` as an extension, and recommend the `unftp-site-*` prefix for extension crates.
- [#592](https://github.com/bolcom/libunftp/pull/592) Require patched `rustls-webpki` 0.103.16 or later in
  libunftp to reject compromised eMudhra intermediate CA keys
  ([RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382)).
- [#582](https://github.com/bolcom/libunftp/pull/582) End a PROXY protocol header read with an
  unexpected EOF error when the peer closes before sending a complete header, avoiding an endless
  read loop.
- **BREAKING**: [#569](https://github.com/bolcom/libunftp/pull/569) Include the FTP working directory in
  `DataEvent::Got` (`RETR`) and `DataEvent::Put` (`STOR` and `APPE`) paths. For example, uploading
  `photo.jpg` in `/uploads` now reports `/uploads/photo.jpg` instead of `photo.jpg`; at the FTP root
  it reports `/photo.jpg`. Listeners that compare paths or construct storage keys from them must
  handle paths rooted at the user's FTP root rather than raw command arguments. These paths are
  not backend filesystem paths or object URLs, and are not canonicalized. Delete, rename, and
  directory events already use this convention.
- [#578](https://github.com/bolcom/libunftp/pull/578) and
  [#594](https://github.com/bolcom/libunftp/pull/594) Preserve leading, embedded, and trailing
  whitespace in `LIST` pathnames, including after options and `--`.
- [#601](https://github.com/bolcom/libunftp/pull/601) Upgrade `nix` to 0.31.3.

### libunftp 0.23.1

- [#571](https://github.com/bolcom/libunftp/pull/571) Add custom `SITE` subcommands through `ServerBuilder::site_command` and the public
  `SiteCommandHandler`, `SiteCommandContext`, `Reply`, and `ReplyCode` types in `libunftp::options`.
  Handlers run after authentication and receive the command arguments, user details, storage backend,
  and session logger. The built-in `SITE MD5` remains available. Unknown `SITE` subcommands
  now return `502` instead of `500`.
- [#576](https://github.com/bolcom/libunftp/pull/576) Validate custom `SITE` registrations when building the server: reject invalid names, duplicate
  names (case-insensitive), attempts to replace `MD5`, and registrations made before calling
  `user_detail_provider`.
- [#573](https://github.com/bolcom/libunftp/pull/573) Fix a panic when encoding multiline replies containing blank lines.
- [#568](https://github.com/bolcom/libunftp/pull/568) Use the accepted control connection's local address in pooled listener mode, including when the
  listener binds to a wildcard address.
- Update dependencies, including [#567](https://github.com/bolcom/libunftp/pull/567) and
  [#574](https://github.com/bolcom/libunftp/pull/574), and expand tests and documentation for custom
  `SITE` commands ([#571](https://github.com/bolcom/libunftp/pull/571)).
  Consumers pinning `async-trait` below 0.1.92 must update that pin to resolve dependencies.

### libunftp 0.23.0, unftp-auth-jsonfile v0.4.0, unftp-auth-pam v0.3.0, unftp-auth-rest v0.3.0, unftp-sbe-fs v0.4.0, unftp-sbe-gcs v0.3.0

- **BREAKING**: Introduced `unftp-core` and moved backend-facing auth/storage traits and types there.
  Backends now depend on `unftp-core` directly and `libunftp` depends on this core crate. Backends
  depending on `libunftp` will no longer compile. For those, updating Cargo.toml to use `unftp-core` should be
  sufficient though, as no other code level breaking changes were introduced.
- **BREAKING**: Updated backend crates in this repository to use `unftp-core` and removed the `ServerExt`
  helpers in the `unftp-sbe-*` crates. Examples now use `ServerBuilder` directly. This was needed to avoid
  these back-ends to depend on `libunftp`.
- Bump versions for `unftp-auth-*` and `unftp-sbe-*` crates to reflect the API split.

### libunftp 0.22.0

- [#550](https://github.com/bolcom/libunftp/pull/550) Split Authenticators from the Subject Resolving (UserDetail
  Providing) concern:
    - **BREAKING**: Refactored `Authenticator` trait to be non-generic and return `Principal` instead of a generic
      `User`
      type. This decouples authentication (verifying credentials) from user detail retrieval (obtaining full user
      information).
    - Introduced `Principal` struct representing an authenticated user's identity (username). This is the minimal
      information returned by authentication.
    - Introduced `UserDetailProvider` trait to convert a `Principal` into a full `UserDetail` implementation. This
      allows
      authentication and user detail lookup to be separated.
    - Introduced `AuthenticationPipeline` struct that combines an `Authenticator` and a `UserDetailProvider` to provide
      a
      complete authentication flow.
    - Added `DefaultUserDetailProvider` implementation that returns `DefaultUser` for convenience.
    - **BREAKING**: Updated all `unftp-auth-*` crates (`unftp-auth-jsonfile`, `unftp-auth-pam`, `unftp-auth-rest`) to
      use
      the new non-generic `Authenticator` trait.
    - Updated all examples and tests to use the new authentication pattern.
- [#551](https://github.com/bolcom/libunftp/pull/551) Let authenticators know the FTP Command channel TLS state
- [#553](https://github.com/bolcom/libunftp/pull/553) Introduced a new "pooled listener" mode
  (.pooled_listener_mode()) for high-traffic servers.
    - This mode improves passive connection performance and security by pre-binding all passive ports.
    - Fixed a memory leak in the passive port Switchboard (used by Pooled and Proxy modes). A new scavenger task now
      cleans up expired and orphaned port reservations.
    - Fixed the PORT command (Active Mode) so that it now works correctly in all listener modes.
    - Fixed that the EPSV command is now correctly disabled in Proxy Protocol mode where it is not (yet) supported.
- **BREAKING**: Removed the deprecated `Server::new` and `Server::with_authenticator` methods. The `ServerBuilder`
  struct should be used instead.

### libunftp 0.21.1

- Compile against Rust 1.92.0 in CI
- [#547](https://github.com/bolcom/libunftp/pull/547) Put metrics and proxy-protocol functionality behind features (
  `prometheus` and `proxy_protocol`).
- [#548](https://github.com/bolcom/libunftp/pull/548) Fix error message typos
- [#541](https://github.com/bolcom/libunftp/pull/541) Initial MLSD (Machine List Directory) command implementation (RFC
    3659)
- [#541](https://github.com/bolcom/libunftp/pull/541) Fix MLST output formatting
- [#541](https://github.com/bolcom/libunftp/pull/541) Fix MLSx facts must have a terminating semicolon according to RFC
  3659 section 7.2
- [#541](https://github.com/bolcom/libunftp/pull/541) Fix wrong use of metadata.uid() instead of metadata.gid()
- [#540](https://github.com/bolcom/libunftp/pull/540) Fix build with "ring" instead of "aws_lc_rs" feature
- Implement 550 error code for RNFR command
- Bump dependencies

### unftp-sbe-gcs v0.2.8

- Upgrade to libunftp v0.21.0
- Upgrade dependencies

### unftp-sbe-fs v0.3.0

- Upgrade to libunftp v0.21.0
- Breaking: Don't panic during Filesystem::new
- Upgrade dependencies

### unftp-auth-jsonfile v0.3.6, unftp-auth-pam v0.2.7, unftp-auth-rest v0.2.8

- Upgrade to libunftp v0.21.0
- Upgrade dependencies

### libunftp 0.21.0

- Upgraded dependencies
- Compiling against Rust 1.85.0
- Bumped codebase to Edition 2024
- [#531](https://github.com/bolcom/libunftp/pull/531) Implement EPSV FTP command
- [#533](https://github.com/bolcom/libunftp/pull/533) BREAKING: Make passive port range inclusive
- [#519](https://github.com/bolcom/libunftp/pull/519) Create new `ring` feature to use `ring` over `aws-lc-rs`
- [#536](https://github.com/bolcom/libunftp/pull/536) Implement MLST command
- Add `ftps_manual` method to ServerBuilder, hiding it behind a `experimental` feature.

### libunftp 0.20.3

_tag: libunftp-0.20.3_

- [#528](https://github.com/bolcom/libunftp/pull/528) Fix to enable socket reuse that caused 425 errors in passive mode

## 2024-12-15 Release of all crates

### libunftp 0.20.2

_tag: libunftp-0.20.2_

- Upgraded dependencies

### unftp-auth-jsonfile v0.3.5, unftp-auth-pam v0.2.6

- Compiled against libunftp v0.20.2
- Upgraded dependencies

### unftp-auth-rest v0.2.7

- [520](https://github.com/bolcom/libunftp/pull/520) Allow https for auth rest url
- Compiled against libunftp v0.20.2
- Upgraded dependencies

### unftp-sbe-fs v0.2.6, unftp-sbe-gcs v0.2.7

- Compiled against libunftp v0.20.2
- Upgraded dependencies

### libunftp 0.20.1

- Fixed a build issue on Windows
- Upgraded dependencies
- Fixed examples on FreeBSD

### unftp-auth-jsonfile v0.3.4, unftp-auth-pam v0.2.5, unftp-auth-rest v0.2.5

- Compiled against libunftp v0.20.0
- Upgraded dependencies

### unftp-sbe-fs v0.2.5

- Compiled against libunftp v0.20.0
- Fixed the format of the LIST command
- Upgraded dependencies

### unftp-sbe-gcs v0.2.6

- Compiled against libunftp v0.20.0
- Fix listing when root path is set (#509)
- Upgraded dependencies

### libunftp 0.20.0

_tag: libunftp-0.10.0_

- Compile against Rust 1.78.0
- Added support for Capsicum on FreeBSD (#481)
- Fixed proxy protocol issue #494 when removing stale data channel
- Upgraded dependencies
- Code cleanup and documentation improvements
- BREAKING: Introduced a new `ServerBuilder` struct to build the `Server`.

### libunftp 0.19.1

_tag: libunftp-0.19.1_

- Upgraded dependencies

### unftp-auth-rest v0.2.4

- [#492](https://github.com/bolcom/libunftp/pull/492) Added source IP parameter support
- compiled against libunftp v0.19.1

### unftp-auth-jsonfile v0.3.3, unftp-auth-pam v0.2.4

- compiled against libunftp v0.19.1

### unftp-sbe-fs v0.2.4, unftp-auth-pam v0.2.5

- compiled against libunftp v0.19.1

### libunftp 0.19.0

_tag: libunftp-0.19.0_

- [#471](https://github.com/bolcom/libunftp/pull/471) Added unFTP documentation link to help command output
- Include libunftp version in help command output
- [#470](https://github.com/bolcom/libunftp/pull/470) Fixed issue with modified datetime formatting for `Fileinfo` where
  old
  dates didn't render correctly.
- [#482](https://github.com/bolcom/libunftp/pull/482) Fixed RUSTSEC-2023-0052
- Compile against Rust 1.72.0
- BREAKING: Upgrade to latest bitflags dependency. Bitflags are exposed in the API
  for the TlsFlags option.
- Improved tests
- Upgraded dependencies

### unftp-sbe-gcs v0.2.3

- [#449](https://github.com/bolcom/libunftp/pull/449) GCS Backend has had a cleanup (deduplication, modularization)
- [#461](https://github.com/bolcom/libunftp/pull/461) Better GCS error mapping to FTP and convey the causing
- [#465](https://github.com/bolcom/libunftp/pull/465) Handle paginated results for LIST fixing issue #464
- [#466](https://github.com/bolcom/libunftp/pull/465) Fixed an (unreleased) issue regarding root directory affecting
  list and cwd
- [#467](https://github.com/bolcom/libunftp/pull/467) Added more verbose error details for HTTP responses with error
  body
- [#478](https://github.com/bolcom/libunftp/pull/468) Fixed CWD on / error when the directory was empty

### libunftp 0.18.9

_tag: libunftp-0.18.9_

- [#461](https://github.com/bolcom/libunftp/pull/461) Cleaned INFO log output
- [#461](https://github.com/bolcom/libunftp/pull/461) New metrics (ftp_transferred_total, ftp_sent_bytes,
  ftp_received_bytes)
- [#461](https://github.com/bolcom/libunftp/pull/461) Useful new log messages such as data command summary with transfer
  speed
- [#461](https://github.com/bolcom/libunftp/pull/461) Fixed bug where REST command didn't work correctly
- [#461](https://github.com/bolcom/libunftp/pull/461) Various other bug fixes (RETR reply on missing data connection,
  mapping to correct ftp errors)
- [#458](https://github.com/bolcom/libunftp/pull/458), [66756f1](https://github.com/bolcom/libunftp/commit/66756f1af19515c2df65fa58518d7c874fb2497a)
  Added partial support for FTP Active Mode. See `Server::active_passive_mode`
- [#453](https://github.com/bolcom/libunftp/pull/453) Added support for the BYE command
- Upgraded dependencies and Rust version

## 2023-01-25 Release of all crates

### libunftp 0.18.8

_tag: libunftp-0.18.8_

- Upgraded dependencies

### unftp-sbe-gcs v0.2.2

- [#384](https://github.com/bolcom/libunftp/issues/384) Implemented caching of the access token for GCS
- Upgraded dependencies
- compiled against libunftp v0.18.8

### unftp-auth-jsonfile v0.3.1, unftp-auth-{rest,pam} v0.2.2

- Upgraded dependencies
- compiled against libunftp v0.18.8

### 2022-12-07 unftp-auth-jsonfile v0.3.0

- [#441](https://github.com/bolcom/libunftp/issues/441) JsonFile authenticator: support gzipped and base64-encoded file

### 2022-10-26 libunftp 0.18.7

- [#430](https://github.com/bolcom/libunftp/pull/430) Fix issue with proxy protocol hash construction
- [#432](https://github.com/bolcom/libunftp/pull/432) Show Trace ID as hex in debug output
- [#434](https://github.com/bolcom/libunftp/issues/434) Time out if client doesn't connect on data port after PASV
- Upgraded dependencies

### 2022-09-25 libunftp 0.18.6

- [#429](https://github.com/bolcom/libunftp/pull/429) Await proxy protocol header in a separate task, fixes
  issue [#208](https://github.com/bolcom/libunftp/issues/208)
- [#428](https://github.com/bolcom/libunftp/pull/428) Support Elliptic Curve Private Keys
- Upgraded dependencies

## 2022-06-25 Release of all crates

### unftp-auth-gcs v0.2.1

_tag: unftp-auth-jsonfile-0.2.1_

- [#416](https://github.com/bolcom/libunftp/pull/416) GCS support for `RMD`. Plus `CWD` now checks target directory
  existence
- [#415](https://github.com/bolcom/libunftp/pull/415) Support directory timestamps in GCS. To resolve issues with some
  UI FTP clients, such as Cyberduck

### unftp-auth-* v0.2.1

- compiled unftp-auth-pam against libunftp v0.18.5
- compiled unftp-auth-rest against libunftp v0.18.5

### unftp-sbe-* v0.2.1

- compiled unftp-sbe-fs against libunftp v0.18.5
- compiled unftp-sbe-gcs against libunftp v0.18.5

### 2022-06-24 libunftp 0.18.5

_tag: libunftp-0.18.5_

- [#414](https://github.com/bolcom/libunftp/pull/414) Fixed path display issues for Windows clients.
- [#413](https://github.com/bolcom/libunftp/pull/413) Fixed issue where the `OPTS UTF8` command was not handled
  correctly
  as seen with the FTP client included in Windows Explorer.
- Upgraded dependencies

## 2022-01-21 libunftp 0.18.4

_tag: libunftp-0.18.4_

- [#343](https://github.com/bolcom/libunftp/pull/343), anti - brute force password guessing feature, choose from
  different failed login attempts policies: deters
  successive failed login attempts based on IP, username or the combination of both
- [#403](https://github.com/bolcom/libunftp/pull/403), [#404](https://github.com/bolcom/libunftp/pull/404) Improved
  logging: The username and file path are logged in
  separate fields in more places.
- [#405](https://github.com/bolcom/libunftp/pull/405) Improved metrics: The `ftp_reply_total` and `ftp_error_total`
  counters now have new labels `event` and `event_type` to allow correlation with the event for which a reply is given
  or for which an error occurred.
- [#402](https://github.com/bolcom/libunftp/pull/402) Allow `OPTS UTF8 ..` without needing to authenticate.
- Upgraded dependencies

## 2022-01-21 libunftp 0.18.3

_tag: libunftp-0.18.3_

- [#394](https://github.com/bolcom/libunftp/pull/394) Implemented a new API (`Server.notify_data`
  and `Server.notify_presence`)
  to allow listening for file events.
- Upgraded dependencies

## 2021-09-25 libunftp 0.18.2

_tag: libunftp-0.18.2_

- [#386](https://github.com/bolcom/libunftp/issues/386) Implemented graceful shutdown through the
  Server.shutdown_indicator method.
- Upgraded to rustls v0.20.0
- Upgraded other minor dependency versions
- Testing improvements

## 2021-09-25 libunftp 0.18.1

_tag: libunftp-0.18.1_

- Replace futures with futures-util and use Tokio's mpsc channels
- [#371](https://github.com/bolcom/libunftp/pull/371), [#377](https://github.com/bolcom/libunftp/pull/377) Fixed an
  issue where rclone reported all file sizes as 0. The fix was to include the number of links to a file in the output
  to the client.
- Fixed a unit tests
- Upgraded dependencies
- [#379](https://github.com/bolcom/libunftp/pull/379) Fixed an issue where the `Permissions` struct could not be used
  even though it was public.
- [#380](https://github.com/bolcom/libunftp/pull/380), [#381](https://github.com/bolcom/libunftp/pull/381) Return STAT
  response as a multi-line in accordance with RFC 959 in order to fix an issue with the Cyberduck client.

## 2021-07-13 Release of all crates

### libunftp 0.18.0

_tag: libunftp-0.18.0_

- [#356](https://github.com/bolcom/libunftp/pull/356) Authenticators can now also take the connection source IP, and
  the client certificate chain into account in addition to the password when performing authentication.
- [#356](https://github.com/bolcom/libunftp/pull/356/files) **Breaking**: The `Authenticator::authenticate` method now
  takes a `Credentials` structure reference instead of a `str` reference for the second parameter.
- [#373](https://github.com/bolcom/libunftp/pull/373) **Breaking**: The `StorageBackend` methods were all changed to
  take a reference of a user (`&User`) instead of an optional reference to it (`&Option<User>`).
- Dependency upgrades and cleanups
- Fixed an issue where OPTS UTF8 returned the wrong FTP reply code
- [#361](https://github.com/bolcom/libunftp/issues/361) Don't allow consecutive PASS commands
- Added support for TLS client certificates
- [#358](https://github.com/bolcom/libunftp/pull/358/files) Added the ability for authenticators to do password-less
  authentication when the user presents a valid client certificate. See the `Authenticator.cert_auth_sufficient` method.

### unftp-auth-jsonfile v0.2.0

_tag: unftp-auth-jsonfile-0.2.0_

- Added support for per-user IP allow lists
- [#369](https://github.com/bolcom/libunftp/issues/369) Added support for per-user client certificate CN matching
- [#355](https://github.com/bolcom/libunftp/pull/355) Created a new Docker image that generates PBKDF2 keys for the
  authenticator.

### unftp-auth-* v0.2.0

- compiled unftp-auth-pam against libunftp v0.18.0
- compiled unftp-auth-rest against libunftp v0.18.0

### unftp-sbe-* v0.2.0

- compiled unftp-sbe-fs against libunftp v0.18.0
- compiled unftp-sbe-gcs against libunftp v0.18.0

## 2021-05-22 unftp-sbe-gcs v0.1.1

_tag: unftp-sbe-gcs-0.1.1_

- Added an extension trait that adds a `Server::with_gcs` constructor.
- Added support for the `SITE MD5` FTP command. Also
  see [Server::sitemd5](https://docs.rs/libunftp/0.17.4/libunftp/struct.Server.html#method.sitemd5) in libunftp.

## 2021-05-22 libunftp 0.17.4

_tag: libunftp-0.17.4_

- Added a new `SITE MD5` command that allows FTP clients to obtain the MD5 checksum of a remote file. The feature is
  disabled for anonymous users by default.
  See [Server::sitemd5](https://docs.rs/libunftp/0.17.4/libunftp/struct.Server.html#method.sitemd5).

## 2021-05-02 libunftp v0.17.3

_tag: libunftp-0.17.3_

- Added Mutual TLS support.

## 2021-05-01 unftp-auth-jsonfile v0.1.1

_tag: unftp-auth-jsonfile-0.1.1_

- Added support for PBKDF2 encoded passwords

## 2021-04-25 libunftp v0.17.2

_tag: libunftp-0.17.2_

- Fixed output formatting of the FEAT command.
- Fixed the SIZE command that wrongly took the REST restart position into account and also caused number overflows
  because of that.
- Removed panics that could happen when failing to load the TLS certificate or key, these errors are now propagated via
  the `Server::listen` method.
- Implemented TLS session resumption with server side session IDs.
- Implemented TLS session resumption with [tickets](https://tools.ietf.org/html/rfc5077).
- Added the `Server::ftps_tls_flags` method to allow switching TLS features on or off.

## 2021-04-18 libunftp v0.17.1

_tag: libunftp-0.17.1_

Changes in this release:

- [#327](https://github.com/bolcom/libunftp/issues/327) Allow PROT and PBSZ without requiring authentication.
- [#330](https://github.com/bolcom/libunftp/pull/330) Load TLS certificates only once at startup instead of on every
  connect.

## 2021-03-26 Newly splitted auth and storage back-ends

- Released [unftp-sbe-gcs](https://crates.io/crates/unftp-sbe-gcs)
- Released [unftp-sbe-fs](https://crates.io/crates/unftp-sbe-fs)
- Released [unftp-auth-jsonfile](https://crates.io/crates/unftp-auth-jsonfile)
- Released [unftp-auth-pam](https://crates.io/crates/unftp-auth-pam)
- Released [unftp-auth-rest](https://crates.io/crates/unftp-auth-rest)

## 2021-03-26 libunftp v0.17.0

_tag: libunftp-0.17.0_

The main focus of this release was the removal of contained authentication and storage back-ends from the libunftp crate
and into their own crates. As you can imagine this brings about breaking changes.

Source code for these crates can still be found in this repository under the `crates` directory.

Breaking Changes:

- Split the GCS back-end into crate [unftp-sbe-gcs](https://crates.io/crates/unftp-sbe-gcs)
- Split the Filesystem back-end into crate [unftp-sbe-fs](https://crates.io/crates/unftp-sbe-fs)
- Split the JSON file authenticator into crate [unftp-auth-jsonfile](https://crates.io/crates/unftp-auth-jsonfile)
- Split the PAM authenticator into crate [unftp-auth-pam](https://crates.io/crates/unftp-auth-pam)
- Split the REST authenticator into crate [unftp-auth-rest](https://crates.io/crates/unftp-auth-rest)
- Changed some public API names to adhere to Rust naming conventions:
    - PAMAuthenticator became PamAuthenticator
    - PassiveHost::IP became PassiveHost::Ip
    - PassiveHost::DNS became PassiveHost::Dns
    - RestError::HTTPStatusError became RestError::HttpStatusError
    - RestError::JSONDeserializationError became RestError::JsonDeserializationError
    - RestError::JSONSerializationError became RestError::JsonSerializationError
- The `Server::with_fs` method moved into the `ServerExt` extension trait of `unftp-sbe-fs`
- The `Server::with_fs_and_auth` method was removed. Use the `Server::with_authenticator` method instead.

Other changes:

- Upgraded outdated dependencies
