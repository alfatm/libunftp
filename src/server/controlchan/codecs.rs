use super::{
    Reply,
    command::Command,
    error::{ControlChanError, ControlChanErrorKind},
    line_parser,
};

use bytes::{Buf, BytesMut};
use std::io::Write;
use tokio_util::codec::{Decoder, Encoder};

// The most bytes of a command line's text, without its line ending, that we buffer while waiting for
// the '\n' that ends it. RFC 959 sets no limit (vsftpd uses 4096); without one, a client could make the
// buffer grow until the idle timeout. The line ending is left out so that the same text is accepted
// whether it ends with "\r\n" or with a bare "\n".
const MAX_LINE_LENGTH: usize = 8192;

// Telnet's "interpret as command" byte (RFC 854). The control connection is a Telnet connection
// (RFC 959, section 4.1.3), so every 0xFF a client sends starts a Telnet command: a byte 0xFF in a
// command's text is sent doubled. 0xFF never occurs in UTF-8, so no command loses a byte to this.
const IAC: u8 = 0xFF;
// The Telnet commands of RFC 854 that are two bytes long, IAC and the command: SE, NOP, DM, BRK,
// IP, AO, AYT, EC, EL and GA.
const TWO_BYTE_COMMANDS: std::ops::RangeInclusive<u8> = 0xF0..=0xF9;
// Subnegotiation Begin: the bytes up to IAC SE (Subnegotiation End) are an option's parameters.
const SB: u8 = 0xFA;
const SE: u8 = 0xF0;
// The Telnet commands that are followed by an option byte: WILL, WONT, DO and DONT.
const NEGOTIATION: std::ops::RangeInclusive<u8> = 0xFB..=0xFE;

// Where the Telnet decoding of the control connection stands between two reads: a Telnet command
// can be split across them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Telnet {
    // Reading the command line's text.
    Text,
    // After an IAC: the next byte names the command.
    Command,
    // After IAC WILL, WONT, DO or DONT: the next byte is the option.
    Option,
    // After IAC SB: dropping the subnegotiation's bytes.
    Subnegotiation,
    // After an IAC inside a subnegotiation: SE ends it.
    SubnegotiationIac,
}

// FTPCodec implements tokio's `Decoder` and `Encoder` traits for the control channel, that we'll
// use to decode FTP commands and encode their responses.
//
// The decoder takes the Telnet commands out of the incoming bytes before it splits them into
// lines. A client interrupts a transfer with Telnet's "Interrupt Process" and "Synch" (IAC IP,
// IAC DM) before ABOR (RFC 959, section 4.1.3), lftp by default; over TLS they arrive inside the
// TLS stream, and this decoder runs after TLS, so it sees them either way. The Telnet commands of
// RFC 854 are dropped: the server acts on the ABOR that follows IP and the Synch, and the other
// commands mean nothing on an FTP control connection. Option negotiation (IAC WILL, WONT, DO, DONT
// and the option) is ignored and not answered, as lftp ignores a server's, since no FTP client asks
// for an option; a subnegotiation (IAC SB up to IAC SE) is dropped whole, its bytes counted against
// the line's limit so that one that never ends is refused as an overlong line. IAC IAC is the byte
// 0xFF.
//
// An IAC before any other byte is kept, with that byte, as the command's text. A client that does
// not double a 0xFF in a Latin-1 name breaks RFC 854, but dropping the byte after its 0xFF would
// make it act on another name, or let the 0xFF eat the line's CR. The commands 0xEC to 0xEF (EOF,
// SUSP, ABORT of RFC 1184's line mode, EOR of RFC 885) are kept as text too: a client sends them
// only after agreeing to their option, and this server agrees to none.
pub struct FtpCodec {
    // The text of the command line read so far, without its Telnet commands.
    line: BytesMut,
    // The bytes of subnegotiations dropped from the command line read so far.
    subnegotiated: usize,
    // Where the Telnet decoding stands after the last byte taken into `line`.
    telnet: Telnet,
}

impl FtpCodec {
    pub fn new() -> Self {
        FtpCodec {
            line: BytesMut::new(),
            subnegotiated: 0,
            telnet: Telnet::Text,
        }
    }

    // Takes a byte of the command's text and tells whether it ends the line.
    fn text(&mut self, byte: u8) -> bool {
        self.line.extend_from_slice(&[byte]);
        byte == b'\n'
    }

    // Tells whether the text read so far, with the subnegotiations dropped from it, is over the limit.
    // The text leaves out the '\n' that ends the line and a '\r' before it, as well as a '\r' that is
    // the last byte read, which may yet turn out to start the line ending.
    fn too_long(&self) -> bool {
        let text = self.line.strip_suffix(b"\n").unwrap_or(&self.line);
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        text.len().saturating_add(self.subnegotiated) > MAX_LINE_LENGTH
    }
}

impl Decoder for FtpCodec {
    // A malformed line is an item, not a decoder error: Framed ends the stream after a decoder
    // error, and the control loop would then close the connection.
    type Item = Result<Command, ControlChanError>;
    type Error = ControlChanError;

    // Here we decode the incoming bytes into a meaningful command. We take bytes up to and
    // including the first '\n' of the command's text and parse the line using `Command::parse()`;
    // the bytes after it stay in `buf` (after AUTH TLS they are the client's TLS handshake). This
    // method will be called by tokio.
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let mut taken = 0;
        let mut line_ended = false;
        for &byte in buf.iter() {
            taken += 1;
            self.telnet = match (self.telnet, byte) {
                (Telnet::Text, IAC) => Telnet::Command,
                (Telnet::Text, _) => {
                    line_ended = self.text(byte);
                    Telnet::Text
                }
                (Telnet::Command, IAC) => {
                    self.line.extend_from_slice(&[IAC]);
                    Telnet::Text
                }
                (Telnet::Command, SB) => Telnet::Subnegotiation,
                (Telnet::Command, _) if NEGOTIATION.contains(&byte) => Telnet::Option,
                (Telnet::Command, _) if TWO_BYTE_COMMANDS.contains(&byte) => Telnet::Text,
                // A lone IAC: it and the byte after it are text, and that byte may end the line.
                (Telnet::Command, _) => {
                    self.line.extend_from_slice(&[IAC]);
                    line_ended = self.text(byte);
                    Telnet::Text
                }
                (Telnet::Option, _) => Telnet::Text,
                (Telnet::Subnegotiation, IAC) => Telnet::SubnegotiationIac,
                (Telnet::SubnegotiationIac, SE) => Telnet::Text,
                (Telnet::Subnegotiation, _) | (Telnet::SubnegotiationIac, _) => Telnet::Subnegotiation,
            };
            if matches!(self.telnet, Telnet::Subnegotiation | Telnet::SubnegotiationIac) {
                self.subnegotiated += 1;
            }
            if line_ended || self.too_long() {
                break;
            }
        }
        buf.advance(taken);
        if line_ended {
            let line = self.line.split();
            self.subnegotiated = 0;
            Ok(Some(line_parser::parse(line).map_err(ControlChanError::from)))
        } else if self.too_long() {
            Err(ControlChanErrorKind::CommandLineTooLong.into())
        } else {
            Ok(None)
        }
    }

    // The connection ended. A command line cut off by the end, or a Telnet command, is an error,
    // as tokio's default answers bytes left in `buf`: this decoder keeps them in `line` instead.
    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.decode(buf)? {
            Some(item) => Ok(Some(item)),
            None if self.line.is_empty() && self.telnet == Telnet::Text => Ok(None),
            None => Err(std::io::Error::other("bytes remaining on stream").into()),
        }
    }
}

// The text of one reply line as it is written: each control character in it is written as U+FFFD.
// A reply's text can come from outside the server, such as a file name a backend lists for `STAT`, and
// a CR or LF in it would end the line early and let the rest pass for another reply (RFC 959, section
// 4.2, ends each reply line with CRLF). The line endings are the codec's own, written around this text.
// `unftp-core` keeps a storage error's reply text on one line the same way, inside its public
// `Error::with_reply_text`; sharing that code would add an item to that crate's public API. A tab passes:
// it is a Telnet format effector (RFC 854) that ends no line, and a file name may hold one.
fn one_line(text: &str) -> String {
    text.chars().map(|c| if c.is_control() && c != '\t' { '\u{fffd}' } else { c }).collect()
}

impl Encoder<Reply> for FtpCodec {
    type Error = ControlChanError;

    // Here we encode the outgoing response
    fn encode(&mut self, reply: Reply, buf: &mut BytesMut) -> Result<(), Self::Error> {
        let mut buffer = vec![];
        match reply {
            Reply::None => {
                return Ok(());
            }
            Reply::CodeAndMsg { code, msg } => {
                if msg.is_empty() {
                    writeln!(buffer, "{}\r", code as u32)?;
                } else {
                    writeln!(buffer, "{} {}\r", code as u32, one_line(&msg))?;
                }
            }
            Reply::MultiLine { code, lines } => {
                let mut lines: Vec<String> = lines.iter().map(|line| one_line(line)).collect();
                // Get the last line since it needs to be preceded by the response code.
                let last_line = lines.pop().unwrap_or_default();

                // Lines starting with a digit should be indented
                for it in lines.iter_mut() {
                    if it.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        it.insert(0, ' ');
                    }
                }
                if lines.is_empty() {
                    writeln!(buffer, "{} {}\r", code as u32, last_line)?;
                } else {
                    write!(buffer, "{}-{}\r\n{} {}\r\n", code as u32, lines.join("\r\n"), code as u32, last_line)?;
                }
            }
        }
        buf.extend(&buffer);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::ReplyCode;
    use super::*;

    #[test]
    fn encode_multiline_reply_with_blank_line_does_not_panic() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::new();
        let reply = Reply::new_multiline(ReplyCode::HelpMessage, vec!["Usage: foo", "", "Options:"]);

        codec.encode(reply, &mut buf).unwrap();

        assert_eq!(buf, "214-Usage: foo\r\n\r\n214 Options:\r\n".as_bytes());
    }

    // A file name such as "a\r\n200 ok" (Linux allows it) in a reply's text must not end the reply line
    // and pass for a reply of its own: the client would match it to its next command.
    #[test]
    fn encode_keeps_a_line_break_in_a_reply_text_inside_its_line() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::new();
        let reply = Reply::new_multiline(ReplyCode::CommandOkay, vec!["-rw-r--r-- a\r\n200 ok", "a\r\n200 ok"]);
        codec.encode(reply, &mut buf).unwrap();
        assert_eq!(buf, "200--rw-r--r-- a\u{fffd}\u{fffd}200 ok\r\n200 a\u{fffd}\u{fffd}200 ok\r\n".as_bytes());

        let mut buf = BytesMut::new();
        codec.encode(Reply::new(ReplyCode::FileStatus, "a\r\n200 ok\x07\t"), &mut buf).unwrap();
        assert_eq!(buf, "213 a\u{fffd}\u{fffd}200 ok\u{fffd}\t\r\n".as_bytes());
    }

    // A middle line that starts with a digit is still indented, so that it cannot pass for the last line;
    // its other characters, Unicode included, are written as they are.
    #[test]
    fn encode_keeps_printable_text_and_indents_a_line_that_starts_with_a_digit() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::new();
        let reply = Reply::new_multiline(ReplyCode::SystemStatus, vec!["Extensions supported:", "200 Ayşe", " SIZE", "END"]);
        codec.encode(reply, &mut buf).unwrap();
        assert_eq!(buf, "211-Extensions supported:\r\n 200 Ayşe\r\n SIZE\r\n211 END\r\n".as_bytes());
    }

    #[test]
    fn decode_rejects_a_line_longer_than_the_limit() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(&[b'a'; MAX_LINE_LENGTH][..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());

        buf.extend_from_slice(b"a");
        let err = codec.decode(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), ControlChanErrorKind::CommandLineTooLong));
    }

    // The text of a DELE whose path makes it `len` bytes long.
    fn dele_of_length(len: usize) -> Vec<u8> {
        let mut text = b"DELE ".to_vec();
        text.resize(len, b'a');
        text
    }

    fn decode_line(text: &[u8], ending: &[u8]) -> Result<Option<Result<Command, ControlChanError>>, ControlChanError> {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(text);
        buf.extend_from_slice(ending);
        codec.decode(&mut buf)
    }

    // The limit holds the text without its line ending, so the same text is accepted or refused whether
    // the line ends with CRLF or with a bare LF, and the newline arriving in the same read does not let a
    // longer text through.
    #[test]
    fn decode_accepts_a_text_of_the_limit_with_either_line_ending() {
        for ending in [&b"\r\n"[..], b"\n"] {
            let decoded = decode_line(&dele_of_length(MAX_LINE_LENGTH), ending);
            let path = "a".repeat(MAX_LINE_LENGTH - "DELE ".len());
            assert_eq!(decoded.unwrap().expect("a whole line").unwrap(), Command::Dele { path }, "{ending:?}");
        }
    }

    #[test]
    fn decode_refuses_a_text_one_byte_over_the_limit_with_either_line_ending() {
        for ending in [&b"\r\n"[..], b"\n"] {
            let err = decode_line(&dele_of_length(MAX_LINE_LENGTH + 1), ending).unwrap_err();
            assert!(matches!(err.kind(), ControlChanErrorKind::CommandLineTooLong), "{ending:?}");
        }
    }

    #[test]
    fn decode_refuses_a_long_line_whose_newline_is_in_the_same_read() {
        let err = decode_line(&dele_of_length(9000), b"\r\n").unwrap_err();
        assert!(matches!(err.kind(), ControlChanErrorKind::CommandLineTooLong));
    }

    // A '\r' that is the last byte read may start the line ending, so it is not counted while the '\n'
    // after it is still to come: a text of the limit whose CRLF is split across two reads is accepted,
    // and one a byte over the limit is refused at the first read already.
    #[test]
    fn decode_accepts_a_text_of_the_limit_whose_line_ending_is_split_across_reads() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(&dele_of_length(MAX_LINE_LENGTH)[..]);
        buf.extend_from_slice(b"\r");
        assert!(codec.decode(&mut buf).unwrap().is_none(), "the line is not ended yet");
        buf.extend_from_slice(b"\n");
        let path = "a".repeat(MAX_LINE_LENGTH - "DELE ".len());
        assert_eq!(codec.decode(&mut buf).unwrap().expect("a whole line").unwrap(), Command::Dele { path });

        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(&dele_of_length(MAX_LINE_LENGTH + 1)[..]);
        buf.extend_from_slice(b"\r");
        let err = codec.decode(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), ControlChanErrorKind::CommandLineTooLong));
    }

    fn decode_one(bytes: &[u8]) -> Command {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(bytes);
        codec.decode(&mut buf).unwrap().expect("a whole line").unwrap()
    }

    // lftp sends Telnet's Interrupt Process and Synch before ABOR (RFC 959, section 4.1.3).
    #[test]
    fn decode_drops_telnet_interrupt_and_synch_before_abor() {
        assert_eq!(decode_one(b"\xff\xf4\xff\xf2ABOR\r\n"), Command::Abor);
    }

    #[test]
    fn decode_drops_telnet_commands_inside_a_line() {
        // NOP, Are You There and Go Ahead between the bytes of a command and its argument.
        assert_eq!(decode_one(b"DE\xff\xf1LE \xff\xf6a\xff\xf9b\r\n"), Command::Dele { path: "ab".to_string() });
    }

    #[test]
    fn decode_ignores_telnet_option_negotiation() {
        // WILL, WONT, DO and DONT each take the option byte after them, here bytes that would
        // otherwise be text.
        assert_eq!(decode_one(b"\xff\xfbA\xff\xfcB\xff\xfdC\xff\xfeDNOOP\r\n"), Command::Noop);
    }

    // A doubled IAC is one byte 0xFF of the command's text. It is not UTF-8, so the path parser
    // reads it as one U+FFFD (it reads every path lossily).
    #[test]
    fn decode_turns_a_doubled_iac_into_one_byte_0xff() {
        assert_eq!(
            decode_one(b"DELE a\xff\xffb\r\n"),
            Command::Dele {
                path: "a\u{FFFD}b".to_string()
            }
        );
    }

    // A client that sends a Latin-1 'ÿ' without doubling it: the 0xFF and the byte after it stay in
    // the path, and a CR or LF after the lone 0xFF still ends the line.
    #[test]
    fn decode_keeps_an_iac_before_a_byte_that_is_no_telnet_command() {
        assert_eq!(
            decode_one(b"DELE a\xffb\r\n"),
            Command::Dele {
                path: "a\u{FFFD}b".to_string()
            }
        );
        assert_eq!(decode_one(b"DELE a\xff\r\n"), Command::Dele { path: "a\u{FFFD}".to_string() });
        assert_eq!(decode_one(b"DELE a\xff\n"), Command::Dele { path: "a\u{FFFD}".to_string() });
        // EOR (0xEF) is a command only under an option this server never agrees to.
        assert_eq!(
            decode_one(b"DELE a\xff\xefb\r\n"),
            Command::Dele {
                path: "a\u{FFFD}\u{FFFD}b".to_string()
            }
        );
    }

    // A subnegotiation (here TERMINAL-TYPE IS "xterm") is dropped up to IAC SE, with the doubled
    // IAC and the line break inside it.
    #[test]
    fn decode_drops_a_telnet_subnegotiation() {
        assert_eq!(decode_one(b"\xff\xfa\x18\x00xt\xff\xffe\r\nrm\xff\xf0NOOP\r\n"), Command::Noop);
    }

    #[test]
    fn decode_refuses_a_subnegotiation_that_never_ends() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(&b"\xff\xfa"[..]);
        buf.extend_from_slice(&[b'a'; MAX_LINE_LENGTH - 1]);
        assert!(codec.decode(&mut buf).unwrap().is_none());

        buf.extend_from_slice(b"a");
        let err = codec.decode(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), ControlChanErrorKind::CommandLineTooLong));
    }

    #[test]
    fn decode_reads_a_telnet_command_split_across_reads() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::new();
        for chunk in [&b"\xff"[..], b"\xf4\xff", b"\xfb", b"N", b"NOOP\r", b"\n"] {
            assert!(codec.decode(&mut buf).unwrap().is_none());
            buf.extend_from_slice(chunk);
        }
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().unwrap(), Command::Noop);
    }

    // After AUTH TLS the bytes behind the command line are the client's TLS handshake; the control
    // loop hands them to the TLS acceptor, so the decoder must not take them.
    #[test]
    fn decode_leaves_the_bytes_after_a_line_in_the_buffer() {
        let mut codec = FtpCodec::new();
        let mut buf = BytesMut::from(&b"AUTH TLS\r\n\x16\x03\x01\xff\xf4"[..]);
        assert!(codec.decode(&mut buf).unwrap().unwrap().is_ok());
        assert_eq!(buf, &b"\x16\x03\x01\xff\xf4"[..]);
    }

    #[test]
    fn decode_eof_refuses_a_cut_off_line() {
        for bytes in [&b"NOOP"[..], b"\xff", b"\xff\xfb", b"\xff\xfax", b"\xff\xfax\xff"] {
            let mut codec = FtpCodec::new();
            let mut buf = BytesMut::from(bytes);
            assert!(codec.decode_eof(&mut buf).is_err(), "{bytes:?}");
        }
        let mut codec = FtpCodec::new();
        assert!(codec.decode_eof(&mut BytesMut::from(&b"\xff\xf1"[..])).unwrap().is_none());
    }
}
