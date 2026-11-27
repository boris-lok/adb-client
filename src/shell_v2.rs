//! The `shell_v2` protocol: a shell with separate stdout and stderr, the
//! command's real exit code, and a way to say "end of input".
//!
//! The plain `shell:` service just pipes raw bytes. `shell_v2` instead runs a
//! small packet protocol *inside* the bytes of an ordinary stream (see
//! [`crate::stream`]):
//!
//! ```text
//!   +--------+----------------------+----------------+
//!   | id: u8 | length: u32 (LE)     | data (length)  |
//!   +--------+----------------------+----------------+
//!
//!   id  meaning              direction
//!    0  stdin                host   -> device
//!    1  stdout               device -> host
//!    2  stderr               device -> host
//!    3  exit (1 byte code)   device -> host
//!    4  close stdin          host   -> device
//!    5  window size change   host   -> device (pty only)
//! ```
//!
//! Packets are not aligned with `WRTE` messages: one packet can be split over
//! several `WRTE`s and one `WRTE` can hold several packets. So packets are
//! parsed from the stream's byte sequence, not from message boundaries.
//!
//! The device must advertise the `shell_v2` feature in its `CNXN` banner.

use crate::connection::Connection;
use std::io;
use std::io::{Read, Write};

/// Packet id: bytes for the command's standard input (host to device).
pub const ID_STDIN: u8 = 0;

/// Packet id: bytes the command wrote to standard output.
pub const ID_STDOUT: u8 = 1;

/// Packet id: bytes the command wrote to standard error.
pub const ID_STDERR: u8 = 2;

/// Packet id: the command finished; the data is one byte, its exit code.
pub const ID_EXIT: u8 = 3;

/// Packet id: the host will send no more standard input.
pub const ID_CLOSE_STDIN: u8 = 4;

/// Size of a packet header: one id byte and a four-byte length.
const HEADER_LEN: usize = 5;

/// Largest packet we accept, so a bad length cannot make us allocate gigabytes.
/// (adbd itself sends at most 64 KiB per packet.)
const MAX_PACKET: u32 = 1 << 20;

/// How much standard input goes into one packet.
const STDIN_CHUNK: usize = 64 * 1024;

/// One `shell_v2` packet.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Packet {
    /// What the packet is: one of the `ID_*` constants.
    pub id: u8,

    /// The packet's payload; empty for [`ID_CLOSE_STDIN`].
    pub data: Vec<u8>,
}

impl Packet {
    /// Build a packet from its parts.
    pub fn new(id: u8, data: Vec<u8>) -> Self {
        Self { id, data }
    }

    /// Serialise the packet: id, little-endian length, then the data.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_LEN + self.data.len());
        buf.push(self.id);
        buf.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.data);
        buf
    }

    /// Write the packet to `w` with a single `write_all`.
    ///
    /// # Errors
    /// Any I/O error from the writer.
    pub fn write_to(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&self.encode())
    }

    /// Read the next packet from a byte stream.
    ///
    /// Returns `Ok(None)` if the stream ends cleanly *between* packets, which
    /// is how the device signals that the shell is done.
    ///
    /// # Errors
    /// * [`io::ErrorKind::UnexpectedEof`] if the stream ends in the middle of a
    ///   packet.
    /// * [`io::ErrorKind::InvalidData`] if the length exceeds the 1 MiB limit.
    /// * Any other I/O error from the reader.
    pub fn read_from(r: &mut impl Read) -> io::Result<Option<Self>> {
        // The first byte decides between "next packet" and "clean end".
        let mut id = [0u8; 1];
        loop {
            match r.read(&mut id) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }

        let mut len = [0u8; 4];
        r.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len);
        if len > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shell packet too large",
            ));
        }
        let mut data = vec![0u8; len as usize];
        r.read_exact(&mut data)?;
        Ok(Some(Self { id: id[0], data }))
    }
}

/// Everything a `shell_v2` command produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShellOutput {
    /// The command's exit code (0 means success).
    pub exit_code: u8,

    /// What the command wrote to standard output.
    pub stdout: Vec<u8>,

    /// What the command wrote to standard error.
    pub stderr: Vec<u8>,
}

impl Connection {
    /// Run `command` with `shell_v2` and no input.
    ///
    /// Standard input is closed immediately, so commands that read it (such as
    /// `cat`) see end-of-file instead of waiting forever. Use
    /// [`Connection::shell_v2_with_input`] to feed them data.
    ///
    /// # Errors
    /// See [`Connection::shell_v2_with_input`].
    pub fn shell_v2(&mut self, command: &str) -> io::Result<ShellOutput> {
        self.shell_v2_with_input(command, &[])
    }

    /// Run `command` with `shell_v2`, send it `input` on standard input, then
    /// close standard input and collect the result.
    ///
    /// Uses the service `shell,v2,raw:<command>`: `raw` means no pseudo
    /// terminal, so output is exact bytes with no `\r\n` conversion.
    ///
    /// # Errors
    /// * [`io::ErrorKind::NotConnected`] if the handshake has not finished.
    /// * [`io::ErrorKind::Unsupported`] if the device does not advertise
    ///   `shell_v2`.
    /// * [`io::ErrorKind::UnexpectedEof`] if the stream ends without an exit
    ///   packet (for example the shell was killed), or in the middle of a packet.
    /// * [`io::ErrorKind::InvalidData`] for an oversized or empty exit packet.
    /// * Any error from [`Connection::open`] or the stream.
    pub fn shell_v2_with_input(&mut self, command: &str, input: &[u8]) -> io::Result<ShellOutput> {
        if !self.require_online()?.has_feature("shell_v2") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "device does not advertise the shell_v2 feature",
            ));
        }

        let mut stream = self.open(&format!("shell,v2,raw:{command}"))?;
        for chunk in input.chunks(STDIN_CHUNK) {
            Packet::new(ID_STDIN, chunk.to_vec()).write_to(&mut stream)?;
        }
        Packet::new(ID_CLOSE_STDIN, Vec::new()).write_to(&mut stream)?;
        collect_output(&mut stream)
    }
}

/// Read packets until the stream ends and sort them into a [`ShellOutput`].
///
/// Packet ids we do not know are ignored, so newer devices can add packet
/// types without breaking us.
fn collect_output(stream: &mut impl Read) -> io::Result<ShellOutput> {
    let mut output = ShellOutput::default();
    let mut exit_code = None;

    while let Some(packet) = Packet::read_from(stream)? {
        match packet.id {
            ID_STDOUT => output.stdout.extend_from_slice(&packet.data),
            ID_STDERR => output.stderr.extend_from_slice(&packet.data),
            ID_EXIT => {
                let code = packet.data.first().copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "empty exit packet")
                })?;
                exit_code = Some(code);
            }
            _ => {}
        }
    }

    output.exit_code = exit_code.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "shell ended without an exit status",
        )
    })?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{DeviceInfo, FirstReply, MAX_PAYLOAD, VERSION};
    use crate::message::{CLSE, CNXN, Message, OKAY, WRTE};
    use std::io::Cursor;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::thread;

    /// The id our fake device uses for its side of every stream.
    const DEV: u32 = 7;

    /// Banner of a device that supports `shell_v2`.
    const WITH_V2: &[u8] = b"device::ro.product.model=X;features=cmd,shell_v2,stat_v2\0";

    /// Spawn a fake `adbd` (auth off) with the given banner, then run `script`.
    fn fake_adbd(
        banner: &'static [u8],
        script: impl FnOnce(TcpStream) + Send + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            Message::read_from(&mut s, 4096).unwrap(); // our CNXN
            Message::new(CNXN, VERSION, MAX_PAYLOAD, banner.to_vec())
                .write_to(&mut s)
                .unwrap();
            script(s);
        });
        addr
    }

    /// Read the next message the host sends.
    fn recv(s: &mut TcpStream) -> Message {
        Message::read_from(s, 1 << 20).unwrap()
    }

    /// Accept an `OPEN`, check the service name, answer `OKAY`; returns the host's id.
    fn accept_open(s: &mut TcpStream, service: &[u8]) -> u32 {
        let open = recv(s);
        assert_eq!(open.data, service);
        Message::new(OKAY, DEV, open.arg0, vec![])
            .write_to(s)
            .unwrap();
        open.arg0
    }

    /// Send `data` to the host as one `WRTE` and wait for its `OKAY`.
    fn device_writes(s: &mut TcpStream, host: u32, data: &[u8]) {
        Message::new(WRTE, DEV, host, data.to_vec())
            .write_to(s)
            .unwrap();
        assert_eq!(recv(s).command, OKAY);
    }

    /// Close the stream from the device side and read the host's answer.
    fn device_closes(s: &mut TcpStream, host: u32) {
        Message::new(CLSE, DEV, host, vec![]).write_to(s).unwrap();
        assert_eq!(recv(s).command, CLSE);
    }

    /// Connect to a fake device that is online straight away.
    fn connect_online(addr: SocketAddr) -> Connection {
        let (conn, first) = Connection::connect(addr).unwrap();
        assert!(matches!(first, FirstReply::Online(_)));
        conn
    }

    /// Packets survive encoding and decoding, and a clean end gives `None`.
    #[test]
    fn packet_round_trip() {
        let p = Packet::new(ID_STDOUT, b"hi".to_vec());
        assert_eq!(p.encode(), [1, 2, 0, 0, 0, b'h', b'i']);

        let mut r = Cursor::new(p.encode());
        assert_eq!(Packet::read_from(&mut r).unwrap(), Some(p));
        assert_eq!(Packet::read_from(&mut r).unwrap(), None); // clean end
    }

    /// A stream that ends mid-packet is an error, and so is a huge length.
    #[test]
    fn bad_packets_are_rejected() {
        let mut cut = Cursor::new(vec![1, 5, 0, 0, 0, b'a']); // promises 5 bytes, has 1
        let err = Packet::read_from(&mut cut).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        let mut huge = Cursor::new(vec![1, 0xff, 0xff, 0xff, 0xff]);
        let err = Packet::read_from(&mut huge).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// The feature list is read from the `features=` property of the banner.
    #[test]
    fn device_features_are_parsed() {
        let info = |banner: &str| DeviceInfo {
            version: VERSION,
            max_payload: 1,
            banner: banner.into(),
        };

        let v2 = info("device::ro.product.model=X;features=cmd,shell_v2");
        assert_eq!(v2.features(), ["cmd", "shell_v2"]);
        assert!(v2.has_feature("shell_v2"));
        assert!(!v2.has_feature("sync"));

        assert!(info("device::ro.product.model=X").features().is_empty());
    }

    /// stdout, stderr and the exit code are separated, even when packets are
    /// split across `WRTE` messages; stdin is closed right away.
    #[test]
    fn separates_stdout_stderr_and_exit_code() {
        let addr = fake_adbd(WITH_V2, |mut s| {
            let host = accept_open(&mut s, b"shell,v2,raw:ls /nope\0");

            // With no input, the host sends only CLOSE_STDIN.
            let w = recv(&mut s);
            assert_eq!(
                (w.command, w.data.as_slice()),
                (WRTE, &[ID_CLOSE_STDIN, 0, 0, 0, 0][..])
            );
            Message::new(OKAY, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();

            // Three packets, cut into WRTEs that do not line up with them.
            let mut bytes = Packet::new(ID_STDOUT, b"hello".to_vec()).encode(); // 10 bytes
            bytes.extend(Packet::new(ID_STDERR, b"oops".to_vec()).encode()); // 9 bytes
            bytes.extend(Packet::new(ID_EXIT, vec![3]).encode()); // 6 bytes
            for part in [&bytes[..3], &bytes[3..12], &bytes[12..]] {
                device_writes(&mut s, host, part);
            }
            device_closes(&mut s, host);
        });

        let mut conn = connect_online(addr);
        let out = conn.shell_v2("ls /nope").unwrap();
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.stderr, b"oops");
        assert_eq!(out.exit_code, 3);
    }

    /// Input is sent as a stdin packet, followed by a close-stdin packet.
    #[test]
    fn input_is_sent_then_stdin_is_closed() {
        let addr = fake_adbd(WITH_V2, |mut s| {
            let host = accept_open(&mut s, b"shell,v2,raw:cat\0");

            // Reassemble what the host wrote: STDIN(5 bytes) = 10, CLOSE_STDIN = 5.
            let mut got = Vec::new();
            while got.len() < 15 {
                let w = recv(&mut s);
                assert_eq!(w.command, WRTE);
                got.extend_from_slice(&w.data);
                Message::new(OKAY, DEV, host, vec![])
                    .write_to(&mut s)
                    .unwrap();
            }
            let mut expected = Packet::new(ID_STDIN, b"hello".to_vec()).encode();
            expected.extend(Packet::new(ID_CLOSE_STDIN, vec![]).encode());
            assert_eq!(got, expected);

            // cat echoes its input and exits 0.
            let mut reply = Packet::new(ID_STDOUT, b"hello".to_vec()).encode();
            reply.extend(Packet::new(ID_EXIT, vec![0]).encode());
            device_writes(&mut s, host, &reply);
            device_closes(&mut s, host);
        });

        let mut conn = connect_online(addr);
        let out = conn.shell_v2_with_input("cat", b"hello").unwrap();
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.exit_code, 0);
    }

    /// A device without the `shell_v2` feature is refused before any `OPEN`.
    #[test]
    fn unsupported_without_the_feature() {
        let addr = fake_adbd(b"device::ro.product.model=X;features=cmd\0", |_s| {});
        let mut conn = connect_online(addr);
        let err = conn.shell_v2("ls").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    /// If the stream ends without an exit packet, that is an error, not exit code 0.
    #[test]
    fn missing_exit_status_is_an_error() {
        let addr = fake_adbd(WITH_V2, |mut s| {
            let host = accept_open(&mut s, b"shell,v2,raw:ls\0");
            recv(&mut s); // CLOSE_STDIN
            Message::new(OKAY, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            device_writes(
                &mut s,
                host,
                &Packet::new(ID_STDOUT, b"x".to_vec()).encode(),
            );
            device_closes(&mut s, host); // no exit packet
        });

        let mut conn = connect_online(addr);
        let err = conn.shell_v2("ls").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
