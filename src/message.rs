//! The ADB wire message: a fixed 24-byte header followed by an optional payload.
//!
//! ```text
//!  0        4        8        12       16       20       24
//!  +--------+--------+--------+--------+--------+--------+-----------+
//!  |command | arg0   | arg1   |data_len|checksum| magic  |  payload  |
//!  +--------+--------+--------+--------+--------+--------+-----------+
//! ```
//!
//! Every header field is a little-endian `u32`.
use std::io;
use std::io::{Read, Write};

/// Size of the fixed header in bytes (six `u32` fields).
pub const HEADER_LEN: usize = 24;

/// Connect request/response. Starts the handshake and carries the version,
/// `max_payload` and the banner (`arg0` = version, `arg1` = max payload).
pub const CNXN: u32 = u32::from_le_bytes(*b"CNXN");

/// Authentication step. `arg0` says which kind: 1 = token (challenge),
/// 2 = signature, 3 = RSA public key.
pub const AUTH: u32 = u32::from_le_bytes(*b"AUTH");

/// Ask the peer to open a stream to a service such as `shell:ls\0`.
/// `arg0` = sender's stream id, `arg1` = 0 (the peer's id is not known yet).
pub const OPEN: u32 = u32::from_le_bytes(*b"OPEN");

/// Acknowledge a stream: accepts an `OPEN`, or acknowledges a `WRTE` so the
/// sender may send the next one.
pub const OKAY: u32 = u32::from_le_bytes(*b"OKAY");

/// Close a stream. Both sides send one.
pub const CLSE: u32 = u32::from_le_bytes(*b"CLSE");

/// Write data to an open stream. Only one may be in flight per stream until
/// its `OKAY` arrives.
pub const WRTE: u32 = u32::from_le_bytes(*b"WRTE");

/// One ADB protocol message.
///
/// The meaning of `arg0` and `arg1` depends on `command`. For stream messages
/// (`OPEN`, `OKAY`, `WRTE`, `CLSE`) the rule is: `arg0` is the sender's stream
/// id and `arg1` is the receiver's stream id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// One of the four-byte command constants, such as [`CNXN`] or [`WRTE`].
    pub command: u32,

    /// First argument; see the command's constant for its meaning.
    pub arg0: u32,

    /// Second argument; see the command's constant for its meaning.
    pub arg1: u32,

    /// Payload bytes. Empty for messages such as `OKAY`. Its length is sent
    /// in the header as `data_len` and may not exceed the negotiated
    /// `max_payload`.
    pub data: Vec<u8>,
}

impl Message {
    /// Build a message from its parts.
    pub fn new(command: u32, arg0: u32, arg1: u32, data: Vec<u8>) -> Self {
        Self {
            command,
            arg0,
            arg1,
            data,
        }
    }

    /// Serialise the message into header plus payload bytes.
    ///
    /// The checksum (sum of all payload bytes) is computed even though devices
    /// speaking protocol version `0x01000001` or newer ignore it; older
    /// devices still verify it. The magic field is `command ^ 0xFFFFFFFF`.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_LEN + self.data.len());
        let checksum: u32 = self.data.iter().map(|b| *b as u32).sum();
        let fields = [
            self.command,
            self.arg0,
            self.arg1,
            self.data.len() as u32,
            checksum,
            self.command ^ 0xFFFF_FFFF,
        ];

        for f in fields {
            buf.extend_from_slice(&f.to_le_bytes());
        }
        buf.extend_from_slice(&self.data);

        buf
    }

    /// Encode the message and write it to `w` in a single `write_all`, then
    /// flush, so the header and payload leave together.
    ///
    /// # Errors
    /// Returns any I/O error from the underlying writer.
    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        writer.write_all(&self.encode())?;
        writer.flush()
    }

    /// Read one complete message from `r`.
    ///
    /// TCP is a byte stream, not a message stream, so this uses `read_exact`:
    /// first for the 24-byte header, then for exactly `data_len` payload bytes.
    ///
    /// `max_payload` caps the payload size so a faulty or hostile peer cannot
    /// make us allocate an arbitrary amount of memory. Use a conservative value
    /// (for example 1 MiB) until the handshake has negotiated the real one.
    ///
    /// # Errors
    /// * [`io::ErrorKind::InvalidData`] if the magic field does not equal
    ///   `command ^ 0xFFFFFFFF`, or if `data_len` is larger than `max_payload`.
    /// * [`io::ErrorKind::UnexpectedEof`] if the connection closes mid-message.
    /// * Any other I/O error from the reader.
    ///
    /// The checksum is not verified, because newer devices do not set it.
    pub fn read_from(r: &mut impl Read, max_payload: u32) -> io::Result<Self> {
        let mut h = [0u8; HEADER_LEN];
        r.read_exact(&mut h)?;
        let field = |i: usize| u32::from_le_bytes(h[i * 4..i * 4 + 4].try_into().unwrap());
        let (command, arg0, arg1, len, _checksum, magic) =
            (field(0), field(1), field(2), field(3), field(4), field(5));

        if magic != command ^ 0xFFFF_FFFF {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad magic"));
        }

        if len > max_payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "payload too large",
            ));
        }
        let mut data = vec![0u8; len as usize];
        r.read_exact(&mut data)?;
        Ok(Self {
            command,
            arg0,
            arg1,
            data,
        })
    }
}
