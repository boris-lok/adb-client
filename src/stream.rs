//! Streams: logical channels to services (`shell:`, `sync:`, ...) multiplexed
//! over the one TCP connection.
//!
//! ```text
//!   host                                device
//!    | OPEN(local=1, 0, "shell:ls\0")     |
//!    |----------------------------------->|
//!    |        OKAY(remote=7, local=1)     |   device picked id 7
//!    |<-----------------------------------|
//!    |        WRTE(7, 1, "output...")     |
//!    |<-----------------------------------|
//!    | OKAY(1, 7)  "got it, send more"    |   one WRTE in flight at a time
//!    |----------------------------------->|
//!    |        CLSE(7, 1)                  |
//!    |<-----------------------------------|
//!    | CLSE(1, 7)                         |
//!    |----------------------------------->|
//! ```
//!
//! Every stream message carries `arg0` = the sender's stream id and
//! `arg1` = the receiver's stream id. This module supports one open stream at
//! a time and reading from it; writing and concurrent streams come later.

use crate::connection::{Connection, unexpected};
use crate::message::{CLSE, Message, OKAY, OPEN, WRTE};
use std::io;
use std::io::Read;

impl Connection {
    /// Open a stream to `service` (for example `"shell:ls"` or `"sync:"`).
    ///
    /// Sends `OPEN` and waits for the device to accept with `OKAY`, which
    /// carries the id the device chose for its side of the stream.
    ///
    /// The returned [`Stream`] borrows the connection mutably, so only one
    /// stream can be open at a time.
    ///
    /// # Errors
    /// * [`io::ErrorKind::NotConnected`] if the handshake has not finished.
    /// * [`io::ErrorKind::InvalidInput`] if the service name is too long to send.
    /// * [`io::ErrorKind::ConnectionRefused`] if the device answers `CLSE`
    ///   (unknown or forbidden service).
    /// * Any I/O error, or `InvalidData` for an unexpected reply.
    pub fn open(&mut self, service: &str) -> io::Result<Stream<'_>> {
        let max_send = self.require_online()?.max_payload as usize;

        // The service name is sent NUL-terminated.
        let mut name = service.as_bytes().to_vec();
        name.push(0);
        if name.len() > max_send {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "service name too long",
            ));
        }

        let local_id = self.allocate_stream_id();
        // arg1 is 0 because we do not know the device's id yet.
        Message::new(OPEN, local_id, 0, name).write_to(&mut self.stream)?;

        loop {
            let reply = self.read_message()?;
            // Late messages from a stream we already closed carry its old id
            // in arg1; they are not for us, so skip them.
            if reply.arg1 != local_id {
                continue;
            }

            return match reply.command {
                OKAY => Ok(Stream {
                    conn: self,
                    local_id,
                    remote_id: reply.arg0,
                    buf: Vec::new(),
                    pos: 0,
                    closed: false,
                }),
                CLSE => Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("device refused service {service:?}"),
                )),
                other => Err(unexpected(other)),
            };
        }
    }

    /// Run `command` with `shell:` and return everything it prints.
    ///
    /// With the plain `shell:` service, stdout and stderr arrive mixed
    /// together and the exit code is not reported. (`shell_v2` fixes both and
    /// is a later step.)
    ///
    /// # Errors
    /// See [`Connection::open`], plus any I/O error while reading the output.
    pub fn shell(&mut self, command: &str) -> io::Result<Vec<u8>> {
        let mut stream = self.open(&format!("shell:{command}"))?;
        let mut output = Vec::new();
        stream.read_to_end(&mut output)?;
        Ok(output)
    }
}

/// One open stream to a service on the device.
///
/// Reading yields the bytes of the device's `WRTE` messages in order and
/// returns `Ok(0)` (end of file) once the device closes the stream. Each
/// `WRTE` is acknowledged with `OKAY` as it is consumed, which is what lets the
/// device send the next one. Dropping a stream that is still open sends `CLSE`.
#[derive(Debug)]
pub struct Stream<'a> {
    conn: &'a mut Connection,

    /// Our id for this stream (`arg0` of everything we send).
    local_id: u32,

    /// The device's id for it (`arg1` of everything we send).
    remote_id: u32,

    /// Payload of the last `WRTE`, partly handed to the caller.
    buf: Vec<u8>,

    /// How much of `buf` has already been returned from `read`.
    pos: usize,

    /// The device has closed the stream and we have answered.
    closed: bool,
}

impl Stream<'_> {
    /// Send a stream message (`OKAY` or `CLSE`) with no payload.
    fn send(&mut self, command: u32) -> io::Result<()> {
        Message::new(command, self.local_id, self.remote_id, Vec::new())
            .write_to(&mut self.conn.stream)
    }
}

impl Read for Stream<'_> {
    /// Fill `out` from the stream's data, waiting for the next `WRTE` when the
    /// buffered data runs out.
    ///
    /// # Errors
    /// Any I/O error, or `InvalidData` if the device sends a message that does
    /// not belong to this stream or is not `WRTE`/`OKAY`/`CLSE`.
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.buf.len() {
                let n = out.len().min(self.buf.len() - self.pos);
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.closed || out.is_empty() {
                return Ok(0);
            }

            let msg = self.conn.read_message()?;
            if msg.arg1 != self.local_id {
                continue; // late message from an earlier, closed stream
            }
            if msg.arg0 != self.remote_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "message from an unexpected remote stream id",
                ));
            }
            match msg.command {
                WRTE => {
                    // Acknowledge first: the device will not send more until we do.
                    self.send(OKAY)?;
                    self.buf = msg.data;
                    self.pos = 0;
                }
                CLSE => {
                    self.send(CLSE)?; // both sides send one
                    self.closed = true;
                }
                OKAY => {} // acknowledges a WRTE we never sent; ignore
                other => return Err(unexpected(other)),
            }
        }
    }
}

impl Drop for Stream<'_> {
    /// Tell the device we are done if it has not already closed the stream.
    /// Errors are ignored: there is nobody to report them to. The device's
    /// answering `CLSE` is skipped later because it carries our old id.
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.send(CLSE);
        }
    }
}
