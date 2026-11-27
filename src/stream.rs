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
//!    | WRTE(1, 7, "input...")             |   writing works the same way
//!    |----------------------------------->|
//!    |        OKAY(7, 1)                  |
//!    |<-----------------------------------|
//!    |        CLSE(7, 1)                  |
//!    |<-----------------------------------|
//!    | CLSE(1, 7)                         |
//!    |----------------------------------->|
//! ```
//!
//! Every stream message carries `arg0` = the sender's stream id and
//! `arg1` = the receiver's stream id. This module supports one open stream at
//! a time; concurrent streams come later.
//!
//! # Flow control
//! Each direction has at most one `WRTE` in flight: the sender must wait for an
//! `OKAY` before sending the next. The [`Write`](std::io::Write) implementation of
//! [`Stream`](crate::stream::Stream) therefore blocks until the device
//! acknowledges each chunk.

use crate::connection::{Connection, unexpected};
use crate::message::{CLSE, Message, OKAY, OPEN, WRTE};
use std::collections::VecDeque;
use std::io;
use std::io::{Read, Write};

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
        let max_write = self.require_online()?.max_payload as usize;

        // The service name is sent NUL-terminated.
        let mut name = service.as_bytes().to_vec();
        name.push(0);
        if name.len() > max_write {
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
                    max_write,
                    inbox: VecDeque::new(),
                    write_acked: true,
                    sent_close: false,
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

    /// Largest payload we may put in one `WRTE`.
    max_write: usize,

    /// Data received from the device and not yet read by the caller.
    ///
    /// It is unbounded: we acknowledge each `WRTE` on arrival so that writing
    /// can never deadlock against a device that is also writing.
    inbox: VecDeque<u8>,

    /// The device has acknowledged our last `WRTE` (true when none is pending).
    write_acked: bool,

    /// We have sent `CLSE` (either to close, or in answer to the device's).
    sent_close: bool,

    /// The device has closed the stream and we have answered.
    closed: bool,
}

impl Stream<'_> {
    /// Send a stream message (`OKAY` or `CLSE`) with no payload.
    fn send(&mut self, command: u32) -> io::Result<()> {
        Message::new(command, self.local_id, self.remote_id, Vec::new())
            .write_to(&mut self.conn.stream)
    }

    /// Send our `CLSE` unless we already have.
    fn send_close(&mut self) -> io::Result<()> {
        if self.sent_close {
            return Ok(());
        }
        self.sent_close = true;
        self.send(CLSE)
    }

    /// Wait for and handle exactly one message from the device.
    ///
    /// This is the single place that reacts to incoming traffic, so reading and
    /// writing agree on what each message means:
    /// * `WRTE`: acknowledge it and queue its data in `inbox`;
    /// * `OKAY`: the device acknowledged our last `WRTE`;
    /// * `CLSE`: answer with our own `CLSE` (if not sent yet) and mark closed.
    ///
    /// Messages for other stream ids (late traffic from an earlier stream) are
    /// skipped.
    fn pump(&mut self) -> io::Result<()> {
        let msg = self.conn.read_message()?;
        if msg.arg1 != self.local_id {
            return Ok(());
        }
        if msg.arg0 != self.remote_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message from an unexpected remote stream id",
            ));
        }
        match msg.command {
            WRTE => {
                self.send(OKAY)?;
                self.inbox.extend(msg.data);
            }
            OKAY => self.write_acked = true,
            CLSE => {
                self.send_close()?;
                self.closed = true;
            }
            other => return Err(unexpected(other)),
        }

        Ok(())
    }

    pub fn close(mut self) -> io::Result<()> {
        self.send_close()?;
        while !self.closed {
            self.pump()?;
        }
        Ok(())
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
            if !self.inbox.is_empty() {
                return self.inbox.read(out);
            }
            if self.closed || out.is_empty() {
                return Ok(0);
            }
            self.pump()?;
        }
    }
}

impl Write for Stream<'_> {
    /// Send up to `max_payload` bytes of `data` as one `WRTE` and wait for the
    /// device's `OKAY`. Returns how many bytes were sent, so callers wanting to
    /// send everything should use [`Write::write_all`], which loops.
    ///
    /// While waiting, any data the device sends is acknowledged and kept for
    /// later reads.
    ///
    /// # Errors
    /// * [`io::ErrorKind::BrokenPipe`] if the device has closed the stream
    ///   (before or during the write).
    /// * Any other I/O error.
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.closed || self.sent_close {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream is closed",
            ));
        }
        let chunk = &data[..data.len().min(self.max_write)];
        if chunk.is_empty() {
            return Ok(0);
        }

        self.write_acked = false;
        Message::new(WRTE, self.local_id, self.remote_id, chunk.to_vec())
            .write_to(&mut self.conn.stream)?;
        while !self.write_acked {
            if self.closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "device closed the stream during the write",
                ));
            }
            self.pump()?;
        }

        Ok(chunk.len())
    }

    /// Nothing to flush: every `write` has already been acknowledged.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{FirstReply, MAX_PAYLOAD, VERSION};
    use crate::message::{AUTH, CNXN};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    /// The id our fake device uses for its side of every stream.
    const DEV: u32 = 7;

    /// Like [`fake_adbd`], but the device announces `max_payload` in its `CNXN`.
    fn fake_adbd_with_max(
        max_payload: u32,
        script: impl FnOnce(TcpStream) + Send + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            Message::read_from(&mut s, 4096).unwrap(); // our CNXN
            Message::new(
                CNXN,
                VERSION,
                max_payload,
                b"device::ro.product.model=X\0".to_vec(),
            )
            .write_to(&mut s)
            .unwrap();
            script(s);
        });
        addr
    }

    /// Spawn a fake `adbd` that answers our `CNXN` with its own (auth off) and
    /// then runs `script` on the socket. Returns the address to connect to.
    fn fake_adbd(script: impl FnOnce(TcpStream) + Send + 'static) -> SocketAddr {
        fake_adbd_with_max(MAX_PAYLOAD, script)
    }

    /// Read the next message the host sends, with a generous payload cap.
    fn recv(s: &mut TcpStream) -> Message {
        Message::read_from(s, 1 << 20).unwrap()
    }

    /// Accept the host's `OPEN` and answer `OKAY`; returns the host's stream id.
    fn accept_open(s: &mut TcpStream) -> u32 {
        let host = recv(s).arg0;
        Message::new(OKAY, DEV, host, vec![]).write_to(s).unwrap();
        host
    }

    /// Connect to a fake device that is online straight away.
    fn connect_online(addr: SocketAddr) -> Connection {
        let (conn, first) = Connection::connect(addr).unwrap();
        assert!(matches!(first, FirstReply::Online(_)));
        conn
    }

    /// Output split over two `WRTE`s is joined, each is acknowledged, and the
    /// close handshake is completed.
    #[test]
    fn shell_collects_output_and_acks_each_write() {
        let addr = fake_adbd(|mut s| {
            let open = recv(&mut s);
            assert_eq!((open.command, open.arg1), (OPEN, 0));
            assert_eq!(open.data, b"shell:echo hello\0");
            let host = open.arg0;

            Message::new(OKAY, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            for part in [&b"hel"[..], &b"lo\n"[..]] {
                Message::new(WRTE, DEV, host, part.to_vec())
                    .write_to(&mut s)
                    .unwrap();
                let ack = recv(&mut s); // must ack before we send more
                assert_eq!((ack.command, ack.arg0, ack.arg1), (OKAY, host, DEV));
            }
            Message::new(CLSE, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            let close = recv(&mut s);
            assert_eq!((close.command, close.arg0, close.arg1), (CLSE, host, DEV));
        });

        let mut conn = connect_online(addr);
        assert_eq!(conn.shell("echo hello").unwrap(), b"hello\n");
    }

    /// A small read buffer still gets all the data, across one `WRTE`.
    #[test]
    fn read_works_with_a_tiny_buffer() {
        let addr = fake_adbd(|mut s| {
            let host = accept_open(&mut s);
            Message::new(WRTE, DEV, host, b"abcdef".to_vec())
                .write_to(&mut s)
                .unwrap();
            recv(&mut s); // OKAY
            Message::new(CLSE, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            recv(&mut s); // CLSE
        });

        let mut conn = connect_online(addr);
        let mut stream = conn.open("shell:x").unwrap();
        let mut chunk = [0u8; 4];
        let mut all = Vec::new();
        loop {
            let n = stream.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            all.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(all, b"abcdef");
    }

    /// The device answering `CLSE` to `OPEN` means it refused the service.
    #[test]
    fn refused_service_is_an_error() {
        let addr = fake_adbd(|mut s| {
            let host = recv(&mut s).arg0;
            Message::new(CLSE, 0, host, vec![])
                .write_to(&mut s)
                .unwrap();
        });

        let mut conn = connect_online(addr);
        let err = conn.open("nope:").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// Streams cannot be opened before the handshake finishes.
    #[test]
    fn open_before_online_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            Message::read_from(&mut s, 4096).unwrap();
            Message::new(AUTH, 1, 0, vec![0u8; 20])
                .write_to(&mut s)
                .unwrap();
        });

        let (mut conn, first) = Connection::connect(addr).unwrap();
        assert!(matches!(first, FirstReply::AuthRequired { .. }));
        assert_eq!(
            conn.open("shell:ls").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }

    /// Dropping a half-read stream sends `CLSE`, and the next stream ignores
    /// the first stream's late messages.
    #[test]
    fn late_messages_from_a_closed_stream_are_skipped() {
        let addr = fake_adbd(|mut s| {
            // First stream: accept, send some data, then the host drops it.
            let first = accept_open(&mut s);
            Message::new(WRTE, DEV, first, b"one".to_vec())
                .write_to(&mut s)
                .unwrap();
            recv(&mut s); // OKAY for "one"
            let dropped = recv(&mut s); // CLSE from Drop
            assert_eq!(
                (dropped.command, dropped.arg0, dropped.arg1),
                (CLSE, first, DEV)
            );

            // Second stream: stale messages for the first one arrive before OKAY.
            let second = recv(&mut s).arg0;
            assert_ne!(first, second);
            Message::new(WRTE, DEV, first, b"stale".to_vec())
                .write_to(&mut s)
                .unwrap();
            Message::new(CLSE, DEV, first, vec![])
                .write_to(&mut s)
                .unwrap();
            Message::new(OKAY, 8, second, vec![])
                .write_to(&mut s)
                .unwrap();
            Message::new(WRTE, 8, second, b"two".to_vec())
                .write_to(&mut s)
                .unwrap();
            recv(&mut s); // OKAY for "two"
            Message::new(CLSE, 8, second, vec![])
                .write_to(&mut s)
                .unwrap();
            recv(&mut s); // CLSE
        });

        let mut conn = connect_online(addr);
        {
            let mut stream = conn.open("shell:a").unwrap();
            let mut b = [0u8; 1];
            stream.read_exact(&mut b).unwrap(); // reads 'o', leaving "ne" unread
        } // dropped here -> CLSE
        assert_eq!(conn.shell("b").unwrap(), b"two");
    }

    /// Data is split into chunks of at most the device's `max_payload`, and the
    /// next chunk is not sent until the previous one is acknowledged.
    #[test]
    fn write_chunks_and_waits_for_each_okay() {
        // 8 bytes is just enough for the service name "shell:x\0" itself.
        let addr = fake_adbd_with_max(8, |mut s| {
            let host = accept_open(&mut s);
            for expected in [&b"abcdefgh"[..], &b"ijklmnop"[..], &b"qrst"[..]] {
                let w = recv(&mut s);
                assert_eq!((w.command, w.arg0, w.arg1), (WRTE, host, DEV));
                assert_eq!(w.data, expected);

                // Delay our OKAY, and check the host sends nothing meanwhile.
                thread::sleep(Duration::from_millis(80));
                s.set_nonblocking(true).unwrap();
                let mut probe = [0u8; 1];
                let err = s.peek(&mut probe).unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::WouldBlock,
                    "host sent before OKAY"
                );
                s.set_nonblocking(false).unwrap();

                Message::new(OKAY, DEV, host, vec![])
                    .write_to(&mut s)
                    .unwrap();
            }
        });

        let mut conn = connect_online(addr);
        let mut stream = conn.open("shell:x").unwrap();
        stream.write_all(b"abcdefghijklmnopqrst").unwrap();
    }

    /// Output that arrives while we wait for an `OKAY` is acknowledged and kept
    /// for later reads, not lost.
    #[test]
    fn output_during_write_is_kept() {
        let addr = fake_adbd(|mut s| {
            let host = accept_open(&mut s);
            let w = recv(&mut s);
            assert_eq!((w.command, w.data.as_slice()), (WRTE, &b"in"[..]));

            // The device speaks before acknowledging the host's write.
            Message::new(WRTE, DEV, host, b"out".to_vec())
                .write_to(&mut s)
                .unwrap();
            let ack = recv(&mut s);
            assert_eq!((ack.command, ack.arg0, ack.arg1), (OKAY, host, DEV));
            Message::new(OKAY, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();

            Message::new(CLSE, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            recv(&mut s); // CLSE
        });

        let mut conn = connect_online(addr);
        let mut stream = conn.open("shell:x").unwrap();
        stream.write_all(b"in").unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"out");
    }

    /// If the device closes the stream while we write, the write fails with
    /// `BrokenPipe`, and later writes fail too.
    #[test]
    fn write_after_device_close_is_broken_pipe() {
        let addr = fake_adbd(|mut s| {
            let host = accept_open(&mut s);
            recv(&mut s); // WRTE
            Message::new(CLSE, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            let close = recv(&mut s); // our CLSE reply
            assert_eq!(close.command, CLSE);
        });

        let mut conn = connect_online(addr);
        let mut stream = conn.open("shell:x").unwrap();
        let err = stream.write_all(b"data").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let again = stream.write_all(b"more").unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::BrokenPipe);
    }

    /// `close` sends exactly one `CLSE` and returns once the device answers.
    #[test]
    fn close_waits_for_the_devices_clse() {
        let addr = fake_adbd(|mut s| {
            let host = accept_open(&mut s);
            let close = recv(&mut s);
            assert_eq!((close.command, close.arg0, close.arg1), (CLSE, host, DEV));
            thread::sleep(Duration::from_millis(100)); // `close` must still be waiting
            Message::new(WRTE, DEV, host, b"late".to_vec())
                .write_to(&mut s)
                .unwrap();
            let ack = recv(&mut s); // ack of the late output, discarded by the host
            assert_eq!(ack.command, OKAY);
            Message::new(CLSE, DEV, host, vec![])
                .write_to(&mut s)
                .unwrap();
            // The host must not send a second CLSE: the next thing it does is hang up.
            assert!(Message::read_from(&mut s, 4096).is_err());
        });

        let mut conn = connect_online(addr);
        let start = std::time::Instant::now();
        conn.open("shell:x").unwrap().close().unwrap();
        assert!(start.elapsed() >= Duration::from_millis(100));
        drop(conn); // hang up so the device's final read ends
    }
}
