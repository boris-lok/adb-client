use crate::message::{AUTH, CNXN, Message};
use std::io;
use std::net::{TcpStream, ToSocketAddrs};

/// Protocol version we announce. `0x01000001` is the version from which
/// devices ignore the payload checksum.
pub const VERSION: u32 = 0x0100_0001;

/// Largest payload we are willing to receive. The device may announce a
/// smaller one; the negotiated value is the minimum of the two.
pub const MAX_PAYLOAD: u32 = 1 << 20; // 1 MiB

/// Payload limit used before the handshake has negotiated the real one.
/// Kept small because the peer is not trusted yet.
const HANDSHAKE_MAX_PAYLOAD: u32 = 4096; // small cap while the peer is untrusted

/// Banner sent with our `CNXN`: `<type>::<key=value;...>` ending in NUL.
/// The features list tells the device what we can handle.
const HOST_BANNER: &[u8] = b"host::features=shell_v2,cmd,stat_v2,ls_v2\0";

/// The device's first answer to our `CNXN`.
#[derive(Debug)]
pub enum FirstReply {
    /// The device wants us to authenticate. `token` is the 20-byte challenge
    /// that must be signed (next step).
    AuthRequired { token: Vec<u8> },

    /// Authentication is off (for example an emulator); we are already online.
    Online(DeviceInfo),
}

/// What the device told us about itself in its `CNXN` banner.
#[derive(Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Protocol version the device speaks.
    pub version: u32,

    /// Largest payload we may send: `min(our MAX_PAYLOAD, device's value)`.
    pub max_payload: u32,

    /// The raw banner, such as `device::ro.product.model=Pixel;features=...`.
    pub banner: String,
}

/// A TCP connection to `adbd` that has sent `CNXN` but is not necessarily
/// authenticated yet.
#[derive(Debug)]
pub struct Connection {
    stream: TcpStream,
}

impl Connection {
    /// Connect to `adbd` (usually port 5555), send `CNXN` and read the first
    /// reply.
    ///
    /// Returns the connection together with the reply, because what happens
    /// next depends on it: [`FirstReply::AuthRequired`] means we must sign the
    /// token; [`FirstReply::Online`] means we can open streams.
    ///
    /// # Errors
    /// Any I/O error from connecting, writing or reading, and
    /// [`io::ErrorKind::InvalidData`] if the device answers with something
    /// other than `AUTH` or `CNXN`.
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<(Self, FirstReply)> {
        let mut stream = TcpStream::connect(addr)?;
        // adb sends many small messages; do not let Nagle's algorithm delay them.
        stream.set_nodelay(true)?;

        // arg0 = our protocol version, arg1 = the largest payload we accept.
        Message::new(CNXN, VERSION, MAX_PAYLOAD, HOST_BANNER.to_vec()).write_to(&mut stream)?;

        let reply = Message::read_from(&mut stream, HANDSHAKE_MAX_PAYLOAD)?;
        let first = match reply.command {
            AUTH => FirstReply::AuthRequired { token: reply.data },
            CNXN => FirstReply::Online(parse_cnxn(&reply)),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected first reply {other:#x}"),
                ));
            }
        };
        Ok((Self { stream }, first))
    }
}

/// Read the device's `CNXN`: `arg0` = version, `arg1` = its max payload,
/// payload = banner text (NUL-terminated).
fn parse_cnxn(m: &Message) -> DeviceInfo {
    let banner = String::from_utf8_lossy(&m.data)
        .trim_end_matches('\0')
        .to_string();
    DeviceInfo {
        version: m.arg0,
        max_payload: m.arg1.min(MAX_PAYLOAD),
        banner,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// Spawn a fake `adbd` that reads our CNXN, checks it, and answers `reply`.
    fn fake_adbd(reply: Message) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let hello = Message::read_from(&mut s, 4096).unwrap();
            assert_eq!(hello.command, CNXN);
            assert_eq!(hello.arg0, VERSION);
            assert_eq!(hello.arg1, MAX_PAYLOAD);
            reply.write_to(&mut s).unwrap();
        });
        addr
    }

    /// An `AUTH` challenge from the device is returned with its 20-byte token.
    #[test]
    fn device_requests_auth() {
        let token = vec![7u8; 20];
        let addr = fake_adbd(Message::new(AUTH, 1, 0, token.clone()));
        let (_conn, first) = Connection::connect(addr).unwrap();
        match first {
            FirstReply::AuthRequired { token: t } => assert_eq!(t, token),
            other => panic!("expected AuthRequired, got {other:?}"),
        }
    }

    /// A `CNXN` reply means auth is off: parse the banner and take the smaller max payload.
    #[test]
    fn device_online_without_auth() {
        let banner = b"device::ro.product.model=Emu;features=shell_v2\0".to_vec();
        let addr = fake_adbd(Message::new(CNXN, VERSION, 256 * 1024, banner));
        let (_conn, first) = Connection::connect(addr).unwrap();
        match first {
            FirstReply::Online(info) => {
                assert_eq!(info.max_payload, 256 * 1024); // min(ours, theirs)
                assert!(info.banner.starts_with("device::"));
                assert!(!info.banner.ends_with('\0'));
            }
            other => panic!("expected Online, got {other:?}"),
        }
    }

    /// Any reply other than `AUTH` or `CNXN` is a protocol error.
    #[test]
    fn unexpected_reply_is_an_error() {
        let addr = fake_adbd(Message::new(crate::message::CLSE, 0, 0, vec![]));
        assert!(Connection::connect(addr).is_err());
    }
}
