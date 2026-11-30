use crate::auth::{AUTH_RSA_PUBLIC_KEY, AUTH_SIGNATURE, AUTH_TOKEN, AuthKey};
use crate::message::{AUTH, CNXN, Message};
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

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
    /// that must be signed with [`Connection::send_signature`].
    AuthRequired { token: Vec<u8> },

    /// Authentication is off (for example an emulator); we are already online.
    Online(DeviceInfo),
}

/// The device's answer to our `AUTH SIGNATURE`.
#[derive(Debug)]
pub enum SignatureReply {
    /// The device recognised our key. We are online.
    Online(DeviceInfo),

    /// The device does not know our key and sent a fresh `token`. We must
    /// send our public key (next step) so the user can approve it.
    KeyNotTrusted { token: Vec<u8> },
}

/// Timeouts for connecting and for the handshake.
///
/// Every duration must be non-zero (the operating system rejects a zero
/// timeout). The defaults suit a phone on the same network.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ConnectOptions {
    /// How long to wait for the TCP connection to be established. If the host
    /// name resolves to several addresses, each gets this long.
    pub connect_timeout: Duration,

    /// How long the device may stay silent during the handshake (after our
    /// `CNXN` and after our signature). Does not apply to the wait for the
    /// user to tap Allow; see `approval_timeout`.
    pub handshake_timeout: Duration,

    /// How long to wait for the user to tap Allow when the key is new.
    pub approval_timeout: Duration,

    /// Read/write timeout once online, or `None` to wait forever (the default).
    ///
    /// A command such as `sleep 30` is silent for 30 seconds, so a limit here
    /// would break it. If you set one, treat [`io::ErrorKind::TimedOut`] as
    /// fatal for the connection: a message cut off half-way cannot be resumed.
    pub io_timeout: Option<Duration>,
}

impl Default for ConnectOptions {
    /// 10 s to connect, 10 s per handshake step, 60 s for the user to approve,
    /// and no limit once online.
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            approval_timeout: Duration::from_secs(60),
            io_timeout: None,
        }
    }
}

/// What the device told us about itself in its `CNXN` banner.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct DeviceInfo {
    /// Protocol version the device speaks.
    pub version: u32,

    /// Largest payload we may send: `min(our MAX_PAYLOAD, device's value)`.
    pub max_payload: u32,

    /// The raw banner, such as `device::ro.product.model=Pixel;features=...`.
    pub banner: String,
}

impl DeviceInfo {
    /// The features the device advertises, from the `features=a,b,c` property
    /// of its banner (`device::key=value;key=value;features=...`).
    ///
    /// Returns an empty list if the banner has no `features` property.
    pub fn features(&self) -> Vec<&str> {
        self.banner
            .strip_prefix("device::")
            .unwrap_or(&self.banner)
            .split(';')
            .find_map(|property| property.strip_prefix("features="))
            .map(|list| list.split(',').filter(|f| !f.is_empty()).collect())
            .unwrap_or_default()
    }

    /// Whether the device advertises `feature` (for example `"shell_v2"`).
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features().contains(&feature)
    }
}

/// A TCP connection to `adbd` that has sent `CNXN` but is not necessarily
/// authenticated yet.
#[derive(Debug)]
pub struct Connection {
    pub(crate) stream: TcpStream,

    /// `Some` once the device has answered with `CNXN`.
    pub device: Option<DeviceInfo>,

    /// Next local stream id to hand out. Id 0 is reserved ("unknown").
    next_stream_id: u32,

    /// The timeouts this connection was opened with.
    options: ConnectOptions,
}

impl Connection {
    /// Connect to `adbd` (usually port 5555), send `CNXN` and read the first
    /// reply, using the default [`ConnectOptions`].
    ///
    /// # Errors
    /// See [`Connection::connect_with`].
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<(Self, FirstReply)> {
        Self::connect_with(addr, &ConnectOptions::default())
    }

    /// Like [`Connection::connect`], with explicit timeouts.
    ///
    /// Returns the connection together with the reply, because what happens
    /// next depends on it: [`FirstReply::AuthRequired`] means we must sign the
    /// token; [`FirstReply::Online`] means we can open streams.
    ///
    /// # Errors
    /// * [`io::ErrorKind::TimedOut`] if connecting takes longer than
    ///   `options.connect_timeout`, or the device does not answer our `CNXN`
    ///   within `options.handshake_timeout`.
    /// * [`io::ErrorKind::InvalidData`] if the device answers with something
    ///   other than `AUTH` or `CNXN`.
    /// * Any other I/O error from connecting, writing or reading.
    pub fn connect_with(
        addr: impl ToSocketAddrs,
        options: &ConnectOptions,
    ) -> io::Result<(Self, FirstReply)> {
        let stream = connect_stream(&addr, options.connect_timeout)?;
        // adb sends many small messages; do not let Nagle's algorithm delay them.
        stream.set_nodelay(true)?;
        // Until we are online the device must answer promptly.
        stream.set_read_timeout(Some(options.handshake_timeout))?;
        stream.set_write_timeout(Some(options.handshake_timeout))?;

        let mut conn = Self {
            stream,
            device: None,
            next_stream_id: 1,
            options: *options,
        };

        // arg0 = our protocol version, arg1 = the largest payload we accept.
        Message::new(CNXN, VERSION, MAX_PAYLOAD, HOST_BANNER.to_vec())
            .write_to(&mut conn.stream)
            .map_err(|e| timed_out(e, "sending CNXN timed out."))?;

        let reply = Message::read_from(&mut conn.stream, HANDSHAKE_MAX_PAYLOAD)
            .map_err(|e| timed_out(e, "the device did not answer CNXN in time."))?;

        let first = match reply.command {
            AUTH => FirstReply::AuthRequired {
                token: expect_token(reply)?,
            },
            CNXN => FirstReply::Online(conn.go_online(&reply)?),
            other => return Err(unexpected(other)),
        };
        Ok((conn, first))
    }

    pub fn send_signature(&mut self, key: &AuthKey, token: &[u8]) -> io::Result<SignatureReply> {
        let signature = key.sign_token(token)?;
        Message::new(AUTH, AUTH_SIGNATURE, 0, signature).write_to(&mut self.stream)?;

        let reply = Message::read_from(&mut self.stream, HANDSHAKE_MAX_PAYLOAD)?;
        match reply.command {
            CNXN => Ok(SignatureReply::Online(self.go_online(&reply)?)),
            AUTH => Ok(SignatureReply::KeyNotTrusted {
                token: expect_token(reply)?,
            }),
            other => Err(unexpected(other)),
        }
    }

    /// Send our public key as `AUTH RSAPUBLICKEY` and wait for the user to
    /// approve it on the device.
    ///
    /// The device shows an "Allow USB debugging?" dialog containing `comment`
    /// and the key fingerprint. If the user taps Allow, the device answers
    /// `CNXN` and we are online (and, with "Always allow", the key is stored
    /// in `/data/misc/adb/adb_keys`, so the next connection only needs
    /// [`Connection::send_signature`]).
    ///
    /// The wait is bounded by `approval_timeout` because a human is involved
    /// and the device sends nothing if they ignore the dialog.
    ///
    /// # Errors
    /// * [`io::ErrorKind::TimedOut`] if nothing arrives within `approval_timeout`.
    /// * [`io::ErrorKind::UnexpectedEof`] if the device closes the connection
    ///   (some versions do this when the user taps Deny).
    /// * [`io::ErrorKind::InvalidData`] if the reply is not `CNXN`.
    pub fn send_public_key(
        &mut self,
        key: &AuthKey,
        comment: &str,
        approval_timeout: Duration,
    ) -> io::Result<DeviceInfo> {
        let payload = key.public_key_payload(comment)?;
        Message::new(AUTH, AUTH_RSA_PUBLIC_KEY, 0, payload).write_to(&mut self.stream)?;

        self.stream.set_read_timeout(Some(approval_timeout))?;
        let reply = Message::read_from(&mut self.stream, HANDSHAKE_MAX_PAYLOAD);
        self.stream
            .set_read_timeout(Some(self.options.handshake_timeout))?;

        match reply {
            Ok(m) if m.command == CNXN => Ok(self.go_online(&m)?),
            Ok(m) => Err(unexpected(m.command)),
            // The OS reports an expired read timeout as WouldBlock or TimedOut.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the key was not approved on the device in time",
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// The device's banner and limits, once online; `None` before.
    pub fn device(&self) -> Option<&DeviceInfo> {
        self.device.as_ref()
    }

    /// Change the read/write timeout of an online connection; `None` waits
    /// forever. See [`ConnectOptions::io_timeout`] for the caveat.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidInput`] if the duration is zero.
    pub fn set_io_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.options.io_timeout = timeout;
        self.stream.set_read_timeout(timeout)?;
        self.stream.set_write_timeout(timeout)
    }

    /// Hand out a fresh local stream id (never 0, never reused in practice).
    pub(crate) fn allocate_stream_id(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.checked_add(1).unwrap_or(1);
        id
    }

    /// Read one message from the device, accepting payloads up to
    /// [`MAX_PAYLOAD`], the limit we announced in our `CNXN`.
    pub(crate) fn read_message(&mut self) -> io::Result<Message> {
        Message::read_from(&mut self.stream, MAX_PAYLOAD)
            .map_err(|e| timed_out(e, "timed out waiting for the device."))
    }

    /// Fail with `NotConnected` unless the handshake has finished.
    pub(crate) fn require_online(&self) -> io::Result<&DeviceInfo> {
        self.device.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "not online yet: finish the AUTH handshake first",
            )
        })
    }

    /// Record the device's `CNXN` and return its parsed info.
    fn go_online(&mut self, cnxn: &Message) -> io::Result<DeviceInfo> {
        let info = parse_cnxn(cnxn);
        self.device = Some(info.clone());
        self.set_io_timeout(self.options.io_timeout)?;
        Ok(info)
    }
}

/// Build the error for a command we did not expect at this point.
pub(crate) fn unexpected(command: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unexpected reply {command:#x}"),
    )
}

/// Open a TCP connection, trying each resolved address in turn, each with its
/// own `timeout`. Returns the last error if none works.
///
/// # Errors
/// * [`io::ErrorKind::TimedOut`] if the last address timed out.
/// * [`io::ErrorKind::InvalidInput`] if the name resolves to no address.
/// * Any other connect error (for example `ConnectionRefused`).
fn connect_stream(addr: &impl ToSocketAddrs, timeout: Duration) -> io::Result<TcpStream> {
    let mut last_error = None;

    for candidate in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&candidate, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the address did not resolve to anything",
        )
    }))
}

/// Check that an `AUTH` message from the device is a token (`arg0` = 1) and
/// return its payload.
fn expect_token(m: Message) -> io::Result<Vec<u8>> {
    if m.arg0 != AUTH_TOKEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected AUTH type {}", m.arg0),
        ));
    }
    Ok(m.data)
}

/// Turn an expired socket timeout into [`io::ErrorKind::TimedOut`] with the
/// message `what`; any other error is returned unchanged.
///
/// Operating systems disagree about how an expired timeout looks: `WouldBlock`
/// on Linux and macOS, `TimedOut` on Windows.
fn timed_out(e: io::Error, what: &str) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            io::Error::new(io::ErrorKind::TimedOut, what)
        }
        _ => e,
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
    use crate::message::CLSE;
    use rand::rngs::SysRng;
    use rsa::{Pkcs1v15Sign, PrivateKey, PublicKey};
    use sha1::Sha1;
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

    /// Spawn a fake `adbd` that challenges with `token`, verifies the
    /// signature against `public`, then answers `after` if it is valid
    /// (or closes the connection if not).
    fn fake_adbd_with_auth(
        token: Vec<u8>,
        public: PublicKey,
        after: Message,
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            Message::read_from(&mut s, 4096).unwrap(); // our CNXN
            Message::new(AUTH, AUTH_TOKEN, 0, token.clone())
                .write_to(&mut s)
                .unwrap();

            let sig = Message::read_from(&mut s, 4096).unwrap();
            assert_eq!((sig.command, sig.arg0), (AUTH, AUTH_SIGNATURE));
            if public
                .verify(Pkcs1v15Sign::new::<Sha1>(), &token, &sig.data)
                .is_ok()
            {
                after.write_to(&mut s).unwrap();
            }
        });
        addr
    }

    /// Spawn a fake `adbd` that does the whole first-time flow: token,
    /// signature (unknown key), second token, then the public key. If the
    /// key payload is well formed it answers `CNXN` after `approve_delay`;
    /// with `approve_delay = None` it never answers (a user ignoring the dialog).
    fn fake_adbd_first_time(approve_delay: Option<Duration>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            Message::read_from(&mut s, 4096).unwrap(); // our CNXN
            Message::new(AUTH, AUTH_TOKEN, 0, vec![1u8; 20])
                .write_to(&mut s)
                .unwrap();
            Message::read_from(&mut s, 4096).unwrap(); // signature (unknown key)
            Message::new(AUTH, AUTH_TOKEN, 0, vec![2u8; 20])
                .write_to(&mut s)
                .unwrap();

            let key = Message::read_from(&mut s, 4096).unwrap();
            assert_eq!((key.command, key.arg0), (AUTH, AUTH_RSA_PUBLIC_KEY));
            assert_eq!(*key.data.last().unwrap(), 0, "payload must end with NUL");
            assert!(key.data.ends_with(b" me@host\0"));

            match approve_delay {
                Some(d) => {
                    thread::sleep(d);
                    Message::new(
                        CNXN,
                        VERSION,
                        MAX_PAYLOAD,
                        b"device::ro.product.model=X\0".to_vec(),
                    )
                    .write_to(&mut s)
                    .unwrap();
                }
                None => thread::sleep(Duration::from_secs(2)), // keep the socket open, say nothing
            }
        });
        addr
    }

    /// An `AUTH` challenge from the device is returned with its 20-byte token.
    #[test]
    fn device_requests_auth() {
        let token = vec![7u8; 20];
        let addr = fake_adbd(Message::new(AUTH, AUTH_TOKEN, 0, token.clone()));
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
        let addr = fake_adbd(Message::new(CLSE, 0, 0, vec![]));
        assert!(Connection::connect(addr).is_err());
    }

    /// A trusted key: the device verifies our signature and answers `CNXN`.
    #[test]
    fn trusted_key_goes_online() {
        let private = PrivateKey::new(&mut SysRng, 1024).unwrap();
        let public = PublicKey::from(&private);
        let key = AuthKey::from_private(private);
        let token = vec![3u8; 20];
        let cnxn = Message::new(
            CNXN,
            VERSION,
            MAX_PAYLOAD,
            b"device::ro.product.model=X\0".to_vec(),
        );

        let addr = fake_adbd_with_auth(token.clone(), public, cnxn);
        let (mut conn, first) = Connection::connect(addr).unwrap();
        let FirstReply::AuthRequired { token } = first else {
            panic!("expected AuthRequired")
        };
        match conn.send_signature(&key, &token).unwrap() {
            SignatureReply::Online(info) => assert!(info.banner.contains("ro.product.model=X")),
            other => panic!("expected Online, got {other:?}"),
        }
    }

    /// An unknown key: the device answers with a new token instead of `CNXN`.
    #[test]
    fn unknown_key_gets_new_token() {
        let key = AuthKey::from_private(PrivateKey::new(&mut SysRng, 1024).unwrap());
        // The fake device only trusts a different key, so our signature must
        // fail verification there and it answers with a second token.
        let other_public = PublicKey::from(&PrivateKey::new(&mut SysRng, 1024).unwrap());
        let second = Message::new(AUTH, AUTH_TOKEN, 0, vec![5u8; 20]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            Message::read_from(&mut s, 4096).unwrap();
            Message::new(AUTH, AUTH_TOKEN, 0, vec![3u8; 20])
                .write_to(&mut s)
                .unwrap();
            let sig = Message::read_from(&mut s, 4096).unwrap();
            let ok = other_public
                .verify(Pkcs1v15Sign::new::<Sha1>(), &[3u8; 20], &sig.data)
                .is_ok();
            assert!(!ok, "signature must not verify under the other key");
            second.write_to(&mut s).unwrap();
        });

        let (mut conn, first) = Connection::connect(addr).unwrap();
        let FirstReply::AuthRequired { token } = first else {
            panic!("expected AuthRequired")
        };
        match conn.send_signature(&key, &token).unwrap() {
            SignatureReply::KeyNotTrusted { token } => assert_eq!(token, vec![5u8; 20]),
            other => panic!("expected KeyNotTrusted, got {other:?}"),
        }
    }

    /// Full first-time flow: unknown key, then the user approves the public key.
    #[test]
    fn user_approves_public_key() {
        let key = AuthKey::from_private(PrivateKey::new(&mut SysRng, 2048).unwrap());
        let addr = fake_adbd_first_time(Some(Duration::from_millis(100)));

        let (mut conn, first) = Connection::connect(addr).unwrap();
        let FirstReply::AuthRequired { token } = first else {
            panic!("expected AuthRequired")
        };
        let SignatureReply::KeyNotTrusted { .. } = conn.send_signature(&key, &token).unwrap()
        else {
            panic!("expected KeyNotTrusted")
        };
        let info = conn
            .send_public_key(&key, "me@host", Duration::from_secs(5))
            .unwrap();
        assert!(info.banner.contains("ro.product.model=X"));
    }

    /// If the user never answers the dialog, we give up with `TimedOut`.
    #[test]
    fn ignored_dialog_times_out() {
        let key = AuthKey::from_private(PrivateKey::new(&mut SysRng, 2048).unwrap());
        let addr = fake_adbd_first_time(None);

        let (mut conn, first) = Connection::connect(addr).unwrap();
        let FirstReply::AuthRequired { token } = first else {
            panic!("expected AuthRequired")
        };
        conn.send_signature(&key, &token).unwrap();
        let err = conn
            .send_public_key(&key, "me@host", Duration::from_millis(300))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
