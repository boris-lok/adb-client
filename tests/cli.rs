//! End-to-end test: run the real `adb-client` binary against a fake device.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::thread;

use adb_client::connection::{MAX_PAYLOAD, VERSION};
use adb_client::message::{CLSE, CNXN, Message, OKAY, OPEN, WRTE};
use adb_client::shell_v2::{ID_EXIT, ID_STDERR, ID_STDOUT, Packet};

/// The id the fake device uses for its side of the stream.
const DEV: u32 = 7;

/// Spawn a fake `adbd` (authentication off) that advertises `features`, then
/// runs `script` on the socket.
fn fake_adbd(
    features: &'static str,
    script: impl FnOnce(TcpStream) + Send + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        Message::read_from(&mut s, 4096).unwrap(); // the client's CNXN
        let banner = format!("device::ro.product.model=Fake;features={features}\0");
        Message::new(CNXN, VERSION, MAX_PAYLOAD, banner.into_bytes())
            .write_to(&mut s)
            .unwrap();
        script(s);
    });
    addr
}

/// Read the next message the client sends.
fn recv(s: &mut TcpStream) -> Message {
    Message::read_from(s, 1 << 20).unwrap()
}

/// Accept an `OPEN` for `service`, answer `OKAY`; returns the client's stream id.
fn accept_open(s: &mut TcpStream, service: &[u8]) -> u32 {
    let open = recv(s);
    assert_eq!((open.command, open.data.as_slice()), (OPEN, service));
    Message::new(OKAY, DEV, open.arg0, vec![])
        .write_to(s)
        .unwrap();
    open.arg0
}

/// Send `data` to the client in one `WRTE` and wait for its `OKAY`.
fn device_writes(s: &mut TcpStream, host: u32, data: &[u8]) {
    Message::new(WRTE, DEV, host, data.to_vec())
        .write_to(s)
        .unwrap();
    assert_eq!(recv(s).command, OKAY);
}

/// Run the binary with its own empty key directory, so tests never touch ~/.android.
fn run_cli(addr: SocketAddr, command: &[&str]) -> (std::process::Output, tempdir::Dir) {
    let dir = tempdir::Dir::new();
    let out = Command::new(env!("CARGO_BIN_EXE_adb-client"))
        .arg(addr.to_string())
        .args(command)
        .env("ANDROID_USER_HOME", dir.path())
        .output()
        .unwrap();
    (out, dir)
}

/// A temporary directory removed on drop (to avoid another dependency).
mod tempdir {
    use std::path::{Path, PathBuf};

    pub struct Dir(PathBuf);

    impl Dir {
        pub fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "adb-client-cli-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// With `shell_v2`, stdout and stderr go to the right places and the exit code
/// becomes the program's exit status.
#[test]
fn shell_v2_output_and_exit_status() {
    let addr = fake_adbd("cmd,shell_v2", |mut s| {
        let host = accept_open(&mut s, b"shell,v2,raw:ls /nope\0");
        recv(&mut s); // CLOSE_STDIN
        Message::new(OKAY, DEV, host, vec![])
            .write_to(&mut s)
            .unwrap();

        let mut bytes = Packet::new(ID_STDOUT, b"listing\n".to_vec()).encode();
        bytes.extend(Packet::new(ID_STDERR, b"ls: /nope: No such file\n".to_vec()).encode());
        bytes.extend(Packet::new(ID_EXIT, vec![1]).encode());
        device_writes(&mut s, host, &bytes);

        Message::new(CLSE, DEV, host, vec![])
            .write_to(&mut s)
            .unwrap();
        recv(&mut s); // CLSE
    });

    let (out, _keys) = run_cli(addr, &["ls", "/nope"]);
    assert_eq!(out.stdout, b"listing\n");
    // The key directory is empty, so the program first reports creating a key;
    // the command's own stderr follows it, unchanged.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("creating a new key at "), "{stderr}");
    assert!(stderr.ends_with("ls: /nope: No such file\n"), "{stderr}");
    assert_eq!(out.status.code(), Some(1));
}

/// Without `shell_v2` it falls back to plain `shell:`, with a note on stderr.
#[test]
fn falls_back_to_plain_shell() {
    let addr = fake_adbd("cmd", |mut s| {
        let host = accept_open(&mut s, b"shell:echo hi\0");
        device_writes(&mut s, host, b"hi\n");
        Message::new(CLSE, DEV, host, vec![])
            .write_to(&mut s)
            .unwrap();
        recv(&mut s); // CLSE
    });

    let (out, _keys) = run_cli(addr, &["echo", "hi"]);
    assert_eq!(out.stdout, b"hi\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("lacks shell_v2"));
    assert_eq!(out.status.code(), Some(0));
}

/// With no command, it prints usage and exits with status 2.
#[test]
fn usage_error_without_a_command() {
    let out = Command::new(env!("CARGO_BIN_EXE_adb-client"))
        .arg("127.0.0.1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));
    assert_eq!(out.status.code(), Some(2));
}

/// An unreachable port gives an error and a hint, not a panic.
#[test]
fn connection_refused_has_a_hint() {
    // Bind then drop, so the port is very likely closed.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (out, _keys) = run_cli(closed, &["ls"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error:") && stderr.contains("hint:"),
        "{stderr}"
    );
    assert_eq!(out.status.code(), Some(1));
}
