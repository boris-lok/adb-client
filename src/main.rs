use adb_client::auth::{AuthKey, default_comment};
use adb_client::connection::{Connection, FirstReply, SignatureReply};
use std::io;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

/// Port used when the address has none: the standard `adb tcpip` port.
const DEFAULT_PORT: u16 = 5555;

/// How long to wait for the user to tap "Allow" on the device.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((address, command)) = args.split_first().filter(|(_, rest)| !rest.is_empty()) else {
        eprintln!("usage: adb-client <host[:port]> <command...>");
        return ExitCode::from(2);
    };

    match run(&with_default_port(address), &command.join(" ")) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            if let Some(hint) = hint_for(&e) {
                eprintln!("hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Connect, authenticate, run `command`, print its output; returns its exit code.
fn run(address: &str, command: &str) -> io::Result<u8> {
    let key_path = AuthKey::default_path()?;
    if !key_path.exists() {
        eprintln!("creating a new key at {}", key_path.display());
    }
    let key = AuthKey::load_or_create(&key_path)?;

    let (mut conn, first) = Connection::connect(address)?;
    if let FirstReply::AuthRequired { token } = first
        && let SignatureReply::KeyNotTrusted { .. } = conn.send_signature(&key, &token)?
    {
        eprintln!("waiting for you to tap \"Allow\" on the device...");
        conn.send_public_key(&key, &default_comment(), APPROVAL_TIMEOUT)?;
    }

    let support_v2 = conn.device().is_some_and(|d| d.has_feature("shell_v2"));
    if support_v2 {
        let out = conn.shell_v2(command)?;
        io::stdout().write_all(&out.stdout)?;
        io::stderr().write_all(&out.stderr)?;
        Ok(out.exit_code)
    } else {
        eprintln!("note: device lacks shell_v2 support");
        io::stdout().write_all(&conn.shell(command)?)?;
        Ok(0)
    }
}

/// Add `:5555` unless `address` already ends in `:<port>`.
fn with_default_port(address: &str) -> String {
    match address.rsplit_once(':') {
        Some((_, port)) if port.parse::<u16>().is_ok() => address.to_string(),
        _ => format!("{address}:{DEFAULT_PORT}"),
    }
}

/// A suggestion for the most common failures, if we recognise one.
fn hint_for(e: &io::Error) -> Option<&'static str> {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => Some(
            "is adbd listening? run `adb tcpip 5555` once over USB, or use the port shown in Wireless debugging",
        ),
        io::ErrorKind::TimedOut => Some("did you tap \"Allow\" on the device in time?"),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => Some(
            "the device closed the connection; Wireless debugging (Android 11+) needs TLS, which this client does not support yet",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default port is added only when no port is given.
    #[test]
    fn default_port_is_added_when_missing() {
        assert_eq!(with_default_port("192.168.1.42"), "192.168.1.42:5555");
        assert_eq!(
            with_default_port("192.168.1.42:37123"),
            "192.168.1.42:37123"
        );
        assert_eq!(with_default_port("phone.local"), "phone.local:5555");
        assert_eq!(with_default_port("[::1]:5555"), "[::1]:5555");
    }
}
