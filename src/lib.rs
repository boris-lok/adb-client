//! A small ADB client that talks directly to `adbd` over TCP.

/// Encoding the public key in Android's format.
pub mod android_key;

/// The host's RSA key and token signing.
pub mod auth;

/// Opening the TCP socket and starting the handshake.
pub mod connection;

/// The ADB wire message and its framing.
pub mod message;

/// The `shell_v2` protocol: separate stdout/stderr and an exit code.
pub mod shell_v2;

/// Stream to services such as `sync` and `shell`.
pub mod stream;
