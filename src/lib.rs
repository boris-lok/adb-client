//! A small ADB client that talks directly to `adbd` over TCP.

/// Encoding the public key in Android's format.
pub mod android_key;

/// The host's RSA key and token signing.
pub mod auth;

/// Opening the TCP socket and starting the handshake.
pub mod connection;

/// The ADB wire message and its framing.
pub mod message;

/// Stream to services such as `sync` and `shell`.
pub mod stream;
