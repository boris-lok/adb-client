//! A small ADB client that talks directly to `adbd` over TCP.

/// The host's RSA key and token signing.
pub mod auth;

/// Opening the TCP socket and starting the handshake.
pub mod connection;

/// The ADB wire message and its framing.
pub mod message;
