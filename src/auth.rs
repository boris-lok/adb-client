//! The host's RSA identity: loading or creating the private key and signing
//! the device's `AUTH` token
//!
//! The private key never leaves this machine. The device only ever sees the
//! signature (and, in the next step, the matching public key).

use crate::android_key::encode_public_key;
use rand::rngs::SysRng;
use rsa::PrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use sha1::Sha1;
use std::path::{Path, PathBuf};
use std::{fs, io};

/// Key size used when generating a new key. adbd expects 2048-bit keys
const KEY_BITS: usize = 2048;

/// `arg0` of an `AUTH` message from the device: a 20-byte challenge.
pub const AUTH_TOKEN: u32 = 1;

/// `arg1` of an `AUTH` message from the host: the token signed with our key.
pub const AUTH_SIGNATURE: u32 = 2;

/// `arg0` of an `AUTH` message from the host: our public key, so the user can
/// approve it on the device.
pub const AUTH_RSA_PUBLIC_KEY: u32 = 3;

/// The host's RSA private key, used to prove our identity to `adbd`.
pub struct AuthKey {
    private: PrivateKey,
}

impl AuthKey {
    /// Wrap an existing RSA private key.
    pub fn from_private(private: PrivateKey) -> Self {
        Self { private }
    }

    /// The path the official `adb` uses, so a device that already trusts
    /// `adb` also trusts us: `$ANDROID_USER_HOME/adbkey`, otherwise
    /// `~/.android/adbkey` (`%USERPROFILE%\.android\adbkey` on Windows).
    ///
    /// # Errors
    /// [`io::ErrorKind::NotFound`] if no home directory can be determined.
    pub fn default_path() -> io::Result<PathBuf> {
        if let Some(dir) = std::env::var_os("ANDROID_USER_HOME") {
            return Ok(PathBuf::from(dir).join("adbkey"));
        }

        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?;

        Ok(PathBuf::from(home).join(".android/adbkey"))
    }

    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        match fs::read_to_string(path) {
            Ok(pem) => {
                let private = PrivateKey::from_pkcs8_pem(&pem).map_err(invalid)?;
                Ok(Self { private })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let private = PrivateKey::new(&mut SysRng, KEY_BITS).map_err(invalid)?;
                let pem = private.to_pkcs8_pem(LineEnding::LF).map_err(invalid)?;
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }

                write_private_file(path, pem.as_bytes())?;
                Ok(Self { private })
            }
            Err(e) => Err(e),
        }
    }

    /// Sign the device's `AUTH` token.
    ///
    /// `adbd` treats the 20-byte token as if it were already a SHA-1 digest,
    /// so we must not hash it again: this is RSA PKCS#1 v1.5 with the SHA-1
    /// prefix over the raw token bytes.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidInput`] if `token` is not exactly 20 bytes.
    pub fn sign_token(&self, token: &[u8]) -> io::Result<Vec<u8>> {
        if token.len() != 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "auth token must be 20 bytes",
            ));
        }

        // signing: the "prehash" method signs the 20-byte token directly, with no second hash
        self.private
            .pkcs1v15_sign_prehash::<Sha1>(token)
            .map_err(invalid)
    }

    /// The `AUTH RSAPUBLICKEY` payload for this key: the public half in
    /// Android's format, followed by ` comment\0`.
    ///
    /// `comment` (usually `user@host`, see [`default_comment`]) is what the
    /// user sees in the "Allow USB debugging?" dialog.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidInput`] if the key is not 2048 bits.
    pub fn public_key_payload(&self, comment: &str) -> io::Result<Vec<u8>> {
        encode_public_key(&self.private.to_public_key(), comment)
    }

    /// The underlying private key
    pub fn private(&self) -> &PrivateKey {
        &self.private
    }
}

/// A `user@host` label for the key, taken from the environment
/// (`USER`/`USERNAME` and `HOSTNAME`/`COMPUTERNAME`), with fallbacks.
pub fn default_comment() -> String {
    let get = |names: [&str; 2], fallback: &str| {
        names
            .iter()
            .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| fallback.to_string())
    };
    format!(
        "{}@{}",
        get(["USER", "USERNAME"], "user"),
        get(["HOSTNAME", "COMPUTERNAME"], "host")
    )
}

/// Map any crypto error into an `InvalidData` I/O error.
fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Create `path` (failing if it already exists) readable only by the owner.
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    options.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::{Pkcs1v15Sign, PublicKey};

    /// A small key keeps tests fast; production code uses `KEY_BITS`.
    fn test_key() -> AuthKey {
        AuthKey::from_private(PrivateKey::new(&mut SysRng, 1024).unwrap())
    }

    /// The signature verifies against the public key as a SHA-1 digest of the token.
    #[test]
    fn signature_verifies() {
        let key = test_key();
        let token = [9u8; 20];
        let sig = key.sign_token(&token).unwrap();
        let public = PublicKey::from(key.private());
        public
            .verify(Pkcs1v15Sign::new::<Sha1>(), &token, &sig)
            .unwrap();
    }

    /// Tokens that are not 20 bytes are refused before signing.
    #[test]
    fn rejects_wrong_token_length() {
        assert!(test_key().sign_token(&[0u8; 19]).is_err());
    }

    /// A key saved by `load_or_create` loads back as the same key, and the
    /// file is private to the owner.
    #[test]
    fn key_file_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "adbkey-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let path = dir.join("adbkey");
        let _ = fs::remove_dir_all(&dir);

        let pem = test_key().private().to_pkcs8_pem(LineEnding::LF).unwrap();
        fs::create_dir_all(&dir).unwrap();
        write_private_file(&path, pem.as_bytes()).unwrap();

        let loaded = AuthKey::load_or_create(&path);
        assert!(loaded.is_ok());
        let loaded = loaded.unwrap();
        assert_eq!(loaded.private().to_pkcs8_pem(LineEnding::LF).unwrap(), pem);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // create_new refuses to overwrite an existing key.
        assert!(write_private_file(&path, b"x").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
