//! Encoding an RSA public key in the format `adbd` expects for `AUTH RSAPUBLICKEY`.
//!
//! This is not PEM or DER. `adbd` reads Android's own `RSAPublicKey` struct
//! for a 2048-bit key, which stores the numbers a Montgomery multiplier needs
//! so the device does not have to compute them:
//!
//! ```text
//! offset  size  field
//!      0     4  modulus length in 32-bit words (always 64)
//!      4     4  n0inv = -1 / n[0]  mod 2^32
//!      8   256  modulus n, little-endian
//!    264   256  rr = (2^2048)^2 mod n, little-endian
//!    520     4  public exponent e
//!   total  524 bytes
//! ```
//!
//! All integers are little-endian. The struct is then base64-encoded and
//! followed by ` comment\0`, where the comment (usually `user@host`) is what
//! the device shows in its "Allow USB debugging?" dialog.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PublicKey};
use std::io;

/// Modulus size `adbd` supports, in bits.
const MODULUS_BITS: u32 = 2048;

/// Modulus size in bytes.
const MODULUS_BYTES: usize = (MODULUS_BITS / 8) as usize;

/// Modulus size in 32-bit words, as stored in the first field.
const MODULUS_WORDS: u32 = MODULUS_BITS / 32;

/// Size of the encoded struct before base64.
pub const STRUCT_LEN: usize = 4 + 4 + MODULUS_BYTES + MODULUS_BYTES + 4;

/// Encode `key` as the `AUTH RSAPUBLICKEY` payload: base64 of the 524-byte
/// struct, a space, `comment`, and a terminating NUL.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] if the key is not exactly 2048 bits or its
/// exponent does not fit in 32 bits.
pub fn encode_public_key(key: &PublicKey, comment: &str) -> io::Result<Vec<u8>> {
    let mut payload = STANDARD.encode(encode_struct(key)?).into_bytes();
    payload.push(b' ');
    payload.extend_from_slice(comment.as_bytes());
    payload.push(0);
    Ok(payload)
}

/// Build the raw 524-byte `RSAPublicKey` struct (before base64).
///
/// # Errors
/// See [`encode_public_key`].
pub fn encode_struct(key: &PublicKey) -> io::Result<Vec<u8>> {
    let n: &BoxedUint = key.n().as_ref();
    if n.bit_width() != MODULUS_BITS {
        return Err(invalid_input("adbd only accepts 2048-bit RSA keys"));
    }

    // The modulus is odd (a product of two odd primes), so its low word is
    // invertible modulo 2^32.
    let n_bytes = n.to_le_bytes();
    let n_low = u32::from_le_bytes(n_bytes[..4].try_into().unwrap());
    let n0inv = negated_inverse(n_low);

    let rr = montgomery_rr(key);

    let e_bytes = key.e().to_le_bytes();
    if e_bytes[4..].iter().any(|&b| b != 0) {
        return Err(invalid_input("public exponent does not fit in 32 bits"));
    }
    let e = u32::from_le_bytes(e_bytes[..4].try_into().unwrap());

    let mut out = Vec::with_capacity(STRUCT_LEN);
    out.extend_from_slice(&MODULUS_WORDS.to_le_bytes());
    out.extend_from_slice(&n0inv.to_le_bytes());
    out.extend_from_slice(&n_bytes[..MODULUS_BYTES]);
    out.extend_from_slice(&rr[..MODULUS_BYTES]);
    out.extend_from_slice(&e.to_le_bytes());
    debug_assert_eq!(out.len(), STRUCT_LEN);
    Ok(out)
}

/// `-1 / n0 mod 2^32` for odd `n0`.
///
/// Newton's iteration `x = x * (2 - n0 * x)` doubles the number of correct low
/// bits each round. For odd `n0`, `x = n0` is already correct to 3 bits, so
/// four rounds reach 48 bits, more than the 32 needed.
fn negated_inverse(n0: u32) -> u32 {
    let mut x = n0;
    for _ in 0..4 {
        x = x.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(x)));
    }
    x.wrapping_neg()
}

/// `(2^2048)^2 mod n`, little-endian, at least `MODULUS_BYTES` long.
///
/// The value is 2^4096 reduced modulo `n`. It is computed at a wider precision
/// so that `2^4096` itself fits; the remainder is as wide as `n`, so it is
/// returned as bytes and the caller keeps the low `MODULUS_BYTES`.
fn montgomery_rr(key: &PublicKey) -> Box<[u8]> {
    // 2^4096 needs 4097 bits; round up to a multiple of 64.
    const WIDE_BITS: u32 = 4096 + 64;
    let two_pow = BoxedUint::one_with_precision(WIDE_BITS).shl(2 * MODULUS_BITS);
    two_pow.rem(key.n()).to_le_bytes()
}

/// Shorthand for an `InvalidInput` error.
fn invalid_input(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::SysRng;
    use rsa::PrivateKey;

    /// A fresh 2048-bit public key, the only size `adbd` accepts.
    fn test_public_key() -> PublicKey {
        PrivateKey::new(&mut SysRng, 2048).unwrap().to_public_key()
    }

    /// Read the little-endian u32 starting at byte `at`.
    fn word(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    /// The struct is 524 bytes and its fixed fields have the expected values.
    #[test]
    fn struct_layout() {
        let key = test_public_key();
        let s = encode_struct(&key).unwrap();
        assert_eq!(s.len(), 524);
        assert_eq!(word(&s, 0), 64); // modulus length in words
        assert_eq!(word(&s, 520), 65537); // exponent
        assert_eq!(&s[8..264], &key.n().to_le_bytes()[..256]); // modulus
    }

    /// `n0inv` is `-1 / n[0] mod 2^32`: multiplying it by `n[0]` gives -1.
    #[test]
    fn n0inv_is_negated_inverse() {
        let s = encode_struct(&test_public_key()).unwrap();
        assert_eq!(word(&s, 8).wrapping_mul(word(&s, 4)), u32::MAX);
    }

    /// `rr` equals `(R mod n)^2 mod n` with `R = 2^2048`, computed a second,
    /// different way: since `2^2047 <= n < 2^2048`, `R mod n` is just `R - n`.
    #[test]
    fn rr_matches_independent_computation() {
        let key = test_public_key();
        let s = encode_struct(&key).unwrap();

        const WIDE: u32 = 4096 + 64;
        let n = BoxedUint::from_le_slice(&key.n().to_le_bytes(), WIDE).unwrap();
        let r = BoxedUint::one_with_precision(WIDE)
            .shl(2048)
            .wrapping_sub(&n); // R - n
        let expected = r.wrapping_mul(&r).rem(key.n()).to_le_bytes(); // (R - n)^2 mod n
        assert_eq!(&s[264..520], &expected[..256]);
    }

    /// The payload is base64 of the struct, then a space, the comment and a NUL.
    #[test]
    fn payload_format() {
        let key = test_public_key();
        let payload = encode_public_key(&key, "me@host").unwrap();
        assert_eq!(*payload.last().unwrap(), 0);
        let text = std::str::from_utf8(&payload[..payload.len() - 1]).unwrap();
        let (b64, comment) = text.split_once(' ').unwrap();
        assert_eq!(comment, "me@host");
        assert_eq!(STANDARD.decode(b64).unwrap(), encode_struct(&key).unwrap());
    }

    /// Keys that are not 2048 bits are refused.
    #[test]
    fn rejects_other_key_sizes() {
        let small = PrivateKey::new(&mut SysRng, 1024).unwrap().to_public_key();
        assert!(encode_struct(&small).is_err());
    }
}
