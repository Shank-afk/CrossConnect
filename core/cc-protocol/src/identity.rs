//! Pure `PeerId` identity value type derived from SHA-256 of SubjectPublicKeyInfo DER.

use core::fmt;
use core::str::FromStr;

use sha2::{Digest, Sha256};

/// Byte length of a full `PeerId` (`SHA-256(SubjectPublicKeyInfo DER)`).
pub const PEER_ID_LEN: usize = 32;

/// Length of the full lowercase hexadecimal representation of a `PeerId`.
pub const PEER_ID_HEX_LEN: usize = PEER_ID_LEN * 2;

/// Errors returned when constructing or parsing a [`PeerId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// Raw byte slice did not have exact length [`PEER_ID_LEN`].
    #[error("invalid peer_id byte length: expected {PEER_ID_LEN}, got {actual}")]
    InvalidLength {
        /// Actual slice length.
        actual: usize,
    },

    /// SubjectPublicKeyInfo DER input was empty.
    #[error("SPKI DER input must not be empty")]
    EmptySpki,

    /// Hex string did not have exact length [`PEER_ID_HEX_LEN`].
    #[error("invalid peer_id hex length: expected {PEER_ID_HEX_LEN}, got {actual}")]
    InvalidHexLength {
        /// Actual string byte length.
        actual: usize,
    },

    /// Hex string contained a non-hexadecimal character.
    #[error("invalid hexadecimal character at byte offset {offset}")]
    InvalidHexChar {
        /// Byte offset of the invalid character.
        offset: usize,
    },
}

/// Full 32-byte peer identifier computed as `SHA-256(SubjectPublicKeyInfo DER)`.
///
/// Certificate and keypair generation live in `cc-net` so `cc-protocol` stays
/// free of OS, network, and RNG dependencies.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId([u8; PEER_ID_LEN]);

impl PeerId {
    /// Wraps a raw 32-byte `PeerId`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PEER_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses a raw byte slice of exact length [`PEER_ID_LEN`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, IdentityError> {
        let bytes: [u8; PEER_ID_LEN] =
            slice.try_into().map_err(|_| IdentityError::InvalidLength {
                actual: slice.len(),
            })?;
        Ok(Self(bytes))
    }

    /// Derives a `PeerId` from non-empty X.509 `SubjectPublicKeyInfo` DER bytes.
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, IdentityError> {
        if spki_der.is_empty() {
            return Err(IdentityError::EmptySpki);
        }
        let digest = Sha256::digest(spki_der);
        let mut out = [0u8; PEER_ID_LEN];
        out.copy_from_slice(&digest);
        Ok(Self(out))
    }

    /// Returns the underlying 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PEER_ID_LEN] {
        &self.0
    }

    /// Consumes the `PeerId` and returns the underlying byte array.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; PEER_ID_LEN] {
        self.0
    }

    /// Formats the full 64-character lowercase hexadecimal ID (canonical DB form).
    #[must_use]
    pub fn to_hex(self) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(PEER_ID_HEX_LEN);
        for byte in self.0 {
            out.push(char::from(LUT[usize::from(byte >> 4)]));
            out.push(char::from(LUT[usize::from(byte & 0x0F)]));
        }
        out
    }

    /// Parses a 64-character ASCII hexadecimal string (case-insensitive).
    pub fn from_hex(hex: &str) -> Result<Self, IdentityError> {
        let raw = hex.as_bytes();
        if raw.len() != PEER_ID_HEX_LEN {
            return Err(IdentityError::InvalidHexLength { actual: raw.len() });
        }
        let mut out = [0u8; PEER_ID_LEN];
        let (pairs, _) = raw.as_chunks::<2>();
        for (idx, &[hi_b, lo_b]) in pairs.iter().enumerate() {
            let hi = decode_nibble(hi_b, idx * 2)?;
            let lo = decode_nibble(lo_b, idx * 2 + 1)?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Returns the first 8 uppercase hex chars (e.g. `"A7F3C91E"` for mDNS `pid` TXT).
    #[must_use]
    pub fn short_hex(self) -> String {
        const LUT: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(8);
        for byte in &self.0[..4] {
            out.push(char::from(LUT[usize::from(byte >> 4)]));
            out.push(char::from(LUT[usize::from(byte & 0x0F)]));
        }
        out
    }

    /// Returns the UI fingerprint prefix grouped as `XXXX-XXXX` (uppercase hex).
    #[must_use]
    pub fn display_short(self) -> String {
        let short = self.short_hex();
        format!("{}-{}", &short[..4], &short[4..])
    }
}

fn decode_nibble(byte: u8, offset: usize) -> Result<u8, IdentityError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(IdentityError::InvalidHexChar { offset }),
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PeerId").field(&self.short_hex()).finish()
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for PeerId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}
