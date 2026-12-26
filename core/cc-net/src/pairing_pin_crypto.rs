//! 6-digit PIN type, TLS 1.3 exporter channel binding, HKDF-SHA256, and HMAC helpers (`ADR-012`).

use core::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::NetError;
use crate::identity::{CertHash, csprng_bytes};

/// TLS 1.3 RFC 5705 exporter label binding SPAKE2 to the QUIC session.
pub const TLS_EXPORTER_LABEL: &[u8] = b"crossconnect-pair-pin-v1";

/// HKDF-SHA256 info string deriving the mutual confirmation key.
pub const HKDF_INFO: &[u8] = b"cc-pin-confirm-v1";

/// Length of the 6-digit decimal PIN.
pub const PIN_LEN: usize = 6;

/// Length of exported TLS keying material and HMAC-SHA256 confirmation tag.
pub(crate) const EXPORTER_LEN: usize = 32;
pub(crate) const MAC_LEN: usize = 32;

/// Zeroized 6-digit ASCII decimal pairing PIN (`000000`–`999999`), redacted from `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingPin(Zeroizing<String>);

impl PairingPin {
    /// Generates an unbiased CSPRNG 6-digit PIN via rejection sampling.
    pub fn generate() -> Result<Self, NetError> {
        // Largest multiple of 1_000_000 fitting in u32 avoids modulo bias.
        const REJECT_THRESHOLD: u32 = 4_294_000_000;
        loop {
            let value = u32::from_be_bytes(csprng_bytes::<4>()?);
            if value < REJECT_THRESHOLD {
                return Ok(Self(Zeroizing::new(format!("{:06}", value % 1_000_000))));
            }
        }
    }

    /// Parses and validates an exact 6-digit ASCII PIN string.
    pub fn parse(raw: &str) -> Result<Self, NetError> {
        if raw.len() != PIN_LEN || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(NetError::Pairing(
                "PIN must be exactly 6 ASCII digits".to_owned(),
            ));
        }
        Ok(Self(Zeroizing::new(raw.to_owned())))
    }

    /// Returns the PIN digits for SPAKE2 password input or local UI display only (never log!).
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for PairingPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingPin([redacted])")
    }
}

pub(crate) fn export_channel_binding(
    conn: &quinn::Connection,
    client_cert_hash: &CertHash,
    server_cert_hash: &CertHash,
) -> Result<Zeroizing<[u8; EXPORTER_LEN]>, NetError> {
    let mut context = [0u8; 64];
    context[..32].copy_from_slice(client_cert_hash.as_bytes());
    context[32..].copy_from_slice(server_cert_hash.as_bytes());
    let mut out = Zeroizing::new([0u8; EXPORTER_LEN]);
    conn.export_keying_material(&mut *out, TLS_EXPORTER_LABEL, &context)
        .map_err(|err| NetError::Crypto(format!("TLS exporter failed: {err:?}")))?;
    Ok(out)
}

pub(crate) fn derive_confirm_key(
    exporter: &[u8; EXPORTER_LEN],
    shared_key: &[u8],
) -> Result<Zeroizing<[u8; EXPORTER_LEN]>, NetError> {
    let hk = Hkdf::<Sha256>::new(Some(exporter), shared_key);
    let mut k_conf = Zeroizing::new([0u8; EXPORTER_LEN]);
    hk.expand(HKDF_INFO, &mut *k_conf)
        .map_err(|err| NetError::Crypto(format!("HKDF expand failed: {err}")))?;
    Ok(k_conf)
}

pub(crate) fn compute_confirm_mac(
    k_conf: &[u8; EXPORTER_LEN],
    role_tag: &[u8],
    first_cert_hash: &CertHash,
    second_cert_hash: &CertHash,
    exporter: &[u8; EXPORTER_LEN],
) -> Result<[u8; MAC_LEN], NetError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k_conf)
        .map_err(|err| NetError::Crypto(format!("HMAC init failed: {err}")))?;
    mac.update(role_tag);
    mac.update(first_cert_hash.as_bytes());
    mac.update(second_cert_hash.as_bytes());
    mac.update(exporter);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}
