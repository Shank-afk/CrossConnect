//! Ed25519 self-signed X.509 v3 identity generation, `PeerId`, and certificate pins.

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use cc_protocol::identity::PeerId;
use rand::TryRng as _;
use rand::rngs::SysRng;
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::error::NetError;
use crate::identity_der::parse_ed25519_x509_v3;

/// Byte length of an Ed25519 private seed.
pub const ED25519_SEED_LEN: usize = 32;

/// Byte length of a certificate SHA-256 pin (`SHA-256(cert_der)`).
pub const CERT_SHA256_LEN: usize = 32;

/// Fixed RFC 8410 §7 PKCS#8 v1 prefix for a 32-byte Ed25519 private seed.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Fixed RFC 8410 §4 `SubjectPublicKeyInfo` prefix for a 32-byte Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Full 32-byte SHA-256 digest of a DER-encoded X.509 certificate (`peers.cert_sha256`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertHash([u8; CERT_SHA256_LEN]);

impl CertHash {
    /// Computes `SHA-256(cert_der)`.
    #[must_use]
    pub fn from_cert_der(cert_der: &[u8]) -> Self {
        let digest = Sha256::digest(cert_der);
        let mut out = [0u8; CERT_SHA256_LEN];
        out.copy_from_slice(&digest);
        Self(out)
    }

    /// Wraps a raw 32-byte certificate SHA-256 hash.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CERT_SHA256_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses a byte slice of exact length [`CERT_SHA256_LEN`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, NetError> {
        let bytes: [u8; CERT_SHA256_LEN] = slice
            .try_into()
            .map_err(|_| NetError::InvalidCertificate("cert_sha256 must be 32 bytes".to_owned()))?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CERT_SHA256_LEN] {
        &self.0
    }

    /// Returns the first 8 uppercase hex chars for structured logging.
    #[must_use]
    pub fn short_hex(self) -> String {
        encode_hex(&self.0[..4], true)
    }

    /// Returns the full 64-character lowercase hex digest (DB representation).
    #[must_use]
    pub fn to_hex(self) -> String {
        encode_hex(&self.0, false)
    }
}

impl ConstantTimeEq for CertHash {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl fmt::Debug for CertHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CertHash").field(&self.short_hex()).finish()
    }
}

/// Verified identity fields parsed from an incoming peer Ed25519 X.509 v3 certificate.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedEd25519Cert {
    /// `SHA-256(SubjectPublicKeyInfo DER)`.
    pub peer_id: PeerId,
    /// `SHA-256(cert_der)`.
    pub cert_hash: CertHash,
    /// Raw 32-byte Ed25519 public key.
    pub raw_public_key: [u8; 32],
    /// Exact DER `SubjectPublicKeyInfo` bytes.
    pub spki_der: Vec<u8>,
    /// Parsed X.509 `notAfter` timestamp in Unix seconds.
    pub not_after_unix_s: u64,
}

impl fmt::Debug for ParsedEd25519Cert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedEd25519Cert")
            .field("peer_id", &self.peer_id)
            .field("cert_hash", &self.cert_hash)
            .finish()
    }
}

/// Parses and validates a DER-encoded X.509 v3 Ed25519 certificate.
pub fn parse_ed25519_cert(cert_der: &[u8]) -> Result<ParsedEd25519Cert, NetError> {
    let fields = parse_ed25519_x509_v3(cert_der)?;
    let peer_id =
        PeerId::from_spki_der(fields.spki_der).map_err(cc_protocol::ProtocolError::from)?;
    Ok(ParsedEd25519Cert {
        peer_id,
        cert_hash: CertHash::from_cert_der(cert_der),
        raw_public_key: fields.raw_public_key,
        spki_der: fields.spki_der.to_vec(),
        not_after_unix_s: fields.not_after_unix_s,
    })
}

/// Local device Ed25519 identity and self-signed X.509 v3 certificate.
///
/// Private seed and PKCS#8 DER bytes are wrapped in [`Zeroizing`] and redacted
/// from [`fmt::Debug`].
#[derive(Clone)]
pub struct DeviceIdentity {
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pkcs8_der: Zeroizing<Vec<u8>>,
    cert_der: Vec<u8>,
    cert_hash: CertHash,
    peer_id: PeerId,
}

impl DeviceIdentity {
    /// Generates a fresh Ed25519 identity backed by the OS CSPRNG.
    pub fn generate() -> Result<Self, NetError> {
        let seed = Zeroizing::new(csprng_bytes::<ED25519_SEED_LEN>()?);
        Self::from_seed(*seed)
    }

    /// Reconstructs the Ed25519 identity and generates a fresh self-signed X.509 v3
    /// certificate from a 32-byte private seed (e.g., on first launch or cert rotation).
    pub fn from_seed(seed: [u8; ED25519_SEED_LEN]) -> Result<Self, NetError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1_767_225_600, |d| d.as_secs());
        Self::from_seed_at_unix_secs(seed, now_secs)
    }

    /// Reconstructs the Ed25519 identity anchored to an explicit Unix timestamp in seconds.
    pub fn from_seed_at_unix_secs(
        seed: [u8; ED25519_SEED_LEN],
        now_secs: u64,
    ) -> Result<Self, NetError> {
        let derived = derive_keypair(seed)?;

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, derived.peer_id.short_hex());
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

        set_validity_window_10_years(&mut params, now_secs);

        let cert = params
            .self_signed(&derived.key_pair)
            .map_err(|err| NetError::Identity(format!("failed to self-sign cert: {err}")))?;
        let cert_der = cert.der().to_vec();
        let parsed = parse_ed25519_cert(&cert_der)?;
        if parsed.peer_id != derived.peer_id || parsed.raw_public_key != derived.raw_pk {
            return Err(NetError::Identity(
                "derived PeerId did not match generated certificate SPKI".to_owned(),
            ));
        }

        Ok(Self {
            seed: derived.seed,
            pkcs8_der: derived.pkcs8_buf,
            cert_der,
            cert_hash: parsed.cert_hash,
            peer_id: derived.peer_id,
        })
    }

    /// Reconstructs the Ed25519 identity reusing a persisted public `cert_der` when valid,
    /// matching the seed's SPKI/public key, and not expired.
    pub fn from_seed_and_cert_der(
        seed: [u8; ED25519_SEED_LEN],
        cert_der: &[u8],
    ) -> Result<Self, NetError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1_767_225_600, |d| d.as_secs());
        Self::from_seed_and_cert_der_at_unix_secs(seed, cert_der, now_secs)
    }

    /// Deterministic variant of [`Self::from_seed_and_cert_der`] checking expiry at `now_secs`.
    pub fn from_seed_and_cert_der_at_unix_secs(
        seed: [u8; ED25519_SEED_LEN],
        cert_der: &[u8],
        now_secs: u64,
    ) -> Result<Self, NetError> {
        let derived = derive_keypair(seed)?;
        let parsed = parse_ed25519_cert(cert_der)?;
        if parsed.peer_id != derived.peer_id || parsed.raw_public_key != derived.raw_pk {
            return Err(NetError::InvalidCertificate(
                "persisted certificate does not match identity seed public key".to_owned(),
            ));
        }
        if now_secs >= parsed.not_after_unix_s {
            return Err(NetError::InvalidCertificate(
                "persisted certificate has expired".to_owned(),
            ));
        }
        Ok(Self {
            seed: derived.seed,
            pkcs8_der: derived.pkcs8_buf,
            cert_der: cert_der.to_vec(),
            cert_hash: parsed.cert_hash,
            peer_id: derived.peer_id,
        })
    }

    /// Returns the 32-byte Ed25519 private seed (for `SecretStore` persistence only).
    #[must_use]
    pub fn seed(&self) -> &[u8; ED25519_SEED_LEN] {
        &self.seed
    }

    /// Returns the canonical `PeerId` (`SHA-256(SubjectPublicKeyInfo DER)`).
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Returns the certificate pin hash (`SHA-256(cert_der)`).
    #[must_use]
    pub const fn cert_hash(&self) -> CertHash {
        self.cert_hash
    }

    /// Returns the self-signed DER certificate bytes.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Returns the certificate chain formatted for `rustls`.
    #[must_use]
    pub fn rustls_cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    /// Returns the PKCS#8 private key formatted for `rustls`.
    #[must_use]
    pub fn rustls_private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.to_vec()))
    }
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("peer_id", &self.peer_id)
            .field("cert_hash", &self.cert_hash)
            .field("seed", &"[redacted]")
            .field("pkcs8_der", &"[redacted]")
            .finish()
    }
}

/// Fills a fixed-size buffer with bytes from the OS CSPRNG without panicking.
pub fn csprng_bytes<const N: usize>() -> Result<[u8; N], NetError> {
    let mut out = [0u8; N];
    SysRng
        .try_fill_bytes(&mut out)
        .map_err(|err| NetError::Rng(err.to_string()))?;
    Ok(out)
}

struct DerivedKeypair {
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pkcs8_buf: Zeroizing<Vec<u8>>,
    key_pair: KeyPair,
    raw_pk: [u8; 32],
    peer_id: PeerId,
}

fn derive_keypair(seed: [u8; ED25519_SEED_LEN]) -> Result<DerivedKeypair, NetError> {
    let seed = Zeroizing::new(seed);
    let mut pkcs8_buf = Zeroizing::new(Vec::with_capacity(
        ED25519_PKCS8_V1_PREFIX.len() + ED25519_SEED_LEN,
    ));
    pkcs8_buf.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
    pkcs8_buf.extend_from_slice(&*seed);

    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8_buf.as_slice()),
        &rcgen::PKCS_ED25519,
    )
    .map_err(|err| NetError::Identity(format!("failed to load Ed25519 keypair: {err}")))?;

    let raw_pk: [u8; 32] = key_pair
        .public_key_raw()
        .try_into()
        .map_err(|_| NetError::Identity("unexpected Ed25519 public key length".to_owned()))?;
    let mut spki_der = [0u8; 44];
    spki_der[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
    spki_der[12..].copy_from_slice(&raw_pk);
    let peer_id = PeerId::from_spki_der(&spki_der).map_err(cc_protocol::ProtocolError::from)?;
    Ok(DerivedKeypair {
        seed,
        pkcs8_buf,
        key_pair,
        raw_pk,
        peer_id,
    })
}

fn set_validity_window_10_years(params: &mut CertificateParams, now_secs: u64) {
    let days_since_epoch = i64::try_from(now_secs / 86_400).unwrap_or(20_454);
    let (sy, sm, sd) = civil_from_days(days_since_epoch.saturating_sub(1));
    let (ey, em, mut ed) = civil_from_days(days_since_epoch);
    let end_year = ey.saturating_add(10).clamp(1975, 4096);
    let start_year = sy.clamp(1975, 4095);
    if em == 2 && ed == 29 {
        ed = 28;
    }
    params.not_before = rcgen::date_time_ymd(start_year, sm, sd);
    params.not_after = rcgen::date_time_ymd(end_year, em, ed);
}

// Howard Hinnant's civil_from_days algorithm (zero extra date crate dependencies).
const fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (year as i32, m as u8, d as u8)
}

fn encode_hex(bytes: &[u8], upper: bool) -> String {
    let lut = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(lut[usize::from(byte >> 4)]));
        out.push(char::from(lut[usize::from(byte & 0x0F)]));
    }
    out
}
