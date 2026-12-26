//! Strict minimal ASN.1 DER parser for self-signed Ed25519 X.509 v3 certificates.

use crate::error::NetError;

/// Maximum accepted DER certificate size in bytes (guards against oversized cert DoS).
pub const MAX_CERT_DER_LEN: usize = 8192;

/// ASN.1 DER OID payload for `id-Ed25519` (`1.3.101.112`).
const ED25519_OID: &[u8] = &[0x2B, 0x65, 0x70];

/// Parsed X.509 v3 Ed25519 fields extracted from a peer certificate.
pub(crate) struct Ed25519CertFields<'a> {
    /// Raw DER TLV slice of `subjectPublicKeyInfo`.
    pub spki_der: &'a [u8],
    /// Raw 32-byte Ed25519 public key.
    pub raw_public_key: [u8; 32],
    /// Parsed `notAfter` validity timestamp in Unix seconds (used for local cert renewal).
    pub not_after_unix_s: u64,
}

/// Validates canonical DER encoding for an Ed25519 X.509 v3 certificate and
/// extracts its exact `SubjectPublicKeyInfo` TLV bytes plus raw 32-byte public key.
pub(crate) fn parse_ed25519_x509_v3(cert_der: &[u8]) -> Result<Ed25519CertFields<'_>, NetError> {
    if cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_LEN {
        return Err(bad_cert("certificate DER length out of bounds"));
    }

    let mut outer = Reader::new(cert_der);
    let cert_tlv = outer.read_tlv(0x30)?;
    if !outer.is_empty() {
        return Err(bad_cert("trailing bytes after certificate SEQUENCE"));
    }

    let mut cert = Reader::new(cert_tlv.value);
    let tbs_tlv = cert.read_tlv(0x30)?;
    let outer_sig_alg = cert.read_tlv(0x30)?;
    let sig_val_tlv = cert.read_tlv(0x03)?;
    if !cert.is_empty() {
        return Err(bad_cert("trailing bytes inside Certificate SEQUENCE"));
    }

    // Verify outer signatureAlgorithm is strictly id-Ed25519 with no parameters (RFC 8410 §3).
    verify_ed25519_alg_id(outer_sig_alg.value)?;
    let sig_bytes = parse_bit_string_zero_unused(sig_val_tlv.value)?;
    if sig_bytes.len() != 64 {
        return Err(bad_cert("Ed25519 signature must be exactly 64 bytes"));
    }

    // Parse TBSCertificate strictly.
    let mut tbs = Reader::new(tbs_tlv.value);
    let version_tlv = tbs.read_tlv(0xA0)?;
    let mut version_reader = Reader::new(version_tlv.value);
    let version_int = version_reader.read_tlv(0x02)?;
    if !version_reader.is_empty() || version_int.value != [0x02] {
        return Err(bad_cert("certificate version must be X.509 v3"));
    }

    let serial_tlv = tbs.read_tlv(0x02)?;
    validate_der_integer(serial_tlv.value)?;

    let inner_sig_alg = tbs.read_tlv(0x30)?;
    verify_ed25519_alg_id(inner_sig_alg.value)?;
    if inner_sig_alg.raw != outer_sig_alg.raw {
        return Err(bad_cert("inner and outer signature algorithms differ"));
    }

    let _issuer = tbs.read_tlv(0x30)?;
    let validity = tbs.read_tlv(0x30)?;
    let not_after_unix_s = parse_validity_not_after_unix_s(validity.value)?;
    let _subject = tbs.read_tlv(0x30)?;

    let spki_tlv = tbs.read_tlv(0x30)?;
    let raw_public_key = parse_ed25519_spki(spki_tlv.value)?;

    // Validate remaining optional fields/extensions are well-formed TLVs.
    while !tbs.is_empty() {
        let _optional = tbs.read_any_tlv()?;
    }

    Ok(Ed25519CertFields {
        spki_der: spki_tlv.raw,
        raw_public_key,
        not_after_unix_s,
    })
}

fn parse_validity_not_after_unix_s(value: &[u8]) -> Result<u64, NetError> {
    let mut reader = Reader::new(value);
    let _not_before = reader.read_any_tlv()?;
    let (tag, not_after) = reader.read_any_tlv()?;
    if !reader.is_empty() {
        return Err(bad_cert("trailing bytes in Validity SEQUENCE"));
    }
    parse_asn1_time_unix_s(tag, not_after.value)
}

fn parse_asn1_time_unix_s(tag: u8, bytes: &[u8]) -> Result<u64, NetError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| bad_cert("certificate validity time is not ASCII"))?;
    let body = text
        .strip_suffix('Z')
        .ok_or_else(|| bad_cert("certificate validity time must end in 'Z'"))?;
    let (year, rest) = match tag {
        0x17 if body.len() == 12 => {
            let yy = parse_ascii_digits(&body[..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &body[2..])
        }
        0x18 if body.len() == 14 => (parse_ascii_digits(&body[..4])?, &body[4..]),
        _ => return Err(bad_cert("unsupported certificate validity time encoding")),
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad_cert("invalid certificate validity timestamp field"));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(bad_cert("certificate validity predates Unix epoch"));
    }
    let days_u64 = u64::try_from(days).map_err(|_| bad_cert("validity date overflow"))?;
    let h_u64 = u64::try_from(hour).map_err(|_| bad_cert("validity hour overflow"))?;
    let m_u64 = u64::try_from(minute).map_err(|_| bad_cert("validity minute overflow"))?;
    let s_u64 = u64::try_from(second).map_err(|_| bad_cert("validity second overflow"))?;
    days_u64
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(h_u64 * 3_600 + m_u64 * 60 + s_u64))
        .ok_or_else(|| bad_cert("validity timestamp overflow"))
}

fn parse_ascii_digits(s: &str) -> Result<i64, NetError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad_cert("non-digit in certificate validity time"));
    }
    s.parse::<i64>()
        .map_err(|_| bad_cert("invalid integer in certificate validity time"))
}

// Inverse of Howard Hinnant's civil_from_days algorithm.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn verify_ed25519_alg_id(value: &[u8]) -> Result<(), NetError> {
    let mut reader = Reader::new(value);
    let oid_tlv = reader.read_tlv(0x06)?;
    if oid_tlv.value != ED25519_OID {
        return Err(bad_cert("certificate algorithm is not Ed25519"));
    }
    if !reader.is_empty() {
        return Err(bad_cert("Ed25519 AlgorithmIdentifier must omit parameters"));
    }
    Ok(())
}

fn parse_ed25519_spki(value: &[u8]) -> Result<[u8; 32], NetError> {
    let mut reader = Reader::new(value);
    let alg_tlv = reader.read_tlv(0x30)?;
    verify_ed25519_alg_id(alg_tlv.value)?;
    let pk_bits = reader.read_tlv(0x03)?;
    if !reader.is_empty() {
        return Err(bad_cert("trailing bytes in SubjectPublicKeyInfo"));
    }
    let pk_slice = parse_bit_string_zero_unused(pk_bits.value)?;
    let pk: [u8; 32] = pk_slice
        .try_into()
        .map_err(|_| bad_cert("Ed25519 public key must be exactly 32 bytes"))?;
    Ok(pk)
}

fn parse_bit_string_zero_unused(value: &[u8]) -> Result<&[u8], NetError> {
    let Some((&unused_bits, rest)) = value.split_first() else {
        return Err(bad_cert("empty BIT STRING"));
    };
    if unused_bits != 0 {
        return Err(bad_cert("BIT STRING must have zero unused bits"));
    }
    Ok(rest)
}

fn validate_der_integer(value: &[u8]) -> Result<(), NetError> {
    if value.is_empty() {
        return Err(bad_cert("empty INTEGER"));
    }
    if value.len() > 1 {
        let first = value[0];
        let second = value[1];
        if (first == 0x00 && second & 0x80 == 0) || (first == 0xFF && second & 0x80 != 0) {
            return Err(bad_cert("non-minimal DER INTEGER"));
        }
    }
    Ok(())
}

struct Tlv<'a> {
    raw: &'a [u8],
    value: &'a [u8],
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_tlv(&mut self, expected_tag: u8) -> Result<Tlv<'a>, NetError> {
        let (tag, tlv) = self.read_any_tlv()?;
        if tag != expected_tag {
            return Err(bad_cert("unexpected ASN.1 tag"));
        }
        Ok(tlv)
    }

    fn read_any_tlv(&mut self) -> Result<(u8, Tlv<'a>), NetError> {
        let start = self.pos;
        let tag = self.read_byte()?;
        let len_first = self.read_byte()?;
        let value_len = if len_first < 0x80 {
            usize::from(len_first)
        } else {
            let num_bytes = usize::from(len_first & 0x7F);
            if num_bytes == 0 || num_bytes > 4 {
                return Err(bad_cert("unsupported or indefinite DER length"));
            }
            let len_bytes = self.read_slice(num_bytes)?;
            if len_bytes[0] == 0x00 {
                return Err(bad_cert("non-canonical DER length leading zero"));
            }
            let mut acc = 0usize;
            for &b in len_bytes {
                acc = (acc << 8) | usize::from(b);
            }
            if acc < 0x80 {
                return Err(bad_cert("non-canonical DER long-form length"));
            }
            acc
        };
        let value = self.read_slice(value_len)?;
        let end = self.pos;
        Ok((
            tag,
            Tlv {
                raw: &self.buf[start..end],
                value,
            },
        ))
    }

    fn read_byte(&mut self) -> Result<u8, NetError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(bad_cert("truncated DER input"));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], NetError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| bad_cert("DER length overflow"))?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(bad_cert("truncated DER element"));
        };
        self.pos = end;
        Ok(slice)
    }
}

fn bad_cert(msg: &str) -> NetError {
    NetError::InvalidCertificate(msg.to_owned())
}
