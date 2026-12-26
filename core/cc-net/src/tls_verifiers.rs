//! Custom `rustls` TLS 1.3 mTLS verifiers enforcing Ed25519-only signatures and pin checks.

use std::sync::Arc;

use cc_protocol::QUIC_PAIR_SNI;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, InvalidMessage,
    SignatureScheme,
};
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::error::NetError;
use crate::identity::{CertHash, DeviceIdentity, ParsedEd25519Cert, parse_ed25519_cert};
use crate::tls::{TlsPinCache, ring_crypto_provider};

/// Server certificate resolver that accepts only the fixed SNI [`QUIC_PAIR_SNI`].
#[derive(Debug)]
pub(crate) struct FixedSniCertResolver {
    certified_key: Arc<CertifiedKey>,
}

impl FixedSniCertResolver {
    pub(crate) fn new(
        identity: &DeviceIdentity,
        provider: &CryptoProvider,
    ) -> Result<Self, NetError> {
        let key = CertifiedKey::from_der(
            identity.rustls_cert_chain(),
            identity.rustls_private_key(),
            provider,
        )
        .map_err(|err| NetError::Tls(format!("invalid server identity cert/key: {err}")))?;
        Ok(Self {
            certified_key: Arc::new(key),
        })
    }
}

impl ResolvesServerCert for FixedSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if client_hello.server_name() == Some(QUIC_PAIR_SNI) {
            Some(Arc::clone(&self.certified_key))
        } else {
            warn!(
                subsystem = "quic",
                event = "server_sni_rejected",
                "rejected TLS ClientHello without expected fixed SNI"
            );
            None
        }
    }
}

#[derive(Debug)]
pub(crate) enum PinSource {
    Cache(TlsPinCache),
    Exact(CertHash),
}

#[derive(Debug)]
pub(crate) struct PinnedPeerServerVerifier {
    source: PinSource,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PinnedPeerServerVerifier {
    pub(crate) fn from_cache(cache: TlsPinCache) -> Self {
        Self {
            source: PinSource::Cache(cache),
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
        }
    }

    pub(crate) fn from_exact(cert_hash: CertHash) -> Self {
        Self {
            source: PinSource::Exact(cert_hash),
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedPeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        verify_expected_sni(server_name)?;
        // Self-signed end-entity certs only; offline LAN clock skew must not brick pinned peers.
        let parsed = validate_self_signed_ed25519(end_entity, intermediates)?;
        let allowed = match &self.source {
            PinSource::Cache(cache) => cache.verify_cert_pin(&parsed.cert_hash, parsed.peer_id),
            PinSource::Exact(expected) => bool::from(parsed.cert_hash.ct_eq(expected)),
        };
        if !allowed {
            warn!(
                subsystem = "quic",
                event = "server_cert_pin_rejected",
                peer_id = %parsed.peer_id.short_hex(),
                "rejected unpinned or revoked server certificate pre-parse"
            );
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(tls12_disabled_err())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13_sig(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
pub(crate) struct PinnedPeerClientVerifier {
    pins: TlsPinCache,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PinnedPeerClientVerifier {
    pub(crate) fn new(pins: TlsPinCache) -> Self {
        Self {
            pins,
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for PinnedPeerClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let parsed = validate_self_signed_ed25519(end_entity, intermediates)?;
        if !self.pins.verify_cert_pin(&parsed.cert_hash, parsed.peer_id) {
            warn!(
                subsystem = "quic",
                event = "client_cert_pin_rejected",
                peer_id = %parsed.peer_id.short_hex(),
                "rejected unpinned or revoked client certificate pre-parse"
            );
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(tls12_disabled_err())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13_sig(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
pub(crate) struct PairingEphemeralServerVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PairingEphemeralServerVerifier {
    pub(crate) fn new() -> Self {
        Self {
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PairingEphemeralServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        verify_expected_sni(server_name)?;
        let _parsed = validate_self_signed_ed25519(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(tls12_disabled_err())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13_sig(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
pub(crate) struct PairingEphemeralClientVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PairingEphemeralClientVerifier {
    pub(crate) fn new() -> Self {
        Self {
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for PairingEphemeralClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let _parsed = validate_self_signed_ed25519(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(tls12_disabled_err())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13_sig(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn verify_expected_sni(server_name: &ServerName<'_>) -> Result<(), TlsError> {
    let expected = ServerName::try_from(QUIC_PAIR_SNI)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::NotValidForName))?;
    if server_name != &expected {
        return Err(TlsError::InvalidCertificate(
            CertificateError::NotValidForName,
        ));
    }
    Ok(())
}

fn validate_self_signed_ed25519(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<ParsedEd25519Cert, TlsError> {
    if !intermediates.is_empty() {
        return Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ));
    }
    parse_ed25519_cert(end_entity.as_ref()).map_err(|_| {
        warn!(
            subsystem = "quic",
            event = "cert_encoding_rejected",
            "rejected malformed or non-Ed25519 certificate"
        );
        TlsError::InvalidCertificate(CertificateError::BadEncoding)
    })
}

fn verify_ed25519_tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    supported_algs: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(TlsError::InvalidMessage(InvalidMessage::UnexpectedMessage(
            "only ED25519 TLS 1.3 signatures are allowed",
        )));
    }
    verify_tls13_signature(message, cert, dss, supported_algs)
}

const fn tls12_disabled_err() -> TlsError {
    TlsError::InvalidMessage(InvalidMessage::UnexpectedMessage("TLS 1.2 disabled"))
}
