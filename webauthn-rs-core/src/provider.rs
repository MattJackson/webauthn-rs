//! Immutable per-service cryptographic provider. No ambient or thread-local fallback is used.
use crate::{error::WebauthnResult, proto::*};
#[cfg(feature = "openssl-provider")]
use rand::RngCore;
pub use webauthn_attestation_ca::certificate::X509;

/// Primitive substitution only; the WebAuthn state machine and policy remain in this crate.
pub trait CryptoProvider: std::fmt::Debug + Send + Sync {
    /// SHA-256 over exact bytes.
    fn sha256(&self, data: &[u8]) -> WebauthnResult<[u8; 32]>;
    /// Cryptographic challenge randomness.
    fn fill_random(&self, output: &mut [u8]) -> WebauthnResult<()>;
    /// Validate the public components reconstructed from CBOR or persisted state.
    fn validate_cose_key(&self, key: &COSEKey) -> WebauthnResult<()>;
    /// Verify an assertion or self-attestation signature.
    fn verify_cose_signature(
        &self,
        key: &COSEKey,
        signature: &[u8],
        message: &[u8],
    ) -> WebauthnResult<bool>;
    /// Verify an attestation statement using a certificate's public key.
    fn verify_x509_signature(
        &self,
        algorithm: COSEAlgorithm,
        certificate: &X509,
        signature: &[u8],
        message: &[u8],
    ) -> WebauthnResult<bool>;
    /// Extract and validate an EC COSE key, preserving the upstream conversion policy.
    fn cose_from_x509(
        &self,
        algorithm: COSEAlgorithm,
        certificate: &X509,
    ) -> WebauthnResult<COSEKey>;
    /// Validate the complete path and select the original trust-anchor metadata.
    fn verify_attestation_ca_chain<'a>(
        &self,
        data: &ParsedAttestationData,
        roots: &'a AttestationCaList,
        disable_time: bool,
    ) -> WebauthnResult<Option<&'a AttestationCa>>;
}

/// Original upstream OpenSSL/rand implementation. Every existing constructor selects this provider.
#[derive(Debug)]
pub struct StandardProvider;
#[cfg(feature = "openssl-provider")]
impl CryptoProvider for StandardProvider {
    fn sha256(&self, data: &[u8]) -> WebauthnResult<[u8; 32]> {
        Ok(crate::crypto::compute_sha256(data))
    }
    fn fill_random(&self, output: &mut [u8]) -> WebauthnResult<()> {
        rand::rng().fill_bytes(output);
        Ok(())
    }
    fn validate_cose_key(&self, key: &COSEKey) -> WebauthnResult<()> {
        key.validate()
    }
    fn verify_cose_signature(
        &self,
        key: &COSEKey,
        signature: &[u8],
        message: &[u8],
    ) -> WebauthnResult<bool> {
        key.verify_signature(signature, message)
    }
    fn verify_x509_signature(
        &self,
        algorithm: COSEAlgorithm,
        certificate: &X509,
        signature: &[u8],
        message: &[u8],
    ) -> WebauthnResult<bool> {
        crate::crypto::verify_signature(algorithm, certificate, signature, message)
    }
    fn cose_from_x509(
        &self,
        algorithm: COSEAlgorithm,
        certificate: &X509,
    ) -> WebauthnResult<COSEKey> {
        COSEKey::try_from((algorithm, certificate))
    }
    fn verify_attestation_ca_chain<'a>(
        &self,
        data: &ParsedAttestationData,
        roots: &'a AttestationCaList,
        disable_time: bool,
    ) -> WebauthnResult<Option<&'a AttestationCa>> {
        crate::attestation::verify_attestation_ca_chain(data, roots, disable_time)
    }
}

// A builder must be given a provider explicitly in native-only artifacts. Retaining this marker
// lets the public default builder fail as a Result instead of silently selecting any primitives.
#[cfg(not(feature = "openssl-provider"))]
impl CryptoProvider for StandardProvider {
    fn sha256(&self, _data: &[u8]) -> WebauthnResult<[u8; 32]> {
        Err(provider_required())
    }
    fn fill_random(&self, _output: &mut [u8]) -> WebauthnResult<()> {
        Err(provider_required())
    }
    fn validate_cose_key(&self, _key: &COSEKey) -> WebauthnResult<()> {
        Err(provider_required())
    }
    fn verify_cose_signature(
        &self,
        _key: &COSEKey,
        _signature: &[u8],
        _message: &[u8],
    ) -> WebauthnResult<bool> {
        Err(provider_required())
    }
    fn verify_x509_signature(
        &self,
        _algorithm: COSEAlgorithm,
        _certificate: &X509,
        _signature: &[u8],
        _message: &[u8],
    ) -> WebauthnResult<bool> {
        Err(provider_required())
    }
    fn cose_from_x509(
        &self,
        _algorithm: COSEAlgorithm,
        _certificate: &X509,
    ) -> WebauthnResult<COSEKey> {
        Err(provider_required())
    }
    fn verify_attestation_ca_chain<'a>(
        &self,
        _data: &ParsedAttestationData,
        _roots: &'a AttestationCaList,
        _disable_time: bool,
    ) -> WebauthnResult<Option<&'a AttestationCa>> {
        Err(provider_required())
    }
}
#[cfg(not(feature = "openssl-provider"))]
fn provider_required() -> crate::error::WebauthnError {
    crate::error::WebauthnError::CryptoProvider(
        "native-only WebAuthn requires an explicit provider".to_string(),
    )
}
