//! Certificate storage shared by the protocol and trust-anchor metadata.
//! Standard retains OpenSSL's public types. Native-only stores the original DER bytes and uses
//! x509-parser strictly for ASN.1 parsing, without its optional signature-verification feature.

#[cfg(feature = "openssl-provider")]
pub use openssl::{error::ErrorStack as Error, x509::X509};

#[cfg(not(feature = "openssl-provider"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidDer,
    InvalidPem,
    ProviderRequired,
}
#[cfg(not(feature = "openssl-provider"))]
impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidDer => "invalid DER certificate",
            Self::InvalidPem => "invalid PEM certificate",
            Self::ProviderRequired => {
                "native-only WebAuthn requires an explicit cryptographic provider"
            }
        })
    }
}
#[cfg(not(feature = "openssl-provider"))]
impl std::error::Error for Error {}

/// An owned, structurally parsed DER certificate. It performs no cryptographic operation.
#[cfg(not(feature = "openssl-provider"))]
#[derive(Clone, PartialEq, Eq)]
pub struct X509(Vec<u8>);
#[cfg(not(feature = "openssl-provider"))]
impl X509 {
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        let (remaining, _) =
            x509_parser::parse_x509_certificate(bytes).map_err(|_| Error::InvalidDer)?;
        if !remaining.is_empty() {
            return Err(Error::InvalidDer);
        }
        Ok(Self(bytes.to_vec()))
    }
    pub fn from_pem(bytes: &[u8]) -> Result<Self, Error> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(bytes).map_err(|_| Error::InvalidPem)?;
        if pem.label != "CERTIFICATE" {
            return Err(Error::InvalidPem);
        }
        Self::from_der(&pem.contents)
    }
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        Ok(self.0.clone())
    }
}
#[cfg(not(feature = "openssl-provider"))]
impl std::fmt::Debug for X509 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Do not reconstruct a public key or hash the certificate as a logging side effect.
        formatter
            .debug_struct("DerCertificate")
            .field("der_len", &self.0.len())
            .finish()
    }
}
