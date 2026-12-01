# Console explicit trust-anchor digest seam

Exact upstream `webauthn-attestation-ca` 0.5.5, MPL-2.0. Original crate archive SHA-256:
`6475c0bbd1a3f04afaa3e98880408c5be61680c5e6bd3c6f8c250990d5d3e18e`.

Additional `*_with_digest` methods accept a fallible digest callback for CA identity
and PEM/DER/list-builder insertion. They preserve the original SHA-256-over-DER map
keys, AAGUID metadata, blanket-allow policy and serialization. Existing constructors
and digest methods retain Standard OpenSSL behavior under the default feature.
The selected custody provider independently recomputes all stored trust-anchor map
keys using native SHA-256 before its chain operation, rejecting mismatched metadata.
This seam does not qualify a trust anchor, an artifact or an operating environment.

Explicit `native-only` and default `openssl-provider` are mutually exclusive.
Native-only removes OpenSSL and stores the original certificate DER in a small
container; x509-parser (without signature verification) only parses ASN.1. Existing
serde is still the same DER byte representation. Implicit digest constructors
refuse without an explicit digest callback, and provider-aware methods retain the
same SHA-256 identity/metadata rules. Native certificate signature, public-key and
chain validation remain the selected provider's responsibility.
