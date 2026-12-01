# Console per-service cryptographic provider seam

Exact upstream `webauthn-rs` 0.5.5, MPL-2.0. Original crate archive SHA-256:
`6c548915e0e92ee946bbf2aecf01ea21bef53d974b0793cc6732ba81a03fc422`.

`WebauthnBuilder::crypto_provider` supplies an immutable provider to the existing
Core. The default feature remains Standard. Builder policies, advertised algorithms,
credential/challenge serialization and all authentication/enrollment methods remain
unchanged. A public-key accessor on SecurityKey supports inventory without changing
stored data. Explicit provider-aware reattestation methods supplement the legacy
Standard methods. Imports are gated for the existing attestation/resident features.
Read-only accessors expose saved assertion-state public keys and the existing
security-key registration CA list for bounded compatibility inventory. They do not
change serialization, ceremony validation, or provider admission.

See `../webauthn-rs-core/BUSBAR-PATCH.md` for operation coverage, native chain-policy
compatibility limits, unsupported Ed448, and the requirement to keep full-profile
admission blocked until compatibility and deployment qualification are established.

The default `openssl-provider` forwards the original backend. Explicit
`native-only`, with defaults disabled, forwards the provider-only Core graph and
omits the independent OpenSSL fake-ID module. Choosing both backends or neither
is a compile error. A builder without an explicit provider refuses in native-only
builds; selecting the build feature does not grant runtime admission. No stored
passkey, security-key, challenge or attestation format changes.
