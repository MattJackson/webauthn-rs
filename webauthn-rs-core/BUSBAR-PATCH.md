# Console per-service cryptographic provider seam

Exact upstream `webauthn-rs-core` 0.5.5, MPL-2.0. Original crate archive SHA-256:
`296d2d501feb715d80b8e186fb88bab1073bca17f460303a1013d17b673bea6a`.

The added `provider::CryptoProvider` is immutable per `WebauthnCore` instance.
With the default `openssl-provider` feature, existing constructors and standalone
crypto APIs retain `StandardProvider` and their original OpenSSL/rand behavior. `new_with_provider` is fallible and computes the RP
hash using the supplied provider; no thread-local or ambient fallback is installed.
No credential, COSE, challenge-state or wire representation changes.
`AuthenticationState::credential_public_keys` borrows existing saved public keys
for compatibility inventory; it grants no authority and changes no ceremony state.

Operations threaded through the provider:

- Core RP ID/clientData/appid SHA-256; challenge randomness; assertion signature.
- COSE registration-key validation, self-attestation verification, and certificate
  EC-key extraction/validation. The original CBOR parser and its exact algorithm,
  coordinate and modulus/exponent shape checks remain intact.
- Packed, FIDO U2F, TPM, Apple anonymous and Android-key signature/hash operations.
  TPM's existing rejected hash/algorithm cases remain rejected.
- Attestation chain validation and trusted CA selection. The existing format,
  certificate-extension, AAGUID, UV/UP, counter, backup, origin, RP ID and challenge
  checks remain owned by upstream protocol code.
- Explicit provider-aware credential reattestation. Legacy standalone conversion
  and reattestation APIs remain Standard compatibility APIs; selected protocol
  operations do not call the OpenSSL key conversion API.

Standard certificate ASN.1 serialization/structural parsing uses upstream OpenSSL
objects; explicit `native-only` builds use the DER storage described below. Certificate Debug logging that reconstructed OpenSSL keys was replaced
with structural metadata/presence logging. `fake::WebauthnFakeCredentialGenerator`
is an independent legacy helper (OpenSSL HMAC/randomness and ChaCha8 deterministic
fake-ID expansion); Console does not call it, and it is not covered by this seam.

The native implementation lives in the existing Console custody leaf. It uses the
pinned AWS-LC FIPS 3.1.0 native EVP and X509_STORE APIs. Every selected chain edge's
signature gets its own approved-service check; a successful different edge cannot
waive an unapproved signature. Trust-anchor self-signatures are not required.
Native X509 defaults omit anchor CA/critical/pathLen checks that OpenSSL performs;
the adapter applies those same default policy predicates to native parsed extension
values on the selected path. It does not build paths or parse certificate ASN.1 itself.

This is not complete deployment qualification. Ed448 is accepted by the original
persisted key parser but unavailable natively; it blocks native compatibility and
must never trigger credential deletion or re-enrollment. The default wrapper
advertises ES256/RS256, but persisted EdDSA cannot be assumed absent. Native legacy
RSA1024 verification is approved by its own service indicator; RSA1536 is not.
An explicit test records another unresolved compatibility case: with DNS name
constraints, OpenSSL accepts an allowed DNS-like CN without SAN, while this native
X509 implementation refuses it. The adapter does not waive that refusal. Full
profile admission remains blocked until such incompatible paths have a supported,
policy-preserving implementation and operating-environment/artifact qualification.

Targeted custody tests exercise native primitive parity, persisted EC/RSA packed
self-attestation enrollment and authentication, discoverable/passkey/security-key
flows and rejection checks, and chain policy/service boundaries. These source tests
on a development Mac do not qualify that machine or a linked deployment artifact.

## Explicit native-only artifact

The mutually exclusive `openssl-provider` (default) and `native-only` features
select the build graph, independently of runtime admission. Native-only removes
both OpenSSL dependencies, retains the provider trait and upstream protocol, and
uses the attestation-CA crate's original-DER certificate container with parser-only
x509-parser. No certificate key validation or signature operation is delegated to
that parser. The old infallible expert constructor and independent legacy fake-ID
helper require the Standard feature. The default fallible builder refuses until
an explicit provider is supplied; the build feature never activates a provider.

Custody's baseline parity tests deliberately depend on OpenSSL as an oracle.
Native-only linkage is therefore tested with a separate production-dependency
executable using `webauthn/native_only_probe.rs`; its ring/rcgen dependencies only
sign test fixtures. This exercises persisted passkeys/security keys, packed X509
attestation and native chains, serde, protocol rejection checks, and default
provider refusal without linking OpenSSL. A Mac development executable's linker
map, undefined imports and loaded images establish only that bounded artifact;
they do not establish the Linux unprefixed policy archive or Core qualification.
Native-only Core startup must independently admit all components and inventory
existing WebAuthn credentials/configuration before listeners, including password
preparation. Ed448 and the CN constraint incompatibility above remain blockers.
