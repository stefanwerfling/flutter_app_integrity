## 0.0.1

Initial release.

* Canonical request string + standard headers (see `PROTOCOL.md`).
* `sig1`: hardware-backed ECDSA P-256 signing (Android Keystore / iOS Secure Enclave).
* `sig2`: native HMAC second factor bound to the app signing certificate.
* Pluggable attestation provider (`NoAttestation`, `CallbackAttestation`).
* `AppIntegrity.sign(...)` returning `SignedHeaders`.
