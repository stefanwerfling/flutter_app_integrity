/// Request integrity for your own Flutter app + backend.
///
/// Three layers over one canonical request payload:
///  * `sig1` – hardware-backed ECDSA signature (Android Keystore / iOS Secure Enclave)
///  * `sig2` – a native second factor (MAC bound to the app signature)
///  * `att`  – platform attestation token (Play Integrity / App Attest), pluggable
///
/// This protects *your* API from tampering, replay and non-genuine clients.
/// It is not a tool to bypass someone else's protection.
library;

export 'src/app_integrity.dart';
export 'src/canonical.dart';
export 'src/signed_headers.dart';
export 'src/attestation.dart';
