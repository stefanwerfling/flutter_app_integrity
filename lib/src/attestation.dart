/// Pluggable platform-attestation provider.
///
/// Implement this to return a Play Integrity token (Android) or an
/// App Attest / DeviceCheck assertion (iOS), bound to [nonce]. Because
/// attestation is comparatively expensive and rate-limited, a real
/// implementation typically caches the token per session and refreshes
/// it every few minutes rather than per request.
abstract class AttestationProvider {
  const AttestationProvider();

  /// Return an attestation token bound to [nonce], or null if none is due.
  Future<String?> tokenFor(String nonce);
}

/// Default: no attestation (signatures + replay protection only).
class NoAttestation extends AttestationProvider {
  const NoAttestation();

  @override
  Future<String?> tokenFor(String nonce) async => null;
}

/// Convenience wrapper for a plain async callback.
class CallbackAttestation extends AttestationProvider {
  final Future<String?> Function(String nonce) callback;
  const CallbackAttestation(this.callback);

  @override
  Future<String?> tokenFor(String nonce) => callback(nonce);
}
