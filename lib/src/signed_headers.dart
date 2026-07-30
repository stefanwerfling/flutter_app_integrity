import 'canonical.dart';

/// The set of headers to attach to an outgoing request.
class SignedHeaders {
  final String timestamp;
  final String clientId;
  final String nonce;

  /// Hardware-backed ECDSA signature (base64, DER).
  final String sig1;

  /// Native second-factor MAC (base64).
  final String sig2;

  /// Optional platform attestation token (Play Integrity / App Attest).
  final String? attestation;

  const SignedHeaders({
    required this.timestamp,
    required this.clientId,
    required this.nonce,
    required this.sig1,
    required this.sig2,
    this.attestation,
  });

  Map<String, String> toHeaders() => {
        IntegrityHeaders.timestamp: timestamp,
        IntegrityHeaders.clientId: clientId,
        IntegrityHeaders.nonce: nonce,
        IntegrityHeaders.sig1: sig1,
        IntegrityHeaders.sig2: sig2,
        if (attestation != null) IntegrityHeaders.attestation: attestation!,
      };

  @override
  String toString() => 'SignedHeaders(${toHeaders()})';
}
