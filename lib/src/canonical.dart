import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';

/// Standard header names used across client and server.
class IntegrityHeaders {
  static const timestamp = 'timestamp';
  static const clientId = 'x-client-id';
  static const nonce = 'x-nonce';
  static const sig1 = 'x-sig1';
  static const sig2 = 'x-sig2';
  static const attestation = 'x-att';
}

/// The exact string that both client and server sign / verify.
///
/// Layout (LF-separated), MUST be byte-identical on both sides:
/// ```
/// timestamp=<ms>
/// <METHOD> <path>
/// <sha256hex(body)>
/// <clientId>
/// <nonce>
/// ```
class CanonicalRequest {
  final String timestamp;
  final String nonce;
  final String canonical;
  const CanonicalRequest(this.timestamp, this.nonce, this.canonical);
}

final _secureRandom = Random.secure();

String generateNonce([int bytes = 16]) {
  final b = List<int>.generate(bytes, (_) => _secureRandom.nextInt(256));
  return base64Url.encode(b).replaceAll('=', '');
}

/// Build the canonical request string.
///
/// [body] must be the exact bytes that will be sent on the wire.
CanonicalRequest buildCanonical({
  required String method,
  required String path,
  required List<int> body,
  required String clientId,
  required int timestampMs,
  String? nonce,
}) {
  final ts = timestampMs.toString();
  final n = nonce ?? generateNonce();
  final bodyHash = sha256.convert(body).toString(); // lowercase hex
  final canonical =
      'timestamp=$ts\n${method.toUpperCase()} $path\n$bodyHash\n$clientId\n$n';
  return CanonicalRequest(ts, n, canonical);
}
