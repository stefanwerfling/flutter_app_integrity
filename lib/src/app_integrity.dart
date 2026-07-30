import 'package:flutter/services.dart';

import 'attestation.dart';
import 'canonical.dart';
import 'signed_headers.dart';

/// Entry point of the plugin.
///
/// Typical flow:
/// ```dart
/// await AppIntegrity.ensureDeviceKey();               // once, on first run
/// final pem = await AppIntegrity.devicePublicKeyPem(); // enroll on your server
/// // per request:
/// final signed = await AppIntegrity.sign(
///   method: 'POST', path: '/v1/order',
///   body: utf8.encode(jsonBody), clientId: myClientId,
/// );
/// request.headers.addAll(signed.toHeaders());
/// ```
class AppIntegrity {
  AppIntegrity._();

  static const MethodChannel _channel = MethodChannel('flutter_app_integrity');

  /// Create the hardware-backed signing key if it does not exist yet.
  static Future<void> ensureDeviceKey() =>
      _channel.invokeMethod<void>('ensureKey');

  /// The device public key (PEM, SubjectPublicKeyInfo) to register on the
  /// server during enrollment.
  static Future<String> devicePublicKeyPem() async {
    final pem = await _channel.invokeMethod<String>('publicKeyPem');
    if (pem == null) throw StateError('publicKeyPem returned null');
    return pem;
  }

  /// A string describing the current app binding
  /// (`packageName|signingCertSha256|flags`). Exposed for debugging /
  /// server-side expectation configuration.
  static Future<String> bindingString() async {
    final b = await _channel.invokeMethod<String>('bindingString');
    return b ?? '';
  }

  static Future<String> _sig1(String payload) async {
    final s = await _channel.invokeMethod<String>('signEcdsa', {'payload': payload});
    if (s == null) throw StateError('signEcdsa returned null');
    return s;
  }

  static Future<String> _sig2(String payload) async {
    final s = await _channel.invokeMethod<String>('nativeFactor', {'payload': payload});
    if (s == null) throw StateError('nativeFactor returned null');
    return s;
  }

  /// Sign a request and return the headers to attach.
  ///
  /// [body] must be the exact bytes that will be transmitted.
  static Future<SignedHeaders> sign({
    required String method,
    required String path,
    required String clientId,
    List<int> body = const [],
    AttestationProvider attestation = const NoAttestation(),
    String? nonce,
    int? timestampMs,
  }) async {
    final c = buildCanonical(
      method: method,
      path: path,
      body: body,
      clientId: clientId,
      timestampMs: timestampMs ?? DateTime.now().millisecondsSinceEpoch,
      nonce: nonce,
    );
    final sig1 = await _sig1(c.canonical);
    final sig2 = await _sig2(c.canonical);
    final att = await attestation.tokenFor(c.nonce);
    return SignedHeaders(
      timestamp: c.timestamp,
      clientId: clientId,
      nonce: c.nonce,
      sig1: sig1,
      sig2: sig2,
      attestation: att,
    );
  }
}
