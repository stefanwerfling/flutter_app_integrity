import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_app_integrity/flutter_app_integrity.dart';

void main() {
  test('canonical string is stable and byte-exact', () {
    final body = utf8.encode('{"amount":42}');
    final c = buildCanonical(
      method: 'post', // lower-case -> upper-cased in output
      path: '/v1/order',
      body: body,
      clientId: 'client-abc',
      timestampMs: 1730000000000,
      nonce: 'fixed-nonce',
    );
    final hash = sha256.convert(body).toString();

    expect(c.timestamp, '1730000000000');
    expect(c.nonce, 'fixed-nonce');
    expect(
      c.canonical,
      'timestamp=1730000000000\n'
      'POST /v1/order\n'
      '$hash\n'
      'client-abc\n'
      'fixed-nonce',
    );
    expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(hash), isTrue);
  });

  test('nonce generator produces url-safe values without padding', () {
    final n = generateNonce();
    expect(n.contains('='), isFalse);
    expect(n.length, greaterThan(10));
  });

  test('SignedHeaders maps to the documented header names', () {
    const h = SignedHeaders(
      timestamp: '1',
      clientId: 'c',
      nonce: 'n',
      sig1: 's1',
      sig2: 's2',
      attestation: 'att',
    );
    final m = h.toHeaders();
    expect(m[IntegrityHeaders.timestamp], '1');
    expect(m[IntegrityHeaders.clientId], 'c');
    expect(m[IntegrityHeaders.nonce], 'n');
    expect(m[IntegrityHeaders.sig1], 's1');
    expect(m[IntegrityHeaders.sig2], 's2');
    expect(m[IntegrityHeaders.attestation], 'att');
  });
}
