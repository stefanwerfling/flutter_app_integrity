// Integration test: runs on a real device/emulator so it can reach the
// platform (Keystore / Secure Enclave) implementation.
//
// See https://flutter.dev/to/integration-testing

import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:flutter_app_integrity/flutter_app_integrity.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('ensureKey + sign produces headers', (tester) async {
    await AppIntegrity.ensureDeviceKey();
    final pem = await AppIntegrity.devicePublicKeyPem();
    expect(pem.contains('BEGIN PUBLIC KEY'), true);

    final signed = await AppIntegrity.sign(
      method: 'POST',
      path: '/v1/order',
      body: utf8.encode('{"amount":42}'),
      clientId: 'itest-client',
    );
    final h = signed.toHeaders();
    expect(h[IntegrityHeaders.sig1]!.isNotEmpty, true);
    expect(h[IntegrityHeaders.sig2]!.isNotEmpty, true);
    expect(h[IntegrityHeaders.nonce]!.isNotEmpty, true);
  });
}
