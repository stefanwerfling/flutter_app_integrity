# flutter_app_integrity

Request integrity for **your own** Flutter app and backend: every API request
carries signatures that let *your* server verify it came from a genuine,
untampered instance of *your* app — and reject tampering, replay and
non-genuine clients.

> This is a **defensive** building block for services you own. It is **not** a
> tool to bypass another app's protection.

## What it does

Three layers over one [canonical request string](PROTOCOL.md):

| Layer | Header | Mechanism |
|---|---|---|
| **sig1** | `x-sig1` | Hardware-backed **ECDSA P-256** signature (Android Keystore / iOS Secure Enclave). Private key is non-exportable. |
| **sig2** | `x-sig2` | Native **second factor** (HMAC bound to the app signing certificate). Raises the cost of a repackaged/rebuilt client. |
| **att** | `x-att` | Pluggable **platform attestation** (Play Integrity / App Attest). The only cryptographically hard anchor — verified server-side against Google/Apple. |

Plus **replay protection**: a timestamp window + per-request nonce, enforced by
the server.

**Honest limits.** Client-side checks (sig2, root detection) raise attacker
cost; they don't make a rooted device trustworthy. Put the real trust in
**server-verified attestation**, and treat sig2/heuristics as defense-in-depth.

## Install

```yaml
dependencies:
  flutter_app_integrity: ^0.0.1
```

Requirements: Android `minSdk 23`, iOS `13.0`.

## Usage

```dart
import 'dart:convert';
import 'package:flutter_app_integrity/flutter_app_integrity.dart';

// 1) Once on first launch: create the hardware key and enroll it.
await AppIntegrity.ensureDeviceKey();
final publicKeyPem = await AppIntegrity.devicePublicKeyPem();
// POST publicKeyPem + your clientId to your server (see PROTOCOL.md → Enrollment).

// 2) Per request: sign and attach headers.
final bodyBytes = utf8.encode(jsonEncode({'amount': 42}));
final signed = await AppIntegrity.sign(
  method: 'POST',
  path: '/v1/order',
  body: bodyBytes,
  clientId: myClientId,
  // attestation: CallbackAttestation((nonce) => myPlayIntegrity(nonce)),
);

// with package:http
final res = await http.post(
  Uri.parse('https://api.example.com/v1/order'),
  headers: {'content-type': 'application/json', ...signed.toHeaders()},
  body: bodyBytes, // MUST be the same bytes you signed
);
```

> The signed `body` must be **byte-identical** to what you send. Serialize once,
> reuse the bytes.

### Dio interceptor (optional)

```dart
class IntegrityInterceptor extends Interceptor {
  final String clientId;
  IntegrityInterceptor(this.clientId);

  @override
  Future<void> onRequest(RequestOptions o, RequestInterceptorHandler h) async {
    final body = o.data is String
        ? utf8.encode(o.data as String)
        : utf8.encode(jsonEncode(o.data ?? {}));
    o.data = utf8.decode(body); // pin exact bytes
    final signed = await AppIntegrity.sign(
      method: o.method, path: o.uri.path, body: body, clientId: clientId);
    o.headers.addAll(signed.toHeaders());
    h.next(o);
  }
}
```

## Server side

Verify with the companion package **`app-integrity-node`** (separate repo). Both
sides implement the same [`PROTOCOL.md`](PROTOCOL.md) — keep them in sync.

## Configuration you must change

- **`nativeSecret`** in the Android/iOS plugin — replace the placeholder with
  your own per-build secret (inject via CI; the server needs the same value to
  verify `sig2`). For stronger hardening, move `sig2` into a native library.
- **`org` / bundle id** — the scaffold uses `com.appintegrity.*`; rename to yours.

## Platform notes

- **Android:** EC key in `AndroidKeyStore`, StrongBox-backed when available
  (falls back automatically). `binding` includes the APK signing-cert SHA-256.
- **iOS:** EC key in the **Secure Enclave** (unavailable on the simulator — test
  on a device). iOS can't cheaply read its own code-signature hash at runtime;
  use **App Attest** as the real anchor there.

## Security model & roadmap

See [`PROTOCOL.md`](PROTOCOL.md). Roadmap: FFI (Rust) hardening for `sig2`,
first-class Play Integrity / App Attest adapters, key rotation with `keyId`.

## License

MIT © Stefan Werfling
