import Flutter
import UIKit
import Security
import CryptoKit

/**
 * iOS implementation.
 *
 *  - sig1: EC P-256 key in the Secure Enclave, ecdsaSignatureMessageX962SHA256.
 *  - sig2: HMAC-SHA256 over `payload || 0x1f || binding`, keyed by a per-build secret.
 *  - binding: `bundleId||flags` (iOS cannot cheaply read its own code-signature
 *    hash at runtime; prefer App Attest as the real anchor here).
 *
 * NOTE: replace `nativeSecret` with your own build secret; the server must know
 * the same value to verify sig2.
 */
public class FlutterAppIntegrityPlugin: NSObject, FlutterPlugin {

  private let tag = "com.appintegrity.flutter_app_integrity.sig1".data(using: .utf8)!
  // TODO: inject your own secret (do NOT ship this placeholder in production).
  private let nativeSecret = SymmetricKey(data: "CHANGE_ME_build_secret".data(using: .utf8)!)

  public static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: "flutter_app_integrity", binaryMessenger: registrar.messenger())
    let instance = FlutterAppIntegrityPlugin()
    registrar.addMethodCallDelegate(instance, channel: channel)
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    do {
      switch call.method {
      case "ensureKey":
        _ = try ensureKey(); result(nil)
      case "publicKeyPem":
        result(try publicKeyPem())
      case "signEcdsa":
        let payload = (call.arguments as? [String: Any])?["payload"] as? String ?? ""
        result(try signEcdsa(payload))
      case "nativeFactor":
        let payload = (call.arguments as? [String: Any])?["payload"] as? String ?? ""
        result(nativeFactor(payload))
      case "bindingString":
        result(bindingString())
      default:
        result(FlutterMethodNotImplemented)
      }
    } catch {
      result(FlutterError(code: "INTEGRITY_ERROR", message: "\(error)", details: nil))
    }
  }

  // MARK: - Key handling

  private func loadKey() -> SecKey? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess else { return nil }
    return (item as! SecKey)
  }

  @discardableResult
  private func ensureKey() throws -> SecKey {
    if let existing = loadKey() { return existing }

    let access = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      [.privateKeyUsage],
      nil)!

    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag,
        kSecAttrAccessControl as String: access,
      ],
    ]

    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      throw error!.takeRetainedValue() as Error
    }
    return key
  }

  // P-256 SubjectPublicKeyInfo prefix for a raw 65-byte X9.63 point.
  private let spkiP256Header: [UInt8] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00,
  ]

  private func publicKeyPem() throws -> String {
    let priv = try ensureKey()
    guard let pub = SecKeyCopyPublicKey(priv) else {
      throw NSError(domain: "integrity", code: -1)
    }
    var error: Unmanaged<CFError>?
    guard let raw = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
      throw error!.takeRetainedValue() as Error
    }
    var der = Data(spkiP256Header)
    der.append(raw)
    let b64 = der.base64EncodedString()
    let body = stride(from: 0, to: b64.count, by: 64).map { i -> String in
      let start = b64.index(b64.startIndex, offsetBy: i)
      let end = b64.index(start, offsetBy: min(64, b64.count - i))
      return String(b64[start..<end])
    }.joined(separator: "\n")
    return "-----BEGIN PUBLIC KEY-----\n\(body)\n-----END PUBLIC KEY-----\n"
  }

  private func signEcdsa(_ payload: String) throws -> String {
    let priv = try ensureKey()
    let data = payload.data(using: .utf8)!
    var error: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(
      priv, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) as Data? else {
      throw error!.takeRetainedValue() as Error
    }
    return sig.base64EncodedString()
  }

  private func nativeFactor(_ payload: String) -> String {
    var data = Data(payload.utf8)
    data.append(0x1f)
    data.append(Data(bindingString().utf8))
    let mac = HMAC<SHA256>.authenticationCode(for: data, using: nativeSecret)
    return Data(mac).base64EncodedString()
  }

  private func bindingString() -> String {
    let bundleId = Bundle.main.bundleIdentifier ?? "unknown"
    #if DEBUG
    let flags = "debuggable"
    #else
    let flags = "release"
    #endif
    return "\(bundleId)||\(flags)"
  }
}
