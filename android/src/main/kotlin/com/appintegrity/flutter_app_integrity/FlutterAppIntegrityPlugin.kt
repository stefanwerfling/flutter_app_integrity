package com.appintegrity.flutter_app_integrity

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Android implementation.
 *
 *  - sig1: non-exportable EC P-256 key in the AndroidKeyStore, SHA256withECDSA.
 *  - sig2: HMAC-SHA256 over `payload || 0x1f || binding`, keyed by a per-build secret.
 *  - binding: `packageName|signingCertSha256|flags`.
 *
 * NOTE: replace [nativeSecret] with your own build secret (e.g. injected via
 * BuildConfig from CI, or split/obfuscated). The server must know the same
 * value to verify sig2. For real hardening, move sig2 into a native lib.
 */
class FlutterAppIntegrityPlugin : FlutterPlugin, MethodCallHandler {

  private lateinit var channel: MethodChannel
  private lateinit var context: Context

  private val keyAlias = "flutter_app_integrity_sig1"

  // TODO: inject your own secret (do NOT ship this placeholder in production).
  private val nativeSecret = "CHANGE_ME_build_secret".toByteArray(Charsets.UTF_8)

  override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    context = binding.applicationContext
    channel = MethodChannel(binding.binaryMessenger, "flutter_app_integrity")
    channel.setMethodCallHandler(this)
  }

  override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    channel.setMethodCallHandler(null)
  }

  override fun onMethodCall(call: MethodCall, result: Result) {
    try {
      when (call.method) {
        "ensureKey" -> { ensureKey(); result.success(null) }
        "publicKeyPem" -> result.success(publicKeyPem())
        "signEcdsa" -> result.success(signEcdsa(call.argument<String>("payload")!!))
        "nativeFactor" -> result.success(nativeFactor(call.argument<String>("payload")!!))
        "bindingString" -> result.success(bindingString())
        else -> result.notImplemented()
      }
    } catch (e: Exception) {
      result.error("INTEGRITY_ERROR", e.message, null)
    }
  }

  private fun keyStore(): KeyStore =
    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

  private fun ensureKey() {
    val ks = keyStore()
    if (ks.containsAlias(keyAlias)) return
    val builder = KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try { builder.setIsStrongBoxBacked(true) } catch (_: Exception) { /* fall back below */ }
    }
    val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    try {
      gen.initialize(builder.build())
      gen.generateKeyPair()
    } catch (_: Exception) {
      // Retry without StrongBox for devices that advertise but reject it.
      val fallback = KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .build()
      gen.initialize(fallback)
      gen.generateKeyPair()
    }
  }

  private fun publicKeyPem(): String {
    ensureKey()
    val cert = keyStore().getCertificate(keyAlias)
      ?: throw IllegalStateException("no certificate for key")
    // X.509 SubjectPublicKeyInfo (DER) -> PEM
    val der = cert.publicKey.encoded
    val b64 = Base64.encodeToString(der, Base64.NO_WRAP)
    val body = b64.chunked(64).joinToString("\n")
    return "-----BEGIN PUBLIC KEY-----\n$body\n-----END PUBLIC KEY-----\n"
  }

  private fun signEcdsa(payload: String): String {
    ensureKey()
    val entry = keyStore().getEntry(keyAlias, null) as KeyStore.PrivateKeyEntry
    val sig = Signature.getInstance("SHA256withECDSA").apply {
      initSign(entry.privateKey)
      update(payload.toByteArray(Charsets.UTF_8))
    }.sign() // DER-encoded ECDSA signature
    return Base64.encodeToString(sig, Base64.NO_WRAP)
  }

  private fun nativeFactor(payload: String): String {
    val mac = Mac.getInstance("HmacSHA256").apply {
      init(SecretKeySpec(nativeSecret, "HmacSHA256"))
      update(payload.toByteArray(Charsets.UTF_8))
      update(0x1f)
      update(bindingString().toByteArray(Charsets.UTF_8))
    }.doFinal()
    return Base64.encodeToString(mac, Base64.NO_WRAP)
  }

  private fun bindingString(): String {
    val pkg = context.packageName
    val cert = signingCertSha256()
    val debuggable =
      (context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
    val flags = if (debuggable) "debuggable" else "release"
    return "$pkg|$cert|$flags"
  }

  @Suppress("DEPRECATION", "PackageManagerGetSignatures")
  private fun signingCertSha256(): String {
    val pm = context.packageManager
    val bytes: ByteArray = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      val info = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
      info.signingInfo!!.apkContentsSigners[0].toByteArray()
    } else {
      val info = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
      info.signatures!![0].toByteArray()
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    return digest.joinToString("") { "%02x".format(it) }
  }
}
