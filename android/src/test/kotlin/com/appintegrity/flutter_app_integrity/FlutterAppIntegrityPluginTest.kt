package com.appintegrity.flutter_app_integrity

import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import kotlin.test.Test
import org.mockito.Mockito

/*
 * JVM unit test. The Keystore-backed methods require an Android runtime, so
 * they are covered by the Dart integration test on a device. Here we only
 * verify the method dispatch for an unknown method (no Context needed).
 */
internal class FlutterAppIntegrityPluginTest {
  @Test
  fun onMethodCall_unknownMethod_returnsNotImplemented() {
    val plugin = FlutterAppIntegrityPlugin()

    val call = MethodCall("does_not_exist", null)
    val mockResult: MethodChannel.Result = Mockito.mock(MethodChannel.Result::class.java)
    plugin.onMethodCall(call, mockResult)

    Mockito.verify(mockResult).notImplemented()
  }
}
