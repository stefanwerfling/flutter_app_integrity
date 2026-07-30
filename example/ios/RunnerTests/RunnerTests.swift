import Flutter
import UIKit
import XCTest

@testable import flutter_app_integrity

// Unit test of the Swift portion of the plugin.
// See https://developer.apple.com/documentation/xctest
//
// Note: Secure Enclave key generation only works on a physical device, so the
// signing path is covered by the Dart integration test on device. Here we just
// check that the native-factor path returns a value.
class RunnerTests: XCTestCase {

  func testNativeFactorReturnsValue() {
    let plugin = FlutterAppIntegrityPlugin()
    let call = FlutterMethodCall(methodName: "nativeFactor", arguments: ["payload": "hello"])

    let resultExpectation = expectation(description: "result block must be called.")
    plugin.handle(call) { result in
      XCTAssertTrue((result as? String)?.isEmpty == false)
      resultExpectation.fulfill()
    }
    waitForExpectations(timeout: 1)
  }
}
