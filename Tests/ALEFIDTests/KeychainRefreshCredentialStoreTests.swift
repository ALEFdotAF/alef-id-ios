import XCTest
@testable import ALEFID

final class KeychainRefreshCredentialStoreTests: XCTestCase {
    func testRealKeychainSaveLoadOverwriteAndDelete() throws {
        let service = "io.alef.tests.\(UUID().uuidString)"
        let store = ALEFIDKeychainRefreshCredentialStore(service: service)
        defer { try? store.delete() }

        XCTAssertNil(try store.load())
        try store.save("first-refresh")
        XCTAssertEqual(try store.load(), "first-refresh")
        try store.save("rotated-refresh")
        XCTAssertEqual(try store.load(), "rotated-refresh")
        try store.delete()
        XCTAssertNil(try store.load())
        XCTAssertNoThrow(try store.delete())
    }

    func testDifferentServicesDoNotShareCredentials() throws {
        let suffix = UUID().uuidString
        let first = ALEFIDKeychainRefreshCredentialStore(service: "io.alef.tests.first.\(suffix)")
        let second = ALEFIDKeychainRefreshCredentialStore(service: "io.alef.tests.second.\(suffix)")
        defer {
            try? first.delete()
            try? second.delete()
        }

        try first.save("first-only")
        XCTAssertEqual(try first.load(), "first-only")
        XCTAssertNil(try second.load())
    }
}
