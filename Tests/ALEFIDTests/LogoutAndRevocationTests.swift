import XCTest
import UIKit
@testable import ALEFID
@preconcurrency import AppAuth

@MainActor
final class LogoutAndRevocationTests: XCTestCase {
    func testRevocationRevokesRefreshAndAccessThenClearsKeychain() async throws {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let http = MockHTTPClient { request in
            (Data(), testHTTPResponse(url: request.url!, status: 200))
        }
        let client = try makeClient(store: store, appAuth: service, http: http)
        try await signIn(client, service: service)

        try await client.revoke()
        XCTAssertEqual(http.requests.count, 2)
        let bodies = http.requests.compactMap { request in
            request.httpBody.flatMap { String(data: $0, encoding: .utf8) }
        }
        XCTAssertTrue(bodies[0].contains("token=refresh-token"))
        XCTAssertTrue(bodies[0].contains("token_type_hint=refresh_token"))
        XCTAssertTrue(bodies[1].contains("token=access-token"))
        XCTAssertTrue(bodies[1].contains("token_type_hint=access_token"))
        XCTAssertTrue(bodies.allSatisfy { $0.contains("client_id=native-client") && !$0.contains("client_secret") })
        XCTAssertEqual(try store.load(), nil)
    }

    func testFailedRevocationKeepsCredentialForRetry() async {
        let store = MockCredentialStore(credential: "stored-refresh")
        let http = MockHTTPClient { request in
            (Data(), testHTTPResponse(url: request.url!, status: 503))
        }
        let client = try! makeClient(store: store, http: http)

        await assertALEFIDError(.revocationFailed(statusCode: 503)) { try await client.revoke() }
        XCTAssertEqual(try store.load(), "stored-refresh")
    }

    func testRevocationWithoutDiscoveredEndpointIsTyped() async {
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        service.discoveredService = testDiscoveredService(revocation: nil)
        let client = try! makeClient(store: store, appAuth: service)
        await assertALEFIDError(.revocationUnavailable) { try await client.revoke() }
        XCTAssertEqual(try store.load(), "stored-refresh")
    }

    func testRevokeAndLocalLogoutAreIdempotent() async throws {
        let http = MockHTTPClient { request in
            (Data(), testHTTPResponse(url: request.url!, status: 200))
        }
        let client = try makeClient(http: http)
        try await client.revoke()
        try await client.revoke()
        try client.signOutLocally()
        try client.signOutLocally()
        XCTAssertTrue(http.requests.isEmpty)
    }

    func testBrowserLogoutRevokesAndUsesStateProtectedEndSession() async throws {
        let postLogout = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/logout"))
        let configuration = try testConfiguration(postLogout: postLogout)
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let http = MockHTTPClient { request in
            (Data(), testHTTPResponse(url: request.url!, status: 200))
        }
        let client = try makeClient(configuration: configuration, store: store, appAuth: service, http: http)
        try await signIn(client, service: service)

        let task = Task { @MainActor in
            try await client.logout(presenting: UIViewController())
        }
        await waitForLogout(service)
        let request = try XCTUnwrap(service.lastEndSessionRequest)
        XCTAssertEqual(request.idTokenHint, "id-token")
        XCTAssertEqual(request.postLogoutRedirectURL, postLogout.url)
        XCTAssertFalse(request.state?.isEmpty ?? true)
        XCTAssertEqual(http.requests.count, 2)
        XCTAssertEqual(try store.load(), nil)

        service.completeLogout()
        try await task.value
    }

    func testPostLogoutCallbackSubstitutionIsRejected() async throws {
        let postLogout = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/logout"))
        let configuration = try testConfiguration(postLogout: postLogout)
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let client = try makeClient(configuration: configuration, store: store, appAuth: service)
        try await signIn(client, service: service)
        let task = Task { @MainActor in
            try await client.logout(presenting: UIViewController())
        }
        await waitForLogout(service)

        let substituted = testURL("io.alef.example://attacker/logout?state=substituted")
        XCTAssertThrowsError(try client.handleCallback(substituted)) { error in
            XCTAssertEqual(error as? ALEFIDError, .callbackMismatch)
        }
        XCTAssertTrue(service.logoutFlow.resumedURLs.isEmpty)
        client.cancel()
        await assertALEFIDError(.cancelled) { try await task.value }
    }

    func testLogoutCancellationIsTypedAndLocalSessionStaysCleared() async throws {
        let postLogout = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/logout"))
        let configuration = try testConfiguration(postLogout: postLogout)
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let client = try makeClient(configuration: configuration, store: store, appAuth: service)
        try await signIn(client, service: service)
        let task = Task { @MainActor in
            try await client.logout(presenting: UIViewController())
        }
        await waitForLogout(service)

        client.cancel()
        await assertALEFIDError(.cancelled) { try await task.value }
        XCTAssertTrue(service.logoutFlow.cancelled)
        XCTAssertEqual(try store.load(), nil)
    }

    func testLogoutStateFailureIsTyped() async throws {
        let postLogout = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/logout"))
        let configuration = try testConfiguration(postLogout: postLogout)
        let service = MockAppAuthService()
        service.logoutError = NSError(
            domain: OIDOAuthAuthorizationErrorDomain,
            code: OIDErrorCodeOAuthAuthorizationClientError.rawValue
        )
        let client = try makeClient(configuration: configuration, appAuth: service)
        try await signIn(client, service: service)
        let task = Task { @MainActor in
            try await client.logout(presenting: UIViewController())
        }
        await waitForLogout(service)
        service.completeLogout()

        await assertALEFIDError(.logoutFailed(
            domain: OIDOAuthAuthorizationErrorDomain,
            code: OIDErrorCodeOAuthAuthorizationClientError.rawValue
        )) { try await task.value }
    }

    func testBrowserLogoutClearsLocalCredentialWhenRevocationFails() async throws {
        let postLogout = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/logout"))
        let configuration = try testConfiguration(postLogout: postLogout)
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        let http = MockHTTPClient { request in
            (Data(), testHTTPResponse(url: request.url!, status: 503))
        }
        let client = try makeClient(configuration: configuration, store: store, appAuth: service, http: http)

        await assertALEFIDError(.revocationFailed(statusCode: 503)) {
            try await client.logout(presenting: UIViewController())
        }
        XCTAssertEqual(try store.load(), nil)
        XCTAssertNil(service.lastEndSessionRequest)
    }

    private func signIn(_ client: ALEFIDClient, service: MockAppAuthService) async throws {
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        service.completeAuthorization()
        _ = try await task.value
    }
}
