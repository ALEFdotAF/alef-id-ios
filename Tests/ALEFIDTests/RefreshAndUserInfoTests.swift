import XCTest
import UIKit
@testable import ALEFID
@preconcurrency import AppAuth

@MainActor
final class RefreshAndUserInfoTests: XCTestCase {
    func testRestoreRefreshesAndRotatesKeychainCredential() async throws {
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        let client = try makeClient(store: store, appAuth: service)

        let session = try await client.session()
        XCTAssertEqual(session.accessToken, "refreshed-access")
        XCTAssertEqual(try store.load(), "rotated-refresh")
        let request = try XCTUnwrap(service.tokenRequests.first)
        XCTAssertEqual(request.grantType, OIDGrantTypeRefreshToken)
        XCTAssertEqual(request.refreshToken, "stored-refresh")
        XCTAssertNil(request.clientSecret)
        XCTAssertNil(request.codeVerifier)
    }

    func testConcurrentRefreshUsesOneRequestForTokenRotationSafety() async throws {
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        service.refreshYieldCount = 10
        let client = try makeClient(store: store, appAuth: service)

        async let first = client.refresh()
        async let second = client.refresh()
        let sessions = try await (first, second)
        XCTAssertEqual(sessions.0, sessions.1)
        XCTAssertEqual(service.tokenRequests.count, 1)
        XCTAssertEqual(try store.load(), "rotated-refresh")
    }

    func testMissingRefreshCredentialRequiresSignIn() async {
        let client = try! makeClient()
        await assertALEFIDError(.missingRefreshCredential) { try await client.refresh() }
    }

    func testInvalidGrantClearsInvalidRefreshCredential() async {
        let store = MockCredentialStore(credential: "revoked-refresh")
        let service = MockAppAuthService()
        service.tokenError = NSError(
            domain: OIDOAuthTokenErrorDomain,
            code: OIDErrorCodeOAuthTokenInvalidGrant.rawValue
        )
        let client = try! makeClient(store: store, appAuth: service)

        await assertALEFIDError(.refreshFailed(
            domain: OIDOAuthTokenErrorDomain,
            code: OIDErrorCodeOAuthTokenInvalidGrant.rawValue
        )) { try await client.refresh() }
        XCTAssertEqual(try store.load(), nil)
    }

    func testRefreshWithoutRotationRetainsExistingCredential() async throws {
        let store = MockCredentialStore(credential: "stable-refresh")
        let service = MockAppAuthService()
        service.tokenParameters = [
            "access_token": "new-access",
            "token_type": "Bearer",
            "expires_in": 3600
        ]
        let client = try makeClient(store: store, appAuth: service)

        let session = try await client.refresh()
        XCTAssertEqual(session.accessToken, "new-access")
        XCTAssertEqual(try store.load(), "stable-refresh")
    }

    func testUserInfoUsesBearerTokenAndDecodesTypedClaims() async throws {
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        let json = """
        {
          "sub": "user-123",
          "name": "Alef User",
          "preferred_username": "alef",
          "email": "user@example.test",
          "email_verified": true,
          "roles": ["reader", "writer"],
          "login_count": 3,
          "consent": null
        }
        """
        let http = MockHTTPClient { request in
            (Data(json.utf8), testHTTPResponse(url: request.url!, status: 200))
        }
        let client = try makeClient(store: store, appAuth: service, http: http)

        let userInfo = try await client.userInfo()
        XCTAssertEqual(userInfo.subject, "user-123")
        XCTAssertEqual(userInfo.preferredUsername, "alef")
        XCTAssertEqual(userInfo.emailVerified, true)
        XCTAssertEqual(userInfo.claims["roles"], .array([.string("reader"), .string("writer")]))
        XCTAssertEqual(userInfo.claims["login_count"], .number(3))
        XCTAssertEqual(userInfo.claims["consent"], .null)

        let request = try XCTUnwrap(http.requests.first)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer refreshed-access")
        XCTAssertNil(request.httpBody)
    }

    func testUserInfoHTTPAndJSONFailuresAreTyped() async {
        let store = MockCredentialStore(credential: "stored-refresh")
        let http = MockHTTPClient { request in
            (Data("{}".utf8), testHTTPResponse(url: request.url!, status: 503))
        }
        let client = try! makeClient(store: store, http: http)
        await assertALEFIDError(.userInfoFailed(statusCode: 503)) { try await client.userInfo() }

        http.setHandler { request in
            (Data("not-json".utf8), testHTTPResponse(url: request.url!, status: 200))
        }
        await assertALEFIDError(.malformedUserInfo) { try await client.userInfo() }
    }

    func testMissingDiscoveredUserInfoEndpointIsTyped() async {
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        service.discoveredService = testDiscoveredService(userInfo: nil)
        let client = try! makeClient(store: store, appAuth: service)
        await assertALEFIDError(.userInfoUnavailable) { try await client.userInfo() }
    }

    func testNetworkFailureDoesNotExposeResponseBodiesOrTokens() async {
        let store = MockCredentialStore(credential: "stored-refresh")
        let http = MockHTTPClient { _ in
            throw URLError(.notConnectedToInternet)
        }
        let client = try! makeClient(store: store, http: http)
        await assertALEFIDError(.network(
            domain: NSURLErrorDomain,
            code: URLError.notConnectedToInternet.rawValue
        )) { try await client.userInfo() }
    }

    func testRefreshWithoutNewIDTokenKeepsPreviousIDToken() async throws {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let postLogout = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/logout"))
        let configuration = try testConfiguration(postLogout: postLogout)
        let http = MockHTTPClient { request in
            (Data(), testHTTPResponse(url: request.url!, status: 200))
        }
        let client = try makeClient(
            configuration: configuration,
            store: store,
            appAuth: service,
            http: http
        )
        let signIn = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        service.completeAuthorization()
        _ = try await signIn.value

        service.tokenParameters = [
            "access_token": "new-access",
            "token_type": "Bearer",
            "expires_in": 3600
        ]
        _ = try await client.refresh()

        let logout = Task { @MainActor in
            try await client.logout(presenting: UIViewController())
        }
        await waitForLogout(service)
        XCTAssertEqual(service.lastEndSessionRequest?.idTokenHint, "id-token")
        service.completeLogout()
        try await logout.value
    }

    func testSignOutDuringRefreshDoesNotRestoreSession() async {
        let store = MockCredentialStore(credential: "stored-refresh")
        let service = MockAppAuthService()
        service.refreshYieldCount = 40
        let client = try! makeClient(store: store, appAuth: service)

        let refresh = Task { @MainActor in
            try await client.refresh()
        }
        await waitForRefresh(service)
        try! client.signOutLocally()

        await assertALEFIDError(.cancelled) { try await refresh.value }
        XCTAssertEqual(try store.load(), nil)
        await assertALEFIDError(.missingRefreshCredential) { try await client.session() }
    }
}
