import Foundation
import UIKit
import XCTest
@testable import ALEFID
@preconcurrency import AppAuth

internal func testURL(_ value: String) -> URL {
    guard let url = URL(string: value) else {
        fatalError("Invalid test URL")
    }
    return url
}

@MainActor
internal func testConfiguration(
    redirect: ALEFIDRedirectURI? = nil,
    postLogout: ALEFIDRedirectURI? = nil
) throws -> ALEFIDConfiguration {
    try ALEFIDConfiguration(
        issuer: testURL("https://id.alef.example"),
        clientID: "native-client",
        redirectURI: redirect ?? .customScheme(testURL("io.alef.example://oauth/callback")),
        postLogoutRedirectURI: postLogout,
        keychainService: "io.alef.tests.\(UUID().uuidString)"
    )
}

@MainActor
internal func testDiscoveredService(
    userInfo: URL? = testURL("https://id.alef.example/userinfo"),
    revocation: URL? = testURL("https://id.alef.example/revoke"),
    endSession: URL? = testURL("https://id.alef.example/logout")
) -> ALEFIDDiscoveredService {
    ALEFIDDiscoveredService(
        configuration: OIDServiceConfiguration(
            authorizationEndpoint: testURL("https://id.alef.example/authorize"),
            tokenEndpoint: testURL("https://id.alef.example/token"),
            issuer: testURL("https://id.alef.example"),
            registrationEndpoint: nil,
            endSessionEndpoint: endSession
        ),
        userInfoEndpoint: userInfo,
        revocationEndpoint: revocation
    )
}

internal func testTokenResponse(
    request: OIDTokenRequest,
    accessToken: String = "access-token",
    refreshToken: String? = "refresh-token",
    idToken: String? = "id-token",
    expiresIn: Int = 3600
) -> OIDTokenResponse {
    var parameters: [String: Any] = [
        "access_token": accessToken,
        "token_type": "Bearer",
        "expires_in": expiresIn,
        "scope": "openid profile email offline_access"
    ]
    if let refreshToken {
        parameters["refresh_token"] = refreshToken
    }
    if let idToken {
        parameters["id_token"] = idToken
    }
    return OIDTokenResponse(request: request, parameters: parameters)
}

@MainActor
internal func testAuthState(
    request: OIDAuthorizationRequest,
    accessToken: String = "access-token",
    refreshToken: String? = "refresh-token",
    idToken: String? = "id-token",
    expiresIn: Int = 3600
) -> OIDAuthState {
    let authorizationResponse = OIDAuthorizationResponse(
        request: request,
        parameters: ["code": "authorization-code", "state": request.state ?? ""]
    )
    let tokenRequest = authorizationResponse.tokenExchangeRequest()!
    let tokenResponse = testTokenResponse(
        request: tokenRequest,
        accessToken: accessToken,
        refreshToken: refreshToken,
        idToken: idToken,
        expiresIn: expiresIn
    )
    return OIDAuthState(authorizationResponse: authorizationResponse, tokenResponse: tokenResponse)
}

internal final class MockCredentialStore: ALEFIDRefreshCredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var credential: String?
    private(set) var saveCount = 0
    private(set) var deleteCount = 0

    init(credential: String? = nil) {
        self.credential = credential
    }

    func load() throws -> String? {
        locked { credential }
    }

    func save(_ credential: String) throws {
        locked {
            self.credential = credential
            saveCount += 1
        }
    }

    func delete() throws {
        locked {
            credential = nil
            deleteCount += 1
        }
    }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}

internal final class MockHTTPClient: ALEFIDHTTPClient, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (Data, URLResponse)

    private let lock = NSLock()
    private var handler: Handler
    private(set) var requests: [URLRequest] = []

    init(handler: @escaping Handler) {
        self.handler = handler
    }

    func setHandler(_ handler: @escaping Handler) {
        lock.lock()
        self.handler = handler
        lock.unlock()
    }

    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        lock.lock()
        requests.append(request)
        let handler = self.handler
        lock.unlock()
        return try handler(request)
    }
}

internal func testHTTPResponse(url: URL, status: Int) -> HTTPURLResponse {
    HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!
}

@MainActor
internal final class MockExternalUserAgentSession: ALEFIDExternalFlow {
    var resumeResult = true
    var resumeError: NSError?
    private(set) var resumedURLs: [URL] = []
    private(set) var cancelled = false

    func cancel() {
        cancelled = true
    }

    func resume(_ url: URL) throws -> Bool {
        resumedURLs.append(url)
        if let resumeError { throw resumeError }
        return resumeResult
    }
}

@MainActor
internal final class MockAppAuthService: ALEFIDAppAuthServing {
    var discoveredService = testDiscoveredService()
    var discoveryError: Error?
    private(set) var discoveryCount = 0

    let authorizationFlow = MockExternalUserAgentSession()
    private(set) var authorizationCount = 0
    private(set) var lastAuthorizationRequest: OIDAuthorizationRequest?
    private var authorizationCompletion: (@MainActor (OIDAuthState?, Error?) -> Void)?
    var authorizationPresentationError: Error?
    var completesAuthorizationSynchronously = false
    var authorizationResult: Result<OIDAuthState, Error>?
    var tokenParameters: [String: Any] = [:]

    let logoutFlow = MockExternalUserAgentSession()
    private(set) var lastEndSessionRequest: OIDEndSessionRequest?
    private var logoutCompletion: (@MainActor (OIDEndSessionResponse?, Error?) -> Void)?
    var logoutError: Error?

    private(set) var tokenRequests: [OIDTokenRequest] = []
    var tokenError: Error?
    var refreshYieldCount = 0

    func discover(issuer: URL) async throws -> ALEFIDDiscoveredService {
        discoveryCount += 1
        if let discoveryError { throw discoveryError }
        return discoveredService
    }

    func authorize(
        request: OIDAuthorizationRequest,
        presenting: UIViewController,
        prefersEphemeralSession: Bool,
        completion: @escaping @MainActor (OIDAuthState?, Error?) -> Void
    ) throws -> any ALEFIDExternalFlow {
        if let authorizationPresentationError { throw authorizationPresentationError }
        authorizationCount += 1
        lastAuthorizationRequest = request
        authorizationCompletion = completion
        if completesAuthorizationSynchronously {
            completeAuthorization()
        }
        return authorizationFlow
    }

    func completeAuthorization() {
        guard let request = lastAuthorizationRequest else { return }
        switch authorizationResult {
        case .success(let state):
            authorizationCompletion?(state, nil)
        case .failure(let error):
            authorizationCompletion?(nil, error)
        case nil:
            let state = testAuthState(request: request)
            authorizationCompletion?(state, nil)
        }
    }

    func performTokenRequest(_ request: OIDTokenRequest) async throws -> OIDTokenResponse {
        tokenRequests.append(request)
        for _ in 0..<refreshYieldCount {
            await Task.yield()
        }
        if let tokenError { throw tokenError }
        var parameters = tokenParameters
        if parameters.isEmpty {
            parameters = [
                "access_token": "refreshed-access",
                "refresh_token": "rotated-refresh",
                "id_token": "refreshed-id",
                "token_type": "Bearer",
                "expires_in": 3600
            ]
        }
        return OIDTokenResponse(request: request, parameters: parameters)
    }

    func presentEndSession(
        request: OIDEndSessionRequest,
        presenting: UIViewController,
        prefersEphemeralSession: Bool,
        completion: @escaping @MainActor (OIDEndSessionResponse?, Error?) -> Void
    ) throws -> any ALEFIDExternalFlow {
        lastEndSessionRequest = request
        logoutCompletion = completion
        return logoutFlow
    }

    func completeLogout() {
        guard let request = lastEndSessionRequest else { return }
        if let logoutError {
            logoutCompletion?(nil, logoutError)
            return
        }
        let response = OIDEndSessionResponse(
            request: request,
            parameters: ["state": request.state ?? ""]
        )
        logoutCompletion?(response, nil)
    }
}

@MainActor
internal func makeClient(
    configuration: ALEFIDConfiguration? = nil,
    store: MockCredentialStore = MockCredentialStore(),
    appAuth: MockAppAuthService = MockAppAuthService(),
    http: MockHTTPClient = MockHTTPClient { request in
        (Data(), testHTTPResponse(url: request.url!, status: 200))
    },
    now: @escaping @Sendable () -> Date = Date.init
) throws -> ALEFIDClient {
    try ALEFIDClient(
        configuration: configuration ?? testConfiguration(),
        appAuth: appAuth,
        credentialStore: store,
        httpClient: http,
        now: now
    )
}

@MainActor
internal func waitForAuthorization(_ service: MockAppAuthService, count: Int = 1) async {
    for _ in 0..<100 where service.authorizationCount < count {
        await Task.yield()
    }
}

@MainActor
internal func waitForLogout(_ service: MockAppAuthService) async {
    for _ in 0..<100 where service.lastEndSessionRequest == nil {
        await Task.yield()
    }
}

@MainActor
internal func waitForRefresh(_ service: MockAppAuthService) async {
    for _ in 0..<100 where service.tokenRequests.isEmpty {
        await Task.yield()
    }
}

@MainActor
internal func assertALEFIDError(
    _ expected: ALEFIDError,
    _ expression: () async throws -> some Any,
    file: StaticString = #filePath,
    line: UInt = #line
) async {
    do {
        _ = try await expression()
        XCTFail("Expected \(expected)", file: file, line: line)
    } catch let error as ALEFIDError {
        XCTAssertEqual(error, expected, file: file, line: line)
    } catch {
        XCTFail("Unexpected error: \(error)", file: file, line: line)
    }
}
