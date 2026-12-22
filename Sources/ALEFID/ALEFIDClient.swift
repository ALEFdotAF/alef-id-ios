import Foundation
import UIKit
@preconcurrency import AppAuth

@MainActor
private final class ALEFIDPendingAuthorization {
    let id: UUID
    var flow: (any ALEFIDExternalFlow)?
    let continuation: CheckedContinuation<OIDAuthState, Error>

    init(id: UUID, continuation: CheckedContinuation<OIDAuthState, Error>) {
        self.id = id
        self.continuation = continuation
    }
}

@MainActor
private final class ALEFIDPendingLogout {
    let id: UUID
    var flow: (any ALEFIDExternalFlow)?
    let continuation: CheckedContinuation<Void, Error>

    init(id: UUID, continuation: CheckedContinuation<Void, Error>) {
        self.id = id
        self.continuation = continuation
    }
}

@MainActor
public final class ALEFIDClient {
    public let configuration: ALEFIDConfiguration

    private let appAuth: any ALEFIDAppAuthServing
    private let credentialStore: any ALEFIDRefreshCredentialStore
    private let httpClient: any ALEFIDHTTPClient
    private let now: @Sendable () -> Date

    private var discoveredService: ALEFIDDiscoveredService?
    private var tokens: ALEFIDTokenSet?
    private var pendingAuthorization: ALEFIDPendingAuthorization?
    private var pendingLogout: ALEFIDPendingLogout?
    private var refreshTask: Task<ALEFIDSession, Error>?
    private var refreshTaskGeneration: UInt64 = 0
    private var sessionGeneration: UInt64 = 0

    public convenience init(configuration: ALEFIDConfiguration) {
        self.init(
            configuration: configuration,
            appAuth: ALEFIDAppAuthService(),
            credentialStore: ALEFIDKeychainRefreshCredentialStore(
                service: configuration.keychainService,
                accessGroup: configuration.keychainAccessGroup
            ),
            httpClient: ALEFIDURLSessionHTTPClient(),
            now: Date.init
        )
    }

    internal init(
        configuration: ALEFIDConfiguration,
        appAuth: any ALEFIDAppAuthServing,
        credentialStore: any ALEFIDRefreshCredentialStore,
        httpClient: any ALEFIDHTTPClient,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.configuration = configuration
        self.appAuth = appAuth
        self.credentialStore = credentialStore
        self.httpClient = httpClient
        self.now = now
    }

    public func signIn(presenting viewController: UIViewController) async throws -> ALEFIDSession {
        try requireNoFlow()
        try requireRedirectSupport(configuration.redirectURI)
        let service = try await serviceMetadata()
        let request = OIDAuthorizationRequest(
            configuration: service.configuration,
            clientId: configuration.clientID,
            scopes: configuration.scopes,
            redirectURL: configuration.redirectURI.url,
            responseType: OIDResponseTypeCode,
            additionalParameters: nil
        )
        guard request.responseType == OIDResponseTypeCode,
              request.state?.isEmpty == false,
              request.nonce?.isEmpty == false,
              request.codeVerifier?.isEmpty == false,
              request.codeChallenge?.isEmpty == false,
              request.codeChallengeMethod == OIDOAuthorizationRequestCodeChallengeMethodS256,
              request.clientSecret == nil
        else {
            throw ALEFIDError.invalidTokenResponse
        }

        let state = try await withCheckedThrowingContinuation { continuation in
            let flowID = UUID()
            let pending = ALEFIDPendingAuthorization(id: flowID, continuation: continuation)
            pendingAuthorization = pending
            do {
                let flow = try appAuth.authorize(
                    request: request,
                    presenting: viewController,
                    prefersEphemeralSession: configuration.prefersEphemeralWebBrowserSession
                ) { [weak self] authState, error in
                    self?.completeAuthorization(id: flowID, state: authState, error: error)
                }
                pending.flow = flow
            } catch {
                if pendingAuthorization?.id == flowID {
                    pendingAuthorization = nil
                    continuation.resume(throwing: authorizationError(error))
                }
            }
        }
        let previousTokens = tokens
        let previousCredential = try? credentialStore.load()
        sessionGeneration += 1
        do {
            return try accept(
                authState: state,
                previousRefreshToken: nil,
                previousIDToken: nil,
                requireIDToken: true
            )
        } catch let signInError {
            tokens = previousTokens
            if let previousCredential {
                try? credentialStore.save(previousCredential)
            } else {
                try? credentialStore.delete()
            }
            throw signInError
        }
    }

    public func cancel() {
        if let pending = pendingAuthorization {
            pendingAuthorization = nil
            pending.flow?.cancel()
            pending.continuation.resume(throwing: ALEFIDError.cancelled)
        }
        if let pending = pendingLogout {
            pendingLogout = nil
            pending.flow?.cancel()
            pending.continuation.resume(throwing: ALEFIDError.cancelled)
        }
    }

    public func handleCallback(_ url: URL) throws {
        if let pending = pendingAuthorization {
            try ALEFIDCallbackValidator.validate(url, matches: configuration.redirectURI)
            guard let flow = pending.flow else { throw ALEFIDError.callbackRejected }
            try resume(flow, with: url)
            return
        }
        if let pending = pendingLogout, let redirect = configuration.postLogoutRedirectURI {
            try ALEFIDCallbackValidator.validate(url, matches: redirect)
            guard let flow = pending.flow else { throw ALEFIDError.callbackRejected }
            try resume(flow, with: url)
            return
        }
        throw ALEFIDError.unexpectedCallback
    }

    public func handleOpenURL(_ url: URL) -> Bool {
        do {
            try handleCallback(url)
            return true
        } catch {
            return false
        }
    }

    public func session() async throws -> ALEFIDSession {
        guard let tokens else { return try await refresh() }
        if let expiresAt = tokens.expiresAt, expiresAt.timeIntervalSince(now()) <= 60 {
            return try await refresh()
        }
        return tokens.publicSession
    }

    public func refresh() async throws -> ALEFIDSession {
        if let refreshTask, refreshTaskGeneration == sessionGeneration {
            return try await refreshTask.value
        }
        let generation = sessionGeneration
        let task = Task { @MainActor in
            try await performRefresh(expectedGeneration: generation)
        }
        refreshTask = task
        refreshTaskGeneration = generation
        defer {
            if refreshTaskGeneration == generation {
                refreshTask = nil
            }
        }
        return try await task.value
    }

    public func userInfo() async throws -> ALEFIDUserInfo {
        let session = try await session()
        let service = try await serviceMetadata()
        guard let endpoint = service.userInfoEndpoint else {
            throw ALEFIDError.userInfoUnavailable
        }
        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        request.setValue("Bearer \(session.accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let data = try await perform(request)
        guard let response = data.1 as? HTTPURLResponse else {
            throw ALEFIDError.malformedUserInfo
        }
        guard response.statusCode == 200 else {
            throw ALEFIDError.userInfoFailed(statusCode: response.statusCode)
        }
        do {
            return try JSONDecoder().decode(ALEFIDUserInfo.self, from: data.0)
        } catch {
            throw ALEFIDError.malformedUserInfo
        }
    }

    public func signOutLocally() throws {
        cancel()
        invalidateLocalSession()
        try credentialStore.delete()
    }

    public func revoke() async throws {
        if let refreshTask, refreshTaskGeneration == sessionGeneration {
            _ = try? await refreshTask.value
        }
        let refreshToken = try tokens?.refreshToken ?? credentialStore.load()
        let accessToken = tokens?.accessToken
        guard refreshToken != nil || accessToken != nil else { return }
        let service = try await serviceMetadata()
        guard let endpoint = service.revocationEndpoint else {
            throw ALEFIDError.revocationUnavailable
        }

        if let refreshToken {
            try await revoke(refreshToken, typeHint: "refresh_token", endpoint: endpoint)
        }
        if let accessToken {
            try await revoke(accessToken, typeHint: "access_token", endpoint: endpoint)
        }
        try signOutLocally()
    }

    public func logout() async throws {
        try await revoke()
    }

    public func logout(presenting viewController: UIViewController) async throws {
        try requireNoFlow()
        if let refreshTask, refreshTaskGeneration == sessionGeneration {
            _ = try? await refreshTask.value
        }
        let idToken = tokens?.idToken
        var revocationError: Error?
        do {
            try await revoke()
        } catch {
            revocationError = error
            invalidateLocalSession()
            do {
                try credentialStore.delete()
            } catch {
                throw error
            }
        }
        if let revocationError {
            throw revocationError
        }

        let service = try await serviceMetadata()
        guard service.configuration.endSessionEndpoint != nil else { return }
        guard let idToken, let postLogout = configuration.postLogoutRedirectURI else {
            throw ALEFIDError.invalidConfiguration(
                "Browser logout requires an ID token and an exact post-logout redirect URI."
            )
        }
        try requireRedirectSupport(postLogout)
        let request = OIDEndSessionRequest(
            configuration: service.configuration,
            idTokenHint: idToken,
            postLogoutRedirectURL: postLogout.url,
            additionalParameters: nil
        )

        try await withCheckedThrowingContinuation { continuation in
            let flowID = UUID()
            let pending = ALEFIDPendingLogout(id: flowID, continuation: continuation)
            pendingLogout = pending
            do {
                let flow = try appAuth.presentEndSession(
                    request: request,
                    presenting: viewController,
                    prefersEphemeralSession: configuration.prefersEphemeralWebBrowserSession
                ) { [weak self] response, error in
                    self?.completeLogout(id: flowID, response: response, error: error)
                }
                pending.flow = flow
            } catch {
                if pendingLogout?.id == flowID {
                    pendingLogout = nil
                    continuation.resume(throwing: logoutError(error))
                }
            }
        }
    }

    private func performRefresh(expectedGeneration: UInt64) async throws -> ALEFIDSession {
        guard expectedGeneration == sessionGeneration else {
            throw ALEFIDError.cancelled
        }
        guard let refreshToken = nonEmpty(try tokens?.refreshToken ?? credentialStore.load()) else {
            throw ALEFIDError.missingRefreshCredential
        }
        let previousIDToken = tokens?.idToken
        let service = try await serviceMetadata()
        let request = OIDTokenRequest(
            configuration: service.configuration,
            grantType: OIDGrantTypeRefreshToken,
            authorizationCode: nil,
            redirectURL: nil,
            clientID: configuration.clientID,
            clientSecret: nil,
            scopes: nil,
            refreshToken: refreshToken,
            codeVerifier: nil,
            additionalParameters: nil
        )
        do {
            let response = try await appAuth.performTokenRequest(request)
            guard expectedGeneration == sessionGeneration else {
                throw ALEFIDError.cancelled
            }
            return try accept(
                tokenResponse: response,
                previousRefreshToken: refreshToken,
                previousIDToken: previousIDToken,
                requireIDToken: false
            )
        } catch {
            let nsError = error as NSError
            if expectedGeneration == sessionGeneration,
               nsError.domain == OIDOAuthTokenErrorDomain,
               nsError.code == OIDErrorCodeOAuthTokenInvalidGrant.rawValue {
                tokens = nil
                try credentialStore.delete()
            }
            if let error = error as? ALEFIDError { throw error }
            throw ALEFIDError.refreshFailed(domain: nsError.domain, code: nsError.code)
        }
    }

    private func accept(
        authState: OIDAuthState,
        previousRefreshToken: String?,
        previousIDToken: String?,
        requireIDToken: Bool
    ) throws -> ALEFIDSession {
        guard let response = authState.lastTokenResponse else {
            throw ALEFIDError.invalidTokenResponse
        }
        return try accept(
            tokenResponse: response,
            previousRefreshToken: previousRefreshToken ?? nonEmpty(authState.refreshToken),
            previousIDToken: previousIDToken,
            requireIDToken: requireIDToken
        )
    }

    private func accept(
        tokenResponse: OIDTokenResponse,
        previousRefreshToken: String?,
        previousIDToken: String?,
        requireIDToken: Bool
    ) throws -> ALEFIDSession {
        guard let accessToken = nonEmpty(tokenResponse.accessToken) else {
            throw ALEFIDError.invalidTokenResponse
        }
        let refreshToken = nonEmpty(tokenResponse.refreshToken) ?? previousRefreshToken
        let idToken = nonEmpty(tokenResponse.idToken) ?? previousIDToken
        if requireIDToken, idToken == nil {
            throw ALEFIDError.invalidTokenResponse
        }
        if requireIDToken, configuration.scopes.contains("offline_access"), refreshToken == nil {
            throw ALEFIDError.invalidTokenResponse
        }
        let scope = tokenResponse.scope ?? configuration.scopes.joined(separator: " ")
        let tokenSet = ALEFIDTokenSet(
            accessToken: accessToken,
            tokenType: tokenResponse.tokenType ?? "Bearer",
            expiresAt: tokenResponse.accessTokenExpirationDate,
            scopes: scope.split(separator: " ").map(String.init),
            refreshToken: refreshToken,
            idToken: idToken
        )
        if let refreshToken {
            try credentialStore.save(refreshToken)
        } else {
            try credentialStore.delete()
        }
        tokens = tokenSet
        return tokenSet.publicSession
    }

    private func invalidateLocalSession() {
        sessionGeneration += 1
        tokens = nil
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value
    }

    private func completeAuthorization(id: UUID, state: OIDAuthState?, error: Error?) {
        guard let pending = pendingAuthorization, pending.id == id else { return }
        pendingAuthorization = nil
        if let state {
            pending.continuation.resume(returning: state)
        } else {
            pending.continuation.resume(throwing: authorizationError(error))
        }
    }

    private func completeLogout(id: UUID, response: OIDEndSessionResponse?, error: Error?) {
        guard let pending = pendingLogout, pending.id == id else { return }
        pendingLogout = nil
        if response != nil {
            pending.continuation.resume()
        } else if let error {
            pending.continuation.resume(throwing: logoutError(error))
        } else {
            pending.continuation.resume(throwing: ALEFIDError.logoutFailed(
                domain: OIDGeneralErrorDomain,
                code: -1
            ))
        }
    }

    private func resume(
        _ flow: any ALEFIDExternalFlow,
        with url: URL
    ) throws {
        do {
            guard try flow.resume(url) else {
                throw ALEFIDError.callbackRejected
            }
        } catch let error as ALEFIDError {
            throw error
        } catch {
            throw ALEFIDError.callbackRejected
        }
    }

    private func revoke(_ token: String, typeHint: String, endpoint: URL) async throws {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = ALEFIDFormEncoding.encode([
            ("client_id", configuration.clientID),
            ("token", token),
            ("token_type_hint", typeHint)
        ])
        let result = try await perform(request)
        guard let response = result.1 as? HTTPURLResponse else {
            throw ALEFIDError.revocationFailed(statusCode: -1)
        }
        guard (200..<300).contains(response.statusCode) else {
            throw ALEFIDError.revocationFailed(statusCode: response.statusCode)
        }
    }

    private func perform(_ request: URLRequest) async throws -> (Data, URLResponse) {
        do {
            return try await httpClient.data(for: request)
        } catch let error as ALEFIDError {
            throw error
        } catch {
            let error = error as NSError
            throw ALEFIDError.network(domain: error.domain, code: error.code)
        }
    }

    private func serviceMetadata() async throws -> ALEFIDDiscoveredService {
        if let discoveredService { return discoveredService }
        let service = try await appAuth.discover(issuer: configuration.issuer)
        discoveredService = service
        return service
    }

    private func requireNoFlow() throws {
        guard pendingAuthorization == nil, pendingLogout == nil else {
            throw ALEFIDError.flowInProgress
        }
    }

    private func requireRedirectSupport(_ redirect: ALEFIDRedirectURI) throws {
        if redirect.kind == .universalLink {
            guard #available(iOS 17.4, *) else {
                throw ALEFIDError.unsupportedRedirect(.universalLink)
            }
        }
    }

    private func authorizationError(_ error: Error?) -> ALEFIDError {
        guard let error else { return .authorizationFailed(domain: OIDGeneralErrorDomain, code: -1) }
        if let error = error as? ALEFIDError { return error }
        if isCancellation(error) { return .cancelled }
        let error = error as NSError
        return .authorizationFailed(domain: error.domain, code: error.code)
    }

    private func logoutError(_ error: Error) -> ALEFIDError {
        if let error = error as? ALEFIDError { return error }
        if isCancellation(error) { return .cancelled }
        let error = error as NSError
        return .logoutFailed(domain: error.domain, code: error.code)
    }

    private func isCancellation(_ error: Error) -> Bool {
        let error = error as NSError
        return error.domain == OIDGeneralErrorDomain &&
            (error.code == OIDErrorCodeUserCanceledAuthorizationFlow.rawValue ||
             error.code == OIDErrorCodeProgramCanceledAuthorizationFlow.rawValue)
    }
}
