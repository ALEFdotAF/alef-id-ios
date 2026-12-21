import Foundation
import UIKit
@preconcurrency import AppAuth

internal struct ALEFIDDiscoveredService {
    let configuration: OIDServiceConfiguration
    let userInfoEndpoint: URL?
    let revocationEndpoint: URL?
}

@MainActor
internal protocol ALEFIDExternalFlow {
    func cancel()
    func resume(_ url: URL) throws -> Bool
}

@MainActor
private final class ALEFIDAppAuthFlow: ALEFIDExternalFlow {
    private let flow: any OIDExternalUserAgentSession

    init(flow: any OIDExternalUserAgentSession) {
        self.flow = flow
    }

    func cancel() {
        flow.cancel()
    }

    func resume(_ url: URL) throws -> Bool {
        try flow.resumeExternalUserAgentFlow(url)
    }
}

@MainActor
internal protocol ALEFIDAppAuthServing {
    func discover(issuer: URL) async throws -> ALEFIDDiscoveredService

    func authorize(
        request: OIDAuthorizationRequest,
        presenting: UIViewController,
        prefersEphemeralSession: Bool,
        completion: @escaping @MainActor (OIDAuthState?, Error?) -> Void
    ) throws -> any ALEFIDExternalFlow

    func performTokenRequest(_ request: OIDTokenRequest) async throws -> OIDTokenResponse

    func presentEndSession(
        request: OIDEndSessionRequest,
        presenting: UIViewController,
        prefersEphemeralSession: Bool,
        completion: @escaping @MainActor (OIDEndSessionResponse?, Error?) -> Void
    ) throws -> any ALEFIDExternalFlow
}

@MainActor
internal final class ALEFIDAppAuthService: ALEFIDAppAuthServing {
    func discover(issuer: URL) async throws -> ALEFIDDiscoveredService {
        let configuration = try await withCheckedThrowingContinuation { continuation in
            OIDAuthorizationService.discoverConfiguration(forIssuer: issuer) { configuration, error in
                MainActor.assumeIsolated {
                    if let configuration {
                        continuation.resume(returning: configuration)
                    } else {
                        let error = error as NSError?
                        continuation.resume(throwing: ALEFIDError.discoveryFailed(
                            domain: error?.domain ?? OIDGeneralErrorDomain,
                            code: error?.code ?? -1
                        ))
                    }
                }
            }
        }
        return try validatedService(configuration, issuer: issuer)
    }

    func authorize(
        request: OIDAuthorizationRequest,
        presenting: UIViewController,
        prefersEphemeralSession: Bool,
        completion: @escaping @MainActor (OIDAuthState?, Error?) -> Void
    ) throws -> any ALEFIDExternalFlow {
        guard let userAgent = OIDExternalUserAgentIOS(
            presenting: presenting,
            prefersEphemeralSession: prefersEphemeralSession
        ) else {
            throw ALEFIDError.authorizationFailed(domain: OIDGeneralErrorDomain, code: -1)
        }

        let flow = OIDAuthState.authState(byPresenting: request, externalUserAgent: userAgent) { state, error in
            MainActor.assumeIsolated {
                completion(state, error)
            }
        }
        return ALEFIDAppAuthFlow(flow: flow)
    }

    func performTokenRequest(_ request: OIDTokenRequest) async throws -> OIDTokenResponse {
        try await withCheckedThrowingContinuation { continuation in
            OIDAuthorizationService.perform(request) { response, error in
                MainActor.assumeIsolated {
                    if let response {
                        continuation.resume(returning: response)
                    } else if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume(throwing: ALEFIDError.refreshFailed(
                            domain: OIDGeneralErrorDomain,
                            code: -1
                        ))
                    }
                }
            }
        }
    }

    func presentEndSession(
        request: OIDEndSessionRequest,
        presenting: UIViewController,
        prefersEphemeralSession: Bool,
        completion: @escaping @MainActor (OIDEndSessionResponse?, Error?) -> Void
    ) throws -> any ALEFIDExternalFlow {
        guard let userAgent = OIDExternalUserAgentIOS(
            presenting: presenting,
            prefersEphemeralSession: prefersEphemeralSession
        ) else {
            throw ALEFIDError.logoutFailed(domain: OIDGeneralErrorDomain, code: -1)
        }

        let flow = OIDAuthorizationService.present(request, externalUserAgent: userAgent) { response, error in
            MainActor.assumeIsolated {
                completion(response, error)
            }
        }
        return ALEFIDAppAuthFlow(flow: flow)
    }

    private func validatedService(
        _ configuration: OIDServiceConfiguration,
        issuer: URL
    ) throws -> ALEFIDDiscoveredService {
        guard configuration.issuer == issuer,
              isHTTPS(configuration.authorizationEndpoint),
              isHTTPS(configuration.tokenEndpoint)
        else {
            throw ALEFIDError.invalidConfiguration(
                "Discovery returned a different issuer or a non-HTTPS protocol endpoint."
            )
        }

        let discovery = configuration.discoveryDocument?.discoveryDictionary
        let userInfoEndpoint = try optionalHTTPSURL(discovery?["userinfo_endpoint"])
        let revocationEndpoint = try optionalHTTPSURL(discovery?["revocation_endpoint"])
        if let endpoint = configuration.endSessionEndpoint, !isHTTPS(endpoint) {
            throw ALEFIDError.invalidConfiguration("The end-session endpoint must use HTTPS.")
        }
        return ALEFIDDiscoveredService(
            configuration: configuration,
            userInfoEndpoint: userInfoEndpoint,
            revocationEndpoint: revocationEndpoint
        )
    }

    private func optionalHTTPSURL(_ value: Any?) throws -> URL? {
        guard let value else { return nil }
        guard let string = value as? String, let url = URL(string: string), isHTTPS(url) else {
            throw ALEFIDError.invalidConfiguration("A discovered optional endpoint must be an HTTPS URL.")
        }
        return url
    }

    private func isHTTPS(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return false }
        return components.scheme?.lowercased() == "https" &&
            components.host?.isEmpty == false &&
            components.user == nil &&
            components.password == nil &&
            components.fragment == nil
    }
}
