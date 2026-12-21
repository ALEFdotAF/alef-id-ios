import Foundation

public enum ALEFIDError: Error, Equatable, Sendable {
    case invalidConfiguration(String)
    case unsupportedRedirect(ALEFIDRedirectKind)
    case flowInProgress
    case cancelled
    case unexpectedCallback
    case callbackMismatch
    case callbackRejected
    case discoveryFailed(domain: String, code: Int)
    case authorizationFailed(domain: String, code: Int)
    case refreshFailed(domain: String, code: Int)
    case logoutFailed(domain: String, code: Int)
    case missingRefreshCredential
    case invalidTokenResponse
    case userInfoUnavailable
    case userInfoFailed(statusCode: Int)
    case malformedUserInfo
    case revocationUnavailable
    case revocationFailed(statusCode: Int)
    case network(domain: String, code: Int)
    case keychain(status: Int32)
}

extension ALEFIDError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let detail):
            return "Invalid ALEF ID configuration: \(detail)"
        case .unsupportedRedirect(let kind):
            return "The \(kind.rawValue) redirect is not supported on this iOS version."
        case .flowInProgress:
            return "Another authentication or logout flow is already in progress."
        case .cancelled:
            return "The operation was cancelled."
        case .unexpectedCallback:
            return "No matching ALEF ID flow is waiting for this callback."
        case .callbackMismatch:
            return "The callback does not exactly match the configured redirect URI."
        case .callbackRejected:
            return "AppAuth rejected the callback."
        case .discoveryFailed(let domain, let code):
            return "OpenID Connect discovery failed (\(domain), \(code))."
        case .authorizationFailed(let domain, let code):
            return "Authorization failed (\(domain), \(code))."
        case .refreshFailed(let domain, let code):
            return "Token refresh failed (\(domain), \(code))."
        case .logoutFailed(let domain, let code):
            return "Logout failed (\(domain), \(code))."
        case .missingRefreshCredential:
            return "Sign in is required; no refresh credential is available."
        case .invalidTokenResponse:
            return "The authorization server returned an incomplete token response."
        case .userInfoUnavailable:
            return "The issuer does not advertise a UserInfo endpoint."
        case .userInfoFailed(let statusCode):
            return "The UserInfo request failed with HTTP status \(statusCode)."
        case .malformedUserInfo:
            return "The UserInfo response was not valid OpenID Connect JSON."
        case .revocationUnavailable:
            return "The issuer does not advertise a revocation endpoint."
        case .revocationFailed(let statusCode):
            return "Token revocation failed with HTTP status \(statusCode)."
        case .network(let domain, let code):
            return "A network request failed (\(domain), \(code))."
        case .keychain(let status):
            return "A Keychain operation failed with OSStatus \(status)."
        }
    }
}
