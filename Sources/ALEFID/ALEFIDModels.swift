import Foundation

public struct ALEFIDSession: Sendable, Equatable, CustomStringConvertible {
    public let accessToken: String
    public let tokenType: String
    public let expiresAt: Date?
    public let scopes: [String]
    public let hasRefreshCredential: Bool

    internal init(
        accessToken: String,
        tokenType: String,
        expiresAt: Date?,
        scopes: [String],
        hasRefreshCredential: Bool
    ) {
        self.accessToken = accessToken
        self.tokenType = tokenType
        self.expiresAt = expiresAt
        self.scopes = scopes
        self.hasRefreshCredential = hasRefreshCredential
    }

    public var description: String {
        "ALEFIDSession(tokenType: \(tokenType), expiresAt: \(String(describing: expiresAt)), " +
            "scopes: \(scopes), hasRefreshCredential: \(hasRefreshCredential), accessToken: <redacted>)"
    }
}

internal struct ALEFIDTokenSet {
    let accessToken: String
    let tokenType: String
    let expiresAt: Date?
    let scopes: [String]
    let refreshToken: String?
    let idToken: String?

    var publicSession: ALEFIDSession {
        ALEFIDSession(
            accessToken: accessToken,
            tokenType: tokenType,
            expiresAt: expiresAt,
            scopes: scopes,
            hasRefreshCredential: refreshToken != nil
        )
    }
}
