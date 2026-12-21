import Foundation

public enum ALEFIDRedirectKind: String, Sendable {
    case customScheme
    case universalLink
}

public struct ALEFIDRedirectURI: Sendable, Equatable {
    public let kind: ALEFIDRedirectKind
    public let url: URL

    public static func customScheme(_ url: URL) throws -> ALEFIDRedirectURI {
        try validate(url, kind: .customScheme)
        return ALEFIDRedirectURI(kind: .customScheme, url: url)
    }

    public static func universalLink(_ url: URL) throws -> ALEFIDRedirectURI {
        try validate(url, kind: .universalLink)
        return ALEFIDRedirectURI(kind: .universalLink, url: url)
    }

    private static func validate(_ url: URL, kind: ALEFIDRedirectKind) throws {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme,
              !scheme.isEmpty,
              components.query == nil,
              components.fragment == nil,
              components.user == nil,
              components.password == nil
        else {
            throw ALEFIDError.invalidConfiguration(
                "Redirect URIs must be absolute and cannot contain credentials, a query, or a fragment."
            )
        }

        switch kind {
        case .customScheme:
            guard scheme != "http", scheme != "https",
                  components.host != nil || !components.path.isEmpty
            else {
                throw ALEFIDError.invalidConfiguration(
                    "A custom-scheme redirect needs a non-HTTP scheme and a host or path."
                )
            }
        case .universalLink:
            guard scheme == "https", components.host?.isEmpty == false else {
                throw ALEFIDError.invalidConfiguration(
                    "A universal-link redirect must be an HTTPS URL with a host."
                )
            }
        }
    }
}

public struct ALEFIDConfiguration: Sendable {
    public let issuer: URL
    public let clientID: String
    public let scopes: [String]
    public let redirectURI: ALEFIDRedirectURI
    public let postLogoutRedirectURI: ALEFIDRedirectURI?
    public let prefersEphemeralWebBrowserSession: Bool
    public let keychainService: String
    public let keychainAccessGroup: String?

    public init(
        issuer: URL,
        clientID: String,
        redirectURI: ALEFIDRedirectURI,
        scopes: [String] = ["openid", "profile", "email", "offline_access"],
        postLogoutRedirectURI: ALEFIDRedirectURI? = nil,
        prefersEphemeralWebBrowserSession: Bool = false,
        keychainService: String = "io.alef.id.refresh",
        keychainAccessGroup: String? = nil
    ) throws {
        guard let issuerComponents = URLComponents(url: issuer, resolvingAgainstBaseURL: false),
              issuerComponents.scheme == "https",
              issuerComponents.host?.isEmpty == false,
              issuerComponents.query == nil,
              issuerComponents.fragment == nil,
              issuerComponents.user == nil,
              issuerComponents.password == nil
        else {
            throw ALEFIDError.invalidConfiguration(
                "The issuer must be an HTTPS URL without credentials, a query, or a fragment."
            )
        }
        guard !clientID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ALEFIDError.invalidConfiguration("The client ID cannot be empty.")
        }
        guard !scopes.isEmpty,
              scopes.allSatisfy({ !$0.isEmpty && !$0.contains(" ") }),
              Set(scopes).count == scopes.count,
              scopes.contains("openid")
        else {
            throw ALEFIDError.invalidConfiguration(
                "Scopes must be unique, non-empty, space-free, and include openid."
            )
        }
        guard !keychainService.isEmpty,
              keychainAccessGroup?.isEmpty != true
        else {
            throw ALEFIDError.invalidConfiguration("The Keychain service and access group must be non-empty.")
        }

        self.issuer = issuer
        self.clientID = clientID
        self.scopes = scopes
        self.redirectURI = redirectURI
        self.postLogoutRedirectURI = postLogoutRedirectURI
        self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
        self.keychainService = keychainService
        self.keychainAccessGroup = keychainAccessGroup
    }
}
