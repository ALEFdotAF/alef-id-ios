import Foundation

internal enum ALEFIDCallbackValidator {
    static func validate(_ callback: URL, matches redirect: ALEFIDRedirectURI) throws {
        guard let received = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              received.fragment == nil,
              received.user == nil,
              received.password == nil,
              let expected = URLComponents(url: redirect.url, resolvingAgainstBaseURL: false)
        else {
            throw ALEFIDError.callbackMismatch
        }

        guard normalized(received.scheme) == normalized(expected.scheme),
              normalized(received.host) == normalized(expected.host),
              received.port == expected.port,
              received.percentEncodedPath == expected.percentEncodedPath
        else {
            throw ALEFIDError.callbackMismatch
        }
    }

    private static func normalized(_ value: String?) -> String? {
        value?.lowercased()
    }
}
