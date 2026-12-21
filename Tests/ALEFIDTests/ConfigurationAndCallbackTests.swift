import XCTest
@testable import ALEFID

@MainActor
final class ConfigurationAndCallbackTests: XCTestCase {
    func testVersionIsIndependentSDKVersion() {
        XCTAssertEqual(ALEFID.version, "0.1.0")
    }

    func testRedirectPoliciesAreExplicit() throws {
        let custom = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/callback"))
        let universal = try ALEFIDRedirectURI.universalLink(
            testURL("https://id.alef.example/oauth/callback")
        )
        XCTAssertEqual(custom.kind, .customScheme)
        XCTAssertEqual(universal.kind, .universalLink)
    }

    func testRejectsAmbiguousOrMutableRedirectURIs() {
        let invalid = [
            "https://id.alef.example/callback?tenant=other",
            "https://id.alef.example/callback#fragment",
            "https://user@id.alef.example/callback",
            "https:///callback"
        ]
        for value in invalid {
            XCTAssertThrowsError(try ALEFIDRedirectURI.universalLink(testURL(value)), value)
        }
        XCTAssertThrowsError(try ALEFIDRedirectURI.customScheme(testURL("https://id.alef.example/callback")))
        XCTAssertThrowsError(try ALEFIDRedirectURI.customScheme(testURL("io.alef.example:")))
    }

    func testConfigurationRequiresHTTPSIssuerAndOpenIDScope() throws {
        XCTAssertThrowsError(try ALEFIDConfiguration(
            issuer: testURL("http://id.alef.example"),
            clientID: "client",
            redirectURI: .customScheme(testURL("io.alef.example://callback"))
        ))
        XCTAssertThrowsError(try ALEFIDConfiguration(
            issuer: testURL("https://id.alef.example"),
            clientID: "client",
            redirectURI: .customScheme(testURL("io.alef.example://callback")),
            scopes: ["profile"]
        ))
    }

    func testExactCallbackAcceptsResponseQuery() throws {
        let redirect = try ALEFIDRedirectURI.universalLink(testURL("https://id.alef.example/oauth/callback"))
        try ALEFIDCallbackValidator.validate(
            testURL("https://ID.ALEF.EXAMPLE/oauth/callback?code=ok&state=expected"),
            matches: redirect
        )
    }

    func testCallbackSubstitutionIsRejected() throws {
        let redirect = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/callback"))
        let substituted = [
            "https://oauth/callback?code=stolen",
            "io.alef.example://attacker/callback?code=stolen",
            "io.alef.example://oauth/other?code=stolen",
            "io.alef.example://oauth:444/callback?code=stolen",
            "io.alef.example://oauth/callback/?code=stolen",
            "io.alef.example://oauth/%63allback?code=stolen"
        ]
        for value in substituted {
            XCTAssertThrowsError(try ALEFIDCallbackValidator.validate(testURL(value), matches: redirect)) { error in
                XCTAssertEqual(error as? ALEFIDError, .callbackMismatch)
            }
        }
    }

    func testCallbackFragmentIsRejected() throws {
        let redirect = try ALEFIDRedirectURI.customScheme(testURL("io.alef.example://oauth/callback"))
        XCTAssertThrowsError(try ALEFIDCallbackValidator.validate(
            testURL("io.alef.example://oauth/callback?code=ok#replacement"),
            matches: redirect
        ))
    }
}
