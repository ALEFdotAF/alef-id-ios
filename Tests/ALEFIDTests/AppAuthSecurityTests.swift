import XCTest
@testable import ALEFID
@preconcurrency import AppAuth

private final class ImmediateExternalUserAgent: NSObject, OIDExternalUserAgent {
    func presentExternalUserAgentRequest(
        _ request: any OIDExternalUserAgentRequest,
        session: any OIDExternalUserAgentSession
    ) -> Bool {
        true
    }

    func dismissExternalUserAgentAnimated(_ animated: Bool, completion: @escaping () -> Void) {
        completion()
    }
}

@MainActor
final class AppAuthSecurityTests: XCTestCase {
    func testRequestUsesCodeFlowGeneratedStateNonceAndS256PKCE() throws {
        let configuration = try testConfiguration()
        let request = OIDAuthorizationRequest(
            configuration: testDiscoveredService().configuration,
            clientId: configuration.clientID,
            scopes: configuration.scopes,
            redirectURL: configuration.redirectURI.url,
            responseType: OIDResponseTypeCode,
            additionalParameters: nil
        )

        XCTAssertEqual(request.responseType, OIDResponseTypeCode)
        XCTAssertNil(request.clientSecret)
        XCTAssertFalse(request.state?.isEmpty ?? true)
        XCTAssertFalse(request.nonce?.isEmpty ?? true)
        XCTAssertNotEqual(request.state, request.nonce)
        XCTAssertEqual(request.codeChallengeMethod, OIDOAuthorizationRequestCodeChallengeMethodS256)
        XCTAssertEqual(
            request.codeChallenge,
            OIDAuthorizationRequest.codeChallengeS256(forVerifier: request.codeVerifier)
        )
        XCTAssertNotEqual(request.codeChallenge, request.codeVerifier)
    }

    func testRequestsUseDistinctStateAndNonceValues() throws {
        let service = testDiscoveredService()
        let first = OIDAuthorizationRequest(
            configuration: service.configuration,
            clientId: "native-client",
            scopes: ["openid"],
            redirectURL: testURL("io.alef.example://oauth/callback"),
            responseType: OIDResponseTypeCode,
            additionalParameters: nil
        )
        let second = first.copy() as! OIDAuthorizationRequest
        XCTAssertEqual(first.state, second.state)
        let independentlyGenerated = OIDAuthorizationRequest(
            configuration: service.configuration,
            clientId: "native-client",
            scopes: ["openid"],
            redirectURL: testURL("io.alef.example://oauth/callback"),
            responseType: OIDResponseTypeCode,
            additionalParameters: nil
        )
        XCTAssertNotEqual(first.state, independentlyGenerated.state)
        XCTAssertNotEqual(first.nonce, independentlyGenerated.nonce)
        XCTAssertNotEqual(first.codeVerifier, independentlyGenerated.codeVerifier)
    }

    func testAppAuthRejectsStateMismatchBeforeCodeExchange() async throws {
        let request = OIDAuthorizationRequest(
            configuration: testDiscoveredService().configuration,
            clientId: "native-client",
            scopes: ["openid"],
            redirectURL: testURL("io.alef.example://oauth/callback"),
            responseType: OIDResponseTypeCode,
            additionalParameters: nil
        )

        let callbackError: NSError = try await withCheckedThrowingContinuation { continuation in
            let flow = OIDAuthorizationService.present(
                request,
                externalUserAgent: ImmediateExternalUserAgent()
            ) { response, error in
                if let error {
                    continuation.resume(returning: error as NSError)
                } else {
                    continuation.resume(throwing: ALEFIDError.callbackRejected)
                }
                XCTAssertNil(response)
            }
            do {
                let handled = try flow.resumeExternalUserAgentFlow(
                    testURL("io.alef.example://oauth/callback?code=valid-looking&state=substituted")
                )
                XCTAssertTrue(handled)
            } catch {
                continuation.resume(throwing: error)
            }
        }
        XCTAssertEqual(callbackError.domain, OIDOAuthAuthorizationErrorDomain)
        XCTAssertEqual(callbackError.code, OIDErrorCodeOAuthAuthorizationClientError.rawValue)
    }
}
