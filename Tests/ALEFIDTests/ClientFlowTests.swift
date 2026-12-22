import XCTest
import UIKit
@testable import ALEFID
@preconcurrency import AppAuth

@MainActor
final class ClientFlowTests: XCTestCase {
    func testSuccessfulSignInStoresOnlyRefreshCredential() async throws {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let client = try makeClient(store: store, appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        service.completeAuthorization()
        let session = try await task.value

        XCTAssertEqual(session.accessToken, "access-token")
        XCTAssertTrue(session.hasRefreshCredential)
        XCTAssertEqual(try store.load(), "refresh-token")
        XCTAssertEqual(service.lastAuthorizationRequest?.clientSecret, nil)
        XCTAssertEqual(service.lastAuthorizationRequest?.responseType, OIDResponseTypeCode)
        XCTAssertEqual(
            service.lastAuthorizationRequest?.codeChallengeMethod,
            OIDOAuthorizationRequestCodeChallengeMethodS256
        )
    }

    func testCancellationCancelsBrowserAndResumesExactlyOnce() async {
        let service = MockAppAuthService()
        let client = try! makeClient(appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        client.cancel()

        await assertALEFIDError(.cancelled) { try await task.value }
        XCTAssertTrue(service.authorizationFlow.cancelled)
        service.completeAuthorization()
        client.cancel()
    }

    func testStateFailureIsTypedAndDoesNotPersistCredentials() async {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        service.authorizationResult = .failure(NSError(
            domain: OIDOAuthAuthorizationErrorDomain,
            code: OIDErrorCodeOAuthAuthorizationClientError.rawValue
        ))
        let client = try! makeClient(store: store, appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        service.completeAuthorization()

        await assertALEFIDError(.authorizationFailed(
            domain: OIDOAuthAuthorizationErrorDomain,
            code: OIDErrorCodeOAuthAuthorizationClientError.rawValue
        )) { try await task.value }
        XCTAssertEqual(try store.load(), nil)
    }

    func testNonceValidationFailureDoesNotCreateSession() async {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        service.authorizationResult = .failure(NSError(
            domain: OIDGeneralErrorDomain,
            code: OIDErrorCodeIDTokenFailedValidationError.rawValue
        ))
        let client = try! makeClient(store: store, appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        service.completeAuthorization()

        await assertALEFIDError(.authorizationFailed(
            domain: OIDGeneralErrorDomain,
            code: OIDErrorCodeIDTokenFailedValidationError.rawValue
        )) { try await task.value }
        XCTAssertEqual(try store.load(), nil)
    }

    func testCallbackSubstitutionNeverReachesAppAuth() async {
        let service = MockAppAuthService()
        let client = try! makeClient(appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        let substituted = testURL("io.alef.example://attacker/callback?code=stolen")

        XCTAssertThrowsError(try client.handleCallback(substituted)) { error in
            XCTAssertEqual(error as? ALEFIDError, .callbackMismatch)
        }
        XCTAssertFalse(client.handleOpenURL(substituted))
        XCTAssertTrue(service.authorizationFlow.resumedURLs.isEmpty)
        client.cancel()
        await assertALEFIDError(.cancelled) { try await task.value }
    }

    func testMatchingCallbackIsForwardedOnceToAppAuth() async throws {
        let service = MockAppAuthService()
        let client = try makeClient(appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        let state = try XCTUnwrap(service.lastAuthorizationRequest?.state)
        let callback = testURL("io.alef.example://oauth/callback?code=ok&state=\(state)")

        XCTAssertTrue(client.handleOpenURL(callback))
        XCTAssertEqual(service.authorizationFlow.resumedURLs, [callback])
        client.cancel()
        await assertALEFIDError(.cancelled) { try await task.value }
    }

    func testCallbackFromAnotherFlowOrAfterCancellationIsUnexpected() async {
        let service = MockAppAuthService()
        let client = try! makeClient(appAuth: service)
        let callback = testURL("io.alef.example://oauth/callback?code=ok&state=old")
        XCTAssertThrowsError(try client.handleCallback(callback)) { error in
            XCTAssertEqual(error as? ALEFIDError, .unexpectedCallback)
        }

        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        client.cancel()
        XCTAssertThrowsError(try client.handleCallback(callback)) { error in
            XCTAssertEqual(error as? ALEFIDError, .unexpectedCallback)
        }
        await assertALEFIDError(.cancelled) { try await task.value }
    }

    func testSynchronousAuthorizationCompletionDoesNotHang() async throws {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        service.completesAuthorizationSynchronously = true
        let client = try makeClient(store: store, appAuth: service)
        let session = try await client.signIn(presenting: UIViewController())
        XCTAssertEqual(session.accessToken, "access-token")
        XCTAssertEqual(try store.load(), "refresh-token")
    }

    func testBrowserPresentationFailureReturnsInsteadOfHanging() async {
        let service = MockAppAuthService()
        service.authorizationPresentationError = NSError(domain: OIDGeneralErrorDomain, code: -9)
        let client = try! makeClient(appAuth: service)
        await assertALEFIDError(.authorizationFailed(domain: OIDGeneralErrorDomain, code: -9)) {
            try await client.signIn(presenting: UIViewController())
        }
        XCTAssertNil(service.lastAuthorizationRequest)
    }

    func testRejectedMatchingCallbackLeavesRealFlowAvailable() async {
        let service = MockAppAuthService()
        service.authorizationFlow.resumeResult = false
        let client = try! makeClient(appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)

        XCTAssertThrowsError(try client.handleCallback(
            testURL("io.alef.example://oauth/callback?code=wrong&state=wrong")
        )) { error in
            XCTAssertEqual(error as? ALEFIDError, .callbackRejected)
        }
        service.authorizationFlow.resumeResult = true
        XCTAssertNoThrow(try client.handleCallback(
            testURL("io.alef.example://oauth/callback?code=real&state=real")
        ))
        client.cancel()
        await assertALEFIDError(.cancelled) { try await task.value }
    }

    func testSignInRequiresIDToken() async {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let client = try! makeClient(store: store, appAuth: service)
        let task = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        let request = try! XCTUnwrap(service.lastAuthorizationRequest)
        service.authorizationResult = .success(testAuthState(request: request, idToken: nil))
        service.completeAuthorization()

        await assertALEFIDError(.invalidTokenResponse) { try await task.value }
        XCTAssertEqual(try store.load(), nil)
    }

    func testFailedResignInPreservesExistingRefreshCredential() async throws {
        let store = MockCredentialStore()
        let service = MockAppAuthService()
        let client = try makeClient(store: store, appAuth: service)
        let first = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service)
        service.completeAuthorization()
        _ = try await first.value
        XCTAssertEqual(try store.load(), "refresh-token")

        service.authorizationResult = nil
        let second = Task { @MainActor in
            try await client.signIn(presenting: UIViewController())
        }
        await waitForAuthorization(service, count: 2)
        let request = try XCTUnwrap(service.lastAuthorizationRequest)
        service.authorizationResult = .success(testAuthState(request: request, accessToken: ""))
        service.completeAuthorization()

        await assertALEFIDError(.invalidTokenResponse) { try await second.value }
        XCTAssertEqual(try store.load(), "refresh-token")
        let session = try await client.session()
        XCTAssertEqual(session.accessToken, "access-token")
    }
}
