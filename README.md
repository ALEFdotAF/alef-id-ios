# ALEF ID iOS SDK — `ALEFID` Swift Package (0.1.0)

**Package:** `ALEFID` · **Version:** `0.1.0` · **Runtime:** iOS 15+, Swift 6, Xcode 16 · **License:** Apache-2.0

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `ALEFID` |
| Version | `0.1.0` |
| Runtime | iOS 15+, Swift 6, Xcode 16 |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-ios` |
| Brand and login elements | [`BRAND.md`](BRAND.md) |
| License | Apache-2.0 |

## Contents

- [Security model](#security-model)
- [Requirements](#requirements)
- [Install](#install)
  - [Xcode](#xcode)
- [Upgrade](#upgrade)
- [Configure and sign in](#configure-and-sign-in)
  - [Sessions, refresh, and UserInfo](#sessions-refresh-and-userinfo)
- [Callback setup](#callback-setup)
  - [Custom scheme](#custom-scheme)
  - [Universal links](#universal-links)
- [Revocation and logout](#revocation-and-logout)
- [Errors and concurrency](#errors-and-concurrency)
- [Test and release checks](#test-and-release-checks)

## Security model

- No embedded `WKWebView`/`UIWebView`, client secret, custom OAuth flow, or homemade JWT cryptography.
- AppAuth generates and validates state, nonce, the code verifier, and the S256 challenge.
- Redirects use one explicitly selected policy: an exact private custom scheme or an exact HTTPS universal link. A callback's scheme, host, port, and path must match; only the response query may differ.
- Refresh tokens are stored only in Keychain as non-synchronizing, this-device-only, when-unlocked generic passwords. Access tokens and ID tokens remain in memory. No `UserDefaults`, files, or ordinary local storage are used.
- Concurrent refresh calls share one operation to avoid refresh-token rotation races. An OAuth `invalid_grant` clears the invalid credential.
- Public errors contain error domains/codes, not callback URLs, authorization codes, tokens, or response bodies.
- UserInfo and revocation requests use an ephemeral session that does not follow HTTP redirects, so bearer and refresh tokens are not forwarded to a redirected host.
- An in-flight refresh cannot restore or overwrite a session after sign-in, sign-out, or revocation.
- AppAuth validates supported ID Token fields including nonce, but does not verify JWT signatures. ALEFID therefore does not expose ID Token claims as verified identity data; use `userInfo()` for identity claims. Do not add ad-hoc JWT validation.

## Requirements

- iOS 15 or later
- Xcode 16 or later with Swift 6
- AppAuth-iOS 3.1.0 or later
- An ALEF ID public/native client registered with the exact redirect URI and scopes
- HTTPS universal-link callbacks require iOS 17.4 or later. Use the custom-scheme policy when supporting iOS 15–17.3.

## Install

### Xcode

1. Add the package repository `https://github.com/ALEFdotAF/alef-id-ios.git` using **File > Add Package Dependencies…**, or add this folder as a local package.
2. Add the **ALEFID** library product to the application target.
3. Resolve the transitive `AppAuth` product from `https://github.com/openid/AppAuth-iOS.git`.

For another target in this source tree, the manifest dependency is:

```swift
.package(url: "https://github.com/ALEFdotAF/alef-id-ios.git", branch: "main")
```

For a tagged release, select the `0.1.0` release in Xcode, or use `.exact("0.1.0")` in the consuming manifest.

## Upgrade

1. Review `CHANGELOG.md` and the release's resolved AppAuth version.
2. Change the ALEFID package requirement to the desired release. For `0.1.x` development releases, prefer an exact requirement; `0.x` minor releases may contain API changes.
3. Resolve package dependencies and confirm that AppAuth remains on a supported 3.1+ release. HTTPS universal-link callbacks require AppAuth 3.1.0 or later.
4. Re-register no redirect unless the URI changed. Re-run callback, refresh rotation, revocation, and logout tests on an iOS simulator and a physical device before rollout.
5. Existing Keychain items use the configured `keychainService`; changing it starts a new local session. Keep it stable across upgrades. Changing `keychainAccessGroup` requires the corresponding app entitlement.

## Configure and sign in

Choose exactly one redirect policy. Register the same absolute URI with ALEF ID.

```swift
import ALEFID
import UIKit

@MainActor
final class AccountController {
    private let client: ALEFIDClient

    init() throws {
        let callback = try ALEFIDRedirectURI.customScheme(
            URL(string: "io.alef.example://oauth/callback")!
        )
        let logoutCallback = try ALEFIDRedirectURI.customScheme(
            URL(string: "io.alef.example://oauth/logout")!
        )
        let configuration = try ALEFIDConfiguration(
            issuer: URL(string: "https://id.alef.example")!,
            clientID: "your-native-client-id",
            redirectURI: callback,
            postLogoutRedirectURI: logoutCallback,
            keychainService: "io.alef.example.auth"
        )
        client = ALEFIDClient(configuration: configuration)
    }

    func signIn(from viewController: UIViewController) async throws -> ALEFIDSession {
        try await client.signIn(presenting: viewController)
    }
}
```

For a universal link instead:

```swift
let callback = try ALEFIDRedirectURI.universalLink(
    URL(string: "https://id.alef.example/oauth/callback")!
)
```

Do not register one URI and send callbacks to another. Do not silently fall back from a universal link to a custom scheme; create and register a separate configuration.

### Sessions, refresh, and UserInfo

```swift
let current = try await client.session() // Restores/refreshes from Keychain if needed.
let rotated = try await client.refresh() // Explicit refresh; concurrent callers are coalesced.
let profile = try await client.userInfo() // Uses a fresh access token automatically.
print(profile.subject)
```

`ALEFIDSession.accessToken` is sensitive in-memory data. Do not serialize the session. `ALEFIDUserInfo.claims` preserves JSON strings, numbers, booleans, arrays, objects, and null values.

## Callback setup

AppAuth presents `ASWebAuthenticationSession`; normally the session receives its own redirect. Also forward URLs delivered by UIKit so custom-scheme, scene-based, and universal-link lifecycle configurations are covered. Retain one `ALEFIDClient` for the entire flow and do not create a replacement client in the callback.

`Examples/AppIntegration/AppDelegate.swift` and `SceneDelegate.swift` show both callbacks:

```swift
// UIApplicationDelegate
func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
) -> Bool {
    client.handleOpenURL(url)
}

func application(
    _ application: UIApplication,
    continue userActivity: NSUserActivity,
    restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void
) -> Bool {
    guard userActivity.activityType == NSUserActivityTypeBrowsingWeb,
          let url = userActivity.webpageURL else { return false }
    return client.handleOpenURL(url)
}
```

Forward a URL only once through the active lifecycle owner. `handleOpenURL` returns `false` for unrelated or substituted URLs. `handleCallback` is the throwing variant and reports `unexpectedCallback`, `callbackMismatch`, or `callbackRejected`. Cancellation calls `client.cancel()` and produces `ALEFIDError.cancelled` from the awaiting operation.

### Custom scheme

Add the scheme from `Examples/Configuration/Info.plist` to the application target. Use a scheme unique to the application, with a fixed host and path. No associated domain is needed for this policy.

### Universal links

1. Use iOS 17.4+ for the HTTPS authorization callback.
2. Add the associated domains from `Examples/Configuration/ALEFID.entitlements` to the app target and its provisioning profile. `webcredentials` is required by AppAuth's HTTPS `ASWebAuthenticationSession` callback; `applinks` supports normal universal-link delivery.
3. Host `Examples/Hosting/apple-app-site-association` at `https://id.alef.example/.well-known/apple-app-site-association`.
4. Replace every `TEAM_ID.io.alef.example` with the real Apple Team ID and bundle ID. Replace the domain and paths with the exact registered callbacks.
5. Serve the file over HTTPS with status 200 and `Content-Type: application/json`, without redirects, authentication, or an `.json` suffix requirement. The host must be directly reachable by Apple and devices.

See `Examples/Hosting/README.md` for verification commands and operational notes.

## Revocation and logout

```swift
try await client.revoke()          // Revoke refresh/access tokens and clear local state.
try await client.logout()          // Same non-browser logout behavior.
try client.signOutLocally()        // Local only; does not contact ALEF ID.

try await client.logout(presenting: viewController)
// Revokes and clears locally, then presents AppAuth RP-initiated logout when configured.
```

Revocation uses the discovered `revocation_endpoint`, no client authentication secret, and explicit token type hints. If revocation fails, `revoke()` retains credentials for retry. Browser logout clears local state even when revocation fails, then throws the typed error. Browser logout requires a current ID token and `postLogoutRedirectURI`; its state and exact callback are validated by AppAuth and ALEFID.

## Errors and concurrency

All operations throw `ALEFIDError`. UI presentation and client mutable state are `@MainActor`-isolated; returned sessions, UserInfo, redirect values, and errors are `Sendable`. Await calls from the main actor and do not share underlying AppAuth objects directly.

## Test and release checks

On macOS with Xcode and an installed iOS simulator:

```sh
swift package resolve
xcodebuild test -scheme ALEFID -destination 'platform=iOS Simulator,name=iPhone 16'
swift package dump-package
```

The tests include cancellation, direct AppAuth state-mismatch rejection, nonce failure handling, callback substitution, S256/no-secret requests, refresh rotation and coalescing, UserInfo, revocation, logout, and real Keychain CRUD. Device Keychain accessibility behavior, browser UX, universal-link association, and live issuer compatibility still require Apple-platform integration testing.

Live integration is **not run** from this package's validation environment.
