# Changelog

All notable changes to the ALEF ID iOS SDK are documented here. This package follows Semantic Versioning independently of other ALEF packages. Until 1.0.0, minor versions may contain breaking API changes.

## 0.1.0 - 2026-11-29

### Added

- Independent Swift Package manifest and `ALEFID.version` for iOS 15+.
- AppAuth-iOS 3.x discovery and `ASWebAuthenticationSession` Authorization Code flow with generated state, nonce, and S256 PKCE; no client secret or embedded WebView.
- Explicit exact-match custom-scheme and universal-link redirect policies, including iOS 17.4+ HTTPS callback gating.
- Keychain-backed, non-synchronizing, this-device-only refresh credential storage with rotation support.
- Main-actor client with typed `Sendable` sessions, errors, and OpenID Connect UserInfo claims.
- Session restore, automatic and explicit refresh, refresh single-flight, and invalid-grant cleanup.
- RFC 7009 access/refresh revocation, local sign-out, and state-protected RP-initiated browser logout.
- XCTest coverage for cancellation, state, nonce failures, callback substitution, refresh, UserInfo, revocation, logout, and real Keychain CRUD.
- App/Scene callback examples, custom URL scheme plist, associated-domains entitlement, and AASA hosting example.

### Verification limitations

- Initial source authored in a Windows environment without Swift, Xcode, an iOS simulator, or a device. XCTest, Xcode builds, universal-link delivery, and physical Keychain behavior were not run there.
- Live integration was not run.
