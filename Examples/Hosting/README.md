# AASA hosting checklist

Serve `apple-app-site-association` from the exact HTTPS callback host:

```text
https://id.alef.example/.well-known/apple-app-site-association
```

Before deployment, replace `TEAM_ID.io.alef.example` with the Apple Team ID and application bundle ID, replace the domain in associated-domain entitlements, and keep only the exact registered callback paths. Do not use wildcard paths for OAuth callbacks.

Requirements:

- HTTPS with a publicly trusted certificate and no redirect.
- HTTP 200 and `Content-Type: application/json`.
- No authentication, cookies, geo-blocking, or bot challenge for Apple/device fetches.
- The same app identity in `applinks.details[].appID` and `webcredentials.apps`.
- `applinks` for universal-link delivery and `webcredentials` for AppAuth's HTTPS `ASWebAuthenticationSession` callback on iOS 17.4+.

Example checks after replacing the host:

```sh
curl --fail --silent --show-error --include \
  https://id.alef.example/.well-known/apple-app-site-association

curl --fail --silent --show-error \
  https://id.alef.example/.well-known/apple-app-site-association \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const a=JSON.parse(s);if(!a.applinks||!a.webcredentials)process.exit(1)})'
```

After installation or association changes, test with a fresh device/simulator installation. Apple and CDN caching can delay updates; do not treat an immediate mismatch as an SDK callback failure. Confirm the app's signed entitlements contain both domains.
