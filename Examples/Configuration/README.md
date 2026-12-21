# Application configuration examples

These files are examples, not an application target.

- `Info.plist`: merge only `CFBundleURLTypes` when using the custom-scheme policy. Replace `io.alef.example` everywhere with the app's private scheme. Keep the configured host and path exact.
- `ALEFID.entitlements`: merge the associated domains when using universal links. Replace `id.alef.example` with the exact HTTPS callback host, enable Associated Domains in the app capabilities, and use a provisioning profile that includes them.
- `../AppIntegration`: forwards custom-scheme and universal-link callbacks to one retained `ALEFIDClient`.
- `../Hosting`: AASA source and deployment checks.

Do not add both redirect configurations as an automatic fallback. Select the policy registered for the native client and operating-system support target. HTTPS callbacks require iOS 17.4+; custom schemes support the package's full iOS 15+ range.
