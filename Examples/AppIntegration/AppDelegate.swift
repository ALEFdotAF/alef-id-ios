import ALEFID
import UIKit

@main
@MainActor
final class AppDelegate: UIResponder, UIApplicationDelegate {
    private(set) var alefID: ALEFIDClient?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        do {
            let callback = try ALEFIDRedirectURI.customScheme(
                URL(string: "io.alef.example://oauth/callback")!
            )
            let logoutCallback = try ALEFIDRedirectURI.customScheme(
                URL(string: "io.alef.example://oauth/logout")!
            )
            alefID = ALEFIDClient(configuration: try ALEFIDConfiguration(
                issuer: URL(string: "https://id.alef.example")!,
                clientID: "your-native-client-id",
                redirectURI: callback,
                postLogoutRedirectURI: logoutCallback,
                keychainService: "io.alef.example.auth"
            ))
            return true
        } catch {
            assertionFailure("Invalid fixed ALEF ID example configuration")
            return false
        }
    }

    func application(
        _ app: UIApplication,
        open url: URL,
        options: [UIApplication.OpenURLOptionsKey: Any] = [:]
    ) -> Bool {
        alefID?.handleOpenURL(url) ?? false
    }

    func application(
        _ application: UIApplication,
        continue userActivity: NSUserActivity,
        restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void
    ) -> Bool {
        guard userActivity.activityType == NSUserActivityTypeBrowsingWeb,
              let url = userActivity.webpageURL
        else {
            return false
        }
        return alefID?.handleOpenURL(url) ?? false
    }
}
