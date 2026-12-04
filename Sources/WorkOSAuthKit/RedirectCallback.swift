// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// What a redirect URL carries back from AuthKit.
enum RedirectCallback: Equatable {
    case code(String, state: String?)
    case denied(error: String, description: String?, state: String?)

    /// Read the callback from the URL's query. Query parameters are
    /// percent-decoded by `URLComponents`.
    static func parse(_ url: URL) throws -> RedirectCallback {
        var values: [String: String] = [:]
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        for item in components?.queryItems ?? [] {
            values[item.name] = item.value
        }
        if let error = values["error"], !error.isEmpty {
            return .denied(
                error: error, description: values["error_description"], state: values["state"])
        }
        if let code = values["code"], !code.isEmpty {
            return .code(code, state: values["state"])
        }
        throw AuthKitSignInError.invalidCallback
    }
}
