import AuthenticationServices
import Combine
import CryptoKit
import Foundation
import NetworkExtension
import Security
import UIKit

struct Region: Decodable, Identifiable, Sendable {
    let code: String
    let name: String
    let locked: Bool
    var ping: UInt64?
    var id: String { code }

    var flag: String {
        let symbols = code.uppercased().utf8.compactMap { byte -> UnicodeScalar? in
            guard (65...90).contains(byte) else { return nil }
            return UnicodeScalar(0x1F1E6 + UInt32(byte - 65))
        }
        return String(String.UnicodeScalarView(symbols))
    }
}

@MainActor
final class FoxholeModel: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    private static let mozillaVpnVersion = "2.42.0"
    private static let tunnelProviderBundleIdentifier = "org.foxholers.app.ios.tunnel"
    @Published private(set) var account = AccountVault.load()
    @Published private(set) var regions: [Region] = []
    @Published private(set) var connected = false
    @Published private(set) var connecting = false
    @Published private(set) var activeCountry = ""
    @Published private(set) var activeCountryCode = ""
    @Published private(set) var busy = false
    @Published private(set) var message = ""
    @Published private(set) var exitIP = ""
    @Published private(set) var exitPlace = ""
    @Published private(set) var exitNetwork = ""
    @Published private(set) var received: UInt64 = 0
    @Published private(set) var sent: UInt64 = 0
    @Published private(set) var downloadRate: UInt64 = 0
    @Published private(set) var uploadRate: UInt64 = 0
    @Published var selectedCountry = "fastest"
    @Published var routingRules = UserDefaults.standard.string(forKey: "foxhole.routingRules") ?? ""
    @Published var killSwitch = UserDefaults.standard.bool(forKey: "foxhole.killSwitch") {
        didSet { UserDefaults.standard.set(killSwitch, forKey: "foxhole.killSwitch") }
    }

    private var manager: NETunnelProviderManager?
    private var authSession: ASWebAuthenticationSession?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?
    private var trafficSample: (received: UInt64, sent: UInt64, timestamp: Date)?

    override init() {
        super.init()
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
        Task {
            await refreshRegions()
            do {
                _ = try await loadTunnel()
                refreshStatus()
            } catch {
                message = "Could not load the saved VPN configuration."
            }
        }
    }

    deinit {
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        pollTimer?.invalidate()
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow) ?? UIWindow(frame: .zero)
    }

    func signIn() {
        guard authSession == nil else { return }
        do {
            let verifier = try Self.makeVerifier()
            let digest = SHA256.hash(data: Data(verifier.utf8))
            guard var parts = URLComponents(string: "https://vpn.mozilla.org/api/v2/vpn/login/ios") else {
                throw LoginError.invalidURL
            }
            parts.queryItems = [
                URLQueryItem(name: "code_challenge", value: Data(digest).base64URL),
                URLQueryItem(name: "code_challenge_method", value: "S256"),
                URLQueryItem(name: "user_agent", value: Self.mozillaVpnUserAgent()),
                URLQueryItem(name: "utm_medium", value: "vpn-client"),
                URLQueryItem(name: "utm_source", value: "ios-authsession-flow"),
            ]
            guard let url = parts.url else { throw LoginError.invalidURL }
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: "mozilla-vpn") { [weak self] callback, error in
                guard let self else { return }
                Task { @MainActor in
                    self.authSession = nil
                    if let error {
                        let nsError = error as NSError
                        self.message = nsError.code == ASWebAuthenticationSessionError.canceledLogin.rawValue
                            ? "Sign-in was canceled." : "Mozilla sign-in could not finish. Try again."
                        return
                    }
                    let callbackParts = callback.flatMap {
                        URLComponents(url: $0, resolvingAgainstBaseURL: false)
                    }
                    if let providerError = callbackParts?.queryItems?.first(where: { $0.name == "error" })?.value {
                        self.message = "Mozilla sign-in failed (\(Self.safeErrorCode(providerError))). Try again."
                        return
                    }
                    guard let code = callbackParts?.queryItems?.first(where: { $0.name == "code" })?.value,
                          !code.isEmpty else {
                        self.message = "Mozilla returned no sign-in code. Try again."
                        return
                    }
                    await self.finishLogin(code: code, verifier: verifier)
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            authSession = session
            message = "Complete sign-in in the secure browser window."
            guard session.start() else {
                authSession = nil
                message = "Could not open the secure sign-in window."
                return
            }
        } catch {
            message = "Could not prepare Mozilla sign-in. Try again."
        }
    }

    func signOut() {
        guard !connected && !connecting && !busy else { return }
        AccountVault.clear()
        account = nil
        message = "Signed out of Foxray. Your Mozilla browser sign-in is unchanged."
    }

    func addRoutingRule(action: String, target: String) -> Bool {
        let value = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, !value.contains("#"), !value.contains(where: \.isWhitespace) else {
            message = "Enter a domain or an IP network."
            return false
        }
        let separator = routingRules.isEmpty || routingRules.hasSuffix("\n") ? "" : "\n"
        return saveRoutingRules(routingRules + separator + action + " " + value + "\n")
    }

    func saveRoutingRules() {
        _ = saveRoutingRules(routingRules)
    }

    private func saveRoutingRules(_ updated: String) -> Bool {
        let pointer = updated.withCString { foxhole_ios_validate_rules($0) }
        guard let pointer else {
            message = "Could not validate the routing rules."
            return false
        }
        defer { foxhole_ios_free_string(pointer) }
        let result = String(cString: pointer)
        guard result == "OK" else {
            message = result.hasPrefix("ERR:") ? String(result.dropFirst(4)) : "Could not validate the routing rules."
            return false
        }
        routingRules = updated
        UserDefaults.standard.set(updated, forKey: "foxhole.routingRules")
        message = connected ? "Saved. Rules apply after reconnecting." : "Routing rules saved."
        return true
    }

    private var hasDirectRoutingRule: Bool {
        routingRules.split(whereSeparator: \.isNewline).contains { line in
            let rule = line.prefix(while: { $0 != "#" })
            let fields = rule.split(whereSeparator: \.isWhitespace)
            return fields.count == 3 && fields[1] == "direct" && (fields[0] == "proxy" || fields[0] == "tun")
        }
    }

    func refreshRegions() async {
        let result = await Task.detached(priority: .utility) { Self.readRegions(foxhole_ios_regions()) }.value
        if let result {
            regions = result.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            if selectedCountry != "fastest" && !regions.contains(where: { $0.code == selectedCountry }) {
                selectedCountry = "fastest"
            }
        } else {
            message = "Could not load VPN locations. Check the internet connection."
        }
    }

    func pingLocations() {
        guard !busy else { return }
        busy = true
        Task { @MainActor in
            let result = await Task.detached(priority: .userInitiated) {
                Self.readRegions(foxhole_ios_ping_locations())
            }.value
            busy = false
            if let result {
                regions = result.sorted {
                    if let left = $0.ping, let right = $1.ping { return left < right }
                    if $0.ping != nil { return true }
                    if $1.ping != nil { return false }
                    return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
                }
                message = "Locations sorted by response time."
            } else {
                message = "Could not measure location response times."
            }
        }
    }

    func toggleConnection() {
        if connected || connecting {
            manager?.connection.stopVPNTunnel()
            return
        }
        guard account != nil else {
            message = "Sign in to Mozilla VPN first."
            return
        }
        guard !busy && !connecting else { return }
        guard !killSwitch || !hasDirectRoutingRule else {
            message = "Remove direct routing rules or turn off Kill Switch before connecting."
            return
        }
        received = 0
        sent = 0
        downloadRate = 0
        uploadRate = 0
        trafficSample = nil
        busy = true
        message = "Preparing the VPN connection…"
        Task {
            do {
                let manager = try await loadTunnel()
                let tunnel = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
                tunnel.providerBundleIdentifier = Self.tunnelProviderBundleIdentifier
                tunnel.serverAddress = "Foxray"
                tunnel.includeAllNetworks = killSwitch
                tunnel.providerConfiguration = ["country": selectedCountry, "routingRules": routingRules]
                manager.protocolConfiguration = tunnel
                manager.localizedDescription = "Foxray"
                manager.isEnabled = true
                try await save(manager)
                try await reload(manager)
                try manager.connection.startVPNTunnel()
                message = "Connecting…"
            } catch {
                message = "Could not start VPN: \(error.localizedDescription)"
            }
            busy = false
            refreshStatus()
        }
    }

    func refreshIP() {
        sendProviderMessage("refresh-ip") { [weak self] data in
            guard let data,
                  let result = try? JSONDecoder().decode(ExitInfo.self, from: data) else { return }
            Task { @MainActor in
                self?.exitIP = result.ip
                self?.exitPlace = result.place
                self?.exitNetwork = result.network
            }
        }
    }

    private func finishLogin(code: String, verifier: String) async {
        message = "Confirming your account with Mozilla…"
        do {
            var request = URLRequest(url: URL(string: "https://vpn.mozilla.org/api/v2/vpn/login/verify")!)
            request.httpMethod = "POST"
            request.timeoutInterval = 20
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(Self.mozillaVpnUserAgent(), forHTTPHeaderField: "User-Agent")
            request.httpBody = try JSONSerialization.data(withJSONObject: ["code": code, "code_verifier": verifier])
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let response = response as? HTTPURLResponse else { throw LoginError.rejected }
            guard (200..<300).contains(response.statusCode) else {
                throw LoginError.server(response.statusCode, Self.loginErrorMessage(data))
            }
            guard let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let user = payload["user"] as? [String: Any],
                  let email = user["email"] as? String, email.contains("@"), email.count <= 320,
                  let uid = user["uid"] as? String,
                  let token = payload["token"] as? String, Self.validToken(token) else {
                throw LoginError.rejected
            }
            let account = MozillaAccount(email: email, uid: uid, accessToken: token)
            try AccountVault.save(account)
            self.account = account
            message = "Signed in as \(email)."
        } catch LoginError.server(let status, let reason) {
            message = "Mozilla rejected sign-in (HTTP \(status)): \(reason)"
        } catch {
            message = "Mozilla sign-in failed. Check the connection and try again."
        }
    }

    private func loadTunnel() async throws -> NETunnelProviderManager {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<NETunnelProviderManager, Error>) in
            NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
                if let error { continuation.resume(throwing: error); return }
                let manager = managers?.first(where: { manager in
                    (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                        == Self.tunnelProviderBundleIdentifier
                }) ?? NETunnelProviderManager()
                self?.manager = manager
                continuation.resume(returning: manager)
            }
        }
    }

    private func save(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: ()) }
            }
        }
    }

    private func reload(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: ()) }
            }
        }
    }

    private func refreshStatus() {
        let status = manager?.connection.status
        connected = status == .connected
        connecting = status == .connecting || status == .reasserting || status == .disconnecting
        if connected {
            sendProviderMessage("status") { [weak self] data in
                guard let data, let status = try? JSONDecoder().decode(TunnelStatus.self, from: data) else { return }
                Task { @MainActor in
                    guard let self else { return }
                    let received = status.received ?? 0
                    let sent = status.sent ?? 0
                    let timestamp = Date()
                    if let previous = self.trafficSample {
                        let interval = timestamp.timeIntervalSince(previous.timestamp)
                        if interval > 0 && interval <= 6 {
                            let receivedDelta = received >= previous.received ? received - previous.received : received
                            let sentDelta = sent >= previous.sent ? sent - previous.sent : sent
                            self.downloadRate = UInt64(Double(receivedDelta) / interval)
                            self.uploadRate = UInt64(Double(sentDelta) / interval)
                        } else {
                            self.downloadRate = 0
                            self.uploadRate = 0
                        }
                    }
                    self.trafficSample = (received, sent, timestamp)
                    self.exitIP = status.ip ?? ""
                    self.exitPlace = status.place ?? ""
                    self.exitNetwork = status.network ?? ""
                    self.received = received
                    self.sent = sent
                    self.connected = status.connected
                    self.connecting = false
                    self.activeCountry = status.country ?? ""
                    self.activeCountryCode = status.countryCode ?? ""
                }
            }
            if pollTimer == nil {
                pollTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
                    Task { @MainActor in self?.refreshStatus() }
                }
            }
        } else {
            pollTimer?.invalidate()
            pollTimer = nil
            activeCountry = ""
            activeCountryCode = ""
            exitIP = ""
            exitPlace = ""
            exitNetwork = ""
            received = 0
            sent = 0
            downloadRate = 0
            uploadRate = 0
            trafficSample = nil
        }
    }

    private func sendProviderMessage(_ value: String, completion: @escaping (Data?) -> Void) {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        do {
            try session.sendProviderMessage(Data(value.utf8), responseHandler: completion)
        } catch {
            message = "Could not communicate with the VPN extension."
        }
    }

    nonisolated private static func readRegions(_ pointer: UnsafeMutablePointer<CChar>?) -> [Region]? {
        guard let pointer else { return nil }
        defer { foxhole_ios_free_string(pointer) }
        guard let data = String(cString: pointer).data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode([Region].self, from: data)
    }

    nonisolated private static func makeVerifier() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw LoginError.randomFailure
        }
        defer { for index in bytes.indices { bytes[index] = 0 } }
        return Data(bytes).base64URL
    }

    private static func mozillaVpnUserAgent() -> String {
        "MozillaVPN/\(mozillaVpnVersion) (sys:iOS \(UIDevice.current.systemVersion); iap:true)"
    }

    nonisolated private static func validToken(_ token: String) -> Bool {
        (16...8192).contains(token.utf8.count)
            && token.utf8.allSatisfy { byte in
                (byte >= 48 && byte <= 57) || (byte >= 65 && byte <= 90)
                    || (byte >= 97 && byte <= 122) || "._~+/-=".utf8.contains(byte)
            }
    }

    nonisolated private static func loginErrorMessage(_ data: Data) -> String {
        guard let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return "Mozilla could not verify the account."
        }
        let candidate = (payload["message"] as? String)
            ?? (payload["error_description"] as? String)
            ?? (payload["detail"] as? String)
            ?? (payload["error"] as? String)
            ?? "Mozilla could not verify the account."
        let safe = String(candidate.filter {
            $0.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) }
        }.prefix(140))
        return safe.isEmpty ? "Mozilla could not verify the account." : safe
    }

    nonisolated private static func safeErrorCode(_ value: String) -> String {
        let safeScalars = value.unicodeScalars.filter { scalar in
            (48...57).contains(scalar.value) || (65...90).contains(scalar.value)
                || (97...122).contains(scalar.value) || scalar.value == 45 || scalar.value == 95
        }.prefix(40)
        let safe = String(String.UnicodeScalarView(safeScalars))
        return safe.isEmpty ? "unknown error" : safe
    }
}

private struct ExitInfo: Decodable, Sendable {
    let ip: String
    let place: String
    let network: String
}

private struct TunnelStatus: Decodable, Sendable {
    let connected: Bool
    let country: String?
    let countryCode: String?
    let ip: String?
    let place: String?
    let network: String?
    let received: UInt64?
    let sent: UInt64?
}

private enum LoginError: Error {
    case invalidURL
    case randomFailure
    case rejected
    case server(Int, String)
}

private extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}
