import Darwin
import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let stateLock = NSLock()
    private var stopping = false
    private var monitor: DispatchSourceTimer?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        stateLock.lock()
        stopping = false
        stateLock.unlock()

        guard let account = AccountVault.load() else {
            completionHandler(tunnelError("Sign in to your Mozilla account first."))
            return
        }
        guard let tunnelProtocol = protocolConfiguration as? NETunnelProviderProtocol else {
            completionHandler(tunnelError("Foxhole's VPN configuration is missing."))
            return
        }
        let configuration = tunnelProtocol.providerConfiguration ?? [:]
        let country = configuration["country"] as? String ?? "fastest"
        let rules = configuration["routingRules"] as? String ?? ""
        let bypassRoutes: [String]
        do {
            bypassRoutes = try Self.readBypassRoutes(rules)
        } catch {
            completionHandler(error)
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.2")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        var excludedIPv4: [NEIPv4Route] = []
        var excludedIPv6: [NEIPv6Route] = []
        for route in bypassRoutes {
            let parts = route.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, let prefix = Int(parts[1]) else {
                completionHandler(tunnelError("Foxhole returned an invalid split tunnel route."))
                return
            }
            let address = String(parts[0])
            if address.contains(":"), (0...128).contains(prefix) {
                excludedIPv6.append(NEIPv6Route(
                    destinationAddress: address,
                    networkPrefixLength: NSNumber(value: prefix)
                ))
            } else if !address.contains(":"), (0...32).contains(prefix) {
                let octets = address.split(separator: ".").compactMap { UInt8($0) }
                guard octets.count == 4 else {
                    completionHandler(tunnelError("Foxhole returned an invalid IPv4 split tunnel route."))
                    return
                }
                let maskValue: UInt32 = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
                let mask = (0..<4).map { String((maskValue >> (24 - $0 * 8)) & 255) }
                    .joined(separator: ".")
                excludedIPv4.append(NEIPv4Route(destinationAddress: address, subnetMask: mask))
            } else {
                completionHandler(tunnelError("Foxhole returned an invalid split tunnel route."))
                return
            }
        }
        ipv4.excludedRoutes = excludedIPv4.isEmpty ? nil : excludedIPv4
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        ipv6.excludedRoutes = excludedIPv6.isEmpty ? nil : excludedIPv6
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: ["198.18.0.2"])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: 1500)

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            guard self.isActive() else {
                completionHandler(self.tunnelError("VPN connection was cancelled."))
                return
            }
            if let error {
                completionHandler(error)
                return
            }

            DispatchQueue.global(qos: .userInitiated).async {
                let responsePointer = account.accessToken.withCString { token in
                    country.withCString { location in
                        rules.withCString { routingRules in
                            foxhole_ios_connect(
                                token,
                                location,
                                routingRules,
                                Unmanaged.passUnretained(self).toOpaque(),
                                foxholePacketWriter
                            )
                        }
                    }
                }
                let response = Self.takeRustString(responsePointer)
                if response.hasPrefix("ERR:") {
                    DispatchQueue.main.async {
                        if let cleanup = foxhole_ios_disconnect() {
                            foxhole_ios_free_string(cleanup)
                        }
                        completionHandler(self.tunnelError(String(response.dropFirst(4))))
                    }
                    return
                }
                guard self.isActive() else {
                    if let cleanup = foxhole_ios_disconnect() {
                        foxhole_ios_free_string(cleanup)
                    }
                    DispatchQueue.main.async {
                        completionHandler(self.tunnelError("VPN connection was cancelled."))
                    }
                    return
                }
                self.startPacketReader()
                self.startMonitor()
                DispatchQueue.main.async {
                    guard self.isActive() else {
                        completionHandler(self.tunnelError("VPN connection was cancelled."))
                        return
                    }
                    completionHandler(nil)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        stopping = true
        stateLock.unlock()
        monitor?.cancel()
        monitor = nil
        DispatchQueue.global(qos: .utility).async {
            let response = foxhole_ios_disconnect()
            if let response {
                foxhole_ios_free_string(response)
            }
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)? = nil
    ) {
        guard let completionHandler else { return }
        guard let request = String(data: messageData, encoding: .utf8) else {
            completionHandler(nil)
            return
        }
        switch request {
        case "refresh-ip": completionHandler(Self.rustData(foxhole_ios_refresh_ip()))
        case "status": completionHandler(Self.rustData(foxhole_ios_status()))
        default: completionHandler(nil)
        }
    }

    private func startPacketReader() {
        guard isActive() else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isActive() else { return }
            for packet in packets {
                packet.withUnsafeBytes { bytes in
                    guard let base = bytes.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    _ = foxhole_ios_input_packet(base, packet.count)
                }
            }
            self.startPacketReader()
        }
    }

    private func startMonitor() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self, self.isActive() else { return }
            guard let data = Self.rustData(foxhole_ios_status()),
                  let status = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            if status["connected"] as? Bool == false,
               let message = status["error"] as? String,
               !message.isEmpty {
                self.cancelTunnelWithError(self.tunnelError(message))
            }
        }
        monitor = timer
        timer.resume()
    }

    private func isActive() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return !stopping
    }

    private func tunnelError(_ message: String) -> NSError {
        NSError(domain: "com.diercohen.foxhole.tunnel", code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }

    private static func readBypassRoutes(_ rules: String) throws -> [String] {
        let pointer = rules.withCString { foxhole_ios_bypass_routes($0) }
        guard let pointer else {
            throw NSError(domain: "com.diercohen.foxhole.tunnel", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Could not read split tunnel routes."])
        }
        defer { foxhole_ios_free_string(pointer) }
        let response = String(cString: pointer)
        guard !response.hasPrefix("ERR:") else {
            throw NSError(domain: "com.diercohen.foxhole.tunnel", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: String(response.dropFirst(4))])
        }
        guard let data = response.data(using: .utf8) else {
            throw NSError(domain: "com.diercohen.foxhole.tunnel", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Could not decode split tunnel routes."])
        }
        do {
            return try JSONDecoder().decode([String].self, from: data)
        } catch {
            throw NSError(domain: "com.diercohen.foxhole.tunnel", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Could not decode split tunnel routes."])
        }
    }

    private static func takeRustString(_ pointer: UnsafeMutablePointer<CChar>?) -> String {
        guard let pointer else { return "ERR:Foxhole returned no VPN status." }
        defer { foxhole_ios_free_string(pointer) }
        return String(cString: pointer)
    }

    private static func rustData(_ pointer: UnsafeMutablePointer<CChar>?) -> Data? {
        guard let pointer else { return nil }
        defer { foxhole_ios_free_string(pointer) }
        return String(cString: pointer).data(using: .utf8)
    }
}

@_cdecl("foxhole_ios_packet_writer")
private func foxholePacketWriter(
    _ context: UnsafeMutableRawPointer?,
    _ packet: UnsafePointer<UInt8>?,
    _ length: Int
) {
    guard let context, let packet, length > 0 else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(context).takeUnretainedValue()
    let data = Data(bytes: packet, count: length)
    guard let version = data.first.map({ $0 >> 4 }), version == 4 || version == 6 else { return }
    let family = NSNumber(value: version == 4 ? AF_INET : AF_INET6)
    provider.packetFlow.writePackets([data], withProtocols: [family])
}
