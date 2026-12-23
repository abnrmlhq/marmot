import Foundation
import Network
import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var paths: NWPathMonitor?
    private var underlay: String?
    private var pendingReprobe: DispatchWorkItem?
    private let pathQueue = DispatchQueue(label: "marmot.paths")

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try self.bringUp()
                SharedStore.record(failure: nil)
                SharedStore.note("tunnel started")
                completionHandler(nil)
            } catch {
                SharedStore.record(failure: error.localizedDescription)
                SharedStore.note("tunnel failed to start: " + error.localizedDescription)
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        SharedStore.note("tunnel stopped by the system, reason \(reason.rawValue)")
        paths?.cancel()
        paths = nil
        marmotStop()
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        SharedStore.note("device going to sleep")
        completionHandler()
    }

    override func wake() {
        SharedStore.note("device woke")
        pathQueue.async { marmotNetworkChanged() }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        DispatchQueue.global(qos: .userInitiated).async {
            completionHandler?(try? Wire.encode(self.answer(messageData)))
        }
    }

    private func answer(_ message: Data) throws -> AppAnswer {
        let request = try Wire.decode(AppRequest.self, from: message)
        let directory = SharedStore.directory.path
        let secret = Vault.load() ?? ""
        let raw: UnsafeMutablePointer<CChar>?
        switch request.action {
        case .status:
            raw = marmotDescribe(secret)
        case .invite:
            raw = marmotInvite(directory, secret, request.name ?? "", request.admin == true ? 1 : 0)
        case .revoke:
            raw = marmotRevoke(directory, secret, request.name ?? "")
        }
        return AppAnswer(report: try decoded(raw), headroom: os_proc_available_memory())
    }

    private func bringUp() throws {
        guard SharedStore.container != nil else {
            throw CoreFailure(message: SharedStore.missingContainer)
        }
        let directory = SharedStore.directory.path
        SharedStore.keepPrivate()
        if !SharedStore.joined {
            Vault.clear()
        }
        if let invite = try? String(contentsOf: SharedStore.pendingInvite, encoding: .utf8) {
            try? FileManager.default.removeItem(at: SharedStore.pendingInvite)
            guard let secret = try report(marmotJoin(invite)).secret else {
                throw CoreFailure(message: "Joining produced no identity for this device.")
            }
            try Vault.save(secret)
            try SharedStore.markJoined()
        }
        guard let secret = Vault.load() else {
            throw CoreFailure(message: "This device has not joined a network yet.")
        }
        try apply(try settings(for: try report(marmotDescribe(secret))))
        _ = try report(marmotStart(directory, secret))
        watchPaths()
    }

    private func watchPaths() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            self?.noticed(Self.underlay(of: path))
        }
        monitor.start(queue: pathQueue)
        paths = monitor
    }

    private static func underlay(of path: Network.NWPath) -> String {
        let interfaces = path.availableInterfaces
            .filter { !$0.name.hasPrefix("utun") }
            .map { $0.name }
        let gateways = path.gateways.map { "\($0)" }
        return "\(path.status) \(interfaces) \(gateways)"
    }

    private func noticed(_ current: String) {
        let previous = underlay
        underlay = current
        guard let previous, previous != current else {
            return
        }
        pendingReprobe?.cancel()
        let reprobe = DispatchWorkItem {
            SharedStore.note("network changed: " + current)
            marmotNetworkChanged()
        }
        pendingReprobe = reprobe
        pathQueue.asyncAfter(deadline: .now() + 1, execute: reprobe)
    }

    private func decoded(_ raw: UnsafeMutablePointer<CChar>?) throws -> CoreReport {
        guard let raw else {
            throw CoreFailure(message: "The marmot core returned nothing.")
        }
        defer { free(raw) }
        return try Wire.decode(CoreReport.self, from: Data(bytes: raw, count: strlen(raw)))
    }

    private func report(_ raw: UnsafeMutablePointer<CChar>?) throws -> CoreReport {
        let outcome = try decoded(raw)
        if let failure = outcome.error {
            throw CoreFailure(message: failure)
        }
        return outcome
    }

    private func settings(for device: CoreReport) throws -> NEPacketTunnelNetworkSettings {
        guard let addr6 = device.addr6, let addr4 = device.addr4, let dns = device.dns,
              let domain = device.domain, let mtu = device.mtu,
              let prefix6 = device.prefix6.flatMap(Prefix.init), let subnet = device.subnet.flatMap(Prefix.init)
        else {
            throw CoreFailure(message: "The marmot core did not describe this device's addresses.")
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv6 = NEIPv6Settings(addresses: [addr6], networkPrefixLengths: [NSNumber(value: prefix6.bits)])
        ipv6.includedRoutes = [NEIPv6Route(destinationAddress: prefix6.address, networkPrefixLength: NSNumber(value: prefix6.bits))]
        settings.ipv6Settings = ipv6
        let ipv4 = NEIPv4Settings(addresses: [addr4], subnetMasks: [subnet.mask4])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: subnet.address, subnetMask: subnet.mask4)]
        settings.ipv4Settings = ipv4
        let names = NEDNSSettings(servers: [dns])
        names.matchDomains = [domain]
        names.matchDomainsNoSearch = true
        settings.dnsSettings = names
        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    private func apply(_ settings: NEPacketTunnelNetworkSettings) throws {
        let applied = DispatchSemaphore(value: 0)
        var failure: Error?
        setTunnelNetworkSettings(settings) { error in
            failure = error
            applied.signal()
        }
        applied.wait()
        if let failure {
            throw failure
        }
    }
}

struct Prefix {
    let address: String
    let bits: Int

    init?(_ text: String) {
        let parts = text.split(separator: "/")
        guard parts.count == 2, let bits = Int(parts[1]) else {
            return nil
        }
        address = String(parts[0])
        self.bits = bits
    }

    var mask4: String {
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        return [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }.joined(separator: ".")
    }
}
