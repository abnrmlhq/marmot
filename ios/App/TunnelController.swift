import Foundation
import NetworkExtension

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var joined = SharedStore.joined
    @Published private(set) var connection: NEVPNStatus = .invalid
    @Published private(set) var device: CoreReport?
    @Published private(set) var headroom: Int?
    @Published private(set) var failure: String?
    @Published var issuedInvite: String?

    private var manager: NETunnelProviderManager?

    var wantsConnection: Bool {
        connection == .connected || connection == .connecting || connection == .reasserting
    }

    func refresh() async {
        if manager == nil {
            manager = try? await NETunnelProviderManager.loadAllFromPreferences().first
        }
        joined = SharedStore.joined
        connection = manager?.connection.status ?? .invalid
        if connection == .connected, joined {
            await staysConnected(true)
        }
        if connection == .connected, let answer = await ask(AppRequest(action: .status)) {
            device = answer.report
            headroom = answer.headroom
            failure = answer.report.error
        } else if connection == .disconnected || connection == .invalid {
            device = nil
            headroom = nil
            failure = SharedStore.container == nil ? SharedStore.missingContainer : SharedStore.recordedFailure
        }
    }

    func join(invite: String) async {
        do {
            try invite.trimmingCharacters(in: .whitespacesAndNewlines)
                .write(to: SharedStore.pendingInvite, atomically: true, encoding: .utf8)
            try await connect()
        } catch {
            failure = error.localizedDescription
        }
    }

    func setConnected(_ wanted: Bool) async {
        do {
            if wanted {
                try await connect()
            } else {
                await staysConnected(false)
                manager?.connection.stopVPNTunnel()
            }
        } catch {
            failure = error.localizedDescription
        }
        await refresh()
    }

    func invite(name: String, admin: Bool) async {
        let answer = await ask(AppRequest(action: .invite, name: name, admin: admin))
        issuedInvite = answer?.report.invite
        failure = answer?.report.error ?? (answer == nil ? "The tunnel did not answer." : nil)
    }

    func remove(name: String) async {
        let answer = await ask(AppRequest(action: .revoke, name: name))
        failure = answer?.report.error ?? (answer == nil ? "The tunnel did not answer." : nil)
        await refresh()
    }

    func leave() async {
        await staysConnected(false)
        manager?.connection.stopVPNTunnel()
        SharedStore.forgetNetwork()
        device = nil
        failure = nil
        issuedInvite = nil
        await refresh()
    }

    private func staysConnected(_ wanted: Bool) async {
        guard let manager, manager.isOnDemandEnabled != wanted else {
            return
        }
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = wanted
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        } catch {
            failure = error.localizedDescription
        }
    }

    private func connect() async throws {
        SharedStore.record(failure: nil)
        failure = nil
        let manager = try await installed()
        try manager.connection.startVPNTunnel()
    }

    private func installed() async throws -> NETunnelProviderManager {
        let manager = self.manager ?? NETunnelProviderManager()
        let tunnel = NETunnelProviderProtocol()
        tunnel.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
        tunnel.serverAddress = "marmot"
        manager.protocolConfiguration = tunnel
        manager.localizedDescription = "Marmot"
        manager.isEnabled = true
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = SharedStore.joined
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        return manager
    }

    private func ask(_ request: AppRequest) async -> AppAnswer? {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let message = try? Wire.encode(request)
        else {
            return nil
        }
        let reply: Data? = await withCheckedContinuation { waiting in
            do {
                try session.sendProviderMessage(message) { waiting.resume(returning: $0) }
            } catch {
                waiting.resume(returning: nil)
            }
        }
        return reply.flatMap { try? Wire.decode(AppAnswer.self, from: $0) }
    }
}
