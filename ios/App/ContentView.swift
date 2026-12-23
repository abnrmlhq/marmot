import NetworkExtension
import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var tunnel: TunnelController
    @State private var invite = ""
    @State private var confirmingLeave = false

    var body: some View {
        NavigationStack {
            Form {
                if tunnel.joined {
                    connectionSection
                    if let device = tunnel.device {
                        if device.removed {
                            Section {
                                Text("This device has been removed from the network.").foregroundStyle(.red)
                            }
                        }
                        DeviceSection(device: device, headroom: tunnel.headroom)
                        PeersSection(
                            peers: device.status?.peers ?? [],
                            domain: device.domain ?? "marmot",
                            admin: device.admin == true
                        )
                        if device.admin == true {
                            InviteSection()
                        }
                    }
                    leaveSection
                } else {
                    joinSection
                }
                if let failure = tunnel.failure {
                    Section("Problem") {
                        Text(failure).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Marmot")
        }
        .task {
            while !Task.isCancelled {
                await tunnel.refresh()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private var connectionSection: some View {
        Section {
            Toggle("Connected", isOn: Binding(
                get: { tunnel.wantsConnection },
                set: { wanted in Task { await tunnel.setConnected(wanted) } }
            ))
            LabeledContent("State", value: tunnel.connection.label)
        }
    }

    private var joinSection: some View {
        Section {
            TextField("Invite", text: $invite, axis: .vertical)
                .lineLimit(3...8)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(.system(.footnote, design: .monospaced))
            Button("Join") {
                Task { await tunnel.join(invite: invite) }
            }
            .disabled(invite.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || tunnel.wantsConnection)
        } header: {
            Text("Join a network")
        } footer: {
            Text("On an admin device run: sudo marmot invite <name for this device>")
        }
    }

    private var leaveSection: some View {
        Section {
            NavigationLink("Tunnel log") {
                LogView()
            }
            Button("Leave this network", role: .destructive) {
                confirmingLeave = true
            }
            .confirmationDialog(
                "This erases this device's identity. Rejoining needs a new invite.",
                isPresented: $confirmingLeave,
                titleVisibility: .visible
            ) {
                Button("Leave", role: .destructive) {
                    Task { await tunnel.leave() }
                }
            }
        }
    }
}

struct LogView: View {
    @State private var text = ""

    var body: some View {
        ScrollView {
            Text(text.isEmpty ? "Nothing logged yet." : text)
                .font(.system(.caption2, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
        }
        .defaultScrollAnchor(.bottom)
        .navigationTitle("Tunnel log")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ShareLink(item: text)
        }
        .task {
            while !Task.isCancelled {
                text = await Task.detached(priority: .utility) { SharedStore.recentLog(lines: 300) }.value
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }
}

struct DeviceSection: View {
    let device: CoreReport
    let headroom: Int?

    var body: some View {
        Section("This device") {
            LabeledContent("Name", value: (device.name ?? "") + "." + (device.domain ?? "marmot"))
            LabeledContent("IPv4", value: device.addr4 ?? "")
            LabeledContent("IPv6", value: device.addr6 ?? "")
            LabeledContent("NAT", value: device.status?.nat ?? "")
            if let memory = device.memory, let headroom {
                LabeledContent("Tunnel memory", value: megabytes(Int(memory)) + " used, " + megabytes(headroom) + " spare")
            }
        }
    }

    private func megabytes(_ bytes: Int) -> String {
        String(format: "%.1f MB", Double(bytes) / 1_048_576)
    }
}

struct PeersSection: View {
    @EnvironmentObject private var tunnel: TunnelController
    let peers: [PeerReport]
    let domain: String
    let admin: Bool
    @State private var removing: PeerReport?
    @State private var testing: String?
    @State private var speeds: [String: String] = [:]

    var body: some View {
        Section("Devices") {
            if peers.isEmpty {
                Text("No other devices yet").foregroundStyle(.secondary)
            }
            ForEach(peers) { peer in
                VStack(alignment: .leading, spacing: 2) {
                    Text(peer.name + "." + domain)
                    Text(peer.route).font(.footnote).foregroundStyle(.secondary)
                    Text(peer.addr4).font(.system(.footnote, design: .monospaced)).foregroundStyle(.secondary)
                    if let speed = speeds[peer.key] {
                        Text(speed).font(.footnote)
                    }
                    if peer.frugal != true, peer.path != "none" {
                        Button(testing == peer.key ? "Testing…" : "Speed test") {
                            measure(peer)
                        }
                        .font(.footnote)
                        .buttonStyle(.borderless)
                        .disabled(testing != nil)
                    }
                }
                .textSelection(.enabled)
                .swipeActions {
                    if admin {
                        Button("Remove", role: .destructive) {
                            removing = peer
                        }
                    }
                }
            }
        }
        .confirmationDialog(
            "Remove " + (removing?.name ?? "") + " from the network? It cannot rejoin without a new invite.",
            isPresented: Binding(get: { removing != nil }, set: { shown in if !shown { removing = nil } }),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let name = removing?.name {
                    Task { await tunnel.remove(name: name) }
                }
                removing = nil
            }
        }
    }
}

extension PeersSection {
    func measure(_ peer: PeerReport) {
        testing = peer.key
        speeds[peer.key] = nil
        Task {
            do {
                speeds[peer.key] = try await SpeedTest.run(address: peer.addr6, seconds: 5).summary
            } catch {
                speeds[peer.key] = error.localizedDescription
            }
            testing = nil
        }
    }
}

struct InviteSection: View {
    @EnvironmentObject private var tunnel: TunnelController
    @State private var name = ""
    @State private var admin = false

    var body: some View {
        Section {
            TextField("Name for the new device", text: $name)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Toggle("Admin", isOn: $admin)
            Button("Create invite") {
                Task { await tunnel.invite(name: name, admin: admin) }
            }
            .disabled(name.isEmpty)
            if let invite = tunnel.issuedInvite {
                Text(invite)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                ShareLink(item: invite)
            }
        } header: {
            Text("Invite a device")
        } footer: {
            Text("Single use, valid for 24 hours. The new device has to reach this phone while it is connected, so use the same Wi-Fi.")
        }
    }
}

extension PeerReport {
    var route: String {
        let delay = rttMicros > 0 ? String(format: ", %.1f ms", Double(rttMicros) / 1000) : ""
        if let via, !via.isEmpty {
            return path + " via " + via + delay
        }
        return path + delay
    }
}

extension NEVPNStatus {
    var label: String {
        switch self {
        case .connected: return "connected"
        case .connecting: return "connecting"
        case .disconnecting: return "disconnecting"
        case .reasserting: return "reconnecting"
        case .disconnected: return "off"
        case .invalid: return "not set up"
        @unknown default: return "unknown"
        }
    }
}
