import Foundation

struct PeerReport: Codable, Identifiable {
    let key: String
    let name: String
    let addr6: String
    let addr4: String
    let frugal: Bool?
    let path: String
    let via: String?
    let rttMicros: Int64
    let lastHandshake: Int64

    var id: String { key }
}

struct MeshReport: Codable {
    let nat: String
    let admin: Bool
    let owns4: Bool
    let revoked: [String]?
    let peers: [PeerReport]?
}

struct CoreReport: Codable {
    let error: String?
    let joined: Bool
    let running: Bool
    let name: String?
    let key: String?
    let addr6: String?
    let addr4: String?
    let prefix6: String?
    let subnet: String?
    let dns: String?
    let domain: String?
    let mtu: Int?
    let admin: Bool?
    let memory: UInt64?
    let secret: String?
    let invite: String?
    let status: MeshReport?

    var removed: Bool {
        guard let key, let revoked = status?.revoked else {
            return false
        }
        return revoked.contains(key)
    }
}

enum AppAction: String, Codable {
    case status
    case invite
    case revoke
}

struct AppRequest: Codable {
    var action: AppAction
    var name: String?
    var admin: Bool?
}

struct AppAnswer: Codable {
    var report: CoreReport
    var headroom: Int
}

enum Wire {
    static func decode<Value: Decodable>(_ type: Value.Type, from data: Data) throws -> Value {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(type, from: data)
    }

    static func encode<Value: Encodable>(_ value: Value) throws -> Data {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return try encoder.encode(value)
    }
}

struct CoreFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

enum SharedStore {
    static let missingContainer = "This build has no shared app group container, so the app and its tunnel cannot share state. Check the app group in both targets' signing settings."

    static var container: URL? {
        let group = Bundle.main.object(forInfoDictionaryKey: "MarmotAppGroup") as? String ?? ""
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
    }

    static var directory: URL { container ?? FileManager.default.temporaryDirectory }

    static var pendingInvite: URL { directory.appendingPathComponent("pending-invite") }
    static var lastFailure: URL { directory.appendingPathComponent("last-failure") }
    static var membership: URL { directory.appendingPathComponent("membership") }
    static var log: URL { directory.appendingPathComponent("marmot.log") }

    static func note(_ event: String) {
        let stamp = ISO8601DateFormatter().string(from: Date())
        guard let line = (stamp + " " + event + "\n").data(using: .utf8) else {
            return
        }
        if let handle = try? FileHandle(forWritingTo: log) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: line)
        } else {
            try? line.write(to: log)
        }
    }

    static func recentLog(lines: Int) -> String {
        guard let text = try? String(contentsOf: log, encoding: .utf8) else {
            return ""
        }
        return text.split(separator: "\n", omittingEmptySubsequences: true).suffix(lines).joined(separator: "\n")
    }

    static var joined: Bool { FileManager.default.fileExists(atPath: membership.path) }

    static func markJoined() throws {
        try Data().write(to: membership)
    }

    static func forgetNetwork() {
        for name in ["membership", "peers.json", "revoked.json", "invites", "marmot.log", "last-failure", "pending-invite"] {
            try? FileManager.default.removeItem(at: directory.appendingPathComponent(name))
        }
    }

    static func keepPrivate() {
        var location = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? location.setResourceValues(values)
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: location.path
        )
    }

    static func record(failure: String?) {
        guard let failure else {
            try? FileManager.default.removeItem(at: lastFailure)
            return
        }
        try? failure.write(to: lastFailure, atomically: true, encoding: .utf8)
    }

    static var recordedFailure: String? {
        try? String(contentsOf: lastFailure, encoding: .utf8)
    }
}
