import Foundation
import Network

struct SpeedResult {
    let sendMbit: Double
    let receiveMbit: Double

    var summary: String {
        String(format: "send %.0f Mbit/s, receive %.0f Mbit/s", sendMbit, receiveMbit)
    }
}

enum SpeedTest {
    private static let port: NWEndpoint.Port = 41821
    private static let send: UInt8 = 0x55
    private static let receive: UInt8 = 0x44
    private static let chunk = 256 << 10
    private static let sendChunk = 32 << 10

    static func run(address: String, seconds: Int) async throws -> SpeedResult {
        let sent = try await measure(address: address, direction: send, seconds: seconds)
        let received = try await measure(address: address, direction: receive, seconds: seconds)
        return SpeedResult(sendMbit: sent, receiveMbit: received)
    }

    private static func measure(address: String, direction: UInt8, seconds: Int) async throws -> Double {
        let link = NWConnection(host: NWEndpoint.Host(address), port: port, using: .tcp)
        defer { link.cancel() }
        try await ready(link)
        try await write(Data([direction, UInt8(seconds)]), to: link)
        if direction == send {
            return try await upload(over: link, seconds: seconds)
        }
        let started = Date()
        let deadline = started.addingTimeInterval(TimeInterval(seconds))
        var moved = 0
        while Date() < deadline {
            guard let count = try? await read(from: link), count > 0 else {
                break
            }
            moved += count
        }
        guard moved > 0 else {
            throw CoreFailure(message: "No data moved: the other device did not take part.")
        }
        return Double(moved) * 8 / Date().timeIntervalSince(started) / 1_000_000
    }

    private static func upload(over link: NWConnection, seconds: Int) async throws -> Double {
        let payload = Data(count: sendChunk)
        let writer = Task {
            while !Task.isCancelled {
                do {
                    try await write(payload, to: link)
                } catch {
                    return
                }
            }
        }
        defer { writer.cancel() }
        let arrived = try await arrivedCount(from: link)
        return Double(arrived) * 8 / Double(seconds) / 1_000_000
    }

    private static func arrivedCount(from link: NWConnection) async throws -> UInt64 {
        try await withCheckedThrowingContinuation { (waiting: CheckedContinuation<UInt64, Error>) in
            link.receive(minimumIncompleteLength: 8, maximumLength: 8) { data, _, _, _ in
                guard let data, data.count == 8 else {
                    waiting.resume(throwing: CoreFailure(message: "The other device did not say how much arrived. Update marmot on it."))
                    return
                }
                waiting.resume(returning: data.reduce(UInt64(0)) { $0 << 8 | UInt64($1) })
            }
        }
    }

    private static func ready(_ link: NWConnection) async throws {
        let settled = Once()
        try await withCheckedThrowingContinuation { (waiting: CheckedContinuation<Void, Error>) in
            link.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    settled.run { waiting.resume() }
                case .failed(let failure), .waiting(let failure):
                    settled.run { waiting.resume(throwing: failure) }
                case .cancelled:
                    settled.run { waiting.resume(throwing: CoreFailure(message: "The speed test was cancelled.")) }
                default:
                    break
                }
            }
            link.start(queue: .global(qos: .userInitiated))
        }
    }

    private static func write(_ data: Data, to link: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (waiting: CheckedContinuation<Void, Error>) in
            link.send(content: data, completion: .contentProcessed { failure in
                if let failure {
                    waiting.resume(throwing: failure)
                } else {
                    waiting.resume()
                }
            })
        }
    }

    private static func read(from link: NWConnection) async throws -> Int? {
        try await withCheckedThrowingContinuation { (waiting: CheckedContinuation<Int?, Error>) in
            link.receive(minimumIncompleteLength: 1, maximumLength: chunk) { data, _, finished, failure in
                if let data, !data.isEmpty {
                    waiting.resume(returning: data.count)
                } else if let failure {
                    waiting.resume(throwing: failure)
                } else {
                    waiting.resume(returning: finished ? nil : 0)
                }
            }
        }
    }
}

final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func run(_ work: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first {
            work()
        }
    }
}
