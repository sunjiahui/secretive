import Foundation
import Darwin
import SecretKit

public enum AuthorizationAuditOutcome: String, Codable, Sendable {
    case exempt
    case authorized
    case denied
    case failed
    case grantCreated = "grant-created"
    case grantRevoked = "grant-revoked"
    case policyChanged = "policy-changed"
}

public enum AuthorizationAuditReason: String, Codable, Sendable {
    case readOperation = "read-operation"
    case whitelistedRepository = "whitelisted-repository"
    case temporaryGrant = "temporary-grant"
    case keyGrant = "key-grant"
    case trustedProgram = "trusted-program"
    case userApproved = "user-approved"
    case userDenied = "user-denied"
    case hardwareKey = "hardware-key"
    case protectedOperation = "protected-operation"
    case unknownOperation = "unknown-operation"
    case unverifiedConnection = "unverified-connection"
    case signingFailed = "signing-failed"
    case grantCreated = "grant-created"
    case grantRevoked = "grant-revoked"
    case policyChanged = "policy-changed"
}

/// One line in the local, append-only authorization audit log. Signatures, payloads and key material are
/// never recorded; only the repository, operation, key name, requesting application and decision.
public struct AuthorizationAuditEvent: Codable, Identifiable, Equatable, Sendable {

    public let id: UUID
    public let date: Date
    public let repository: GitRepository?
    public let host: String?
    public let operation: GitOperation?
    public let keyName: String?
    public let keyFingerprint: String?
    public let origin: String?
    public let outcome: AuthorizationAuditOutcome
    public let reason: AuthorizationAuditReason
    public let duration: TimeInterval?
    public let detail: String?

    public init(
        id: UUID = UUID(),
        date: Date = .now,
        repository: GitRepository? = nil,
        host: String? = nil,
        operation: GitOperation? = nil,
        keyName: String? = nil,
        keyFingerprint: String? = nil,
        origin: String? = nil,
        outcome: AuthorizationAuditOutcome,
        reason: AuthorizationAuditReason,
        duration: TimeInterval? = nil,
        detail: String? = nil
    ) {
        self.id = id
        self.date = date
        self.repository = repository
        self.host = host
        self.operation = operation
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.origin = origin
        self.outcome = outcome
        self.reason = reason
        self.duration = duration
        self.detail = detail
    }

    public var displayRepository: String {
        repository?.displayName ?? host ?? "—"
    }

}

/// An append-only JSONL log shared by SecretAgent and the settings app.
public struct AuthorizationAuditLog: Sendable {

    public static let `default` = AuthorizationAuditLog()

    public static let maximumBytes = 10 * 1024 * 1024

    public let fileURL: URL

    public init(fileURL: URL = AuthorizationAuditLog.defaultFileURL) {
        self.fileURL = fileURL
    }

    public static var defaultFileURL: URL {
        realHomeDirectory
            .appendingPathComponent("Library/Application Support/Secretive", isDirectory: true)
            .appendingPathComponent("AuthorizationAudit.jsonl")
    }

    /// Sandboxed apps resolve `NSHomeDirectory()` to their container. The audit log is shared by the
    /// host app and SecretAgent, so resolve the account's real home directory instead.
    private static var realHomeDirectory: URL {
        if let entry = unsafe getpwuid(getuid()), let directory = unsafe entry.pointee.pw_dir {
            return URL(fileURLWithPath: unsafe String(cString: directory), isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    public var exists: Bool {
        FileManager.default.fileExists(atPath: fileURL.path)
    }

    /// Appends one event. Failures are intentionally silent at the call sites: auditing must never block or
    /// break an authorization decision.
    public func append(_ event: AuthorizationAuditEvent) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard var data = try? encoder.encode(event) else { return }
        data.append(0x0A)
        let directory = fileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            return
        }
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        rotateIfNeeded()
        let descriptor = unsafe open(fileURL.path, O_WRONLY | O_CREAT | O_APPEND, 0o600)
        guard descriptor >= 0 else { return }
        _ = fchmod(descriptor, 0o600)
        defer { close(descriptor) }
        unsafe data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            _ = unsafe write(descriptor, base, buffer.count)
        }
    }

    /// Returns the newest events first. Only a bounded tail of the file is read.
    public func recentEvents(limit: Int = 250) -> [AuthorizationAuditEvent] {
        guard limit > 0, let handle = try? FileHandle(forReadingFrom: fileURL) else { return [] }
        defer { try? handle.close() }
        let size = (try? handle.seekToEnd()) ?? 0
        let tailBytes: UInt64 = 512 * 1024
        let start = size > tailBytes ? size - tailBytes : 0
        do {
            try handle.seek(toOffset: start)
        } catch {
            return []
        }
        guard let data = try? handle.readToEnd(), !data.isEmpty else { return [] }
        var text = String(decoding: data, as: UTF8.self)
        if start > 0, let newline = text.firstIndex(of: "\n") {
            text = String(text[text.index(after: newline)...])
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var events: [AuthorizationAuditEvent] = []
        for line in text.split(separator: "\n") {
            guard let data = line.data(using: .utf8),
                  let event = try? decoder.decode(AuthorizationAuditEvent.self, from: data) else { continue }
            events.append(event)
        }
        return Array(events.suffix(limit).reversed())
    }

    public func removeAll() {
        guard let handle = try? FileHandle(forWritingTo: fileURL) else { return }
        defer { try? handle.close() }
        try? handle.truncate(atOffset: 0)
    }

    private func rotateIfNeeded() {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
              let size = attributes[.size] as? NSNumber, size.intValue > Self.maximumBytes else { return }
        let archived = fileURL.appendingPathExtension("1")
        try? FileManager.default.removeItem(at: archived)
        try? FileManager.default.moveItem(at: fileURL, to: archived)
    }

}
