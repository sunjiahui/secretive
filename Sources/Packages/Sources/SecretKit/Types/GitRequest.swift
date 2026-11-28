import Foundation

/// The kind of Git operation that caused a signing request.
public enum GitOperation: String, Codable, CaseIterable, Hashable, Sendable {

    case fetch
    case pull
    case clone
    case lsRemote = "ls-remote"
    case push
    case commitSigning = "commit-signing"
    case checkout
    case unknown

    /// Whether the operation only reads from the remote, or does not contact it at all.
    public var isRead: Bool {
        switch self {
        case .fetch, .pull, .clone, .lsRemote, .checkout:
            true
        case .push, .commitSigning, .unknown:
            false
        }
    }

    /// Whether the operation writes to the remote.
    public var isWrite: Bool {
        self == .push
    }

    /// Operations that can be individually exempted in settings. `unknown` is never user-exemptable.
    public static let configurable: [GitOperation] = [
        .push, .fetch, .pull, .clone, .lsRemote, .commitSigning,
    ]

}

/// A remote Git repository, identified by its connection host and repository path.
public struct GitRepository: Codable, Hashable, Sendable, Identifiable, Comparable, CustomStringConvertible {

    /// The host used by the connection, such as `github.com`.
    public let host: String
    /// The repository path on the host, such as `owner/repo`.
    public let path: String

    public var id: String { "\(host)/\(path)" }
    public var displayName: String { id }
    public var description: String { id }

    public init?(host: String, path: String) {
        guard let normalizedHost = Self.normalizeHost(host),
              let normalizedPath = Self.normalizePath(path) else { return nil }
        self.host = normalizedHost
        self.path = normalizedPath
    }

    /// Parses user input such as `github.com/owner/repo`, `owner/repo`, `git@github.com:owner/repo.git`
    /// or `https://github.com/owner/repo`.
    public static func parse(_ text: String, defaultHost: String = "github.com") -> GitRepository? {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }

        if let schemeRange = value.range(of: "://") {
            let scheme = value[..<schemeRange.lowerBound].lowercased()
            guard ["ssh", "https", "http", "git"].contains(scheme) else { return nil }
            guard let components = URLComponents(string: value),
                  let host = components.host, !host.isEmpty else { return nil }
            let path = components.path
            return GitRepository(host: host, path: path)
        }

        // scp-like syntax: git@github.com:owner/repo.git
        if let at = value.lastIndex(of: "@"), let colon = value[value.index(after: at)...].firstIndex(of: ":") {
            let host = String(value[value.index(after: at)..<colon])
            let path = String(value[value.index(after: colon)...])
            return GitRepository(host: host, path: path)
        }

        let components = value.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        if components.count >= 2, components[0].contains(".") {
            let host = components[0]
            let path = components.dropFirst().joined(separator: "/")
            return GitRepository(host: host, path: path)
        }

        return GitRepository(host: defaultHost, path: value)
    }

    public static func < (lhs: GitRepository, rhs: GitRepository) -> Bool {
        lhs.id.localizedCaseInsensitiveCompare(rhs.id) == .orderedAscending
    }

    private enum CodingKeys: String, CodingKey {
        case host
        case path
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let host = try container.decode(String.self, forKey: .host)
        let path = try container.decode(String.self, forKey: .path)
        guard let repository = GitRepository(host: host, path: path) else {
            throw DecodingError.dataCorruptedError(forKey: .path, in: container, debugDescription: "Invalid repository identity.")
        }
        self = repository
    }

    private static func normalizeHost(_ host: String) -> String? {
        var value = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !value.isEmpty else { return nil }
        if let at = value.lastIndex(of: "@") {
            value = String(value[value.index(after: at)...])
        }
        if value.hasPrefix("["), value.hasSuffix("]") {
            value = String(value.dropFirst().dropLast())
        } else if let colon = value.lastIndex(of: ":"), value[value.index(after: colon)...].allSatisfy(\.isNumber),
                  value[value.index(after: colon)...].isEmpty == false {
            value = String(value[..<colon])
        }
        guard !value.isEmpty, value.count <= 253,
              value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == ":") }) else {
            return nil
        }
        if value == "ssh.github.com" {
            // GitHub's SSH-over-443 endpoint is the same repository namespace.
            value = "github.com"
        }
        if value.hasSuffix(".") {
            value.removeLast()
        }
        return value
    }

    private static func normalizePath(_ path: String) -> String? {
        var value = path.trimmingCharacters(in: .whitespacesAndNewlines)
        while value.hasPrefix("/") { value.removeFirst() }
        while value.hasSuffix("/") { value.removeLast() }
        if value.lowercased().hasSuffix(".git") { value.removeLast(4) }
        guard !value.isEmpty, value.count <= 512 else { return nil }
        let components = value.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard components.allSatisfy({ component in
            guard !component.isEmpty, component != ".", component != "..", component.count <= 128 else { return false }
            return component.allSatisfy { character in
                character.isASCII && (character.isLetter || character.isNumber || character == "-" || character == "_" || character == ".")
            }
        }) else { return nil }
        return components.joined(separator: "/")
    }

}

/// The verified Git context of a signing request, when one can be determined.
public struct GitRequestContext: Codable, Hashable, Sendable {

    public let repository: GitRepository?
    public let host: String?
    public let operation: GitOperation

    public init(repository: GitRepository?, host: String?, operation: GitOperation) {
        self.repository = repository
        self.host = repository?.host ?? host
        self.operation = operation
    }

    public var displayRepository: String {
        repository?.displayName ?? host ?? ""
    }

}
