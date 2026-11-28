import Foundation
import Security
import SecretKit

/// A short-lived authorization for one repository. Grants are stored in the shared Keychain so the
/// settings app can display and revoke them, and so they survive a SecretAgent relaunch.
public struct GitHubAuthorizationGrant: Codable, Equatable, Sendable {

    public let repository: GitRepository
    public let grantedAt: Date
    public let expiresAt: Date
    public let duration: TimeInterval
    /// A monotonic deadline used to reject wall-clock rollback while this boot is active.
    public let monotonicDeadline: TimeInterval

    public init(repository: GitRepository, grantedAt: Date = .now, duration: TimeInterval) {
        self.repository = repository
        self.grantedAt = grantedAt
        self.duration = duration
        self.expiresAt = grantedAt.addingTimeInterval(duration)
        self.monotonicDeadline = ProcessInfo.processInfo.systemUptime + duration
    }

    public func isActive(now: Date = .now, uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        now < expiresAt && uptime < monotonicDeadline
    }

    public var remainingDuration: TimeInterval {
        max(0, expiresAt.timeIntervalSinceNow)
    }

}

extension SettingsStore {

    /// Read on every application-managed signature so removing a whitelist entry or grant takes effect immediately.
    public func loadAuthenticationPolicy() throws -> AuthenticationPolicy {
        try loadKeychainValue(account: Constants.policyAccount, as: AuthenticationPolicy.self) ?? AuthenticationPolicy()
    }

    /// Atomic replacement of the complete policy, with visible errors rather than a silent save failure.
    public func saveAuthenticationPolicy(_ policy: AuthenticationPolicy) throws {
        try saveKeychainValue(account: Constants.policyAccount, value: policy)
    }

    public func loadGitHubGrants() throws -> [GitHubAuthorizationGrant] {
        try loadKeychainValue(account: Constants.grantsAccount, as: [GitHubAuthorizationGrant].self) ?? []
    }

    public func saveGitHubGrants(_ grants: [GitHubAuthorizationGrant]) throws {
        try saveKeychainValue(account: Constants.grantsAccount, value: grants)
    }

    /// Creates or replaces a repository grant. Durations are clamped to a short, useful range.
    @discardableResult
    public func grantGitHubRepository(_ repository: GitRepository, for duration: TimeInterval) throws -> GitHubAuthorizationGrant {
        let clamped = min(max(duration, 60), 24 * 60 * 60)
        let grant = GitHubAuthorizationGrant(repository: repository, duration: clamped)
        var grants = try loadGitHubGrants().filter { $0.isActive() }
        grants.removeAll { $0.repository.isSameRepository(as: repository) }
        grants.append(grant)
        try saveGitHubGrants(grants)
        return grant
    }

    public func revokeGitHubGrant(for repository: GitRepository) throws {
        let grants = try loadGitHubGrants().filter { !$0.repository.isSameRepository(as: repository) }
        try saveGitHubGrants(grants)
    }

    public func activeGitHubGrants(now: Date = .now, uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) throws -> [GitHubAuthorizationGrant] {
        try loadGitHubGrants()
            .filter { $0.isActive(now: now, uptime: uptime) }
            .sorted { $0.expiresAt < $1.expiresAt }
    }

    private func loadKeychainValue<Value: Decodable>(account: String, as type: Value.Type) throws -> Value? {
        var query = keychainQuery(account: account)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw PolicyStoreError(status: status)
        }
        return try JSONDecoder().decode(type, from: data)
    }

    private func saveKeychainValue<Value: Encodable>(account: String, value: Value) throws {
        let data = try JSONEncoder().encode(value)
        let status = SecItemUpdate(keychainQuery(account: account) as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound {
            var attributes = keychainQuery(account: account)
            attributes[kSecValueData] = data
            attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let inserted = SecItemAdd(attributes as CFDictionary, nil)
            guard inserted == errSecSuccess else { throw PolicyStoreError(status: inserted) }
        } else if status != errSecSuccess {
            throw PolicyStoreError(status: status)
        }
    }

    private func keychainQuery(account: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword,
         kSecAttrService: Constants.keyTag,
         kSecAttrAccount: account,
         kSecUseDataProtectionKeychain: true]
    }

    private struct PolicyStoreError: LocalizedError {
        let status: OSStatus
        var errorDescription: String? { "Unable to access authentication settings (\(status))." }
    }
}

extension SettingsStore.Constants {

    static let policyAccount = "AuthenticationPolicy.v1"
    static let grantsAccount = "GitHubAuthorizationGrants.v1"

}
