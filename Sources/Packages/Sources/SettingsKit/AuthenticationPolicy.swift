import Foundation
import SecretKit

/// Exemptions apply only to keys explicitly created with application-managed authentication.
public struct AuthenticationPolicy: Codable, Equatable, Sendable {

    /// Legacy read-operation switch. New builds use ``GitHubPolicy/protectedOperations`` instead.
    /// The value is still written so older builds keep requiring authentication when a rule is removed.
    public var allowGitReads = false
    public var programs: [TrustedProgram] = []
    public var github = GitHubPolicy()
    /// Initial choice in the authorization window. Zero means authorize only the current request.
    public var defaultAuthorizationDuration: TimeInterval = 0

    public init() {}

    public struct TrustedProgram: Codable, Equatable, Sendable, Identifiable {
        public var id: String { executablePath }
        public let name: String
        public let executablePath: String
        public let requirement: String

        public init(name: String, executablePath: String, requirement: String) {
            self.name = name
            self.executablePath = executablePath
            self.requirement = requirement
        }
    }

    private enum CodingKeys: String, CodingKey {
        case allowGitReads
        case programs
        case github
        case defaultAuthorizationDuration
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let programs = try container.decodeIfPresent([TrustedProgram].self, forKey: .programs) ?? []
        let legacyAllowGitReads = try container.decodeIfPresent(Bool.self, forKey: .allowGitReads) ?? false
        let decodedGitHub = try container.decodeIfPresent(GitHubPolicy.self, forKey: .github)
        var github = decodedGitHub ?? GitHubPolicy()
        if decodedGitHub == nil, legacyAllowGitReads {
            // Migration from the previous fork behavior: pull/fetch were exempt, push and signing were not.
            github.protectedOperations.remove(.fetch)
            github.protectedOperations.remove(.pull)
        }
        self.allowGitReads = legacyAllowGitReads
        self.programs = programs
        self.github = github
        self.defaultAuthorizationDuration = try container.decodeIfPresent(TimeInterval.self, forKey: .defaultAuthorizationDuration) ?? 0
    }

    /// Evaluates the policy for a verified Git request. Unverified requests never receive an exemption.
    public func authorization(
        for context: GitRequestContext?,
        verified: Bool,
        grants: [GitHubAuthorizationGrant],
        now: Date = .now,
        uptime: TimeInterval = ProcessInfo.processInfo.systemUptime
    ) -> GitAuthorization {
        guard verified else { return .authenticationRequired(.unverifiedConnection) }
        if let repository = context?.repository {
            if github.isWhitelisted(repository) {
                return .exempt(.whitelistedRepository)
            }
            if grants.contains(where: { $0.repository.isSameRepository(as: repository) && $0.isActive(now: now, uptime: uptime) }) {
                return .exempt(.temporaryGrant)
            }
        }
        guard let operation = context?.operation else {
            return .authenticationRequired(.unknownOperation)
        }
        guard operation != .unknown else {
            return .authenticationRequired(.unknownOperation)
        }
        guard github.requiresAuthentication(for: operation) else {
            return .exempt(.readOperation)
        }
        return .authenticationRequired(.protectedOperation)
    }

}

/// GitHub/Git authorization rules. Whitelisted repositories and temporary grants apply before operation rules.
public struct GitHubPolicy: Codable, Equatable, Sendable {

    /// Operations that still require authentication. `unknown` is always protected.
    public var protectedOperations: Set<GitOperation> = Set(GitOperation.allCases)
    /// Repositories that never require authentication, including for writes.
    public var repositories: [GitRepository] = []

    public init() {}

    public func requiresAuthentication(for operation: GitOperation) -> Bool {
        guard operation != .unknown else { return true }
        return protectedOperations.contains(operation)
    }

    public func isWhitelisted(_ repository: GitRepository) -> Bool {
        repositories.contains { $0.isSameRepository(as: repository) }
    }

    private enum CodingKeys: String, CodingKey {
        case protectedOperations
        case repositories
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.protectedOperations = try container.decodeIfPresent(Set<GitOperation>.self, forKey: .protectedOperations) ?? Set(GitOperation.allCases)
        self.repositories = try container.decodeIfPresent([GitRepository].self, forKey: .repositories) ?? []
    }

}

extension GitRepository {

    public func isSameRepository(as other: GitRepository) -> Bool {
        host.caseInsensitiveCompare(other.host) == .orderedSame && path.caseInsensitiveCompare(other.path) == .orderedSame
    }

}

/// The result of evaluating a verified Git request against the policy.
public enum GitAuthorization: Equatable, Sendable {

    case exempt(GitExemptionReason)
    case authenticationRequired(GitAuthenticationReason)

    public var isExempt: Bool {
        if case .exempt(_) = self { return true }
        return false
    }

    public var exemptionReason: GitExemptionReason? {
        if case .exempt(let reason) = self { return reason }
        return nil
    }

}

public enum GitExemptionReason: String, Codable, Equatable, Sendable {
    case readOperation = "read-operation"
    case whitelistedRepository = "whitelisted-repository"
    case temporaryGrant = "temporary-grant"
    case trustedProgram = "trusted-program"
}

public enum GitAuthenticationReason: String, Codable, Equatable, Sendable {
    case protectedOperation = "protected-operation"
    case unknownOperation = "unknown-operation"
    case unverifiedConnection = "unverified-connection"
}
