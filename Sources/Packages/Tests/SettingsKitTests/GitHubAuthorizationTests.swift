import Foundation
import Testing
import SettingsKit
import SecretKit

@Suite struct GitHubAuthorizationTests {

    private let github = GitRepository(host: "github.com", path: "owner/repo")!

    // MARK: Parsing

    @Test(arguments: [
        (["ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-receive-pack", "'owner/repo.git'"], "github.com", "owner/repo", GitOperation.push),
        (["ssh", "git@github.com", "git-receive-pack 'owner/repo.git'"], "github.com", "owner/repo", GitOperation.push),
        (["ssh", "-p", "443", "git@ssh.github.com", "git-upload-pack '/owner/repo.git'"], "github.com", "owner/repo", GitOperation.fetch),
        (["ssh", "-oStrictHostKeyChecking=yes", "-T", "git@github.com"], "github.com", nil, nil),
    ]) func parsesSSHInvocation(
        arguments: [String],
        host: String,
        path: String?,
        operation: GitOperation?
    ) {
        let invocation = GitSSHInvocation.parse(arguments)
        #expect(invocation?.host == host)
        #expect(invocation?.repositoryPath == path)
        #expect(invocation?.operation == operation)
    }

    @Test func parsesSSHURLInvocation() {
        let invocation = GitSSHInvocation.parse(["ssh", "ssh://git@github.com/owner/repo.git", "git-receive-pack"])
        #expect(invocation?.host == "github.com")
        #expect(invocation?.repositoryPath == "owner/repo")
        #expect(invocation?.operation == .push)
    }

    @Test func rejectsUnknownSSHOptions() {
        #expect(GitSSHInvocation.parse(["ssh", "-Q", "cipher", "git@github.com", "git-receive-pack 'owner/repo'"])?.host == "github.com")
        #expect(GitSSHInvocation.parse([]) == nil)
    }

    @Test func rejectsShellInjectionInRemoteCommand() {
        let invocation = GitSSHInvocation.parse(["ssh", "git@github.com", "git-receive-pack 'owner/repo'; git-receive-pack 'victim/repo'"])
        #expect(invocation?.operation == .push)
        #expect(invocation?.repositoryPath == nil)
    }

    @Test(arguments: [
        (["git", "push"], GitOperation.push),
        (["git", "fetch", "origin"], GitOperation.fetch),
        (["git", "-C", "/tmp/repo", "pull", "--rebase"], GitOperation.pull),
        (["git", "clone", "git@github.com:owner/repo.git"], GitOperation.clone),
        (["git", "ls-remote", "origin"], GitOperation.lsRemote),
        (["git", "commit", "-m", "hello"], GitOperation.commitSigning),
        (["git", "checkout", "main"], GitOperation.checkout),
        (["git", "status"], GitOperation.unknown),
    ]) func parsesGitOperations(arguments: [String], operation: GitOperation) {
        #expect(GitCommandParser.operation(from: arguments) == operation)
    }

    @Test func rejectsAliasesAndUnknownGlobalOptions() {
        #expect(GitCommandParser.operation(from: ["git", "-c", "alias.f=fetch", "f"]) == .unknown)
        #expect(GitCommandParser.operation(from: ["git", "--unknown", "fetch"]) == nil)
        #expect(!GitReadCommand.matches(["git", "push"]))
        #expect(GitReadCommand.matches(["git", "fetch"]))
    }

    @Test func resolvesOutermostReadOperation() {
        #expect(GitOperationResolver.resolve(remote: .fetch, local: [.fetch, .pull]) == .pull)
        #expect(GitOperationResolver.resolve(remote: .fetch, local: [.fetch, .clone, .pull]) == .pull)
        #expect(GitOperationResolver.resolve(remote: .fetch, local: [.fetch, .clone]) == .clone)
        #expect(GitOperationResolver.resolve(remote: .fetch, local: [.lsRemote]) == .lsRemote)
        #expect(GitOperationResolver.resolve(remote: .fetch, local: []) == .fetch)
        #expect(GitOperationResolver.resolve(remote: .push, local: [.pull]) == .push)
        #expect(GitOperationResolver.resolve(remote: nil, local: [.commitSigning, .unknown]) == .commitSigning)
        #expect(GitOperationResolver.resolve(remote: nil, local: []) == .unknown)
    }

    @Test func parsesRepositoryInput() {
        #expect(GitRepository.parse("owner/repo") == github)
        #expect(GitRepository.parse("github.com/owner/repo.git") == github)
        #expect(GitRepository.parse("git@github.com:owner/repo.git") == github)
        #expect(GitRepository.parse("https://github.com/owner/repo") == github)
        #expect(GitRepository.parse("ssh://git@github.com/owner/repo.git") == github)
        #expect(GitRepository.parse("not a repository") == nil)
        #expect(GitRepository.parse("github.com/../repo") == nil)
    }

    // MARK: Policy

    @Test func defaultPolicyRequiresAuthentication() {
        let policy = AuthenticationPolicy()
        let context = GitRequestContext(repository: github, host: "github.com", operation: .fetch)
        #expect(policy.authorization(for: context, verified: true, grants: []) == .authenticationRequired(.protectedOperation))
    }

    @Test func readsCanBeExemptedIndividually() {
        var policy = AuthenticationPolicy()
        policy.github.protectedOperations.remove(.fetch)
        policy.github.protectedOperations.remove(.pull)

        let read = GitRequestContext(repository: github, host: "github.com", operation: .fetch)
        let push = GitRequestContext(repository: github, host: "github.com", operation: .push)
        #expect(policy.authorization(for: read, verified: true, grants: []) == .exempt(.readOperation))
        #expect(policy.authorization(for: push, verified: true, grants: []) == .authenticationRequired(.protectedOperation))
    }

    @Test func whitelistExemptsWrites() {
        var policy = AuthenticationPolicy()
        policy.github.repositories = [github]
        let push = GitRequestContext(repository: github, host: "github.com", operation: .push)
        #expect(policy.authorization(for: push, verified: true, grants: []) == .exempt(.whitelistedRepository))
    }

    @Test func temporaryGrantExemptsUntilExpiry() {
        let policy = AuthenticationPolicy()
        let grant = GitHubAuthorizationGrant(
            repository: github,
            grantedAt: Date(timeIntervalSince1970: 1_000),
            duration: 600
        )
        let push = GitRequestContext(repository: github, host: "github.com", operation: .push)
        #expect(policy.authorization(
            for: push,
            verified: true,
            grants: [grant],
            now: Date(timeIntervalSince1970: 1_200),
            uptime: 0
        ) == .exempt(.temporaryGrant))
        #expect(policy.authorization(
            for: push,
            verified: true,
            grants: [grant],
            now: Date(timeIntervalSince1970: 1_700),
            uptime: 0
        ) == .authenticationRequired(.protectedOperation))
        #expect(policy.authorization(
            for: push,
            verified: true,
            grants: [grant],
            now: Date(timeIntervalSince1970: 1_200),
            uptime: grant.monotonicDeadline + 1
        ) == .authenticationRequired(.protectedOperation))
    }

    @Test func grantDoesNotApplyToOtherRepositories() {
        let policy = AuthenticationPolicy()
        let grant = GitHubAuthorizationGrant(repository: github, duration: 600)
        let other = GitRequestContext(
            repository: GitRepository(host: "github.com", path: "other/repo"),
            host: "github.com",
            operation: .push
        )
        #expect(policy.authorization(for: other, verified: true, grants: [grant]) == .authenticationRequired(.protectedOperation))
    }

    @Test func unverifiedRequestsAreNeverExempt() {
        var policy = AuthenticationPolicy()
        policy.github.repositories = [github]
        policy.github.protectedOperations.remove(.fetch)
        let push = GitRequestContext(repository: github, host: "github.com", operation: .push)
        let fetch = GitRequestContext(repository: github, host: "github.com", operation: .fetch)
        #expect(policy.authorization(for: push, verified: false, grants: []) == .authenticationRequired(.unverifiedConnection))
        #expect(policy.authorization(for: fetch, verified: false, grants: []) == .authenticationRequired(.unverifiedConnection))
    }

    @Test func unknownOperationsStayProtected() {
        var policy = AuthenticationPolicy()
        policy.github.protectedOperations = []
        let context = GitRequestContext(repository: github, host: "github.com", operation: .unknown)
        #expect(policy.authorization(for: context, verified: true, grants: []) == .authenticationRequired(.unknownOperation))
    }

    // MARK: Compatibility

    @Test func migratesLegacyReadSwitch() throws {
        let legacy = Data(#"{"allowGitReads":true,"programs":[]}"#.utf8)
        let policy = try JSONDecoder().decode(AuthenticationPolicy.self, from: legacy)
        #expect(policy.allowGitReads)
        #expect(!policy.github.requiresAuthentication(for: .fetch))
        #expect(!policy.github.requiresAuthentication(for: .pull))
        #expect(policy.github.requiresAuthentication(for: .push))
        #expect(policy.github.requiresAuthentication(for: .commitSigning))
        #expect(policy.defaultAuthorizationDuration == 0)
    }

    @Test func policyRoundTrips() throws {
        var policy = AuthenticationPolicy()
        policy.github.protectedOperations.remove(.fetch)
        policy.github.repositories = [github]
        policy.defaultAuthorizationDuration = 10 * 60
        let decoded = try JSONDecoder().decode(AuthenticationPolicy.self, from: JSONEncoder().encode(policy))
        #expect(decoded == policy)
        #expect(decoded.defaultAuthorizationDuration == 10 * 60)
    }


    // MARK: Audit

    @Test func auditLogAppendsAndReadsNewestFirst() throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("secretive-audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let log = AuthorizationAuditLog(fileURL: url)
        let repository = github
        log.append(AuthorizationAuditEvent(
            repository: repository,
            host: "github.com",
            operation: .fetch,
            keyName: "Test",
            origin: "Terminal",
            outcome: .exempt,
            reason: .readOperation
        ))
        log.append(AuthorizationAuditEvent(
            repository: repository,
            host: "github.com",
            operation: .push,
            keyName: "Test",
            origin: "Terminal",
            outcome: .authorized,
            reason: .userApproved
        ))
        let events = log.recentEvents(limit: 10)
        #expect(events.count == 2)
        #expect(events.first?.outcome == .authorized)
        #expect(events.first?.repository == repository)
        #expect(events.last?.outcome == .exempt)
        #expect(log.exists)
        log.removeAll()
        #expect(log.recentEvents().isEmpty)
    }

}
