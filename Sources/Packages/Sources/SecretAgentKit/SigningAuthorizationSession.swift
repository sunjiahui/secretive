import Foundation
import Darwin
import Security
import SettingsKit
import SSHProtocolKit
import SecretKit

/// Fresh, bounded authorization evidence for one socket. Descriptive UI provenance is not an authorization token.
@MainActor public final class SigningAuthorizationSession {

    private let fileHandle: FileHandle
    private let initialPeer: ProcessIdentity?
    private var binding = SSHAuthenticationBinding()

    init(fileHandle: FileHandle) {
        self.fileHandle = fileHandle
        self.initialPeer = ProcessIdentity(pid: fileHandle.pidOfConnectedProcess)
    }

    func record(_ context: SSHAgent.ProtocolExtension.OpenSSHExtension.SessionBindContext) -> Bool {
        binding.record(hostKey: context.hostKeyBlob, sessionID: context.sessionID, forwarding: context.forwarding)
    }

    struct Assessment: Sendable {
        let context: GitRequestContext?
        let verified: Bool
        let authorization: GitAuthorization
    }

    /// Resolves the repository and operation from the verified `ssh` peer, then evaluates the policy.
    /// Trusted-program exemptions keep their previous all-request behavior.
    func assess(
        payload: Data,
        keyBlob: Data,
        policy: AuthenticationPolicy,
        grants: [GitHubAuthorizationGrant],
        resolvedHost: String?
    ) -> Assessment {
        let unavailable = Assessment(
            context: nil,
            verified: false,
            authorization: .authenticationRequired(.unverifiedConnection)
        )
        guard let initialPeer, fileHandle.pidOfConnectedProcess == initialPeer.pid,
              let peer = ProcessIdentity(pid: initialPeer.pid), peer.uid == geteuid(),
              peer.sameProcess(as: initialPeer),
              let chain = processChain(from: peer) else { return unavailable }

        for program in policy.programs {
            if chain.contains(where: { $0.path == program.executablePath && $0.satisfies(program.requirement) }) {
                guard chain.allSatisfy({ $0.isCurrent }) else { return unavailable }
                return Assessment(
                    context: gitContext(for: peer, chain: chain, resolvedHost: resolvedHost),
                    verified: false,
                    authorization: .exempt(.trustedProgram)
                )
            }
        }

        // A forwarded request still has a local ssh -> Terminal ancestry. It needs connection evidence too.
        let peerName = URL(fileURLWithPath: peer.path).lastPathComponent
        let sshNames: Set<String> = ["ssh", "sshd", "sshd-session"]
        let isSSHPeer = sshNames.contains(peerName)
        let bindingPermits = binding.permits(payload: payload, keyBlob: keyBlob)
        if isSSHPeer || binding.hasBindingAttempt {
            guard peer.path == "/usr/bin/ssh", peer.satisfies("anchor apple"), bindingPermits else {
                return unavailable
            }
        } else if chain.contains(where: { sshNames.contains(URL(fileURLWithPath: $0.path).lastPathComponent) }) {
            return unavailable
        }

        guard isSSHPeer, let context = gitContext(for: peer, chain: chain, resolvedHost: resolvedHost) else {
            return Assessment(context: nil, verified: false, authorization: .authenticationRequired(.unverifiedConnection))
        }
        guard bindingPermits, chain.allSatisfy({ $0.isCurrent }) else {
            return Assessment(context: context, verified: false, authorization: .authenticationRequired(.unverifiedConnection))
        }
        return Assessment(
            context: context,
            verified: true,
            authorization: policy.authorization(for: context, verified: true, grants: grants)
        )
    }

    private func gitContext(for peer: ProcessIdentity, chain: [ProcessIdentity], resolvedHost: String?) -> GitRequestContext? {
        guard let arguments = peer.arguments, let invocation = GitSSHInvocation.parse(arguments) else { return nil }
        let host = normalizedHost(resolvedHost) ?? invocation.host
        let repository = host.flatMap { host in
            invocation.repositoryPath.flatMap { GitRepository(host: host, path: $0) }
        }
        let operation = GitOperationResolver.resolve(remote: invocation.operation, local: localGitOperations(in: chain))
        return GitRequestContext(repository: repository, host: host, operation: operation)
    }

    private func localGitOperations(in chain: [ProcessIdentity]) -> [GitOperation] {
        // The remote command is the authorization evidence. Local Git argv is only used to label reads
        // more precisely (pull, clone, ls-remote), so any Git client using the verified system ssh works.
        chain.compactMap { process in
            guard URL(fileURLWithPath: process.path).lastPathComponent == "git",
                  let arguments = process.arguments else { return nil }
            return GitCommandParser.operation(from: arguments)
        }
    }

    private func normalizedHost(_ raw: String?) -> String? {
        guard var host = raw?.split(separator: ",").first.map(String.init) else { return nil }
        host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if host.hasPrefix("["), let closing = host.firstIndex(of: "]") {
            host = String(host[host.index(after: host.startIndex)..<closing])
        } else if let colon = host.lastIndex(of: ":"),
                  host[host.index(after: colon)...].isEmpty == false,
                  host[host.index(after: colon)...].allSatisfy(\.isNumber) {
            host = String(host[..<colon])
        }
        return GitRepository(host: host, path: "probe")?.host
    }

    private func processChain(from peer: ProcessIdentity) -> [ProcessIdentity]? {
        var chain = [peer]
        var seen: Set<Int32> = [peer.pid]
        for _ in 0..<31 {
            guard let last = chain.last else { return nil }
            if last.parentPID <= 1 { return chain }
            guard seen.insert(last.parentPID).inserted,
                  let parent = ProcessIdentity(pid: last.parentPID),
                  last.isCurrent else { return nil }
            chain.append(parent)
        }
        return nil
    }
}

private struct ProcessIdentity {
    let pid: Int32
    let parentPID: Int32
    let uid: UInt32
    let path: String
    let startSeconds: UInt64
    let startMicroseconds: UInt64

    init?(pid: Int32) {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = MemoryLayout<proc_bsdinfo>.size
        guard unsafe proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(size)) == size else { return nil }
        // libproc's maximum is 4 * MAXPATHLEN; the compound C macro may not be imported into Swift.
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = unsafe proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0, let end = buffer.firstIndex(of: 0),
              let path = String(bytes: buffer[..<end], encoding: .utf8), path.hasPrefix("/") else { return nil }
        self.pid = pid
        self.parentPID = Int32(info.pbi_ppid)
        self.uid = info.pbi_uid
        self.path = URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
        self.startSeconds = info.pbi_start_tvsec
        self.startMicroseconds = info.pbi_start_tvusec
    }

    func sameProcess(as other: Self) -> Bool {
        pid == other.pid && uid == other.uid && path == other.path
            && startSeconds == other.startSeconds && startMicroseconds == other.startMicroseconds
    }

    var isCurrent: Bool {
        guard let current = Self(pid: pid) else { return false }
        return sameProcess(as: current) && parentPID == current.parentPID
    }

    func satisfies(_ text: String) -> Bool {
        guard isCurrent else { return false }
        var requirement: SecRequirement?
        guard unsafe SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        var code: SecCode?
        let attributes = [kSecGuestAttributePid: pid] as CFDictionary
        guard unsafe SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code, SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return false }
        return isCurrent
    }

    var arguments: [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = ProcessArguments.maximumBytes
        var buffer = [UInt8](repeating: 0, count: size)
        guard unsafe sysctl(&mib, UInt32(mib.count), &buffer, &size, nil, 0) == 0,
              size > 0, size <= buffer.count else { return nil }
        return ProcessArguments.decode(Array(buffer.prefix(size)))
    }
}
