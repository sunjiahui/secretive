import Foundation
import CryptoKit
import OSLog
import SecretKit
import CertificateKit
import AppKit
import SSHProtocolKit
import SettingsKit

/// The `Agent` is an implementation of an SSH agent. It manages coordination and access between a socket, traces requests, notifies witnesses and passes requests to stores.
public final class Agent: Sendable {

    private let storeList: SecretStoreList
    private let authenticationHandler: AuthenticationHandler
    private let certificateStore: CertificateStore
    private let witness: SigningWitness?
    private let publicKeyWriter = OpenSSHPublicKeyWriter()
    private let signatureWriter = OpenSSHSignatureWriter()
    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "Agent")

    private let policyProvider: @MainActor @Sendable () throws -> AuthenticationPolicy
    private let grantsProvider: @MainActor @Sendable () throws -> [GitHubAuthorizationGrant]
    private let auditLog: AuthorizationAuditLog?

    /// Initializes an agent with a store list and a witness.
    /// - Parameters:
    ///   - storeList: The `SecretStoreList` to make available.
    ///   - witness: A witness to notify of requests.
    public init(
        storeList: SecretStoreList,
        certificateStore: CertificateStore,
        authenticationHandler: AuthenticationHandler,
        witness: SigningWitness? = nil,
        policyProvider: @escaping @MainActor @Sendable () throws -> AuthenticationPolicy = { try SettingsStore().loadAuthenticationPolicy() },
        grantsProvider: @escaping @MainActor @Sendable () throws -> [GitHubAuthorizationGrant] = { try SettingsStore().loadGitHubGrants() },
        auditLog: AuthorizationAuditLog? = nil
    ) {
        logger.debug("Agent is running")
        self.storeList = storeList
        self.certificateStore = certificateStore
        self.authenticationHandler = authenticationHandler
        self.witness = witness
        self.policyProvider = policyProvider
        self.grantsProvider = grantsProvider
        self.auditLog = auditLog
    }
    
}

extension Agent {

    public func handle(
        request: SSHAgent.Request,
        provenance: SigningRequestProvenance,
        hosts: [Data: String]?,
        authorizationSession: SigningAuthorizationSession? = nil
    ) async -> Data {
        logger.debug("Agent received request of type \(request.debugDescription)")
        // Depending on the launch context (such as after macOS update), the agent may need to reload secrets before acting
        await reloadSecretsIfNeccessary()
        var response = Data()
        do {
            switch request {
            case .requestIdentities:
                response.append(SSHAgent.Response.agentIdentitiesAnswer.data)
                response.append(await identities())
                logger.debug("Agent returned \(SSHAgent.Response.agentIdentitiesAnswer.debugDescription)")
            case .signRequest(let context):
                let target: SigningRequestTarget?
                switch context.dataToSign.decoded {
                case .sshConnection(let payload):
                    target = .connection(
                        .init(
                            username: payload.username,
                            hasSignature: payload.hasSignature,
                            publicKeyAlgorithm: payload.publicKeyAlgorithm,
                            publicKey: payload.publicKey,
                            hostKey: payload.hostKey,
                            host: hosts?[payload.hostKey]
                        )
                    )
                case .sshSig(let payload):
                    target = .signature(
                        .init(
                            namespace: payload.namespace,
                            hashAlgorithm: payload.hashAlgorithm,
                            hash: payload.hash
                        )
                    )
                default:
                    target = nil
                }
                _ = target
                response.append(SSHAgent.Response.agentSignResponse.data)
                response.append(try await sign(data: context.dataToSign.raw, keyBlob: context.keyBlob, provenance: provenance, target: target, hosts: hosts, authorizationSession: authorizationSession))
                logger.debug("Agent returned \(SSHAgent.Response.agentSignResponse.debugDescription)")
            case .protocolExtension(.openSSH(.sessionBind(let bind))):
                guard let authorizationSession, await authorizationSession.record(bind) else { throw BindingFailure() }
                response = SSHAgent.Response.agentSuccess.data
                logger.debug("Agent returned \(SSHAgent.Response.agentSuccess.debugDescription)")
            case .unknown(let value):
                logger.error("Agent received unknown request of type \(value).")
                throw UnhandledRequestError()
            default:
                logger.debug("Agent received valid request of type \(request.debugDescription), but not currently supported.")
                throw UnhandledRequestError()
            }
        } catch {
            response = SSHAgent.Response.agentFailure.data
            logger.debug("Agent returned \(SSHAgent.Response.agentFailure.debugDescription)")
        }
        return response.lengthAndData
    }

}

extension Agent {

    /// Lists the identities available for signing operations
    /// - Returns: An OpenSSH formatted Data payload listing the identities available for signing operations.
    func identities() async -> Data {
        let secrets = await storeList.allSecrets
        var count = 0
        var keyData = Data()

        for secret in secrets {
            let keyBlob = publicKeyWriter.data(secret: secret)
            keyData.append(keyBlob.lengthAndData)
            keyData.append(publicKeyWriter.comment(secret: secret).lengthAndData)
            count += 1
            for certificate in await certificateStore.certificates(for: secret) {
                keyData.append(certificate.data.lengthAndData)
                keyData.append(certificate.name.lengthAndData)
                count += 1
            }
        }
        logger.log("Agent enumerated \(count) identities")
        var countBigEndian = UInt32(count).bigEndian
        let countData = unsafe Data(bytes: &countBigEndian, count: MemoryLayout<UInt32>.size)
        return countData + keyData
    }

    /// Notifies witnesses of a pending signature request, and performs the signing operation if none object.
    /// - Parameters:
    ///   - data: The data to sign.
    ///   - provenance: A ``SecretKit.SigningRequestProvenance`` object describing the origin of the request.
    /// - Returns: An OpenSSH formatted Data payload containing the signed data response.
    func sign(
        data: Data,
        keyBlob: Data,
        provenance: SigningRequestProvenance,
        target: SigningRequestTarget?,
        hosts: [Data: String]? = nil,
        authorizationSession: SigningAuthorizationSession? = nil
    ) async throws -> Data {
        guard let (secret, store) = await secret(matching: keyBlob) else {
            let keyBlobHex = keyBlob.formatted(.hex())
            logger.debug("Agent did not have a key matching \(keyBlobHex)")
            throw NoMatchingKeyError()
        }
        logger.debug("Agent offering witness chance to object")
        do {
            try await witness?.speakNowOrForeverHoldYourPeace(forAccessTo: secret, from: store, by: provenance, target: target)
        } catch {
            logger.debug("Witness objected")
            throw error
        }
        logger.debug("Witness did not object")

        var resolvedHost: String?
        if case .connection(let payload) = target {
            resolvedHost = hosts?[payload.hostKey]
        }

        let policy: AuthenticationPolicy
        var policyReadFailed = false
        if secret.authenticationRequirement == .applicationManaged {
            do {
                policy = try await policyProvider()
            } catch {
                logger.error("Unable to read authentication exemptions; requiring authentication.")
                policy = AuthenticationPolicy()
                policyReadFailed = true
            }
        } else {
            policy = AuthenticationPolicy()
        }
        let grants = secret.authenticationRequirement == .applicationManaged ? ((try? await grantsProvider()) ?? []) : []
        let assessment = await authorizationSession?.assess(
            payload: data,
            keyBlob: keyBlob,
            policy: policy,
            grants: grants,
            resolvedHost: resolvedHost
        )
        let exempt = secret.authenticationRequirement == .applicationManaged && (assessment?.authorization.isExempt ?? false)
        // Only verified connection evidence may drive repository UI or repository-scoped choices.
        var gitContext = assessment?.verified == true ? assessment?.context : nil
        var auditContext = assessment?.context
        if gitContext == nil, case .signature(let payload) = target, payload.namespace == "git" {
            let signingContext = GitRequestContext(repository: nil, host: nil, operation: .commitSigning)
            gitContext = signingContext
            auditContext = signingContext
        }
        var request = SignatureRequest(secret: secret, provenance: provenance, target: target, gitContext: gitContext)
        // Every app-managed request gets the authorization window so the user can choose a duration.
        // Repository-scoped grants require verified Git context; otherwise the window offers key scope.
        request.requiresExplicitAuthorization = secret.authenticationRequirement == .applicationManaged
            && !exempt

        let newContext = AuthenticationContext(secret: secret, requests: [request])
        let authorizationDetail = secret.authenticationRequirement == .applicationManaged
            ? Self.authorizationDetail(
                for: assessment?.authorization,
                verified: assessment?.verified ?? false,
                policyReadFailed: policyReadFailed
            )
            : nil
        logger.debug("Application-managed authentication exemption: \(exempt)")
        do {
            let context = try await authenticationHandler.authenticatedContext(for: request, context: newContext, exempt: exempt)
            let result = try await store.sign(data: data, with: secret, for: provenance, target: target, context: context?.laContext)
            let signedData = signatureWriter.data(secret: secret, signature: result)
            try await witness?.witness(accessTo: secret, from: store, by: provenance, target: target, offerPersistence: secret.authenticationRequirement.required && !exempt)
            audit(
                secret: secret,
                keyBlob: keyBlob,
                provenance: provenance,
                context: auditContext,
                outcome: exempt ? .exempt : .authorized,
                reason: exempt
                    ? (assessment?.authorization.exemptionReason.flatMap(Self.auditReason(from:)) ?? .userApproved)
                    : (secret.authenticationRequirement == .applicationManaged ? .userApproved : .hardwareKey),
                detail: authorizationDetail
            )
            logger.debug("Agent signed request")
            return signedData
        } catch {
            audit(
                secret: secret,
                keyBlob: keyBlob,
                provenance: provenance,
                context: auditContext,
                outcome: error is CancellationError ? .denied : .failed,
                reason: error is CancellationError ? .userDenied : .signingFailed,
                detail: authorizationDetail
            )
            throw error
        }
    }

    private static func authorizationDetail(
        for authorization: GitAuthorization?,
        verified: Bool,
        policyReadFailed: Bool
    ) -> String? {
        var parts: [String] = []
        if let authorization {
            switch authorization {
            case .exempt(let reason):
                parts.append("exempt:\(reason.rawValue)")
            case .authenticationRequired(let reason):
                parts.append("required:\(reason.rawValue)")
            }
        }
        parts.append("verified:\(verified)")
        if policyReadFailed { parts.append("policy-read-failed") }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    private static func auditReason(from reason: GitExemptionReason) -> AuthorizationAuditReason {
        switch reason {
        case .readOperation: .readOperation
        case .whitelistedRepository: .whitelistedRepository
        case .temporaryGrant: .temporaryGrant
        case .trustedProgram: .trustedProgram
        }
    }

    private func audit(
        secret: AnySecret,
        keyBlob: Data,
        provenance: SigningRequestProvenance,
        context: GitRequestContext?,
        outcome: AuthorizationAuditOutcome,
        reason: AuthorizationAuditReason,
        detail: String? = nil
    ) {
        guard let auditLog else { return }
        let fingerprint = SHA256.hash(data: keyBlob).map { byte in
            let hex = String(byte, radix: 16)
            return hex.count == 1 ? "0\(hex)" : hex
        }.joined()
        let event = AuthorizationAuditEvent(
            repository: context?.repository,
            host: context?.host,
            operation: context?.operation,
            keyName: secret.name,
            keyFingerprint: fingerprint,
            origin: provenance.origin.displayName,
            outcome: outcome,
            reason: reason,
            detail: detail
        )
        auditLog.append(event)
    }

}

extension Agent {

    /// Gives any store with no loaded secrets a chance to reload.
    func reloadSecretsIfNeccessary() async {
        for store in await storeList.stores {
            if await store.secrets.isEmpty {
                let name = await store.name
                logger.debug("Store \(name, privacy: .public) has no loaded secrets. Reloading.")
                await store.reloadSecrets()
            }
        }
    }

    /// Finds a ``Secret`` matching a specified hash whos signature was requested.
    /// - Parameter hash: The hash to match against.
    /// - Returns: A ``Secret`` and the ``SecretStore`` containing it, if a match is found.
    func secret(matching hash: Data) async -> (AnySecret, AnySecretStore)? {
        await storeList.allSecretsWithStores.first {
            hash == publicKeyWriter.data(secret: $0.0)
        }
    }

}


extension Agent {

    struct NoMatchingKeyError: Error {}
    struct UnhandledRequestError: Error {}
    struct BindingFailure: Error {}

}

extension SSHAgent.Response {

    var data: Data {
        var raw = self.rawValue
        return unsafe Data(bytes: &raw, count: MemoryLayout<UInt8>.size)
    }

}
