import SwiftUI
import SecretKit
import SecretAgentKit
import SmartCardSecretKit
import Common
import ApplicationServices
import SettingsKit

struct PendingRequestsView: View {

    private let authenticationHandler: any AuthenticationHandlerProtocol
    @Environment(\.dismissWindow) var dismiss
    @Environment(\.settingsStore) var settingsStore
    @State private var errorText: String?

    init(authenticationHandler: some AuthenticationHandlerProtocol) {
        self.authenticationHandler = authenticationHandler
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(.pendingRequestDescription)
                ForEach(Array(authenticationHandler.batchableRequests.enumerated()), id: \.offset) { group in
                    groupView(group.element)
                }
                if let errorText {
                    Text(verbatim: errorText)
                        .foregroundStyle(.red)
                }
            }
        }
        .safeAreaPadding(20)
        .frame(minWidth: 560)
        .onChange(of: authenticationHandler.batchableRequests) { _, requests in
            if requests.isEmpty {
                dismiss()
            }
        }
        .onAppear {
            guard settingsStore.showDockItemWithPendingRequestsScreen else { return }
            var process = ProcessSerialNumber(highLongOfPSN: 0, lowLongOfPSN: UInt32(kCurrentProcess))
            unsafe TransformProcessType(&process, ProcessApplicationTransformState(kProcessTransformToForegroundApplication))
            NSApplication.shared.dockTile.showsApplicationBadge = true
            NSApplication.shared.dockTile.display()
            NSApplication.shared.requestUserAttention(.criticalRequest)
        }
        .onDisappear {
            authenticationHandler.denyAllExplicitRequests()
            guard settingsStore.showDockItemWithPendingRequestsScreen else { return }
            var process = ProcessSerialNumber(highLongOfPSN: 0, lowLongOfPSN: UInt32(kCurrentProcess))
            unsafe TransformProcessType(&process, ProcessApplicationTransformState(kProcessTransformToBackgroundApplication))
        }
    }

    @ViewBuilder
    private func groupView(_ requests: [SignatureRequest]) -> some View {
        if let first = requests.first {
            MultilineInfoView {
                HStack(alignment: .top) {
                    HStack(alignment: .top) {
                        if let iconURL = first.provenance.origin.iconURL {
                            Image(nsImage: .init(byReferencing: iconURL))
                                .resizable()
                                .aspectRatio(contentMode: .fit)
                                .frame(width: 50)
                        } else {
                            Image(systemName: "app.grid")
                                .resizable()
                                .aspectRatio(contentMode: .fit)
                                .fontWeight(.regular)
                                .frame(width: 50)
                        }
                        VStack(alignment: .leading) {
                            Text(first.provenance.origin.displayName)
                                .font(.subheadline)
                            Text(first.secret.name)
                                .font(.headline)
                            targetDescription(first)
                            if let gitContext = first.gitContext {
                                Text(verbatim: gitDescription(gitContext))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 6) {
                        if first.requiresExplicitAuthorization {
                            Button("Allow once") {
                                Task { await authorize(requests, duration: nil) }
                            }
                            .buttonBorderShape(.capsule)
                            .primaryButton()
                        } else {
                            Button(.pendingRequestsReviewBatchButton) {
                                Task { await authorize(requests, duration: nil) }
                            }
                            .buttonBorderShape(.capsule)
                            .primaryButton()
                        }
                        if first.requiresExplicitAuthorization, let repository = first.gitContext?.repository {
                            Menu {
                                ForEach(Self.durationOptions, id: \.self) { seconds in
                                    Button(durationLabel(seconds)) {
                                        Task { await authorize(requests, duration: seconds) }
                                    }
                                }
                            } label: {
                                Text("Allow for…")
                            }
                            .menuStyle(.borderlessButton)
                            Button("Always allow this repository") {
                                Task { await whitelist(requests, repository: repository) }
                            }
                            .buttonStyle(.link)
                            Text(verbatim: repository.displayName)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Button("Deny") {
                            authenticationHandler.deny(Set(requests))
                        }
                        .buttonStyle(.link)
                    }
                }
            } items: {
                ForEach(Array(requests.enumerated()), id: \.offset) { pending in
                    HStack {
                        Text(pending.element.provenance.date.formatted())
                        Spacer()
                        Button(.pendingRequestsReviewSingleButton) {
                            Task { await authorize([pending.element], duration: nil) }
                        }
                        .buttonBorderShape(.capsule)
                        .normalButton()
                        Button("Deny") {
                            authenticationHandler.deny([pending.element])
                        }
                        .buttonStyle(.link)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func targetDescription(_ request: SignatureRequest) -> some View {
        switch request.target {
        case .connection(let payload):
            if let host = payload.host {
                Text(.authContextConnectingToUsernameAndHost(username: payload.username, host: host))
                    .font(.caption2)
            } else {
                Text(.authContextConnectingToUnknownHost)
                    .font(.caption2)
            }
        case .signature(let payload):
            Text(.authContextSigningForNamespace(namespace: payload.namespace))
                .font(.caption2)
        default:
            EmptyView()
        }
    }

    private func gitDescription(_ context: GitRequestContext) -> String {
        let operation = operationLabel(context.operation)
        guard let repository = context.repository?.displayName ?? context.host else {
            return operation
        }
        return "\(repository) · \(operation)"
    }

    private func operationLabel(_ operation: GitOperation) -> String {
        switch operation {
        case .push:
            String(localized: "git_operation_push")
        case .fetch:
            String(localized: "git_operation_fetch")
        case .pull:
            String(localized: "git_operation_pull")
        case .clone:
            String(localized: "git_operation_clone")
        case .lsRemote:
            String(localized: "git_operation_ls_remote")
        case .commitSigning:
            String(localized: "git_operation_commit_signing")
        case .checkout:
            String(localized: "git_operation_checkout")
        case .unknown:
            String(localized: "git_operation_unknown")
        }
    }

    private func durationLabel(_ seconds: TimeInterval) -> String {
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        formatter.allowedUnits = [.minute, .hour]
        formatter.maximumUnitCount = 1
        return formatter.string(from: seconds) ?? "\(Int(seconds / 60)) min"
    }

    private func authorize(_ requests: [SignatureRequest], duration: TimeInterval?) async {
        errorText = nil
        guard let first = requests.first else { return }
        do {
            let success = try await authenticationHandler.requestAuthentication(for: Set(requests))
            guard success else {
                if authenticationHandler.batchableRequests.isEmpty {
                    dismiss()
                }
                return
            }
            if let duration, let repository = first.gitContext?.repository {
                try settingsStore.grantGitHubRepository(repository, for: duration)
                audit(
                    request: first,
                    repository: repository,
                    outcome: .grantCreated,
                    reason: .grantCreated,
                    duration: min(max(duration, 60), 24 * 60 * 60)
                )
            }
            if authenticationHandler.batchableRequests.isEmpty {
                dismiss()
            }
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func whitelist(_ requests: [SignatureRequest], repository: GitRepository) async {
        errorText = nil
        guard let first = requests.first else { return }
        do {
            let success = try await authenticationHandler.requestAuthentication(for: Set(requests))
            guard success else {
                if authenticationHandler.batchableRequests.isEmpty {
                    dismiss()
                }
                return
            }
            var policy = try settingsStore.loadAuthenticationPolicy()
            if !policy.github.isWhitelisted(repository) {
                policy.github.repositories.append(repository)
                try settingsStore.saveAuthenticationPolicy(policy)
            }
            audit(request: first, repository: repository, outcome: .policyChanged, reason: .whitelistedRepository, duration: nil)
            if authenticationHandler.batchableRequests.isEmpty {
                dismiss()
            }
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func audit(
        request: SignatureRequest,
        repository: GitRepository,
        outcome: AuthorizationAuditOutcome,
        reason: AuthorizationAuditReason,
        duration: TimeInterval?
    ) {
        let event = AuthorizationAuditEvent(
            repository: repository,
            host: repository.host,
            operation: request.gitContext?.operation,
            keyName: request.secret.name,
            origin: request.provenance.origin.displayName,
            outcome: outcome,
            reason: reason,
            duration: duration
        )
        AuthorizationAuditLog.default.append(event)
    }

    private static let durationOptions: [TimeInterval] = [
        5 * 60, 10 * 60, 30 * 60, 60 * 60,
    ]

}

private struct TestHandler: AuthenticationHandlerProtocol {

    var batchableRequests: [[SignatureRequest]] = []

    func requestAuthentication(for requests: Set<SignatureRequest>) async throws -> Bool {
        false
    }

    func persistAuthentication<SecretType>(secret: SecretType, forDuration duration: TimeInterval) async throws where SecretType : Secret {

    }

    func setPendingRequestHandler(_ handler: @escaping () async throws -> Void) {

    }

    func authenticatedContext(for request: SignatureRequest, context: any AuthenticationContextProtocol) async throws -> (any AuthenticationContextProtocol)? {
        nil
    }

    func deny(_ requests: Set<SignatureRequest>) {
    }

    func denyAllExplicitRequests() {
    }

}

#Preview {
    PendingRequestsView(authenticationHandler: TestHandler())
        .frame(minWidth: 600, minHeight: 500)
}
