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
    @State private var selectedDuration: TimeInterval = 0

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
            if let policy = try? settingsStore.loadAuthenticationPolicy() {
                selectedDuration = policy.defaultAuthorizationDuration
            }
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
                    VStack(alignment: .trailing, spacing: 8) {
                        if first.requiresExplicitAuthorization {
                            HStack(spacing: 8) {
                                Picker("Authorization duration", selection: $selectedDuration) {
                                    Text("Ask every time").tag(TimeInterval(0))
                                    ForEach(Self.durationOptions, id: \.self) { seconds in
                                        Text(durationLabel(seconds)).tag(seconds)
                                    }
                                }
                                .labelsHidden()
                                .pickerStyle(.menu)
                                .frame(width: 150)
                                Button("Authorize") {
                                    Task { await authorize(requests, duration: selectedDuration > 0 ? selectedDuration : nil) }
                                }
                                .buttonBorderShape(.capsule)
                                .primaryButton()
                            }
                            Text(scopeDescription(first))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.trailing)
                                .frame(maxWidth: 240, alignment: .trailing)
                            if let repository = first.gitContext?.repository {
                                Button("Always allow this repository") {
                                    Task { await whitelist(requests, repository: repository) }
                                }
                                .buttonStyle(.link)
                                Text(verbatim: repository.displayName)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        } else {
                            Button(.pendingRequestsReviewBatchButton) {
                                Task { await authorize(requests, duration: nil) }
                            }
                            .buttonBorderShape(.capsule)
                            .primaryButton()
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

    private func scopeDescription(_ request: SignatureRequest) -> String {
        guard selectedDuration > 0 else {
            return String(localized: "pending_requests_scope_once")
        }
        let duration = durationLabel(selectedDuration)
        if let repository = request.gitContext?.repository {
            return String(localized: "Repository \(repository.displayName) will be authorized for \(duration).")
        }
        return String(localized: "Key \(request.secret.name) will be authorized for \(duration).")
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
            if let duration, duration > 0 {
                let clamped = min(max(duration, 60), 24 * 60 * 60)
                if let repository = first.gitContext?.repository {
                    try settingsStore.grantGitHubRepository(repository, for: duration)
                    audit(
                        request: first,
                        repository: repository,
                        outcome: .grantCreated,
                        reason: .grantCreated,
                        duration: clamped
                    )
                } else {
                    authenticationHandler.rememberAuthentication(secret: first.secret, forDuration: clamped)
                    audit(
                        request: first,
                        repository: nil,
                        outcome: .grantCreated,
                        reason: .keyGrant,
                        duration: clamped
                    )
                }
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
        repository: GitRepository?,
        outcome: AuthorizationAuditOutcome,
        reason: AuthorizationAuditReason,
        duration: TimeInterval?
    ) {
        let event = AuthorizationAuditEvent(
            repository: repository,
            host: repository?.host ?? request.gitContext?.host,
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
    func rememberAuthentication<SecretType>(secret: SecretType, forDuration duration: TimeInterval) where SecretType : Secret {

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
