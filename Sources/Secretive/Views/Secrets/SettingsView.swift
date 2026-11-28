import SwiftUI
import SettingsKit
import SecretKit
import AppKit

struct SettingsView: View {

    enum TabID: Hashable {
        case agent
        case exemptions
        case github
        case audit
    }

    @Environment(\.settingsStore) var settingsStore
    @State var selection: TabID = .agent

    @State private var policy = AuthenticationPolicy()
    @State private var selectedProgram: String?
    @State private var loaded = false
    @State private var errorText: String?
    @State private var newRepository = ""
    @State private var grants: [GitHubAuthorizationGrant] = []
    @State private var auditEvents: [AuthorizationAuditEvent] = []

    var body: some View {
        @Bindable var settingsStore = settingsStore
        NavigationSplitView {
            List(selection: $selection) {
                NavigationLink(.settingsAgentTabTitle, value: TabID.agent)
                NavigationLink(.settingsAuthenticationExemptions, value: TabID.exemptions)
                NavigationLink(value: TabID.github) {
                    Text("GitHub")
                }
                NavigationLink(value: TabID.audit) {
                    Text("Audit log")
                }
            }
            .toolbar(removing: .sidebarToggle)
        } detail: {
            switch selection {
            case .agent:
                Form {
                    Section(.settingsMultipleAuthenticationSectionTitle) {
                        Toggle(isOn: $settingsStore.multipleRequestScreenEnabled) {
                            Text(.settingsMultipleAuthenticationEnabledLabel)
                        }
                        Group {
                            Toggle(isOn: $settingsStore.showDockItemWithPendingRequestsScreen) {
                                Text(.settingsMultipleAuthenticationShowsDockIconLabel)
                            }
                            // Value binding here is a hack to get around annoying Stepper behavior where it
                            // won't draw the number of any non-floating point value (ie, ints)
                            Stepper(.settingsMultipleAuthenticationThresholdLabel, value: .init(get: {
                                Double(settingsStore.multipleRequestScreenCountThreshold)
                            }, set: { newValue in
                                settingsStore.multipleRequestScreenCountThreshold = Int(newValue)
                            }), in: 2...100, format: .number)
                        }
                        .disabled(!settingsStore.multipleRequestScreenEnabled)
                    }
                }
            case .exemptions:
                exemptionsForm
            case .github:
                githubForm
            case .audit:
                auditForm
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 680, minHeight: 560)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            load()
        }
    }

    private var exemptionsForm: some View {
        Form {
            Section {
                Text(.settingsApplicationManagedDescription)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } header: {
                Text(.settingsAuthenticationExemptions)
            }
            Section {
                List(policy.programs, selection: $selectedProgram) { program in
                    VStack(alignment: .leading) {
                        Text(verbatim: program.name)
                        Text(verbatim: program.executablePath)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    .tag(program.id)
                }
                .frame(minHeight: 140)
                HStack {
                    Button(.settingsAddProgram, systemImage: "plus", action: addProgram)
                    Button(.settingsRemoveProgram, systemImage: "minus", action: removeProgram)
                        .disabled(selectedProgram == nil)
                }
                Text(.settingsTrustedProgramsDescription)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } header: {
                Text(.settingsTrustedPrograms)
            }
            .disabled(!loaded)
            if let errorText {
                Text(verbatim: errorText)
                    .errorStyle()
            }
            if !loaded {
                Button(.settingsReload, action: load)
            }
        }
        .disabled(!loaded && errorText == nil)
        .padding()
        .onAppear(perform: load)
    }

    private var githubForm: some View {
        Form {
            Section {
                Picker("Default authorization duration", selection: defaultDurationBinding) {
                    Text("Ask every time").tag(TimeInterval(0))
                    ForEach(Self.durationOptions, id: \.self) { seconds in
                        Text(durationLabel(seconds)).tag(seconds)
                    }
                }
                Text("The authorization window starts with this choice. Repository-scoped grants are used when the repository can be verified; otherwise the grant is scoped to the key.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } header: {
                Text("Authorization prompt")
            }
            .disabled(!loaded)
            Section {
                ForEach(GitOperation.configurable, id: \.self) { operation in
                    Toggle(isOn: requiresAuthenticationBinding(for: operation)) {
                        Text(verbatim: operationLabel(operation))
                    }
                }
            } header: {
                Text("Operations requiring authentication")
            } footer: {
                Text("Unchecked operations can use an app-managed key without a password. Push and commit signing are checked by default. Local operations such as checkout never contact GitHub and are not authenticated by Secretive.")
            }
            .disabled(!loaded)
            Section {
                List(policy.github.repositories, id: \.id) { repository in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(verbatim: repository.displayName)
                            Text("Writes are exempt for this repository.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Remove") {
                            removeRepository(repository)
                        }
                        .buttonStyle(.link)
                    }
                }
                .frame(minHeight: 120)
                HStack {
                    TextField("Repository (github.com/owner/repo)", text: $newRepository)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addRepository)
                    Button("Add", action: addRepository)
                        .disabled(newRepository.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                Text("Whitelisted repositories never require authentication, including for pushes. Only add repositories that are not important.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } header: {
                Text("Trusted repositories")
            }
            .disabled(!loaded)
            Section {
                if grants.isEmpty {
                    Text("No active temporary authorizations.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(grants, id: \.repository.id) { grant in
                        HStack {
                            Text(verbatim: grant.repository.displayName)
                            Spacer()
                            Text("Until \(grant.expiresAt.formatted(date: .omitted, time: .shortened))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("Revoke") {
                                revoke(grant)
                            }
                            .buttonStyle(.link)
                        }
                    }
                }
            } header: {
                Text("Temporary authorizations")
            } footer: {
                Text("Temporary authorizations are created from the authorization window. They expire automatically, and can be revoked at any time.")
            }
            .disabled(!loaded)
            if let errorText {
                Text(verbatim: errorText)
                    .errorStyle()
            }
            if !loaded {
                Button(.settingsReload, action: load)
            }
        }
        .padding()
        .onAppear(perform: load)
    }

    private var auditForm: some View {
        Form {
            Section {
                if auditEvents.isEmpty {
                    Text("No authorization events have been recorded yet.")
                        .foregroundStyle(.secondary)
                } else {
                    List(auditEvents) { event in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(event.date.formatted(date: .abbreviated, time: .standard))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(verbatim: outcomeLabel(event.outcome))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(color(for: event.outcome))
                            }
                            Text(verbatim: "\(event.displayRepository) · \(event.operation.map { operationLabel($0) } ?? "—")")
                                .font(.callout)
                            Text(verbatim: [event.keyName, event.origin, event.reason.rawValue].compactMap { $0 }.joined(separator: " · "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let detail = event.detail {
                                Text(verbatim: detail)
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .frame(minHeight: 300)
                }
            } header: {
                Text("Authorization audit log")
            } footer: {
                Text("Recorded locally at \(AuthorizationAuditLog.default.fileURL.path). Signatures and key material are never stored.")
            }
            HStack {
                Button("Refresh", action: loadAudit)
                Button("Show in Finder", action: revealAudit)
                Spacer()
            }
        }
        .padding()
        .onAppear {
            load()
            loadAudit()
        }
    }

    private var defaultDurationBinding: Binding<TimeInterval> {
        Binding(
            get: { policy.defaultAuthorizationDuration },
            set: { value in
                var updated = policy
                updated.defaultAuthorizationDuration = value
                save(updated, auditReason: .policyChanged, auditDetail: "default-duration=\(Int(value))")
            }
        )
    }

    private func requiresAuthenticationBinding(for operation: GitOperation) -> Binding<Bool> {
        Binding(
            get: { policy.github.requiresAuthentication(for: operation) },
            set: { required in
                var updated = policy
                if required {
                    updated.github.protectedOperations.insert(operation)
                } else {
                    updated.github.protectedOperations.remove(operation)
                }
                save(updated, auditReason: .policyChanged, auditDetail: "\(operation.rawValue)=\(required)")
            }
        )
    }

    private func durationLabel(_ seconds: TimeInterval) -> String {
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        formatter.allowedUnits = [.minute, .hour]
        formatter.maximumUnitCount = 1
        return formatter.string(from: seconds) ?? "\(Int(seconds / 60)) min"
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

    private func color(for outcome: AuthorizationAuditOutcome) -> Color {
        switch outcome {
        case .exempt, .authorized, .grantCreated:
            .green
        case .denied, .failed:
            .red
        case .grantRevoked, .policyChanged:
            .orange
        }
    }

    private func outcomeLabel(_ outcome: AuthorizationAuditOutcome) -> String {
        switch outcome {
        case .exempt:
            String(localized: "audit_outcome_exempt")
        case .authorized:
            String(localized: "audit_outcome_authorized")
        case .denied:
            String(localized: "audit_outcome_denied")
        case .failed:
            String(localized: "audit_outcome_failed")
        case .grantCreated:
            String(localized: "audit_outcome_grant_created")
        case .grantRevoked:
            String(localized: "audit_outcome_grant_revoked")
        case .policyChanged:
            String(localized: "audit_outcome_policy_changed")
        }
    }

    private func load() {
        do {
            policy = try settingsStore.loadAuthenticationPolicy()
            grants = try settingsStore.activeGitHubGrants()
            loaded = true
            errorText = nil
        } catch {
            loaded = false
            errorText = error.localizedDescription
        }
    }

    private func loadAudit() {
        auditEvents = AuthorizationAuditLog.default.recentEvents(limit: 250)
    }

    private func revealAudit() {
        let log = AuthorizationAuditLog.default
        guard log.exists else {
            errorText = String(localized: "No audit log exists yet.")
            return
        }
        NSWorkspace.shared.activateFileViewerSelecting([log.fileURL])
    }

    private func save(_ updated: AuthenticationPolicy, auditReason: AuthorizationAuditReason? = nil, auditDetail: String? = nil) {
        guard loaded else { return }
        do {
            try settingsStore.saveAuthenticationPolicy(updated)
            policy = updated
            errorText = nil
            if let auditReason {
                AuthorizationAuditLog.default.append(AuthorizationAuditEvent(outcome: .policyChanged, reason: auditReason, detail: auditDetail))
            }
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func addRepository() {
        guard let repository = GitRepository.parse(newRepository) else {
            errorText = String(localized: "Enter a repository as github.com/owner/repo.")
            return
        }
        var updated = policy
        guard !updated.github.isWhitelisted(repository) else {
            errorText = String(localized: "This repository is already trusted.")
            return
        }
        updated.github.repositories.append(repository)
        save(updated)
        if policy.github.isWhitelisted(repository) {
            newRepository = ""
            logWhitelistChange(repository, detail: "added")
        }
    }

    private func removeRepository(_ repository: GitRepository) {
        var updated = policy
        updated.github.repositories.removeAll { $0.isSameRepository(as: repository) }
        let existed = policy.github.isWhitelisted(repository)
        save(updated)
        if existed && !policy.github.isWhitelisted(repository) {
            logWhitelistChange(repository, detail: "removed")
        }
    }

    private func logWhitelistChange(_ repository: GitRepository, detail: String) {
        AuthorizationAuditLog.default.append(AuthorizationAuditEvent(
            repository: repository,
            host: repository.host,
            outcome: .policyChanged,
            reason: .whitelistedRepository,
            detail: detail
        ))
    }

    private func revoke(_ grant: GitHubAuthorizationGrant) {
        do {
            try settingsStore.revokeGitHubGrant(for: grant.repository)
            grants = try settingsStore.activeGitHubGrants()
            AuthorizationAuditLog.default.append(AuthorizationAuditEvent(
                repository: grant.repository,
                host: grant.repository.host,
                outcome: .grantRevoked,
                reason: .grantRevoked
            ))
            errorText = nil
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func addProgram() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let program = try ProgramIdentity.trustedProgram(at: url)
            var updated = policy
            updated.programs.removeAll { $0.id == program.id }
            updated.programs.append(program)
            save(updated)
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func removeProgram() {
        guard let selectedProgram else { return }
        var updated = policy
        updated.programs.removeAll { $0.id == selectedProgram }
        save(updated)
        self.selectedProgram = nil
    }

    private static let durationOptions: [TimeInterval] = [
        5 * 60, 10 * 60, 30 * 60, 60 * 60,
    ]
}
