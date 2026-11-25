import Foundation
import Security
import OSLog

/// Captures a code-signing requirement when a user selects a program.
public enum ProgramIdentity {

    private static let logger = Logger(subsystem: "com.maxgoedjen.secretive.settings", category: "ProgramIdentity")

    public static func trustedProgram(at url: URL) throws -> AuthenticationPolicy.TrustedProgram {
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }
        let isApp = url.pathExtension.lowercased() == "app"
        let bundleExecutable = isApp ? Bundle(url: url)?.executableURL : nil
        let executable = (isApp ? bundleExecutable : url)?
            .resolvingSymlinksInPath().standardizedFileURL
        logger.notice("trustedProgram url=\(url.path, privacy: .public) isApp=\(isApp) scoped=\(accessing) executable=\(String(describing: executable?.path), privacy: .public)")
        guard let executable else {
            logger.error("invalid program: url=\(url.path, privacy: .public) bundleExecutable=\(String(describing: bundleExecutable?.path), privacy: .public)")
            throw IdentityError.invalidProgram
        }
        var code: SecStaticCode?
        try check(unsafe SecStaticCodeCreateWithPath(executable as CFURL, [], &code))
        guard let code else {
            logger.error("SecStaticCodeCreateWithPath returned no code for \(executable.path, privacy: .public)")
            throw IdentityError.invalidProgram
        }
        try check(SecStaticCodeCheckValidity(code, [], nil))
        var requirement: SecRequirement?
        try check(unsafe SecCodeCopyDesignatedRequirement(code, [], &requirement))
        guard let requirement else {
            logger.error("SecCodeCopyDesignatedRequirement returned no requirement for \(executable.path, privacy: .public)")
            throw IdentityError.invalidProgram
        }
        var text: CFString?
        try check(unsafe SecRequirementCopyString(requirement, [], &text))
        guard let text, !(text as String).isEmpty else {
            logger.error("SecRequirementCopyString returned empty requirement for \(executable.path, privacy: .public)")
            throw IdentityError.invalidProgram
        }
        return .init(name: url.deletingPathExtension().lastPathComponent,
                     executablePath: executable.path, requirement: text as String)
    }

    private static func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else { throw IdentityError.codeSignature(status) }
    }

    private enum IdentityError: LocalizedError {
        case invalidProgram
        case codeSignature(OSStatus)

        var errorDescription: String? {
            switch self {
            case .invalidProgram:
                "Select an application or executable with a verifiable code signature."
            case .codeSignature(let status):
                "The program's code signature could not be verified (\(status))."
            }
        }
    }
}
