import Foundation
import SecretKit

/// Parses Git's local argv. Unknown options and aliases return `nil` so they require authentication.
public enum GitCommandParser {

    public static func operation(from arguments: [String]) -> GitOperation? {
        guard let subcommand = subcommand(in: arguments) else { return nil }
        switch subcommand {
        case "fetch":
            return .fetch
        case "pull":
            return .pull
        case "clone":
            return .clone
        case "ls-remote":
            return .lsRemote
        case "checkout", "switch", "restore":
            return .checkout
        case "push":
            return .push
        case "commit", "tag", "merge", "rebase", "cherry-pick":
            return .commitSigning
        case "remote", "submodule", "archive":
            return .fetch
        default:
            return .unknown
        }
    }

    private static let flags: Set<String> = [
        "--no-pager", "--paginate", "--no-replace-objects", "--literal-pathspecs",
        "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks",
    ]

    private static let options: Set<String> = ["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"]

    private static func subcommand(in arguments: [String]) -> String? {
        guard !arguments.isEmpty else { return nil }
        var index = 1
        while index < arguments.count {
            let argument = arguments[index]
            if flags.contains(argument) {
                index += 1
            } else if options.contains(argument) {
                guard index + 1 < arguments.count, !arguments[index + 1].isEmpty else { return nil }
                index += 2
            } else if ["--git-dir=", "--work-tree=", "--namespace=", "--config-env="].contains(where: {
                argument.hasPrefix($0) && argument.count > $0.count
            }) || ((argument.hasPrefix("-C") || argument.hasPrefix("-c")) && argument.count > 2) {
                index += 1
            } else if argument.hasPrefix("-") {
                return nil
            } else {
                return argument
            }
        }
        return nil
    }

}

/// Backwards-compatible read-operation test used by the previous exemption path and its tests.
public enum GitReadCommand {

    public static func matches(_ arguments: [String]) -> Bool {
        guard let operation = GitCommandParser.operation(from: arguments) else { return false }
        return operation.isRead && operation != .checkout
    }

}

/// Resolves the user-facing operation from the authoritative remote command and the local Git chain.
public enum GitOperationResolver {

    public static func resolve(remote: GitOperation?, local: [GitOperation]) -> GitOperation {
        guard let remote else { return local.first ?? .unknown }
        switch remote {
        case .push:
            return .push
        case .fetch:
            // `git pull` and `git clone` run a nested fetch, so prefer the outermost read operation.
            // The remote command remains authoritative: a nested push always reports receive-pack.
            if local.contains(.pull) { return .pull }
            if local.contains(.clone) { return .clone }
            if local.contains(.lsRemote) { return .lsRemote }
            return .fetch
        default:
            return remote
        }
    }

}

/// Parses the argv of the `ssh` process that connected to the agent. This identifies both the remote
/// repository and the server-side Git command, which is stronger evidence than the local Git argv.
public struct GitSSHInvocation: Equatable, Sendable {

    public let host: String?
    public let repositoryPath: String?
    public let operation: GitOperation?
    public let remoteCommand: String?

    public static func parse(_ arguments: [String]) -> GitSSHInvocation? {
        guard arguments.count > 1 else { return nil }
        var positionals: [String] = []
        var index = 1
        var endOfOptions = false
        while index < arguments.count {
            let argument = arguments[index]
            if !endOfOptions, argument == "--" {
                endOfOptions = true
                index += 1
                continue
            }
            if !endOfOptions, argument.hasPrefix("--") {
                index += 1
                continue
            }
            if !endOfOptions, argument.hasPrefix("-"), argument.count > 1 {
                let body = argument.dropFirst()
                if let first = body.first, valueOptions.contains(first) {
                    index += body.count == 1 ? 2 : 1
                } else {
                    index += 1
                }
                continue
            }
            positionals.append(argument)
            index += 1
        }
        guard let destination = positionals.first, !destination.isEmpty else { return nil }
        let remoteCommand = positionals.dropFirst().joined(separator: " ")

        var host: String?
        var repositoryPath: String?
        if destination.contains("://") {
            if let components = URLComponents(string: destination) {
                host = components.host
                if !components.path.isEmpty {
                    repositoryPath = normalizedRepositoryPath(components.path, host: components.host)
                }
            }
        } else {
            var value = destination
            if let at = value.lastIndex(of: "@") {
                value = String(value[value.index(after: at)...])
            }
            if value.hasPrefix("["), let closing = value.firstIndex(of: "]") {
                host = String(value[value.index(after: value.startIndex)..<closing])
            } else if let colon = value.lastIndex(of: ":"),
                      value[value.index(after: colon)...].isEmpty == false,
                      value[value.index(after: colon)...].allSatisfy(\.isNumber) {
                host = String(value[..<colon])
            } else {
                host = value
            }
        }

        var operation: GitOperation?
        if !remoteCommand.isEmpty {
            let command = remoteCommand.trimmingCharacters(in: .whitespacesAndNewlines)
            let commands: [(String, GitOperation)] = [
                ("git-receive-pack", .push),
                ("git-upload-pack", .fetch),
                ("git-upload-archive", .fetch),
            ]
            for (prefix, candidate) in commands where command.hasPrefix(prefix) {
                operation = candidate
                let remainder = String(command.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !remainder.isEmpty {
                    repositoryPath = normalizedRepositoryPath(unquote(remainder), host: host)
                }
                break
            }
        }

        guard host != nil || repositoryPath != nil || operation != nil else { return nil }
        return GitSSHInvocation(
            host: host.flatMap(normalizedHost),
            repositoryPath: repositoryPath,
            operation: operation,
            remoteCommand: remoteCommand.isEmpty ? nil : remoteCommand
        )
    }

    private static let valueOptions: Set<Character> = [
        "B", "b", "c", "D", "E", "e", "F", "I", "i", "J", "L", "l", "m", "O", "o", "p", "Q", "R", "S", "W", "w",
    ]

    private static func unquote(_ value: String) -> String {
        var text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.count >= 2, let first = text.first, let last = text.last, first == last, first == "'" || first == "\"" {
            text = String(text.dropFirst().dropLast())
        }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func normalizedRepositoryPath(_ value: String, host: String?) -> String? {
        guard let repository = GitRepository(host: host ?? "example.invalid", path: value) else { return nil }
        return repository.path
    }

    private static func normalizedHost(_ value: String) -> String? {
        guard let repository = GitRepository(host: value, path: "probe") else { return nil }
        return repository.host
    }

}

/// Bounded decoding of macOS KERN_PROCARGS2. Environment variables are never decoded or retained.
public enum ProcessArguments {

    public static let maximumBytes = 262_144

    public static func decode(_ data: [UInt8]) -> [String]? {
        guard data.count >= 5, data.count <= maximumBytes else { return nil }
        // All supported macOS architectures use little endian Int32 argc.
        let count = data.prefix(4).enumerated().reduce(UInt32(0)) { $0 | UInt32($1.element) << ($1.offset * 8) }
        guard count > 0, count <= 4096 else { return nil }
        var index = 4
        guard let executableEnd = data[index...].firstIndex(of: 0), executableEnd > index else { return nil }
        index = executableEnd
        while index < data.count && data[index] == 0 { index += 1 }
        var arguments: [String] = []
        for _ in 0..<count {
            guard index < data.count, let end = data[index...].firstIndex(of: 0),
                  let argument = String(bytes: data[index..<end], encoding: .utf8) else { return nil }
            arguments.append(argument)
            index = end + 1
        }
        return arguments
    }
}
