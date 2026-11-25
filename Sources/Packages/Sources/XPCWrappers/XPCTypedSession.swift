import Foundation
import Security

enum CodeSignatureIdentity {

    /// The team identifier of the running build, read from its code signature.
    static let teamIdentifier: String = {
        var code: SecCode?
        guard unsafe SecCodeCopySelf([], &code) == errSecSuccess, let code else {
            return "Z72PRUAWF6"
        }
        var staticCode: SecStaticCode?
        guard unsafe SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
            return "Z72PRUAWF6"
        }
        var information: CFDictionary?
        guard unsafe SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let dictionary = information as? [String: Any],
              let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String,
              !team.isEmpty else {
            return "Z72PRUAWF6"
        }
        return team
    }()

    static let requirement = "anchor apple generic and certificate leaf[subject.OU] = \"\(teamIdentifier)\""

}

public struct XPCTypedSession<ResponseType: Codable & Sendable, ErrorType: Error & Codable>: ~Copyable {

    private let connection: NSXPCConnection
    private let proxy: _XPCProtocol

    public init(serviceName: String, warmup: Bool = false) async throws {
        let identifier = EmbeddedXPCService.identifier(for: serviceName, in: Bundle.main.bundleURL)
        let connection = NSXPCConnection(serviceName: identifier)
        connection.remoteObjectInterface = NSXPCInterface(with: (any _XPCProtocol).self)
        #if !DEBUG
        connection.setCodeSigningRequirement(CodeSignatureIdentity.requirement)
        #endif
        connection.resume()
        guard let proxy = connection.remoteObjectProxy as? _XPCProtocol else { fatalError() }
        self.connection = connection
        self.proxy = proxy
        if warmup {
            _ = try? await send()
        }
    }

    public func send(_ message: some Encodable = Data()) async throws -> ResponseType {
        let encoded = try JSONEncoder().encode(message)
        return try await withCheckedThrowingContinuation { continuation in
            proxy.process(encoded) { data, error in
                do {
                    if let error {
                        throw error
                    }
                    guard let data else {
                        throw NoDataError()
                    }
                    let decoded = try JSONDecoder().decode(ResponseType.self, from: data)
                    continuation.resume(returning: decoded)
                } catch {
                    if let typed = (error as NSError).underlying(as: ErrorType.self) {
                        continuation.resume(throwing: typed)
                    } else {
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }


    public func complete() {
        connection.invalidate()
    }

    public struct NoDataError: Error {}

}

