import Foundation
import UnbraidKyber

/// Adapts the synchronous Go proof to ProtonAuth. Run it off the main actor.
nonisolated enum ProtonProof {
    typealias Engine = @Sendable (
        _ version: Int32, _ username: String, _ password: NSMutableData,
        _ salt: String, _ modulus: String, _ serverEphemeral: String
    ) throws -> String

    static func provider(engine: @escaping Engine) -> ProtonAuth.ProofProvider {
        { challenge, password in
            guard let version = Int32(exactly: challenge.version) else {
                throw ProtonAuth.Failure.proofFailed
            }

            // Go borrows one mutable copy. ProtonAuth owns and wipes the original buffer.
            let mutablePassword = NSMutableData(bytes: password.baseAddress, length: password.count)
            defer { mutablePassword.resetBytes(in: NSRange(location: 0, length: mutablePassword.length)) }
            let reply = try engine(version, challenge.username, mutablePassword, challenge.salt,
                                   challenge.modulus, challenge.serverEphemeral)
            let fields = reply.components(separatedBy: "\n")
            guard fields.count == 3 else { throw ProtonAuth.Failure.proofFailed }
            return .init(clientEphemeral: fields[0], clientProof: fields[1], expectedServerProof: fields[2])
        }
    }

    static var live: ProtonAuth.ProofProvider {
        #if UNBRAID_TESTS
        { _, _ in throw ProtonAuth.Failure.proofFailed }
        #else
        kyber
        #endif
    }

    #if !UNBRAID_TESTS
    private static var kyber: ProtonAuth.ProofProvider {
        provider { version, username, password, salt, modulus, serverEphemeral in
            var out: UnsafeMutablePointer<CChar>?
            let status = unbraid_proton_sign_in_proof(
                version, username, password.mutableBytes, password.length, salt, modulus, serverEphemeral, &out
            )
            guard let out else { throw ProtonAuth.Failure.proofFailed }
            defer { unbraid_kyber_free(out) }
            guard status == 0 else { throw ProtonAuth.Failure.proofFailed }
            return String(cString: out)
        }
    }
    #endif
}
