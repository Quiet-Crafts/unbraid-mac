import Foundation
import XCTest

final class ProtonProofTests: XCTestCase {
    func testForwardsChallengeAndSplitsProofAndWipesBothBuffers() throws {
        let captured = CapturedPassword()
        let auth = client { version, username, password, salt, modulus, ephemeral in
            XCTAssertEqual(version, 4)
            XCTAssertTrue(username == "fixture-user")
            XCTAssertTrue(salt == "fixture-salt")
            XCTAssertTrue(modulus == "\nfixture-modulus\n")
            XCTAssertTrue(ephemeral == "fixture-ephemeral")
            XCTAssertTrue(password.length == 3)
            XCTAssertTrue(password.bytes.assumingMemoryBound(to: UInt8.self).pointee == 1)
            captured.data = password
            return "AQ==\nAg==\nAw=="
        }
        var password: [UInt8] = [1, 2, 3]
        let proof = try auth.makeProof(Self.challenge(), password: &password)
        XCTAssertTrue(proof.clientEphemeral == "AQ==")
        XCTAssertTrue(proof.clientProof == "Ag==")
        XCTAssertTrue(proof.expectedServerProof == "Aw==")
        captured.assertWiped()
        XCTAssertTrue(password.allSatisfy { $0 == 0 })
    }

    func testRejectsWrongLineCountAndInvalidBase64() {
        for reply in ["AQ==\nAg==", "AQ==\nAg==\nAw==\n", "AQ==\n\nAw==", "AQ==\n!\nAw=="] {
            let captured = CapturedPassword()
            let auth = client { _, _, password, _, _, _ in
                captured.data = password
                return reply
            }
            var password: [UInt8] = [1, 2, 3]
            XCTAssertThrowsError(try auth.makeProof(Self.challenge(), password: &password)) {
                XCTAssertEqual($0 as? ProtonAuth.Failure, .proofFailed)
            }
            captured.assertWiped()
            XCTAssertTrue(password.allSatisfy { $0 == 0 })
        }
    }

    func testWipesAfterEngineErrorAndPreservesCancellation() {
        let errors: [any Error] = [NSError(domain: "fixture-engine", code: 1), CancellationError()]
        for error in errors {
            let captured = CapturedPassword()
            let auth = client { _, _, password, _, _, _ in
                captured.data = password
                throw error
            }
            var password: [UInt8] = [1, 2, 3]
            XCTAssertThrowsError(try auth.makeProof(Self.challenge(), password: &password)) {
                if error is CancellationError {
                    XCTAssertTrue($0 is CancellationError)
                } else {
                    XCTAssertEqual($0 as? ProtonAuth.Failure, .proofFailed)
                }
            }
            captured.assertWiped()
            XCTAssertTrue(password.allSatisfy { $0 == 0 })
        }
    }

    func testOutOfRangeVersionNeverCallsEngine() {
        let auth = client { _, _, _, _, _, _ in
            XCTFail("Out-of-range version reached the engine")
            return ""
        }
        var password: [UInt8] = [1, 2, 3]
        XCTAssertThrowsError(try auth.makeProof(Self.challenge(version: Int(Int32.max) + 1), password: &password)) {
            XCTAssertEqual($0 as? ProtonAuth.Failure, .proofFailed)
        }
        XCTAssertTrue(password.allSatisfy { $0 == 0 })
    }

    private func client(engine: @escaping ProtonProof.Engine) -> ProtonAuth {
        ProtonAuth(transport: { _ in
            XCTFail("Proof generation used the transport")
            throw ProtonAuth.Failure.transportFailed
        }, proof: ProtonProof.provider(engine: engine))
    }

    private static func challenge(version: Int = 4) -> ProtonAuth.Challenge {
        .init(version: version, username: "fixture-user", salt: "fixture-salt", modulus: "\nfixture-modulus\n",
              serverEphemeral: "fixture-ephemeral", srpSession: "fixture-session")
    }

    // The test retains the same buffer for inspection after the synchronous call returns.
    private final class CapturedPassword: @unchecked Sendable {
        var data: NSMutableData?

        func assertWiped() {
            guard let data, data.length == 3 else {
                XCTFail("Expected the engine to receive a mutable buffer")
                return
            }
            XCTAssertTrue(UnsafeRawBufferPointer(start: data.bytes, count: data.length).allSatisfy { $0 == 0 })
        }
    }
}
