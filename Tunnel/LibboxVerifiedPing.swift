import Foundation
@preconcurrency import Libbox

/// The checked-in framework predates this selector. A rebuilt framework supplies it on the command server.
nonisolated enum LibboxVerifiedPing {
    static func open(_ server: LibboxCommandServer, target: TsPingTarget,
                     receive: @escaping TunnelPingQueue.Event) -> TunnelPingQueue.Close? {
        let selector = NSSelectorFromString("startVerifiedTailscalePing:peerID:peerIP:handler:")
        guard server.responds(to: selector), let implementation = server.method(for: selector) else { return nil }
        // gomobile exports this as a nullable Objective-C object, returned at +0. No NSError argument.
        typealias Start = @convention(c) (AnyObject, Selector, NSString, NSString, NSString, AnyObject) -> Unmanaged<AnyObject>?
        let start = unsafeBitCast(implementation, to: Start.self)
        let relay = Relay(receive)
        let endpoint = "home-ts" // Compiler.tsTag, fixed by ConfigVet in the extension.
        guard let session = start(server, selector, endpoint as NSString, target.peer as NSString, target.address as NSString,
                                  relay)?.takeUnretainedValue() as? LibboxTailscalePingSession else { return nil }
        let held = Held(session: session, relay: relay)
        return { _ = try? held.session.close() }
    }

    private struct Held: @unchecked Sendable {
        let session: LibboxTailscalePingSession
        let relay: Relay
    }

    private final class Relay: NSObject, LibboxTailscalePingHandlerProtocol {
        let receive: TunnelPingQueue.Event
        init(_ receive: @escaping TunnelPingQueue.Event) { self.receive = receive }

        func onPingResult(_ result: LibboxTailscalePingResult?) {
            guard let result, result.error.isEmpty, result.latencyMs.isFinite,
                  result.latencyMs >= 0, let ms = Int(exactly: result.latencyMs.rounded(.towardZero)) else {
                return receive(.failed)
            }
            receive(.reply(ms: ms, direct: result.isDirect, peerRelay: result.peerRelay, region: result.derpRegionCode))
        }

        func onError(_ message: String?) { receive(.failed) }
    }
}
