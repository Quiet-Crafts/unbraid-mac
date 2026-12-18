import Foundation

/// The Ping row of the device details sheet, said in words: the one place this wording lives. Every decision is made here and tested, so the view has nothing left to decide.
///
/// The device details sheet supplies a `TsPingTransport` for eligible targets. The transport checks the selected
/// device before opening the extension stream. This type formats the attempt for the row.
///
/// The board's words: "Ping nas" and "Stop pinging nas" for VoiceOver, "Stop Ping" on the button while an attempt runs,
/// "Waiting for reply 3 of 5" counted from the replies (never a running clock), an unanswered deadline's "No answer in 10 s.
/// The device may be asleep or blocking pings." (never "offline"), Android's one line per reply ("23 ms · direct",
/// "23 ms · peer relay mac-mini", "23 ms · relay AMS"), "No reply: <the engine's own words>" for an engine error, and
/// "Connect unbraid to ping this device" beside a disabled Ping while unbraid is disconnected.
nonisolated enum TsPingText {
    /// The one line a button that cannot be pressed says.
    static let off = "Connect unbraid to ping this device"
    /// What a deadline with zero replies says.
    static let noAnswer = "No answer in 10 s. The device may be asleep or blocking pings."

    /// The device the sheet is open on, as the row needs it: the name both labels carry, the address it is pinged at,
    /// and whether the sheet is this Mac's own (a Mac is never pinged).
    struct Target: Equatable {
        let name: String
        let ipv4: String?
        /// This Mac's own sheet: the row is never drawn for it, since Tailscale does not ping a node from itself.
        var isThisMac = false

        /// The address the ping goes to, with the blank one taken as none: what the engine is handed.
        var address: String? {
            let value = (ipv4 ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return value.isEmpty ? nil : value
        }

        /// The name the labels carry; a device the tailnet has not named is named by its address rather than "Unknown
        /// device", so "Ping …" still says what it pings.
        var label: String {
            let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? (address ?? "") : trimmed
        }
    }

    /// The row, ready to draw: one button, one line per reply (each its own VoiceOver item), and the one line under
    /// them.
    struct Row: Equatable {
        /// "Ping nas" at rest, "Stop Ping" while an attempt runs.
        let title: String
        /// What VoiceOver says for the same button: "Ping nas" or "Stop pinging nas".
        let voiceOver: String
        /// False while unbraid is disconnected: the row stays where it is, the button does nothing.
        let enabled: Bool
        /// One line per reply, in the order they came.
        let replies: [String]
        /// The line under the replies: waiting for the next one, the deadline's no answer, or why the button is
        /// disabled. Nil when there is nothing to say.
        let note: String?
        /// Explains the limits of an attempt when Ping is at rest.
        let idleHint: String?
    }

    /// The row for `target`, or nil when it must not be drawn at all: no transport to ping with (the app's own case),
    /// this Mac's own sheet, or a device with no IPv4 address to ping. `attempt` is what the pinger holds — the ping
    /// running now, or the one that ended last.
    static func row(_ target: Target, attempt: TsPing.Attempt?, available: Bool, connected: Bool) -> Row? {
        guard available, !target.isThisMac, let address = target.address else { return nil }
        let name = target.label
        let rest = Row(title: "Ping \(name)", voiceOver: "Ping \(name)", enabled: true, replies: [], note: nil,
                       idleHint: "Up to \(TsPing.maxReplies) replies in \(TsPing.limit.components.seconds) s")
        // Disconnected: the row stays, the button does not work, and nothing an earlier ping said is left beside it —
        // the view stops that ping when the connection goes.
        guard connected else {
            return Row(title: rest.title, voiceOver: rest.voiceOver, enabled: false, replies: [], note: off, idleHint: nil)
        }
        // An attempt at another address is another device's: this row stays at rest.
        guard let attempt, attempt.address == address else { return rest }
        switch attempt.ending {
        case .vpnStopped?, .reloaded?:
            return rest
        case nil, .closed?, .full?, .deadline?, .failed?:
            break
        }
        let replies = attempt.replies.map(say)
        let note: String?
        if attempt.running {
            // Counted from the replies, so it says which answer is due rather than pretending to run a clock.
            note = "Waiting for reply \(attempt.replies.count + 1) of \(TsPing.maxReplies)"
        } else if attempt.ending == .deadline, replies.isEmpty {
            note = noAnswer
        } else if attempt.ending == .closed {
            note = "Ping stopped."
        } else {
            note = nil // the replies or the engine's error stand on their own
        }
        return Row(title: attempt.running ? "Stop Ping" : rest.title,
                   voiceOver: attempt.running ? "Stop pinging \(name)" : rest.voiceOver,
                   enabled: true, replies: replies, note: note, idleHint: nil)
    }

    /// One reply as the row says it: Android's own line, with the relay region upper-cased as the DERP code is. A
    /// failure is the engine's words, prefixed "No reply:", never a verdict about the device.
    static func say(_ reply: TsPing.Reply) -> String {
        switch reply {
        case .answer(let ms, let path):
            switch path {
            case .direct?: return "\(ms) ms · direct"
            case .peerRelay(let peer)?: return "\(ms) ms · peer relay \(peer)"
            case .region(let code)?: return "\(ms) ms · relay \(code.uppercased())"
            case nil: return "\(ms) ms"
            }
        case .failed(let why):
            return "No reply: \(why)"
        }
    }
}
