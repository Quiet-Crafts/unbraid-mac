import Foundation

/// Words for the "New key" menu: the six intervals Android offers (`data/Provider.kt:92-94`,
/// `ROTATE_CHOICES`), the caption that says when this provider last gave the Mac a key and when it gives the next one,
/// and the explanation under the menu (`data/Ivpn.kt:311-312`, `data/AirVpn.kt:102`). The caller supplies every fact:
/// there is no saved setting and no screen showing it yet.
nonisolated struct RenewalMenuText {
    /// One row of the pop-up menu: the interval it sets and the label the menu shows for it.
    struct Choice: Identifiable, Equatable, Sendable {
        let value: RenewalSchedule
        let title: String
        var id: String { value.rawValue }
    }

    /// The row's name, on it and to VoiceOver.
    static let title = "New key"

    let choices: [Choice]
    let chosen: RenewalSchedule
    /// When the key was last changed and when it changes next, or why it doesn't.
    let caption: String
    /// A change already sent whose reply never came: it is finished at the next connect (`vpn/Rotation.kt:9-14`).
    let pending: String?
    /// The same row closed, as the provider page's Advanced settings line summarises its options.
    let summary: String
    /// How the interval works.
    let footer: String

    var chosenTitle: String { Self.label(chosen) }

    /// Only IVPN and AirVPN change this Mac's key themselves; a key pasted by hand, an imported setup and a provider
    /// unbraid never renews get no row at all.
    init?(provider: String, name: String, every: RenewalSchedule, last: Date?, pending: Bool) {
        switch provider {
        case "ivpn":
            footer = "How often unbraid gives this Mac a new WireGuard and quantum-safe key, when it connects."
        case "airvpn":
            footer = "How often \(name) gives unbraid's device a new key and tunnel address, when unbraid connects."
        default:
            return nil
        }
        choices = RenewalSchedule.allCases.map { Choice(value: $0, title: Self.label($0)) }
        chosen = every
        caption = Self.caption(last: last, every: every)
        self.pending = pending ? "\(name) key change pending. unbraid will keep trying." : nil
        summary = "New key: \(Self.label(every))" + (pending ? " · change pending" : "")
    }

    /// Android's `keyAt` and `days * 86_400_000` in words (`Ivpn.kt:251`): the next change waits for a connect, so the
    /// date is a first chance and not a deadline.
    private static func caption(last: Date?, every: RenewalSchedule) -> String {
        guard let last else {
            return every.days == nil ? "Not changed by unbraid" : "No new key yet · unbraid gives one when it connects"
        }
        let changed = "Last changed \(short(last))"
        guard let days = every.days else { return "\(changed) · not changed by unbraid" }
        return "\(changed) · next when unbraid connects on or after \(short(last.addingTimeInterval(Double(days) * 86_400)))"
    }

    /// Android's `ROTATE_CHOICES` labels in title case.
    private static func label(_ every: RenewalSchedule) -> String {
        switch every {
        case .oneDay: "Every Day"
        case .threeDays: "Every 3 Days"
        case .oneWeek: "Every Week"
        case .twoWeeks: "Every 2 Weeks"
        case .oneMonth: "Every Month"
        case .never: "Never"
        }
    }

    /// A day and a month as Settings already writes them ("9 Dec"), in UTC so the day can't slip with the machine's
    /// zone (the wording of `ProviderStatus.publishedOn`).
    private static func short(_ date: Date) -> String {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.timeZone = TimeZone(secondsFromGMT: 0)
        format.dateFormat = "d MMM"
        return format.string(from: date)
    }
}
