import Foundation

/// How often a provider gives this Mac a new key: the six choices its provider page will offer, how long each one waits,
/// and which one a provider starts on. The choices, their order and the two defaults are Android's (`data/Provider.kt`
/// ROTATE_CHOICES lists the five intervals and "off" last, `data/Ivpn.kt` and `data/AirVpn.kt`). Dormant: the Setup
/// option has no production caller yet.
nonisolated enum RenewalSchedule: String, CaseIterable, Sendable {
    case oneDay, threeDays, oneWeek, twoWeeks, oneMonth, never

    /// What asked for a key change.
    enum Trigger: Equatable, Sendable {
        /// A start: it may begin a change that is due.
        case connect
        /// A health round: it may only finish a change already begun, whose reply may have been lost.
        case healthCheck
    }

    /// Days between two keys, in the order a page lists them; nil for `never`, which waits for no age at all.
    var days: Int? {
        switch self {
        case .never: nil
        case .oneDay: 1
        case .threeDays: 3
        case .oneWeek: 7
        case .twoWeeks: 14
        case .oneMonth: 30
        }
    }

    /// The exact Android string saved in the provider's `rotate` option.
    var optionValue: String { days.map { String($0) } ?? "off" }

    /// The choice a provider's page starts on. AirVPN's own default is Never, like every provider unbraid never renews:
    /// a key pasted by hand, an imported setup.
    static func initial(for provider: String) -> RenewalSchedule {
        provider == "ivpn" ? .oneWeek : .never
    }

    /// Whether a key given at `last` is old enough for a new one at `now`: a whole interval has passed. Never is never
    /// due, and a clock that went backwards leaves a span below zero, which is no interval at all. This is the age half
    /// of Android's `due` (`Ivpn.kt:251`); the other two halves are what its account says — a change already begun, and
    /// a quantum-safe key it never gave — and arrive as inputs to `allows`.
    static func due(last: Date, now: Date, every: RenewalSchedule) -> Bool {
        guard let days = every.days else { return false }
        return now.timeIntervalSince(last) >= Double(days) * 86_400
    }

    /// Applies the trigger policy using the provider's interval from Setup.
    static func allows(_ trigger: Trigger, pending: Bool, pendingPostponed: Bool, missingQuantumKey: Bool,
                       last: Date, now: Date, setup: Setup, provider: String) -> Bool {
        allows(trigger, pending: pending, pendingPostponed: pendingPostponed, missingQuantumKey: missingQuantumKey,
               last: last, now: now, every: setup.renewalInterval(for: provider))
    }

    /// Whether `trigger` may run a change now, from what the model can know without an account: `pending` (a change
    /// already begun), `pendingPostponed` (IVPN postponed that change, having refused it or lost a reply; only ever true
    /// with `pending`) and `missingQuantumKey` (IVPN gave this Mac no quantum-safe key).
    ///
    /// Android's `rotate` (`Ivpn.kt:225`): `!due(a, days, now) || (finishOnly && (!resumed || a.pending?.postponed))`
    /// refuses, where `due` (`Ivpn.kt:251`) is `a.pending != null || a.psk == null || now - a.keyAt >= days * 86_400_000`
    /// and `finishOnly` is a health round. So a connect runs a change that is due, a begun change, or one forced by a
    /// missing quantum-safe key, while a health round runs only a change already begun and not postponed: its reply may
    /// be lost and the provider may already take only the new key, but it never starts one.
    static func allows(_ trigger: Trigger, pending: Bool, pendingPostponed: Bool, missingQuantumKey: Bool,
                       last: Date, now: Date, every: RenewalSchedule) -> Bool {
        // A change already begun is not a question of age, and neither is a key the provider never gave.
        guard pending || missingQuantumKey || due(last: last, now: now, every: every) else { return false }
        switch trigger {
        case .connect: return true
        case .healthCheck: return pending && !pendingPostponed
        }
    }
}
