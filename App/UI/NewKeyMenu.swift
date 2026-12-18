import SwiftUI

/// The "New key" row for a provider page's Advanced settings: the title, the caption saying when the
/// key was last changed and when it changes next, and a pop-up menu of the six intervals, with the explanation beneath.
/// The provider page keeps this menu hidden while automatic renewal is off.
struct NewKeyMenu: View {
    /// Off by design (owner, 17 Dec 2026): the Mac has no automatic key renewal. Switching it on would first need an
    /// extension confirmation that the old tunnel was withdrawn. The renewal code stays dormant.
    static let enabled = false

    static func selection(for provider: String, in store: Store) -> Binding<RenewalSchedule> {
        Binding(get: { store.setup.renewalInterval(for: provider) },
                set: { choice in store.update { save(choice, for: provider, in: &$0) } })
    }

    nonisolated static func save(_ choice: RenewalSchedule, for provider: String, in setup: inout Setup) {
        guard choice != setup.renewalInterval(for: provider) else { return }
        setup.setRenewalInterval(choice, for: provider)
    }

    init?(provider: String, name: String, account blob: String?, store: Store) {
        guard let blob else { return nil }
        self.provider = provider
        self.name = name
        let keyAt: Int64?
        switch provider {
        case "ivpn":
            guard let account = try? Ivpn.account(blob), !account.sessionToken.isEmpty else { return nil }
            keyAt = account.keyAt
            pending = account.pending != nil
        case "airvpn":
            guard let account = try? JSON.decode(AirVpn.RenewalAccount.self, Data(blob.utf8), "AirVPN"),
                  account.credentials.ownDevice == true,
                  account.credentials.apiKey?.isEmpty == false,
                  account.credentials.deviceId?.isEmpty == false else { return nil }
            keyAt = account.keyAt
            pending = account.renewing != nil
        default:
            return nil
        }
        last = keyAt.flatMap { $0 > 0 ? Date(timeIntervalSince1970: Double($0) / 1_000) : nil }
        _every = Self.selection(for: provider, in: store)
    }

    let provider: String
    let name: String
    /// When this provider last gave the Mac a key, from the account it keeps: nil when that isn't known.
    let last: Date?
    /// A change already sent whose reply never came.
    var pending = false
    @Binding var every: RenewalSchedule

    var text: RenewalMenuText? {
        RenewalMenuText(provider: provider, name: name, every: every, last: last, pending: pending)
    }

    var body: some View {
        if let text {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 12) {
                    IconTile(symbol: "key", color: IconTile.Tile.gray, size: Measure.rowIcon)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(RenewalMenuText.title).font(.system(size: 13))
                        Text(text.caption).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2).help(text.caption)
                    }
                    .frame(minWidth: 160, alignment: .leading).layoutPriority(1)
                    .accessibilityElement(children: .combine)
                    Spacer(minLength: 8)
                    Menu {
                        ForEach(text.choices) { choice in
                            Button(choice.title) { every = choice.value }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Text(text.chosenTitle)
                            Image(systemName: "chevron.up.chevron.down").font(.system(size: 9, weight: .semibold))
                        }
                        .font(.system(size: 13))
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .accessibilityLabel(RenewalMenuText.title)
                    .accessibilityValue(text.chosenTitle)
                }
                .frame(minHeight: Measure.listRow)
                // A change whose reply never came: unbraid keeps trying, so the row says so.
                if let pending = text.pending {
                    HStack(alignment: .firstTextBaseline, spacing: 5) {
                        Image(systemName: "clock").font(.system(size: 11)).accessibilityHidden(true)
                        Text(pending).font(.system(size: 12))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.leading, Measure.rowIcon + 12)
                }
                Text(text.footer).font(.system(size: 11)).foregroundStyle(.secondary)
                    .padding(.leading, Measure.rowIcon + 12)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
