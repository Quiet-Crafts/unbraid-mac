import SwiftUI

/// The row for Proton's server list: one switch and Android's trust text beneath it. The caller
/// supplies the sign-in row, the switch value and where a change is saved.
struct ProtonThirdPartyListSection<Leading: View>: View {
    @Binding private var useThirdParty: Bool
    private let leading: Leading

    init(useThirdParty: Binding<Bool>, @ViewBuilder leading: () -> Leading) {
        _useThirdParty = useThirdParty
        self.leading = leading()
    }

    var body: some View {
        let text = ProtonThirdPartyListText(useThirdParty: useThirdParty)
        Section {
            leading
            Toggle(isOn: $useThirdParty) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(text.title).font(.system(size: 13))
                    Text(text.detail).font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            .accessibilityElement(children: .combine)
            .accessibilityLabel(text.title)
            .accessibilityHint(text.detail)
            .frame(minHeight: 44)
        } header: {
            Text(ProtonThirdPartyListText.sectionTitle)
        } footer: {
            Text(text.trust)
        }
    }
}

extension ProtonThirdPartyListSection where Leading == EmptyView {
    init(useThirdParty: Binding<Bool>) {
        self.init(useThirdParty: useThirdParty) { EmptyView() }
    }
}
