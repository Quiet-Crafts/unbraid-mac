import SwiftUI

/// What the sheet would apply: a place at a provider, one of the user's saved servers, or a Tailscale exit node.
private enum Choice: Hashable {
    case loc(Location)
    case own(String)
    /// A proxy server, by its keychain item (`Setup.proxyServers`, or one just added here).
    case proxy(String)
    case ts(ip: String, name: String)
    case nb(id: String, name: String)
}

/// Double VPN and Onion only run over OpenVPN: UDP unless TCP was chosen. A provider with a protocol choice (`Provider.protocols`)
/// keeps a choice it offers; the others have none.
private func effectiveProtocol(_ provider: String?, group: String?, choice: String?) -> String? {
    if provider == "nord" { return group.map(Nord.openVpnOnly.contains) == true ? (choice?.hasPrefix("openvpn") == true ? choice : "openvpn_udp") : choice }
    guard let choice, let p = provider.flatMap(Providers.get), p.protocols.contains(where: { $0.key == choice }) else { return nil }
    return choice
}

/// A city saved before regions were stored: Mullvad, IVPN and PIA can't tell which city it was, so it is picked again.
private func stale(_ l: Location) -> Bool { l.provider != "nord" && l.city != nil && l.region == nil }

/// A node name, or a Tailscale address (100.64.0.0/10, so the second octet is 64 to 127).
private func validNode(_ s: String) -> Bool {
    guard s.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9._-]{0,62}/) != nil else { return false }
    guard s.wholeMatch(of: /[0-9.]+/) != nil else { return true }
    let o = s.split(separator: ".", omittingEmptySubsequences: false).compactMap { Int($0) }
    return o.count == 4 && o.allSatisfy { (0...255).contains($0) } && o[0] == 100 && (64...127).contains(o[1])
}

/// Where a route, or an app's new route, leaves: a provider place, one of the user's servers, or a Tailscale device.
/// Nothing changes until "Use": the place, a Nord route's protocol and provider blocking are all applied together, so
/// Cancel leaves the route as it was.
struct PickerSheet: View {
    let target: String

    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @Environment(\.undoManager) private var undo
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.addProvider) private var addProvider
    @Environment(\.openSettings) private var openSettings
    @State private var chosen: String?
    @State private var protonBrowsing: ProtonSourceIdentity.Source?
    @State private var protonFlow: ProtonSignInFlow?
    @State private var query = ""
    @State private var groupChoice: String?
    @State private var protocolChoice: String?
    @State private var mine: Bool
    @State private var optionsOpen = false
    @State private var expanded: Set<Int> = []
    @State private var selection: Choice?
    /// A proxy server added from this sheet, held in memory: its password reaches the keychain, and the server a route,
    /// only on "Use". Closing the sheet any other way leaves nothing behind.
    @State private var addedProxy: PendingProxy?
    @State private var addingProxy = false
    /// Why "Use" couldn't save the choice.
    @State private var choiceError: String?
    @State private var groupResult: (lookup: Nord.PickerLookup, places: NordApi.GroupPlaces?)?
    @State private var retryGroup = 0
    @State private var timedOut = false
    /// Provider blocking chosen for this route in the sheet (nil = untouched; then nil = as set in Settings), applied on "Use".
    @State private var filterChoice: Bool??
    /// The Via chosen for this route in the sheet, applied on "Use" (starts as the route's own).
    @State private var viaChoice: ViaChoice
    /// The user picked something in the Via menu: only then does "Use" change the route's Via (a Via restored or held
    /// meanwhile stays as it is when only the place changes).
    @State private var viaTouched = false
    /// A change waiting on the limit question: the sheet stays until it is answered, and Cancel waits with it.
    @State private var applying = false
    /// A retry is under way: the earlier failure is not shown again until the new try has ended.
    @State private var retrying = false
    private var catalogFailed: Bool { !retrying && (provider.map { model.catalogFailures.contains($0.id) } ?? false) }

    init(target: String) {
        self.target = target
        let m = AppModel.shared
        let s = m.setup
        let route = s.route(target)
        let current = route.flatMap { $0.imported ? nil : Nord.pickerOpening($0.loc) }
        let exitTarget = NbPicker.routeID(target, in: s)
        let nbRoute = Setup.netbirdSupported ? s.route(exitTarget) : nil
        let nbChoice = nbRoute.flatMap { r in r.nbExit.map { Choice.nb(id: $0, name: NbPicker.name(r, id: $0)) } }
        let signed = Providers.all.filter { m.accounts[$0.id] != nil }
        // A route that already uses a Tailscale exit or a saved server opens on "My Servers".
        _mine = State(initialValue: route?.imported == true || nbChoice != nil || signed.isEmpty && (s.tailscale || !s.servers.isEmpty || !s.proxyServers.isEmpty || Setup.netbirdSupported && s.home.netbirdReady))
        _viaChoice = State(initialValue: ViaChoice(entry: route?.via, native: route?.viaNative ?? false))
        _groupChoice = State(initialValue: current?.group)
        if let current, m.protonSetup(current.provider) != nil {
            _protonBrowsing = State(initialValue: ProtonSetup.savedSource(current))
        }
        _protocolChoice = State(initialValue: current?.proto)
        // Preselect the current place with the protocol the rows will carry, so its row is highlighted.
        var l = current.flatMap { stale($0) ? nil : $0 }
        if let place = l { l?.proto = effectiveProtocol(place.provider, group: place.group, choice: place.proto) }
        let exit = Automation.exitRoutes(in: s).first { $0.id == exitTarget }
        _selection = State(initialValue: nbChoice ?? l.map(Choice.loc) ?? route.flatMap { r in r.own.map(Choice.own) ?? r.socks5.map { Choice.proxy($0.item) } }
            ?? exit.flatMap { r in r.tsExit.map { Choice.ts(ip: $0, name: r.tsName ?? $0) } })
    }

    // MARK: Derived

    private var signed: [any Provider] { Providers.all.filter { model.accounts[$0.id] != nil } }
    private var route: Route? { model.setup.route(target) }
    private var current: Location? { route.flatMap { $0.imported ? nil : $0.loc } }
    private var provider: (any Provider)? {
        let ids = Set(signed.map(\.id))
        return (chosen.flatMap { ids.contains($0) ? $0 : nil } ?? current.flatMap { ids.contains($0.provider) ? $0.provider : nil } ?? signed.first?.id).flatMap(Providers.get)
    }
    private var group: String? { provider?.id == "nord" ? groupChoice : nil }
    private var proto: String? { effectiveProtocol(provider?.id, group: group, choice: protocolChoice) }
    private var specialty: Nord.GroupKey? {
        guard provider?.id == "nord", let g = group, g != "legacy_standard" else { return nil }
        return Nord.groupKey(g, protocol: proto)
    }
    private var dedicatedAccount: String? { specialty?.group == Nord.dedicatedIp ? model.accounts["nord"] : nil }
    private var nordAccountIdentity: String? { model.accounts["nord"].map(Running.fingerprint) }
    private var groupLookup: Nord.PickerLookup? {
        specialty.map { Nord.PickerLookup($0, retry: retryGroup, account: nordAccountIdentity) }
    }
    private var allowed: NordApi.GroupPlaces? { groupResult?.lookup == groupLookup ? groupResult?.places : nil }
    private var groupFailed: Bool { groupResult != nil && groupResult?.lookup == groupLookup && allowed == nil }
    private var groupLabel: String { nordGroups.first { $0.key == group }?.label ?? "Other" }
    private var savedPins: [Location]? {
        guard groupFailed, group == "legacy_p2p" else { return nil }
        return Nord.savedP2pPins(model.setup, protocol: proto).filter { hit($0.label) }
    }
    private var protonSetup: ProtonSetup? { provider.flatMap { model.protonSetup($0.id) } }
    private var protonAccount: KeyAccount? {
        guard let plan = provider as? any ProtonPlan, protonSetup != nil, let blob = model.accounts[plan.id] else { return nil }
        return try? plan.keyAccount(blob)
    }
    private var protonSourceText: ProtonSourceText? {
        protonSetup?.sourceText(thirdParty: protonAccount?.protonCatalogue == true, browsing: protonBrowsing)
    }
    private var catalog: [Country] {
        if let protonSetup {
            guard let source = protonSourceText?.source else { return [] }
            if source == .firstParty {
                guard let catalogue = protonSetup.catalogue,
                      catalogue.authenticated.scope.account == protonAccount?.protonSessionID else { return [] }
                return catalogue.countries
            }
        }
        return provider.map { model.countries[$0.id] ?? [] } ?? []
    }

    private func tagProton(_ location: Location) -> Location {
        ProtonSetup.location(location, source: protonSourceText?.source)
    }

    private var selectionIsBrowsable: Bool {
        if case .nb(let id, _) = selection {
            return NbPicker.canPick(id, home: model.setup.home, status: model.netbirdPresentationStatus)
        }
        guard !mine, let selectedLocation else { return true }
        if selectedLocation.provider == "nord" {
            guard Nord.pickerSelection(selectedLocation, group: group) != nil else { return false }
            if group == Nord.dedicatedIp { return Nord.matchesNordGroup(selectedLocation, group, allowed) }
        }
        guard protonSetup != nil else { return true }
        return !catalog.isEmpty && protonSourceText?.canSelect(selectedLocation) == true
    }
    private var exitSelected: Bool { switch selection { case .ts, .nb: true; default: false } }
    /// Specialty groups exist in a few countries and cities only: list just those.
    private var countries: [Country] {
        if specialty != nil { return allowed?.countries(catalog) ?? [] }
        return catalog
    }
    private var hasLoad: Bool { provider?.hasLoad == true }
    private var q: String { query.trimmingCharacters(in: .whitespaces) }
    private var selectedLocation: Location? { if case .loc(let l) = selection { l } else { nil } }
    private func hit(_ s: String) -> Bool { q.isEmpty || s.localizedStandardContains(q) }
    private var proxies: [Socks5Profile] {
        let saved = model.setup.proxyServers
        return saved + [addedProxy?.profile].compactMap { $0 }.filter { a in !saved.contains { $0.item == a.item } }
    }
    private func proxy(_ item: String) -> Socks5Profile? { proxies.first { $0.item == item } }

    private func place(_ country: Country, _ city: City? = nil) -> Location {
        tagProton(Location(provider: provider?.id ?? "", countryId: country.id, countryCode: country.code, country: country.name,
                           cityId: city?.id, city: city?.name, region: city?.key, group: group, proto: proto))
    }

    private var anywhere: Location { tagProton(Location(provider: provider?.id ?? "", group: group, proto: proto)) }

    // MARK: Body

    var body: some View {
        let lookup = groupLookup, account = dedicatedAccount
        SheetFrame(title: title, subtitle: subtitle, width: SheetWidth.browser) {
            sourceRow
            if !mine {
                controls
                if let protonSourceText {
                    ProtonSourceLine(sourceText: protonSourceText) { source in
                        protonBrowsing = source
                        selection = nil
                        expanded = []
                    }.frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, Layout.gutter).padding(.bottom, 10)
                    if protonSourceText.source == .firstParty, protonSetup?.status == .unavailable, !catalog.isEmpty {
                        Button("Retry Proton's Server List") { retryProton() }
                            .disabled(retrying).padding(.horizontal, Layout.gutter).padding(.bottom, 10)
                    }
                }
            }
            if mine { searchRow }
            if route != nil { viaRow }
            Divider()
            content.id(lookup)
        } status: {
            status
        } actions: {
            Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(applying)
            Button(existingRoute != nil ? "Show \(picked ?? "…")" : "Use \(picked ?? "…")") { apply() }
                .contentButton(prominent: true).keyboardShortcut(.defaultAction).disabled(picked == nil || applying || !exitSelected && viaField.problem != nil || !selectionIsBrowsable)
        }
        .frame(height: 620)
        .onChange(of: nordAccountIdentity) {
            if selectedLocation?.group == Nord.dedicatedIp { selection = nil }
        }
        .task(id: lookup) {
            guard let lookup else { groupResult = nil; return }
            let places: NordApi.GroupPlaces?
            if lookup.key.group == Nord.dedicatedIp {
                if let account {
                    places = try? await Nord.dedicatedPlaces(account, protocol: lookup.key.tech)
                } else {
                    places = nil
                }
            } else {
                places = await model.nordGroupPlaces(lookup.key)
            }
            guard !Task.isCancelled, lookup == groupLookup else { return }
            groupResult = (lookup, places)
        }
        .task(id: "\(provider?.id ?? "")\(catalog.isEmpty)\(protonSourceText?.title ?? "")") { await load() }
        .protonSignInSheet($protonFlow)
        // After saving, the new server is selected, so "Use [Name]" applies it.
        .sheet(isPresented: $addingProxy) { ProxySheet { addedProxy = $0; selection = .proxy($0.profile.item); return nil } }
        .onChange(of: selection) { choiceError = nil }
        .onChange(of: viaChoice) { choiceError = nil }
        .onChange(of: choiceError) { _, error in
            if Setup.netbirdSupported, case .nb = selection, let error {
                AccessibilityNotification.Announcement(error).post()
            }
        }
        // Asked here while the picker is open: the main window can't show an alert behind this sheet, and Use waits for it.
        .limitAlert(shown: true)
    }

    /// An empty catalogue is fetched; a fetch that never lands is reported after a while.
    private func load() async {
        timedOut = false
        guard let p = provider, catalog.isEmpty else { return }
        if let protonSetup {
            guard let source = protonSourceText?.source else { return }
            if source == .firstParty {
                if retrying, let id = protonAccount?.protonSessionID { await protonSetup.reload(for: id) }
                retrying = false
                return
            }
        }
        model.refreshCountries(p.id)
        // Cancelled by a switch to another provider: that one's own wait decides, not this late wake-up.
        guard (try? await Task.sleep(for: .seconds(10))) != nil else { return }
        timedOut = true
        retrying = false
    }

    private func retryProton() {
        guard let protonSetup, let id = protonAccount?.protonSessionID, !retrying else { return }
        retrying = true
        Task {
            await protonSetup.reload(for: id)
            retrying = false
        }
    }

    private var title: String {
        if target.hasPrefix("app:") { let k = String(target.dropFirst(4)); return "Route for \(model.apps.app(k)?.name ?? k)" }
        return route.map { "Location for \($0.name)" } ?? "New Route"
    }

    private var subtitle: String {
        if route?.tsExit != nil { return "Tailscale exit node" }
        if Setup.netbirdSupported, route?.nbExit != nil { return NbPicker.subtitle }
        if route?.imported == true { return "My Servers" }
        guard let c = current else { return "Pick where this route exits" }
        return [Providers.get(c.provider)?.name ?? route?.source, c.pinName ?? c.city, c.pinned == nil ? (hasLoad ? "fastest server" : "automatic server") : nil].compactMap { $0 }.joined(separator: " · ")
    }

    private var sourceRow: some View {
        HStack {
            Spacer()
            Picker("Source", selection: Binding(get: { mine }, set: { mine = $0; query = ""; keepSelection(mine: $0, provider: provider?.id) })) {
                Text("Providers").tag(false)
                Text("My Servers").tag(true)
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
        }
        .padding(.horizontal, Layout.gutter).padding(.bottom, 12)
    }

    /// Only a choice that belongs to the list now on show stays selected, so "Use" never applies one that is out of sight.
    private func keepSelection(mine: Bool, provider: String?) {
        switch selection {
        case .loc(let l): if mine || l.provider != provider { selection = nil }
        case .own, .proxy, .ts, .nb: if !mine { selection = nil }
        case nil: break
        }
    }

    private var searchRow: some View {
        HStack { Spacer(); search("Server or device") }.padding(.horizontal, Layout.gutter).padding(.bottom, 10)
    }

    private func search(_ prompt: String) -> some View {
        TextField(prompt, text: $query, prompt: Text(prompt)).textFieldStyle(.roundedBorder).frame(width: 230).labelsHidden()
    }

    // MARK: Providers controls

    private var controls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                if let p = provider {
                    Menu {
                        Picker("Provider", selection: Binding(get: { p.id }, set: { chosen = $0; protonBrowsing = nil; expanded = []; protocolChoice = current?.provider == $0 ? current?.proto : nil; keepSelection(mine: false, provider: $0) })) {
                            ForEach(signed, id: \.id) { Text($0.name).tag($0.id) }
                        }.pickerStyle(.inline)
                        Divider()
                        Button("Add a Provider…", action: addProvider)
                    } label: { Text(p.name) }
                        .fixedSize().accessibilityLabel("Provider")
                    if p.id == "nord" || p.protocols.count > 1 {
                        Button { withAnimation(reduceMotion ? nil : .smooth(duration: 0.18)) { optionsOpen.toggle() } } label: {
                            HStack(spacing: 4) {
                                Text(p.id == "nord" ? "Options: \(p.protocols.first { $0.key == proto }?.label ?? ""), \(group == nil ? "standard" : nordGroups.first { $0.key == group }?.label ?? "") servers"
                                     : "Protocol: \(p.protocols.first { $0.key == proto }?.label ?? "")")
                                Image(systemName: "chevron.right").imageScale(.small).rotationEffect(.degrees(optionsOpen ? 90 : 0))
                            }
                            .foregroundStyle(.secondary).font(.callout)
                        }.buttonStyle(.plain)
                            .accessibilityLabel("\(optionsOpen ? "Hide" : "Show") Options for \(p.name)")
                            .accessibilityValue(optionsOpen ? "Expanded" : "Collapsed")
                    } else {
                        Text(p.proto).font(.callout).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                search("Country or city")
            }
            if optionsOpen, let p = provider, p.id == "nord" || p.protocols.count > 1 { protocolOptions(p) }
            HStack {
                if let r = route, !r.imported, r.loc.provider == provider?.id, let p = provider, p.protection != nil {
                    let shown: Bool? = filterChoice ?? r.filter
                    Menu(providerProtectionAvailable(model.setup.prefs.effectiveFilter) ? "\(p.name) blocking" : "Off while unbraid’s filter is on for VPN routes") {
                        Button { filterChoice = .some(nil) } label: { Label("As Set for \(p.name) in Settings", systemImage: shown == nil ? "checkmark" : "") }
                        Button { filterChoice = .some(true) } label: { Label("On for This Route", systemImage: shown == true ? "checkmark" : "") }
                        Button { filterChoice = .some(false) } label: { Label("Off for This Route", systemImage: shown == false ? "checkmark" : "") }
                    }.disabled(!providerProtectionAvailable(model.setup.prefs.effectiveFilter))
                }
                Spacer()
                Button("\(provider?.name ?? "Provider") Settings…") { Presentation.shared.settingsTab = 0; openSettings() }.buttonStyle(.link)
            }
        }
        .padding(.horizontal, Layout.gutter).padding(.bottom, 10)
    }

    /// The protocol rides on the pending place; server type only narrows the next place picked.
    private func protocolOptions(_ provider: any Provider) -> some View {
        let nord = provider.id == "nord"
        let openVpnOnly = nord && (group.map(Nord.openVpnOnly.contains) ?? false)
        return HStack(alignment: .top, spacing: 24) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Protocol").font(.caption).foregroundStyle(.secondary)
                ForEach(provider.protocols, id: \.label) { p in
                    let ok = p.key != nil || !openVpnOnly
                    Button { setProtocol(p.key) } label: {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Image(systemName: proto == p.key ? "checkmark.circle.fill" : "circle").foregroundStyle(proto == p.key ? AnyShapeStyle(Ink.accentText) : AnyShapeStyle(.secondary))
                            VStack(alignment: .leading, spacing: 0) {
                                Text(p.label)
                                Text(ok ? p.note : "Double VPN and Onion use OpenVPN").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }.buttonStyle(.plain).disabled(!ok)
                }
            }
            if nord { VStack(alignment: .leading, spacing: 6) {
                Text("Server type").font(.caption).foregroundStyle(.secondary)
                Picker("Server type", selection: Binding(get: { groupChoice }, set: { setGroup($0) })) {
                    ForEach(nordGroups, id: \.label) { Text($0.label).tag($0.key) }
                }.labelsHidden().fixedSize()
                Text("Lists only the countries that offer it. Pick a location to use it.").font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true).frame(width: 240, alignment: .leading)
            } }
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background(Ink.surface, in: .rect(cornerRadius: Corner.inner))
    }

    /// The pending place follows the options, so "Use" applies what the sheet shows.
    private func retag() {
        guard case .loc(var l) = selection, l.provider == provider?.id, provider?.protocols.isEmpty == false else { return }
        if l.provider == "nord", Nord.pickerSelection(l, group: groupChoice) == nil { selection = nil; return }
        l.proto = effectiveProtocol(l.provider, group: l.group, choice: protocolChoice)
        selection = .loc(Nord.pickerToSave(l))
    }

    private func setProtocol(_ p: String?) {
        protocolChoice = p
        // Double VPN and Onion only run over OpenVPN: NordLynx goes back to standard servers.
        if p == nil, groupChoice.map(Nord.openVpnOnly.contains) == true { groupChoice = nil }
        retag()
    }

    private func setGroup(_ g: String?) { groupChoice = g; retag() }

    // MARK: Via

    /// The route as "Use" would make it, without its Via: the pending place or server in its place.
    private var pending: Route? {
        guard let r = route else { return nil }
        var p = Route(id: r.id, hue: r.hue)
        switch selection {
        case .loc(let l): p.loc = l
        case .own(let id): if let o = model.setup.servers.first(where: { $0.id == id }) { (p.wg, p.ovpn, p.ss) = (o.wg, o.ovpn, o.ss) } else { return r }
        case .proxy(let item): if let x = proxy(item) { p.socks5 = x } else { return r }
        case .ts(let ip, let name): (p.tsExit, p.tsName) = (ip, name)
        case .nb(let id, let name): (p.nbExit, p.nbName) = (id, name)
        case nil: return r
        }
        return p
    }

    private var viaField: ViaField { ViaField(viaChoice, setup: model.setup, pending: pending) }

    /// Whether this route can go through another at all: a WireGuard route (a provider's, or an own server's), or one that
    /// already has a Via, so it can be taken off.
    private var viaOffered: Bool {
        guard let p = pending else { return false }
        return viaChoice.entry != nil || viaChoice.native || route?.via != nil || route?.viaNative == true
            || p.wg != nil || (!p.imported && p.loc.proto?.hasPrefix("openvpn") != true)
    }

    @ViewBuilder private var viaRow: some View {
        if viaOffered, let r = route {
            let setup = model.setup
            let pending = self.pending
            let field = ViaField(viaChoice, setup: setup, pending: pending)
            let entries = setup.routes.filter { $0.id != r.id && $0.via == nil && !$0.meshExit }
            let hops = pending.flatMap { p in p.imported ? nil : Providers.get(p.loc.provider).flatMap { $0.nativeHop ? $0 : nil } }
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Via").font(.callout).foregroundStyle(.secondary)
                    Menu {
                        Button { viaChoice = ViaChoice(); viaTouched = true } label: {
                            Label(ViaField.straightTitle, systemImage: field.straight ? "checkmark" : "")
                        }
                        ForEach(entries) { e in
                            let name = ViaField.entryLabel(e, setup: setup, excluding: r.id)
                            let two = ViaChoice(entry: e.id)
                            let one = ViaChoice(entry: e.id, native: true)
                            let why = ViaField.problem(two, setup: setup, pending: pending)
                            Button { viaChoice = two; viaTouched = true } label: {
                                Label("\(name): two tunnels", systemImage: viaChoice == two ? "checkmark" : "")
                            }.disabled(why != nil)
                                .help(why ?? "Two tunnels: \(name) sees this Mac's address, this server only its")
                            if let hops, ViaField.problem(one, setup: setup, pending: pending) == nil {
                                Button { viaChoice = one; viaTouched = true } label: {
                                    Label("\(name), one tunnel", systemImage: viaChoice == one ? "checkmark" : "")
                                }.help("\(hops.name)'s multi-hop: its server there forwards to this one. Faster, but your network can tell which server you leave from")
                            }
                        }
                    } label: {
                        Text(field.title).foregroundStyle(field.problem == nil ? .primary : Ink.warningText).lineLimit(1)
                    }.accessibilityLabel("Via").accessibilityValue(Text(field.title))
                    Spacer()
                }
                let exitViaProblem: String? = if case .nb = selection { NbPicker.viaRefusal } else { Automation.Failure.exitUsesVia.errorDescription }
                if let why = exitSelected && !field.straight ? exitViaProblem : field.problem {
                    Text(why).font(.caption).foregroundStyle(Ink.warningText).fixedSize(horizontal: false, vertical: true)
                } else if !field.straight {
                    Text(viaChoice.native ? "One tunnel: your network sees which server you leave from." : "Two tunnels: the first route sees this Mac's address, this one only the first's. If the first isn't connected, this one waits instead of going straight.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }.padding(.horizontal, Layout.gutter).padding(.bottom, 10)
        }
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if mine { myServers } else if provider == nil { noProvider } else { locations }
    }

    private var noProvider: some View {
        VStack(spacing: 10) {
            Text("No providers signed in. Sign in to browse their locations.").foregroundStyle(.secondary)
            Button("Add a Provider…", action: addProvider)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder private var locations: some View {
        if protonSetup != nil, protonSourceText == nil, let provider {
            VStack(spacing: 10) {
                Text(ProtonSourceText.signInToChooseLocation)
                    .foregroundStyle(.secondary)
                Button("Sign In to Proton…") { protonFlow = model.protonSignIn(provider.id) }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if catalog.isEmpty {
            VStack(spacing: 10) {
                if protonSourceText?.source == .firstParty
                    ? protonSetup?.status == .unavailable && !retrying
                    : catalogFailed || timedOut {
                    Text(provider.map { "Couldn't get \($0.name)'s server list." } ?? "Couldn't get the server list.").foregroundStyle(.secondary)
                    Button("Retry") { retrying = true; Task { await load() } }
                } else { ProgressView("Loading locations") }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if specialty != nil, countries.isEmpty {
            List(selection: $selection) {
                Section {
                    if groupFailed {
                        Text("Couldn't load \(groupLabel) locations.").foregroundStyle(.secondary)
                        Button("Retry") { retryGroup += 1 }
                    } else if allowed == nil {
                        ProgressView("Loading locations…")
                    } else if dedicatedAccount != nil, allowed?.cities.isEmpty == true {
                        Text("No Dedicated IP is available for this account and protocol.").foregroundStyle(.secondary)
                    } else {
                        Text("No country offers \(groupLabel) right now. Choose another server type in Route options.").foregroundStyle(.secondary)
                    }
                }
                if let savedPins { favouriteRows((locations: savedPins, hint: nil)) }
            }
        } else {
            List(selection: $selection) {
                if q.isEmpty { browse } else { results }
            }
        }
    }

    @ViewBuilder private var browse: some View {
        Label { Text(hasLoad ? "Fastest anywhere" : "Automatic") } icon: { Image(systemName: "bolt.fill").foregroundStyle(Ink.dim) }.tag(Choice.loc(anywhere)).help("Any country, picked on connect")
        favouriteRows(favourites)
        Section("All Countries · \(countries.count)") {
            ForEach(countries) { c in
                country(c, open: Binding(get: { expanded.contains(c.id) }, set: { if $0 { expanded.insert(c.id) } else { expanded.remove(c.id) } }))
                if expanded.contains(c.id) { ForEach(c.cities, id: \.id) { city($0, in: c) } }
            }
        }
    }

    /// Search covers favourites, countries and cities of the chosen provider.
    @ViewBuilder private var results: some View {
        let allFavourites = favourites
        let favs = allFavourites.locations.filter { hit($0.label) }
        let byName = countries.filter { hit($0.name) || hit($0.code) }
        let cities = countries.filter { c in !byName.contains(c) }.flatMap { c in c.cities.filter { hit($0.name) }.map { (c, $0) } }
        // The hint about earlier favourites is for browsing, never above search results.
        favouriteRows((favs, nil))
        if favs.isEmpty && byName.isEmpty && cities.isEmpty {
            Text("No matches").foregroundStyle(.secondary)
        } else {
            Section("Locations") {
                ForEach(byName) { country($0, open: nil) }
                ForEach(cities, id: \.1.id) { c, ct in city(ct, in: c, subtitle: c.name) }
            }
        }
    }

    private var favourites: (locations: [Location], hint: String?) {
        let providerID = provider?.id
        let saved = model.setup.favorites.filter { $0.provider == providerID && !stale($0) && Nord.matchesNordGroup($0, group, allowed)
            && ($0.provider != "surfshark" || Surfshark.offers($0, countries)) }
        let visible: (locations: [Location], hint: String?) =
            protonSetup == nil ? (saved, nil) : (protonSourceText?.favourites(saved) ?? ([], nil))
        var seen = Set<Location>()
        return (visible.locations.filter { seen.insert($0.favKey).inserted }, visible.hint)
    }

    @ViewBuilder private func favouriteRows(_ favourites: (locations: [Location], hint: String?)) -> some View {
        if !favourites.locations.isEmpty {
            Section("Favourites") { ForEach(favourites.locations, id: \.favKey) { favourite($0) } }
        } else if let hint = favourites.hint {
            Text(hint).foregroundStyle(.secondary)
        }
    }

    private func favourite(_ f: Location) -> some View {
        var l = f
        if protonSetup == nil {
            l.group = group
            l.proto = proto
        }
        l = tagProton(l)
        return PlaceRow(loc: l, title: f.label, code: f.code, source: source, selected: selectedLocation, savedFavourite: f) { choose($0) }
            .tag(Choice.loc(l))
    }

    private func country(_ c: Country, open: Binding<Bool>?) -> some View {
        let l = place(c)
        return PlaceRow(loc: l, title: c.name, code: c.code, count: c.serverCount, expanded: c.cities.isEmpty ? nil : open, source: source, selected: selectedLocation) { choose($0) }
            .tag(Choice.loc(l))
    }

    private func city(_ ct: City, in c: Country, subtitle: String? = nil) -> some View {
        let l = place(c, ct)
        return PlaceRow(loc: l, title: ct.name, subtitle: subtitle, code: subtitle == nil ? nil : c.code, indent: subtitle == nil, source: source, selected: selectedLocation) { choose($0) }
            .tag(Choice.loc(l))
    }

    private var source: (any Provider, String)? { provider.flatMap { p in model.accounts[p.id].map { (p, $0) } } }

    /// A server picked from a list pins the place to it.
    private func choose(_ l: Location) { selection = .loc(l) }

    // MARK: My servers

    private var myServers: some View {
        let s = model.setup
        let nodes = model.vpn.state.tsExitNodes.sorted { $0.online && !$1.online }
        let devices = nodes.filter { hit($0.name) || hit($0.ip) }
        let own = s.servers.filter { hit($0.name) || hit($0.kind) }
        let socks = proxies.filter { hit($0.name) || hit($0.caption) }
        let exits = Automation.exitRoutes(in: s)
        let exit = exits.first
        let typed = s.tailscale && !q.isEmpty && validNode(q) && !nodes.contains { $0.isExit(q) || $0.name.caseInsensitiveCompare(q) == .orderedSame } ? q : nil
        let netbird = NbPicker.Rows(setup: s, target: target, status: model.netbirdPresentationStatus,
                                     nodes: model.netbirdExitNodes, query: query)
        return List(selection: $selection) {
            if s.tailscale {
                Section("Tailscale Exit Node") {
                    let note = [nodes.isEmpty ? "Connect and sign in to Tailscale to see your devices." : nil,
                                (exit?.tsName ?? exit?.tsExit).map { "One exit node at a time. Choosing another replaces \($0)." }].compactMap { $0 }.joined(separator: " ")
                    if !note.isEmpty && q.isEmpty { Text(note).font(.callout).foregroundStyle(.secondary) }
                    ForEach(devices, id: \.ip) { n in
                        let used = exits.filter { n.isExit($0.tsExit) }.count
                        let tag: Choice = if case .ts(let ip, _) = selection, n.isExit(ip), let selection { selection }
                                          else { .ts(ip: n.ip, name: n.name) }
                        HStack(spacing: 8) {
                            StatusDot(color: n.online ? Ink.successText : Ink.off)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(n.name).foregroundStyle(n.online ? .primary : .secondary)
                                Text("\(n.ip) · \(n.online ? "online" : "offline") · " + (used == 0 ? "not used" : "used by \(used) route\(used == 1 ? "" : "s")")).font(.caption).foregroundStyle(.secondary)
                            }
                        }.tag(tag)
                    }
                    // A device the tailnet hasn't listed yet (not connected, or just added) can still be named.
                    if let t = typed {
                        exitRow("Use \(t)", detail: "As this route's Tailscale exit node")
                            .tag(Choice.ts(ip: t, name: t))
                    }
                }
            }
            if let signIn = netbird.signIn {
                Section(NbPicker.section) {
                    Text(signIn).font(.callout).fixedSize(horizontal: false, vertical: true).selectionDisabled()
                    Button {
                        dismiss()
                        AppModel.openNetbirdSettings()
                    } label: {
                        exitRow(NbPicker.signInTitle, detail: NbPicker.settingsCaption).accessibilityElement(children: .combine)
                    }.selectionDisabled()
                }
            } else if netbird.showSection {
                Section(NbPicker.section) {
                    if let note = netbird.note {
                        Text(note).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true).selectionDisabled()
                    }
                    if let gone = netbird.gone {
                        Text(gone).font(.callout).fixedSize(horizontal: false, vertical: true).selectionDisabled()
                    }
                    ForEach(netbird.matches, id: \.id) { node in
                        let name = NbPicker.nodeName(node)
                        let id = NbPicker.label(node.id)
                        let tag: Choice = if case .nb(let chosen, _) = selection, chosen == node.id, let selection { selection }
                                          else { .nb(id: node.id, name: name) }
                        exitRow(name, detail: id == name ? nil : id).accessibilityElement(children: .combine).tag(tag)
                    }
                    if let id = netbird.typed {
                        exitRow(NbPicker.typedTitle(id), detail: NbPicker.typedDetail)
                            .accessibilityElement(children: .combine).tag(Choice.nb(id: id, name: NbPicker.label(id)))
                    }
                }
            }
            if !own.isEmpty || !socks.isEmpty {
                Section("My Servers") {
                    ForEach(own) { o in
                        HStack(spacing: 10) {
                            Text(o.code).font(.system(size: 11, weight: .bold)).foregroundStyle(.secondary).frame(width: 34)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(o.name)
                                Text(o.pickerKind).font(.caption).foregroundStyle(.secondary)
                            }
                        }.tag(Choice.own(o.id))
                    }
                    ForEach(socks, id: \.item) { x in
                        HStack(spacing: 10) {
                            Text("S5").font(.system(size: 11, weight: .bold)).foregroundStyle(.secondary).frame(width: 34)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(x.name)
                                Text(x.caption).font(.caption).foregroundStyle(.secondary)
                            }
                        }.tag(Choice.proxy(x.item))
                    }
                }
            }
            if devices.isEmpty && own.isEmpty && socks.isEmpty && typed == nil && netbird.matches.isEmpty && netbird.typed == nil && netbird.signIn == nil && !q.isEmpty { Text("No matches").foregroundStyle(.secondary) }
            if q.isEmpty {
                Section {
                    HStack {
                        Text(NbPicker.serversNote(hasServers: s.tailscale || netbird.ready || !s.servers.isEmpty || !proxies.isEmpty))
                            .font(.callout).foregroundStyle(.secondary)
                        Spacer()
                        Button("Add Proxy Server…") { addingProxy = true }
                        Button("Open Settings") { Presentation.shared.settingsTab = 0; openSettings() }
                    }
                }.selectionDisabled()
            }
        }
    }

    private func exitRow(_ title: String, detail: String?) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title)
            if let detail { Text(detail).font(.caption).foregroundStyle(.secondary) }
        }
    }

    // MARK: Footer

    private var picked: String? {
        switch selection {
        case .loc(let l): return l.pinName ?? l.country.map { _ in l.label } ?? (hasLoad ? "Fastest anywhere" : "Automatic")
        case .own(let id): return model.setup.servers.first { $0.id == id }?.name
        case .proxy(let item): return proxy(item)?.name
        case .ts(_, let name), .nb(_, let name): return name
        case nil: return nil
        }
    }

    /// "New Route" on a place that already is one.
    private var existingRoute: Route? {
        guard target.isEmpty, let l = selectedLocation else { return nil }
        return model.setup.routes.first { !$0.imported && $0.loc.ident == l.ident }
    }

    private var status: some View {
        let who = target.hasPrefix("app:") ? model.apps.app(String(target.dropFirst(4)))?.name ?? "This app" : "This route"
        let text = choiceError ?? picked.map { existingRoute != nil ? "\($0) is already a route." : "\(who) will leave through \($0)." }
        return Text(text ?? "Pick where this route exits").lineLimit(choiceError == nil ? 1 : nil)
            .fixedSize(horizontal: false, vertical: choiceError != nil)
    }

    /// Follows Android: "" adds a route, a route id changes it, "app:<key>" adds one and moves the app onto it.
    private func apply() {
        guard selectionIsBrowsable else { return }
        switch selection {
        case .loc(let chosen):
            let l = Nord.pickerToSave(chosen)
            if target.isEmpty {
                // A place that is already a route is shown instead of added twice.
                if let existing = existingRoute { Presentation.shared.page = .apps(existing.id) } else { model.addRoute(l) }
            }
            else if target.hasPrefix("app:") { model.addRouteForApp(String(target.dropFirst(4)), l) }
            else {
                // The place and the filter choice are one change, so a Cancel at the limit question leaves both as they were.
                var filter: Bool??
                if let choice = filterChoice, let r = model.setup.route(target), !r.imported, r.loc.provider == l.provider { filter = choice }
                applying = true
                model.setLocation(target, l, filter: filter, via: viaTouched ? viaChoice : nil) { applying = false; if $0 { dismiss() } }
                return
            }
        case .own(let id): if let s = model.setup.servers.first(where: { $0.id == id }) { model.useServer(target, s, via: route == nil || !viaTouched ? nil : viaChoice) }
        case .proxy(let item):
            if let a = addedProxy, a.profile.item == item {
                if let e = model.addProxy(target, a) { choiceError = e; return }
            } else if let x = proxy(item) { model.useProxy(target, x) }
            // The default route now runs a proxy on this Mac: the same question as Make Default, once this closes.
            if model.setup.defaultRoute == target, model.setup.asksProxyApp(target) { Presentation.shared.proxyAppNext = target }
        case .ts(let ip, let name):
            do { try model.addTsExit(target, ip: ip, name: name, via: viaTouched ? viaChoice : nil, undo: undo) }
            catch { choiceError = error.localizedDescription; return }
        case .nb(let id, let name):
            do { try model.addNbExit(target, id: id, name: name, via: viaTouched ? viaChoice : nil, undo: undo) }
            catch { choiceError = error.localizedDescription; return }
        case nil: return
        }
        dismiss()
    }
}

/// One place: country, city or favourite, with server and favourite actions.
private struct PlaceRow: View {
    private let model = AppModel.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let loc: Location
    let title: String
    var subtitle: String?
    var code: String?
    var count = 0
    var indent = false
    var expanded: Binding<Bool>?
    let source: (any Provider, String)?
    let selected: Location?
    var savedFavourite: Location?
    let onServer: (Location) -> Void
    @State private var servers = false

    var body: some View {
        let favourite = savedFavourite ?? loc
        let fav = model.setup.favorites.contains { $0.favKey == favourite.favKey }
        HStack(spacing: 8) {
            if let expanded {
                Button { withAnimation(reduceMotion ? nil : .smooth(duration: 0.18)) { expanded.wrappedValue.toggle() } } label: {
                    Image(systemName: "chevron.right").imageScale(.small).rotationEffect(.degrees(expanded.wrappedValue ? 90 : 0))
                        .frame(width: 28, height: 28).contentShape(.rect)
                }.buttonStyle(.quiet).help(expanded.wrappedValue ? "Hide Cities" : "Show Cities")
                    .accessibilityLabel("\(expanded.wrappedValue ? "Hide" : "Show") Cities in \(title)")
                    .accessibilityValue(expanded.wrappedValue ? "Expanded" : "Collapsed")
            } else { Color.clear.frame(width: indent ? 50 : 28, height: 1) }
            if let code { Text(code).font(.system(size: 11, weight: .bold)).foregroundStyle(.secondary).frame(width: 26, alignment: .leading) }
            Text(title)
            if let subtitle { Text(subtitle).foregroundStyle(.secondary) }
            Spacer()
            if loc.pinned == nil, loc.country != nil, source != nil {
                Button("Pick a Server…") { servers = true }.buttonStyle(.borderless).foregroundStyle(Ink.accentText)
                    .accessibilityLabel("Pick a Server in \(loc.label)")
                    .popover(isPresented: $servers, arrowEdge: .leading) {
                        if let (p, account) = source {
                            ServerList(provider: p, account: account, loc: loc, selected: selected) { s in
                                var l = loc
                                l.pinned = s
                                servers = false
                                onServer(l)
                            }
                        }
                    }
            }
            if count > 0 { Text("\(count.formatted()) server\(count == 1 ? "" : "s")").font(.callout).foregroundStyle(.secondary) }
            Button { model.toggleFavorite(favourite) } label: { Image(systemName: fav ? "star.fill" : "star") }
                .buttonStyle(.quiet).foregroundStyle(fav ? AnyShapeStyle(Ink.warningText) : AnyShapeStyle(.secondary))
                .help(fav ? "Remove from Favourites" : "Add to Favourites")
                .accessibilityLabel("\(fav ? "Remove" : "Add") \(loc.label) \(fav ? "from" : "to") Favourites")
                .accessibilityValue(fav ? "Favourite" : "Not a Favourite")
        }
        .contentShape(.rect)
    }
}

/// Up to 20 Nord servers or 200 elsewhere: servers with a problem last, then lowest load first (unknown last).
private struct ServerList: View {
    private let model = AppModel.shared
    let provider: any Provider
    let account: String
    let loc: Location
    let selected: Location?
    let pick: (Server) -> Void
    @State private var list: [Server]?
    @State private var failed = false
    @State private var attempt = 0

    var body: some View {
        Group {
            if failed {
                VStack(spacing: 10) {
                    Text("Couldn't load servers. Check the connection.").foregroundStyle(.secondary).multilineTextAlignment(.center)
                    Button("Retry") { failed = false; attempt += 1 }
                }.padding()
            } else if let list {
                if list.isEmpty { Text("No servers found").foregroundStyle(.secondary) } else {
                    List(Array(list.enumerated()), id: \.offset) { _, s in
                        let pinned = pinned(s)
                        let fav = model.setup.favorites.contains { $0.favKey == pinned.favKey }
                        HStack {
                            Button { pick(s) } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 0) {
                                        Text(s.name)
                                        Text([s.city.nilIfEmpty, provider.hasLoad && s.load >= 0 ? "\(s.load)% load" : nil, s.note].compactMap { $0 }.joined(separator: " · "))
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if selected?.provider == provider.id, selected?.pinned?.name == s.name {
                                        Image(systemName: "checkmark").foregroundStyle(Ink.accentText).accessibilityLabel("Selected")
                                    }
                                }.contentShape(.rect)
                            }.buttonStyle(.plain)
                            Button { model.toggleFavorite(pinned) } label: { Image(systemName: fav ? "star.fill" : "star") }
                                .buttonStyle(.quiet).foregroundStyle(fav ? AnyShapeStyle(Ink.warningText) : AnyShapeStyle(.secondary))
                                .help(fav ? "Remove from Favourites" : "Add to Favourites")
                                .accessibilityLabel("\(fav ? "Remove" : "Add") \(s.name) \(fav ? "from" : "to") Favourites")
                                .accessibilityValue(fav ? "Favourite" : "Not a Favourite")
                        }
                    }
                }
            } else { ProgressView("Loading servers") }
        }
        .frame(width: 300, height: 320)
        .task(id: attempt) {
            let result = try? await provider.servers(loc, account, limit: provider.id == "nord" ? 20 : 200, opts: model.setup.opts[provider.id] ?? [:])
            guard !Task.isCancelled else { return }
            guard let found = result else { failed = true; return }
            // Servers with a problem the provider names (a warning, out of service) after the others, then by load.
            list = found.sorted { a, b in
                if a.flagged != b.flagged { return b.flagged }
                return (a.load < 0 ? .max : a.load) < (b.load < 0 ? .max : b.load)
            }
        }
    }

    private func pinned(_ server: Server) -> Location {
        var l = loc
        l.pinned = server
        return l
    }
}
