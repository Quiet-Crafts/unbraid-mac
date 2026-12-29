import AppIntents
import Foundation

struct TailscaleDeviceEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Tailscale Device"
    static let defaultQuery = TailscaleDeviceQuery()

    let id: String
    @Property(title: "Name") var name: String
    @Property(title: "Online") var online: Bool
    @Property(title: "Address") var address: String

    init(_ device: TailnetDevices.Device) {
        id = device.id
        name = device.name
        online = device.online
        address = Automation.address(device) ?? ""
    }

    var displayRepresentation: DisplayRepresentation {
        .init(title: "\(name)", subtitle: online ? "Online" : "Offline")
    }
}

nonisolated struct TailscaleDeviceQuery: EntityQuery {
    @MainActor func entities(for identifiers: [String]) async throws -> [TailscaleDeviceEntity] {
        let (_, session) = try await AutomationApp.tailscale()
        let devices = try Automation.devices(session)
        return try identifiers.map { id in
            guard let device = devices.first(where: { $0.id == id }) else { throw Automation.Failure.deviceGone }
            return TailscaleDeviceEntity(device)
        }
    }

    @MainActor func suggestedEntities() async throws -> [TailscaleDeviceEntity] {
        let (_, session) = try await AutomationApp.tailscale()
        return try Automation.devices(session).map(TailscaleDeviceEntity.init)
    }
}

extension AutomationApp {
    static func tailscale() async throws -> (AppModel, TailnetDevices.Session) {
        let deadline = ContinuousClock.now + .seconds(15)
        let model = try await ready(until: deadline)
        return (model, try await deviceSession(in: model, until: deadline))
    }

    static func deviceSession(in model: AppModel, until deadline: ContinuousClock.Instant) async throws -> TailnetDevices.Session {
        try await wait(until: deadline, failure: .noDevices) {
            if model.vpn.tsDeviceSession != nil { return true }
            let access = model.vpn.tsDeviceAccess
            guard access.eligible, access.routed, access.phase == .on,
                  access.status != .signInNeeded, access.status != .awaitingApproval else {
                throw Automation.Failure.noDevices
            }
            return false
        }
        guard let session = model.vpn.tsDeviceSession else { throw Automation.Failure.noDevices }
        return session
    }
}

nonisolated struct GetTailscaleDevicesIntent: AppIntent {
    static let title: LocalizedStringResource = "Get Tailscale Devices"
    static let description = IntentDescription("List Tailscale devices with their names, addresses, and whether they're online.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @MainActor func perform() async throws -> some IntentResult & ReturnsValue<[TailscaleDeviceEntity]> {
        .result(value: try await TailscaleDeviceQuery().suggestedEntities())
    }
}

nonisolated struct ExitNodeOptions: DynamicOptionsProvider {
    @MainActor func results() async throws -> [TailscaleDeviceEntity] {
        let (model, session) = try await AutomationApp.tailscale()
        let offers = Set(model.vpn.state.tsExitNodes.filter(\.online).map(\.id))
        return try Automation.devices(session).filter {
            $0.exitOption && $0.online && offers.contains($0.id)
        }.map(TailscaleDeviceEntity.init)
    }
}

struct ChooseExitNodeIntent: AppIntent {
    static let title: LocalizedStringResource = "Choose Exit Node"
    static let description = IntentDescription("Change the device used by your existing Tailscale exit routes.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Device", optionsProvider: ExitNodeOptions()) var device: TailscaleDeviceEntity
    static var parameterSummary: some ParameterSummary { Summary("Choose \(\.$device) as the exit node") }

    @MainActor func perform() async throws -> some IntentResult {
        let deadline = ContinuousClock.now + .seconds(15)
        let model = try await AutomationApp.ready(until: deadline)
        guard !Automation.exitRoutes(in: model.setup).isEmpty else { throw Automation.Failure.noExitRoute }
        let profile = model.setup.profile
        let session = try await AutomationApp.deviceSession(in: model, until: deadline)
        let peer = try Automation.device(device.id, in: session)
        let node = model.vpn.state.tsExitNodes.first { $0.id == peer.id }
        if node?.online == false { throw Automation.Failure.deviceOffline }
        let address = try Automation.exitAddress(peer, offered: node?.ip)
        guard !Automation.wouldEnrollTailscale(model.setup) else { throw Automation.Failure.firstStart }
        let identity = model.store.tailscaleCredentialIdentity
        guard model.setup.profile == profile else { throw Automation.Failure.didntChangeExit }
        try model.retargetTsExit(ip: address, name: peer.name)

        try await AutomationApp.wait(until: .now + .seconds(30), failure: .didntChangeExit) {
            guard model.store.tailscaleCredentialIdentity == identity else { throw Automation.Failure.noDevices }
            guard model.setup.profile == profile else { throw Automation.Failure.didntChangeExit }
            let routes = Automation.exitRoutes(in: model.setup)
            guard !routes.isEmpty, routes.allSatisfy({ $0.tsExit == address }) else {
                throw Automation.Failure.didntChangeExit
            }
            guard model.store.widgetSetupReady else { return false }
            if !model.setup.activeRoutes.contains(where: { routes.contains($0) }), model.vpn.routing?.tsExit == nil { return true }
            return model.vpn.tsDeviceSession != nil && model.vpn.routing?.tsExit == address &&
                model.vpn.tsStatus?.exitNode == peer.id
        }
        return .result()
    }
}

struct SendFilesToDeviceIntent: AppIntent {
    static let title: LocalizedStringResource = "Send Files to Device"
    static let description = IntentDescription("Send files to a Tailscale device that accepts them.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Files") var files: [IntentFile]
    @Parameter(title: "Device") var device: TailscaleDeviceEntity
    static var parameterSummary: some ParameterSummary { Summary("Send \(\.$files) to \(\.$device)") }

    @MainActor func perform() async throws -> some IntentResult {
        let (model, session) = try await AutomationApp.tailscale()
        guard !files.isEmpty else { throw Automation.Failure.noFiles }
        guard files.count <= Taildrop.sendLimit else { throw Automation.Failure.tooManyFiles }
        let control = FilesControl.shared
        let id = device.id

        func recipient() throws -> TailnetDevices.Device {
            guard let current = model.vpn.tsDeviceSession, current.epoch == session.epoch else {
                throw Automation.Failure.noDevices
            }
            let peer = try Automation.device(id, in: current)
            guard peer.online else { throw Automation.Failure.deviceOffline }
            guard FileSend.canSend(choice: control.choice, connected: model.vpn.state.phase == .on,
                                   thisMac: current.devices.me?.id == id, online: peer.online, receives: peer.canReceiveFiles) else {
                throw Automation.Failure.cantSend
            }
            return peer
        }
        _ = try recipient()

        let staging = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString, directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: staging) }
        let urls: [URL]
        do { urls = try await Self.fileURLs(files, in: staging) }
        catch is CancellationError { throw CancellationError() }
        catch { throw Automation.Failure.didntSend }
        let scoped = urls.filter { $0.startAccessingSecurityScopedResource() }
        defer { for url in scoped { url.stopAccessingSecurityScopedResource() } }

        try Task.checkCancellation()
        let peer = try recipient()
        let mine = Mine()
        let sent = await withTaskCancellationHandler {
            await withCheckedContinuation { done in
                control.send(urls, to: peer.id, device: peer.name, stillAllowed: { (try? recipient()) != nil },
                             finished: { done.resume(returning: $0) })
                mine.number = control.board.number
            }
        } onCancel: {
            // The shortcut was stopped. Another send that runs by then isn't touched.
            Task { @MainActor in if control.board.number == mine.number { control.cancelSend() } }
        }
        guard sent else { throw Automation.Failure.didntSend }
        return .result()
    }

    /// Which send is this shortcut's.
    @MainActor private final class Mine { var number: Int? }

    /// Files from another shortcut can be held in memory. Give those the same file checks as a file from Finder.
    @concurrent private static func fileURLs(_ files: [IntentFile], in staging: URL) async throws -> [URL] {
        try files.map { file in
            try Task.checkCancellation()
            if let url = file.fileURL { return url }
            let folder = staging.appending(path: UUID().uuidString, directoryHint: .isDirectory)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let url = folder.appending(path: Taildrop.sendName(file.filename), directoryHint: .notDirectory)
            try file.data.write(to: url)
            return url
        }
    }
}
