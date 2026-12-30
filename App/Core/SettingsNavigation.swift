nonisolated struct SettingsNavigation<Pane> {
    var pane: Pane?
    var path: [String] = []

    mutating func open(_ target: Pane) {
        pane = target
        path.removeAll()
    }
}
