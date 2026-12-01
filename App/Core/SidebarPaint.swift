import Foundation

/// The sidebar uses the page's ground in dark mode and system glass in light mode. Accessibility can force an opaque ground.
nonisolated enum SidebarPaint {
    struct Layers: Equatable {
        /// The page's colour, under the surface.
        var ground: Double
        /// The raised surface colour, from the Sidebar setting.
        var surface: Double
        /// Use the page's blur under the wash.
        var blur: Bool
    }

    /// `solidity`: the Sidebar setting, 0 to 1. `pageWash`: how much of its own colour the page keeps (1 when solid).
    static func layers(dark: Bool, solidity: Double, pageWash: Double, allowsTransparency: Bool = true) -> Layers {
        guard allowsTransparency else { return Layers(ground: 1, surface: 0, blur: false) }
        return Layers(ground: dark ? pageWash : 0, surface: solidity, blur: dark && pageWash < 1)
    }
}
