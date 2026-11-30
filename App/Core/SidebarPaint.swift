import Foundation

/// What the sidebar wears over the system's glass. Glass takes its colour from the wallpaper behind the window, which
/// in dark mode sets a tinted sidebar beside the app's own near-black page; there the sidebar wears the page's colour,
/// as much of it as the page itself keeps, so the two always match. In light mode the glass stays as the system draws it.
nonisolated enum SidebarPaint {
    struct Layers: Equatable {
        /// The page's colour, under the surface.
        var ground: Double
        /// The raised surface colour, from the Sidebar setting.
        var surface: Double
    }

    /// `solidity`: the Sidebar setting, 0 to 1. `pageWash`: how much of its own colour the page keeps (1 when solid).
    static func layers(dark: Bool, solidity: Double, pageWash: Double) -> Layers {
        Layers(ground: dark ? pageWash : 0, surface: solidity)
    }
}
