import SwiftUI

/// A route's mark: a short bar cut at the angle of the logo's slash, in the route's colour. It always sits beside the
/// route's name, since colours repeat once there are more than seven routes. Shared by the app and the widgets.
struct Slash: View {
    let color: Color
    /// The bar's height; it is a fifth as wide (3 pt at least). 12 beside body text, 22 beside a page title.
    var height: CGFloat = 12
    var via = false
    var columnWidth: CGFloat? = nil

    var body: some View {
        if let columnWidth { mark.frame(width: columnWidth) }
        else { mark }
    }

    @ViewBuilder private var mark: some View {
        if via {
            DoubleSlash(color: color, height: height, barWidth: max(3, height * 0.2))
        } else {
            Capsule().fill(color).frame(width: max(3, height * 0.2), height: height)
                .rotationEffect(.degrees(18)).frame(width: height * 0.5).accessibilityHidden(true)
        }
    }

    /// Only lists with a paired mark need more space than the existing single-slash layout.
    nonisolated static func columnWidth<Rows: Sequence>(for rows: Rows, height: CGFloat = 12,
                                                       via: (Rows.Element) -> Bool) -> CGFloat? {
        rows.contains(where: via) ? width(height: height, via: true) : nil
    }

    nonisolated static func width(height: CGFloat, via: Bool) -> CGFloat {
        via ? DoubleSlash.width(height: height, barWidth: max(3, height * 0.2)) : height * 0.5
    }
}

/// The two parallel strokes also share their spacing with the AppKit route cell.
struct DoubleSlash: View {
    let color: Color
    let height: CGFloat
    let barWidth: CGFloat
    var angle: CGFloat = 18

    nonisolated static func separation(height: CGFloat, barWidth: CGFloat) -> CGFloat {
        barWidth + max(3, height * 0.18)
    }

    nonisolated static func width(height: CGFloat, barWidth: CGFloat, angle: CGFloat = 18) -> CGFloat {
        let radians = angle * .pi / 180
        return ceil(separation(height: height, barWidth: barWidth) + barWidth * cos(radians) + height * sin(radians))
    }

    var body: some View {
        let offset = Self.separation(height: height, barWidth: barWidth) / 2
        ZStack {
            bar.offset(x: -offset)
            bar.offset(x: offset)
        }
        .frame(width: Self.width(height: height, barWidth: barWidth, angle: angle))
        .accessibilityHidden(true)
    }

    private var bar: some View {
        Capsule().fill(color).frame(width: barWidth, height: height).rotationEffect(.degrees(angle))
    }
}
