import Foundation

nonisolated extension NetworkMark {
    /// The network the Mac is on now, as a reading: the fingerprints of its routers (`NetworkRules.members`); nil when it
    /// has no router to tell it by (no network, one whose router hasn't answered yet, or one this app can't tell apart:
    /// see above). `interface`: the one macOS prefers (Wi-Fi or Ethernet, never a tunnel). The IPv6 routers first,
    /// always: the two ways would otherwise take turns naming one network.
    static func current(salt: String, interface: String) async -> String? {
        let routers = routers6(on: interface, routes: table(AF_INET6, RTF_GATEWAY))
        if !routers.isEmpty { return reading(routers.map { mark(salt: salt, router: "v6 " + $0) }) }
        guard let gateway = gateway(on: interface, routes: routes()), let hardware = await hardware(of: gateway, on: interface) else { return nil }
        return mark(salt: salt, router: "mac " + hardware)
    }

    /// The hardware address of IPv4 `address` on the local network, as macOS's own `arp` reports it; nil when it isn't
    /// known, which it never is to an app without access to the local network. The interface's whole table is
    /// listed: asked for one address, `arp` looks it up through the routing table, which sends it into the VPN's tunnel
    /// while one runs, and finds no entry.
    static func hardware(of address: String, on interface: String) async -> String? {
        guard address.split(separator: ".").count == 4, address.allSatisfy({ $0.isNumber || $0 == "." }),
              interface.allSatisfy({ $0.isLetter || $0.isNumber }) else { return nil }
        return await SystemTool.output("/usr/sbin/arp", ["-a", "-n", "-i", interface]).flatMap { parseArp($0, for: address) }
    }
}
