import Darwin

/// Reads configd's effective DNS snapshot, as Apple's diagnostic tool does. Uses the same private
/// libSystem entry points as the Mac engine. An unavailable reader or unrecognised ABI is inconclusive.
nonisolated enum SystemDNSResolvers {
    private typealias Copy = @convention(c) () -> UnsafeRawPointer?
    private typealias Free = @convention(c) (UnsafeRawPointer) -> Void

    private static let functions: (copy: Copy, free: Free)? = {
        let defaultImage = UnsafeMutableRawPointer(bitPattern: -2) // RTLD_DEFAULT
        guard let copy = dlsym(defaultImage, "dns_configuration_copy"),
              let free = dlsym(defaultImage, "dns_configuration_free") else { return nil }
        return (unsafeBitCast(copy, to: Copy.self), unsafeBitCast(free, to: Free.self))
    }()

    // dnsinfo.h from apple-oss-distributions/configd, DNSINFO_VERSION 20170629, pack(4).
    // Using unaligned loads keeps the packed pointers correct on both Mac architectures.
    private enum Config {
        static let version = 44
        static let generation = 24
        static let resolverCount = 0
        static let resolvers = 4
    }

    private enum Resolver {
        static let domain = 0
        static let serverCount = 8
        static let servers = 12
        static let order = 60
        static let interfaceIndex = 64
        static let flags = 68
        static let scopedOrServiceSpecific: UInt32 = 0x1000 | 0x2000
        static let defaultOrder: UInt32 = 200000
    }

    @concurrent static func read() async -> DNSConflict.Reading? {
        guard let functions, let config = functions.copy() else { return nil }
        defer { functions.free(config) }

        guard config.loadUnaligned(fromByteOffset: Config.version, as: UInt32.self) == 20170629 else { return nil }
        let count = Int(config.loadUnaligned(fromByteOffset: Config.resolverCount, as: Int32.self))
        guard (1...4096).contains(count),
              let resolvers = config.loadUnaligned(fromByteOffset: Config.resolvers, as: UnsafeRawPointer?.self) else { return nil }

        // Scoped and service-specific resolvers have separate arrays. Keep the flag check as well,
        // since an interface index by itself does not mean that a resolver is scoped.
        var entries: [DNSConflict.Resolver] = []
        for index in 0..<count {
            guard let resolver = resolvers.loadUnaligned(fromByteOffset: index * MemoryLayout<UnsafeRawPointer>.stride,
                                                         as: UnsafeRawPointer?.self) else { return nil }
            let serverCount = resolver.loadUnaligned(fromByteOffset: Resolver.serverCount, as: Int32.self)
            if serverCount == 0 { continue } // e.g. multicast-only .local
            guard serverCount > 0,
                  let servers = resolver.loadUnaligned(fromByteOffset: Resolver.servers, as: UnsafeRawPointer?.self),
                  let first = servers.loadUnaligned(as: UnsafePointer<sockaddr>?.self),
                  let server = numericAddress(first) else { return nil }
            let domain = resolver.loadUnaligned(fromByteOffset: Resolver.domain, as: UnsafePointer<CChar>?.self)
            let order = resolver.loadUnaligned(fromByteOffset: Resolver.order, as: UInt32.self)
            let interfaceIndex = resolver.loadUnaligned(fromByteOffset: Resolver.interfaceIndex, as: UInt32.self)
            let flags = resolver.loadUnaligned(fromByteOffset: Resolver.flags, as: UInt32.self)
            entries.append(DNSConflict.Resolver(server: server, order: order == 0 ? Resolver.defaultOrder : order,
                                                matchDomain: domain.map { String(cString: $0) },
                                                interfaceIndex: interfaceIndex,
                                                isScoped: flags & Resolver.scopedOrServiceSpecific != 0))
        }

        let generation = config.loadUnaligned(fromByteOffset: Config.generation, as: UInt64.self)
        // Swift's stable sort preserves configd's order for entries with the same rank.
        return DNSConflict.Reading(generation: generation, resolvers: entries.sorted { $0.order < $1.order })
    }

    private static func numericAddress(_ address: UnsafePointer<sockaddr>) -> String? {
        let length = socklen_t(address.pointee.sa_len)
        switch Int32(address.pointee.sa_family) {
        case AF_INET where length >= MemoryLayout<sockaddr_in>.size,
             AF_INET6 where length >= MemoryLayout<sockaddr_in6>.size:
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            return host.withUnsafeBufferPointer { $0.baseAddress.map { String(cString: $0) } }
        default:
            return nil
        }
    }
}
