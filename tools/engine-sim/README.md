# The engine simulator: the Mac's closest thing to an emulator

A Mac app has no Android-style emulator, and the owner's Mac runs his own app and his own VPN. This runs the engine the
app ships (`~/Development/unbraid-mac-deps/sing-box-cli-mac`, the same build `ProviderFixtures.engine()` checks the stamp
of) on the configuration the app's own `Compiler.compile` makes for a realistic setup, sends **real** traffic through it
— `curl` for connections, `dig` for lookups — and reads the engine's debug log back to say where each one went.

Nothing of the owner's is touched and no test packet leaves this Mac. Successful target connections reach a listener the test
started on `127.0.0.1`. The local network the config names is stood in as `127.0.0.9`, where nothing answers, so the
router and his devices are never dialled. An address a check needs *refused* is `127.0.0.53`: loopback, nothing
listening, and refused by the config before anything is dialled. No check aims a packet at the home network, at a
device on it, or at the internet.

## Running it

```
UNBRAID_SING_BOX=$HOME/Development/unbraid-mac-deps/sing-box-cli-mac \
  xcodebuild -project unbraid.xcodeproj -scheme UnbraidTests -only-testing:UnbraidTests/EngineSimTests test
```

Needs the CLI: `tools/build-cli.sh`. Without it all eleven traffic tests skip (`XCTSkip`), while the transform test still runs —
and a skipped class is a green run too, so read the skipped count, not the tick. The whole class runs in about 25 s; one
test class, one engine run per configuration, and each run is a temporary folder that is removed when the test ends.
Everything is on loopback, so it works offline.

The tests are `Tests/EngineSimTests.swift` (the scenarios) and `Tests/EngineSim.swift` (the simulator).

## What it proves

**Selected scenarios, not coverage**: twelve tests over one realistic setup and its deny-all, stale-seal and pause
variants. They are evidence that those routes are what the config says; they say nothing about a setup, an app or a
country they don't name.

**Two of them pass on a known defect.** `testKnownDefectTheStaleSealFallbackSendsAVpnAppsTrafficDirectUntilB06` asserts
today's leak (H3: a stale seal sends an app that was on a VPN out from this Mac's address) and
`testKnownDefectAnAppsIpv6EntersItsTunnelUntilB07` asserts that an app's IPv6 enters a tunnel that carries IPv4 only
instead of being refused (the audit's M11). Both flip when those batches land. A green run means the defects are still
what the config does — not that routing is right.

## What it does with the compiled config

The plan the CLI needs, worked out the hard way (memory note of 2026-11-17, plus one step this Mac demanded):

1. Each VPN endpoint becomes a `direct` outbound with the route's own tag and a `connect_timeout`, so a route still
   leaves by "its own" outbound and the log names it. The tunnels' `inbound` refuse rules are dropped with them.
2. The tun becomes loopback inbounds. UDP and local DNS servers point to local responders, which answer names with
   `127.0.0.1` and TXT queries with their own tags. The fake IP pool also uses loopback addresses.
3. **The engine cannot name the process behind a connection here.** It logs `failed to search process: process not found`
   for loopback traffic, whatever program sent it, so a `process_path_regex` rule would never match and every scenario
   would silently prove the default route instead of the app's. So each app key gets a loopback pair of its own (a `mixed`
   inbound for its connections, a `direct` UDP one for its own lookups) and every `process_path_regex` rule is rewritten,
   in its place, to the engine's own `inbound` matcher. Nothing else about a rule changes: same position, same action, same
   outbound, same `resolve`. A pattern no app owns stops the transform with its name — it never silently drops a rule.
   `testTheTransformKeepsEveryRuleAndOnlyRenamesItsMatcher` holds this to its word, matcher by matcher and nested rules
   included.
4. Every local-network destination the config names (`Compiler.lan`, `Compiler.lan6`) is stood in as `127.0.0.9/32`, so a
   "LAN" connection takes the rule the config wrote for the local network and reaches nothing but this Mac. Not
   `127.0.0.1`: `resolve` turns a fake address into that one — the target listens there — and a local-network rule must
   not claim it.

Each scenario checks the selected config decision with the engine's dialling, synthetic DNS and rejection behavior. It
does not exercise macOS process lookup.

## What it cannot cover

- **No tun**: no gVisor stack, no route installation, no `route_exclude_address`, no UDP session mapping, and no
  address-rule dialling of its own `ip_cidr` (that patch only matters for a real tun).
- **No NetworkExtension**: no system extension lifecycle, no Connect on Demand, no kill switch enforced by macOS, no
  packet tunnel provider, no XPC.
- **No real handshake**: WireGuard, OpenVPN, Shadowsocks and Tailscale are `direct` stand-ins here — the dep `endpoints`
  of the config are dropped. A tunnel that fails to come up, a dropped handshake, a key the server refuses — none of that
  is covered. A Shadowsocks or SOCKS *outbound* is left exactly as the config wrote it, so a scenario that carried one
  would really dial it; none does today.
- **Not every DNS server type**: a `udp` or `local` resolver is stood in, the `fakeip` range becomes `127.64.0.0/10`, a `hosts` entry is left as it is,
  and an `openvpn` one (OpenVPN's pushed DNS) or a `tailscale` one (the tailnet's) stops the transform with its name. No
  OpenVPN exit and no tailnet scenario runs here.
- **Synthetic DNS**: the responders answer `127.0.0.1` and their own tag. The log says which resolver answered; it never
  says what it answered.
- **No macOS resolver**: mDNSResponder's own path is stood in for, and so is the `local` resolver. Nothing here proves
  which resolver an app really asks when it uses the system one.
- **No per-process matching**, as above: the engine's own process lookup is not exercised.
- **The pause test rebuilds the pause**: `Connection.makePausedInput` isn't in the test target, so `paused(_:)` re-creates
  that setup by hand and can drift from the real one.
- **No ping and no ICMPv6**: the ICMP rules are never reached.
