<p align="center">
  <img src=".github/banner.png" alt="unbraid: every app, its own exit. Per-app VPN routing for macOS, free and open source." width="560">
</p>

<p align="center">
  <a href="https://github.com/quiet-crafts/unbraid-mac/releases/latest"><img src="https://img.shields.io/github/v/release/quiet-crafts/unbraid-mac?label=download&color=FFA66B" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/macOS-26%2B-8EE0A8" alt="macOS 26 or later">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0-7CC4FF" alt="GPL-3.0 licence"></a>
  <a href="https://unbraid.app"><img src="https://img.shields.io/badge/website-unbraid.app-C9A7FF" alt="Website"></a>
  <a href="https://github.com/quiet-crafts/unbraid"><img src="https://img.shields.io/badge/also%20on-Android-8EE0A8?logo=android&logoColor=white" alt="Also on Android"></a>
</p>

<table align="center">
  <tr>
    <td align="center" width="560">
      <h3>Support unbraid</h3>
      <p>unbraid is free, with no ads or paid features. If you enjoy using it, a small donation, once or monthly, helps us pay for the VPN subscriptions and AI tools we use to build and test it. Thank you!</p>
      <p><a href="https://github.com/sponsors/giulioc84"><img src=".github/sponsor.png" alt="Sponsor unbraid on GitHub" height="40"></a></p>
      <p></p>
    </td>
  </tr>
</table>

unbraid is a split tunneling VPN client for the Mac that lets every app take its own exit. Your banking app can skip
the VPN while a streaming app leaves from the US, a second app from Italy and everything else from the Netherlands,
all at the same time. Tailscale and NetBird, private networks between your own devices, run inside it too, so you can
reach them while those apps use their VPNs.

> **Thank you, Ivan.** [@ivkiwi](https://github.com/ivkiwi) built unbraid's NetBird support, and many fixes in the Mac app
> started as Ivan's. [More in Thanks](#thanks).

<p align="center">
  <a href="https://github.com/quiet-crafts/unbraid-mac/releases/latest"><b>Download the DMG</b></a>
  &nbsp;·&nbsp; <a href="https://github.com/quiet-crafts/unbraid">unbraid for Android</a>
  &nbsp;·&nbsp; <a href="https://unbraid.app">Website</a>
  &nbsp;·&nbsp; <a href="https://unbraid.app/privacy">Privacy policy</a>
  &nbsp;·&nbsp; <a href="https://github.com/quiet-crafts/unbraid-mac/issues">Report a bug</a>
</p>

<table align="center">
  <tr>
    <td align="center" width="38%"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/screenshots/apps-dark.png"><img src=".github/screenshots/apps.png" alt="All Apps: each app with its route, TV, Safari and Podcasts in the United States, Music in Japan, Maps and Weather in Italy, Reminders on a home server, Photos Direct and most others following the default route in the Netherlands, with this week's data per app" width="260"></picture></td>
    <td align="center" width="38%"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/screenshots/route-dark.png"><img src=".github/screenshots/route.png" alt="The United States route on Mullvad in New York: live download speed, this week's total, the five apps that use it and its websites" width="260"></picture></td>
    <td align="center" rowspan="4" width="24%"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/screenshots/panel-dark.png"><img src=".github/screenshots/panel.png" alt="The menu bar panel: connected with five VPN routes, live speed, the app in front with its route one click away, a profile menu and the download speed of each route" width="150"></picture><br><sub>The app in front, one click from another route</sub></td>
  </tr>
  <tr>
    <td align="center"><sub>Each app gets its own route</sub></td>
    <td align="center"><sub>Every route with its apps and live speed</sub></td>
  </tr>
  <tr>
    <td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/screenshots/picker-dark.png"><img src=".github/screenshots/picker.png" alt="Choosing the location for the Italy route: NordVPN, favourite countries and the list of all countries with their server counts" width="260"></picture></td>
    <td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/screenshots/traffic-dark.png"><img src=".github/screenshots/traffic.png" alt="Traffic for this week: data down and up, each route's share, data per day by route and the apps and websites behind each route" width="260"></picture></td>
  </tr>
  <tr>
    <td align="center"><sub>Mix providers and countries</sub></td>
    <td align="center"><sub>Data per route and app, by day</sub></td>
  </tr>
</table>

There is also [unbraid for Android](https://github.com/quiet-crafts/unbraid), with the same idea and the same
providers. It needs Android 13 or later.

## Highlights

- Give any app its own exit country or server, let it skip the VPN with Direct, or block its internet access.
  Several exits stay connected at once.
- Give a website its own route too, or block it, whatever app opens it. A website's route wins over the app's.
- Use the VPN accounts you already have. One route can go through Mullvad while another uses NordVPN.
- Reach your home network through Tailscale, Headscale or a home WireGuard tunnel, or send chosen apps out through a
  Tailscale exit node.
- NetBird does the same, next to Tailscale or without it: reach its peers and the networks behind them, or send apps
  out through a NetBird exit node. Sign in to NetBird or to a server you run yourself, with your browser or a setup key.
- Connection checks watch each provider tunnel and, after repeated failures, try another port or server. Your own
  servers are checked too, and a route that stops answering says so.
- Send a WireGuard route *Via* another of your routes, or use IVPN's own multi-hop, so no single server sees both
  your address and where you go. For networks that block VPNs: IVPN *Disguise*, Mullvad *Disguise* (WireGuard through
  Shadowsocks, on servers that offer it; neither *Disguise* works with *Via* yet), *Junk packets* for WireGuard providers, OpenVPN TCP for AirVPN and NordVPN, and *Automatic* for AirVPN. IVPN connections use a quantum-safe key.
- Add a SOCKS5 proxy server as a route, on this Mac or elsewhere, for the apps and websites you choose. Its password
  stays in the keychain.
- A DNS filter of your choice for VPN routes and Direct traffic, plus the provider's own ad and tracker blocking
  where it has one.
- Give a route your own name with *Rename…* (right-click it; Direct and Block keep theirs); the name shows in the sidebar, the menu bar and the
  menus.
- Saved profiles that can switch by themselves on the networks you remember, a menu bar panel with the front app's
  route one click away, desktop widgets that show whether your routes are working, and Control Center controls.
- Back up your setup to a passphrase-protected file and restore it on this Mac or another one.
- Stats on this Mac: data per route, app and routed website, live speed and connected time, and M-Lab speed tests
  through one route or several at once. Download and upload speeds can also show next to the menu bar icon while
  connected (*Settings › Statistics*, with usage statistics on).
- No ads, no unbraid account and no analytics. Free software under the GPL.

## What it works with

You bring the VPN. unbraid has no servers of its own and works with the accounts and servers you already have.

You can sign in with NordVPN (NordLynx, OpenVPN, Double VPN and Onion over VPN), Mullvad, Private Internet Access,
IVPN, ExpressVPN or AirVPN. For Proton VPN (Free included) and Surfshark you add your WireGuard key once, and for
Windscribe you paste one WireGuard config from their website. After that you choose from the servers your plan
includes. To see Proton's own server list, sign in under *Settings › Providers › Proton VPN*. To choose locations
without signing in, turn on *Gluetun's list (third party)* there. You then rely on Gluetun, not Proton, for server
addresses and public keys.

You can also import your own WireGuard or OpenVPN config, paste a Shadowsocks key, add a SOCKS5 proxy server,
or join a Tailscale or NetBird network (a self-hosted Headscale or NetBird server works as well).

Routes can mix providers. One app can use Mullvad in Sweden while another uses NordVPN in Japan.

With AirVPN set to *Automatic*, unbraid tries WireGuard first again after a relaunch, even on a network where it
had switched to OpenVPN TCP.

## Getting started

1. Download the DMG from the [releases page](https://github.com/quiet-crafts/unbraid-mac/releases/latest), open it
   and drag unbraid to Applications. Then open unbraid from Applications.
2. macOS asks you to allow unbraid's network extension. Allow it in System Settings › General › Login Items &
   Extensions. unbraid lives in the menu bar; its window opens from there.
3. Accept the terms and choose your VPN. You can sign in to a provider, import a WireGuard or OpenVPN file (*Import
   WireGuard or OpenVPN File…*), paste a Shadowsocks key, add a SOCKS5 proxy server, or use Tailscale or NetBird on its
   own.
4. Select the default route in the sidebar and click the pin at the top of its page (*Change Location…*) to pick a
   country. This is where every app goes unless you say otherwise. Then click *Connect* and allow the VPN
   configuration when macOS asks.
5. To send some apps somewhere else, click *Add Route* and choose another country or server. In *All Apps*, click
   *Show My Apps* (the list stays on your Mac), then drag apps onto a route in the sidebar or use *Move To*. Choose
   *Direct* for apps that should not use the VPN at all, like a banking app.
6. To route a website, open *Websites* in the sidebar, click *+*, type or paste its address and pick a route, *Direct*
   or *Blocked*. It applies in every app that looks names up through macOS.

Each release lists the DMG's SHA-256 checksum and is signed with a Developer ID and notarized by Apple.
[Check the download](#check-the-download) explains how to confirm both before you install.

## Good to know

unbraid is a VPN app, not a VPN service. It has no servers, so you need an account with a supported provider
(the free Proton VPN plan works) or a server of your own.

While unbraid is connected, it is the Mac's VPN. Turn off your provider's own VPN app before you connect unbraid:
running them together can cause routing conflicts.

Your provider's limits still apply. Providers with a connection limit count each route in use as a connection,
while Mullvad counts unbraid as one device. The default route stays connected while unbraid is on. Other routes
connect as soon as an app is assigned to them, even if that app is idle.

The widget counts all routes it knows aren't answering. If they don't all fit in the widget, open unbraid to see
the rest.

If an automatic profile switch is refused or blocked, unbraid tries again when you change networks or when you add,
remove or rename a profile. Picking a profile yourself, or using *Save As* from a saved profile, cancels the pending
retry.

The app needs macOS 26 or later, on a Mac with Apple silicon or an Intel processor. It doesn't update itself: to
update, quit unbraid, drag the new version from the DMG over the old one and open it. Your setup stays. macOS may ask
you to allow the updated network extension again, and the VPN reconnects for a moment. After an update,
open unbraid and connect once before you rely on *Connect on demand*, because a start without the app open uses the copy of your setup that
the new version saved. A setup with a SOCKS5 proxy needs unbraid 1.4.1 or
later. To go back to 1.5.2, first
move unbraid to the Trash in Finder, which also removes its network extension, and restart the Mac: an older version
can't replace a newer extension. Then install 1.5.2 and restore a backup saved with it, because it can't read some
settings that newer versions save (the [release notes](https://github.com/quiet-crafts/unbraid-mac/releases) list them).
If it says it can't use the newer settings, choose *Start Fresh…* first. If you use Tailscale, turn on *Reach your
tailnet* again and check your sign-in and home networks before you connect. If you plan to go back to 1.4.1, turn off Mullvad
*Disguise* and save a new backup first: 1.4.1 can't open settings or restore a backup saved while that switch was on. *Check for updates* is on unless you turn it off (Settings › About):
unbraid looks about once a day for a newer version and tells you in the window and the menu bar when one is out.

## Questions

### How is this different from the split tunneling in my VPN app?

In many VPN apps, split tunneling means you can pick apps that skip the VPN, while every other app leaves from the
same place. unbraid lets you choose a route for each app, and those routes can come from different providers.

### Can I route a website and not a whole app?

Yes. On the *Websites* page, give an address its own route, *Direct* or *Blocked*, and that beats the route of the app
that opens it, apps set to *Direct* included. A rule covers the address and everything under it (example.com and
www.example.com); a service that uses other addresses needs each one added. unbraid knows a website by the name an app
looks up through macOS, never by a name read off the connection, so a browser set to its own secure DNS keeps its
app's route. Website routes apply while unbraid is connected; a blocked website stays blocked during a pause too. A
blocked website does not turn the kill switch on. A name on your own network or in a Tailscale network (a printer's
.local name, a ts.net name) can't take a website rule. A name in your NetBird network (a netbird.cloud name) can only be
blocked while *Reach your NetBird network* is on. The *Home access*, *Tailscale* and *NetBird* settings look after those.

### Can I use it without a VPN subscription?

Yes. The free Proton VPN plan works, and so does a server of your own. You can import a WireGuard or OpenVPN file,
paste a Shadowsocks key, add a SOCKS5 proxy server, or use only Tailscale or NetBird, for example with an exit
node at home.

### Can I use Tailscale and a VPN at the same time?

Yes. Tailscale is built in, so you don't need the Tailscale app. Turn the Tailscale app off while unbraid is
connected, so the two don't compete for routes and DNS. Apps routed through unbraid can reach your tailnet devices and
their MagicDNS names while their internet traffic uses a VPN exit, and a Tailscale exit node can be a route's exit.
All active Tailscale exit routes in a profile share one exit node. Different profiles can use different ones.
To check whether a device answers over Tailscale, open *Devices* from *All Apps*, select it and click *Ping*.

On the Mac, remove the old server's exit routes, including any used by saved profiles, or sign out of Tailscale
before changing the Tailscale or Headscale server. Check your default route before removing exits or signing out.
Apps that used those exits switch to the default route, which can be *Direct*. Android removes those routes for
you if none is a default.

Enter a Headscale server as an HTTPS address without a query string or fragment. unbraid asks before opening a
sign-in link on a different host or port.
If you join a different tailnet on the same server with a new auth key, remove the old exit routes first. Changing
the key keeps them. Saving a different server while the VPN is running restarts it. Wait for the server change to
finish before restoring a backup with an exit route, or that route can end up on the new server.

### Can my other Tailscale devices reach this Mac?

Yes, once you turn it on in *Settings › Tailscale*. Turn on *Reach your tailnet* first; everything else here starts off:

- *Let devices reach this Mac* (experimental) lets devices your tailnet allows connect to apps on this Mac that accept
  connections, such as a web server. Apps set to *Blocked* or *Direct* normally stay closed. *Include Screen Sharing, File Sharing
  and Remote Login* adds the ones you've turned on in System Settings.
- *Send and receive files* works with Taildrop, also from Finder's Share menu.
- *Web pages and services* shares up to 16 sites or services that run on this Mac, *Share local networks* shares up to
  16 private networks this Mac is on, and *Offer this Mac as an exit node* shares its internet connection.

Tailscale's own SSH server isn't part of unbraid. Remote Login uses macOS's.

### Can I use NetBird?

Yes, alone, with a VPN or next to Tailscale. In *Settings › NetBird*, sign in with your browser or with a setup key. If
you run your own NetBird server, choose it first; browser sign-in works there if your server offers it over HTTPS.
Apps routed through unbraid then reach your NetBird peers by address and by name, and the private networks behind your
routing peers. Networks shared by domain name only, or with public addresses, aren't reached yet, and your other
devices can't open connections to this Mac through NetBird. A NetBird exit node can be a route's exit. All NetBird
routes in a profile share one exit node.

While *Reach your NetBird network* is on, NetBird answers every name under its own domains, such as netbird.cloud. If a
server of your own uses another domain, NetBird answers names there only after you allow it in *Settings › NetBird ›
Device names*. A MagicDNS name reaches your tailnet even when its address is in NetBird's peer range. By address alone,
your home WireGuard tunnel comes first, then a subnet of your tailnet that overlaps NetBird's own peer range, then that
peer range (a /16 or smaller network within 100.64.0.0/10), then the rest of your tailnet and its subnets, then networks
behind NetBird routing peers.

Your NetBird network's own DNS rules apply the same safe way as a tailnet's, and *Local names* lists them.

NetBird in unbraid is new and experimental. Your own server needs a certificate from a public authority, such as Let's
Encrypt. Turn NetBird's own app off while unbraid is connected, so the two don't compete for routes and DNS.

### Can I reach my home network while I use a VPN?

Yes. With Tailscale (plus a subnet router for devices that aren't on your tailnet), with NetBird, or with your router's WireGuard
config added as a home tunnel, apps can reach devices at home and still use their VPN route for everything else.

If a device works by address but not by name, open *Settings › Home access › Local names* and choose the DNS server
and the tunnel (Tailscale, NetBird or your home WireGuard) that answer for your domain. When unbraid handles a lookup,
these rules come before its DNS filter, for apps set to *Direct* too.

### Does it have a kill switch?

Yes. In Settings › Protection, *Block traffic outside the VPN* has three levels. *Off*: apps that pick Wi-Fi or
Ethernet themselves can skip the VPN, and while a VPN reconnects any app may use your normal connection. *Internet*:
apps only go out the way you chose for them, so while a VPN reconnects its apps wait instead of using your normal
connection. *Internet and home network*: the same, and blocked apps can't reach devices on your home network either.
Blocking an app turns it on, and unblocking leaves it on until you change it. If unbraid can't apply a change, it may keep the previous setup running or hold VPN
apps offline while it retries. If recovery leaves the VPN disconnected, app and website blocks stop applying.
Apps can use your normal connection, including apps set to *Blocked*. If a proxy stops responding, connections
assigned to the failed proxy stop. *Disconnect* takes you back online without the VPN. unbraid's own requests
(provider sign-in, server lists, some of them from GitHub, and update checks) use your normal connection, so your network can see which
provider you use.

*Connect on demand* lets macOS bring the tunnel back after sleep, network changes and restarts. If unbraid is
closed and the saved setup is known to be out of date, the tunnel can start with fallback rules. The fallback
keeps explicit app and website blocks in place. Direct traffic no longer uses your configured DNS filter.
The fallback holds known apps on VPN or proxy routes, including apps that follow a VPN or proxy default, and
websites with active VPN or proxy rules. Apps installed since the saved copy was made and programs outside the
app list can still use your normal connection. So can an app you moved onto a VPN while the VPN was running with
Direct as the default, if macOS starts the VPN before unbraid saves a fresh copy. See the [security notes](SECURITY.md#starting-with-an-out-of-date-setup) for the local network and
DNS limits.

### Does Disguise stay on after a connection problem?

This applies to both IVPN and Mullvad. If a setup change fails and unbraid goes back to the previous setup, it blocks routes that now need Disguise and
would otherwise run without it. On the Mac, other restart or restore paths can still use or keep the undisguised
connection. Android applies this protection across failed connection changes. After recovery blocks a route on
the Mac, the window can keep showing the previous server as live until the route status refreshes. Turning Disguise
off may leave the route blocked until the next setup change. See [Known limits](SECURITY.md#ivpn-and-mullvad-disguise) for
when this can happen.

### What happens if I quit during a pause?

unbraid saves the deadline for a timed pause and tries to resume the VPN before it quits. If macOS starts the VPN
while unbraid is closed, it can start the full saved setup. After a reboot, if unbraid first reads the pause while
the Mac's clock is slow, it can count out the full time you asked for again, even if the clock is corrected later.
The new countdown never runs longer than the original pause. If you force quit in the first 30 seconds of a pause,
the pause can be missing from the Journal.

If macOS stops a paused VPN, unbraid tries to turn off *Connect on demand*. If macOS can't save that change, it
can restart the full VPN while unbraid shows *Off*. If you start the VPN yourself in System Settings after that
failed save, unbraid may only take it over after the next setup change.

### Can I use a SOCKS5 proxy?

Yes. In Settings › Providers › My Servers, choose *Add Proxy Server…* and enter its address and port, plus a username
and password if it needs them, or paste a socks5:// link. It becomes a route like any other: put apps or websites on
it. Website names are looked up by the proxy, and UDP traffic (games, calls, QUIC) goes through it too when the proxy
supports it. The password stays in the keychain, and a backup holds it only if you choose *Include server keys and
passwords*.

A proxy is not a VPN. SOCKS5 doesn't encrypt anything between your Mac and the proxy, so for a proxy on another
machine the network in between can see where your apps connect and read the proxy login; unbraid asks you to confirm
with *Add Anyway*. If a proxy stops answering, connections assigned to it stop. A website set to *Direct* can
still open from an app on that proxy route. After about three minutes the route says *Not answering*. A proxy
on this Mac can be your default route once you choose the app that runs it. That app, and everything inside its
bundle, then uses your normal connection. Removing a proxy leaves its password in the keychain until *Sign Out
of Everything*. The same happens if unbraid saves the password for a new proxy but
can't save the setup. A proxy route can't be used with *Via*. If a restored proxy is missing its password, go to
Settings › Providers › My Servers and click *Enter Password…* beside the proxy. While unbraid is connected, traffic
assigned to that proxy stays blocked until you save its password.
The routes and their app and website assignments stay in place.

### Does it get around my provider's device limit?

No. Providers with a connection limit count each route in use against it. Mullvad counts unbraid as one device.

If you close Mullvad's sign-in sheet and cleanup then fails, a device slot can stay taken without a message. Check
[Mullvad's devices page](https://mullvad.net/account/devices) and remove the device if it's still there. After an
unusable sign-in reply, unbraid can try removing the same device twice. If the second try times out, it can warn
about a device that's already gone.

unbraid normally retries AirVPN device removals. If a sign-out can't clear an earlier cleanup record and the
next removal also fails, unbraid can lose track of that device. Remove it in the AirVPN Client Area.

### Why won't my backup restore?

unbraid checks the file size before it counts the routes, so a backup over 8 MiB gets a file-size error. A backup
can hold up to 200 routes and 100 own servers. If yours goes over either limit, remove routes or servers from the
original setup and make a new backup.

A Shadowsocks server address with an invisible control or direction mark can stop a backup made with 1.4.1 from
restoring; ordinary accented letters still work. If you go back to 1.4.1, it can refuse a backup without keys whose
server address is longer than 253 bytes, and a backup with keys whose inline certificate makes the rebuilt link too
long. Pasted links keep the same length limit.

## How it works

unbraid runs a packet tunnel network extension with the [sing-box](https://github.com/SagerNet/sing-box) engine
behind it. The app compiles the configuration, picks servers and watches their health; the extension only runs the
engine.

```
apps -> utun -> sing-box -> rules: DNS, blocked, home, LAN, website routes, the app's route, default
                            |- one WireGuard, OpenVPN or Shadowsocks exit per location
                            |- Tailscale and NetBird (home, exit nodes)
                            '- direct
```

Each TCP and UDP connection is routed by the program that opened it, matched by its path, including helpers inside an
app's bundle. Command line tools you start from Terminal or an editor, such as `curl`, `ssh` or `git`, are separate
programs: they follow the default route unless you add the tool itself with *Add App…*. A connection macOS opens on an app's behalf, such as Safari's pages through WebKit or a download
through nsurlsessiond, counts as that app's. DNS is answered with fake addresses and looked up again on the route the
app really uses, so a site sees the country you picked for that app, or for that website when it has a route of its
own. unbraid answers HTTPS and SVCB lookups empty for websites with a rule of their own and, when *Direct* is the
default and some apps are blocked or use a VPN, for most others; a browser may then start a site without HTTP/3. IPv6 follows an app's route or is refused. Only the default route, the routes your apps and websites use, and the routes those go *Via* are
connected.

A website rule matches the name unbraid itself answered with a fake address, never a name read from the connection,
so an app can't claim another site's route. A name whose answer holds both local and public addresses goes to your local
network or home with its local addresses only: the public ones never leave outside the app's route. Blocked apps are
refused before any other rule, a website's included.

Server lists come from each provider's public API where there is one, and otherwise from
[gluetun-servers](https://github.com/qdm12/gluetun-servers). For Proton, the list comes from Proton itself once you sign
in; *Gluetun's list (third party)* is a third-party copy of server addresses and keys that you can turn off.

## Build

You need macOS 26, Xcode 26, [XcodeGen](https://github.com/yonaskolb/XcodeGen) and Go 1.21 or later (Go fetches the
exact toolchain, 1.26.12, itself through `GOTOOLCHAIN`).

```bash
tools/build-libbox.sh     # Frameworks/Libbox.xcframework from sing-box v1.14.7 with the patches in tools/
tools/build-kyber.sh     # Frameworks/Kyber.xcframework: the small Kyber-1024 library the app links (tools/kyber)
xcodegen                  # unbraid.xcodeproj from project.yml
tools/dev-install.sh      # Debug build into /Applications (system extensions run only from there)
xcodebuild -project unbraid.xcodeproj -scheme UnbraidTests -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO test
```

The build script keeps its work files in `~/Development/unbraid/mac-deps`. Set `WORK` to use another folder. The
patches in `tools/` stop the engine from writing the running configuration, which holds private keys, to disk, match
connections opened for an app by another process to that app, hand the Tailscale node state to the app to be sealed,
let the app decide whether Taildrop takes files, give an OpenVPN tunnel a resolver inside it when its server pushes none, and let
the app's connection checks look up their servers through the tunnel being checked. They also put the network's IPv4
DNS servers first, narrow how UDP traffic is matched to its app, keep a test or Tailscale sign-out that overlaps a
reload from stopping the engine, bound OpenVPN's exit notifications, send a connection that the local network or home
rules take to only the addresses those rules cover, send random packets before each WireGuard handshake when a provider's Junk packets switch is on, pick a TCP connection's
replacement source port from a random start after an engine restart, let a connection
wait for its own route's name lookup without holding up the others, send a ping too large for one packet the way its
destination's route goes, and take security fixes of some dependencies (the
full list: `tools/notices/changes-sing-box.txt`). `tools/build-cli.sh` builds the engine's command-line version, which
the tests use to check every generated configuration.

Running the app takes an Apple Developer Program membership, because the network extension needs a signing team with
that capability. Put your own team ID and bundle-ID prefix in `Config/Local.xcconfig` (git ignores it), as
`Config/Signing.xcconfig` describes. `tools/release.sh` builds a release: the tests, the source archive, Developer ID
signing, notarization and the DMG.

Avoid running builds with different signing prefixes under the same Mac user account. A development build with a
different prefix can fail to open the installed app's setup and set a copy aside as `setup.bin.bad`.

## Privacy

We add no advertising or analytics. You don't need an unbraid account. Your provider credentials are sealed with a key
kept in the Keychain and are only sent to the service they belong to. The list of installed apps is read on the Mac so
you can assign routes, and it never leaves the Mac. Statistics are off until you turn them on and stay on the Mac;
they count data per route and app, and for the websites you gave a route of their own, and record nothing else about
where you browse. A speed test runs only when you start one; it uses M-Lab's servers, and M-Lab publishes the result with the
public IP address of the route you test. A backup is a file you save yourself, locked with your passphrase; it never holds your provider
sign-ins. The
update check is on unless you turn it off; while on, it asks unbraid.app for the newest version number and sends
only the app's version with it, so the site sees that and your IP address, like any visit. unbraid's own requests to your providers and to
unbraid.app use your normal connection, not the VPN. If unbraid can't reach `api.mullvad.net` and your proxy settings
allow a direct connection, it can contact Mullvad at a second address it knows, still checking Mullvad's certificate.

If you use NetBird, unbraid connects to its management server (NetBird's or your own), and to the signal, relay and
STUN servers that one names. As NetBird's own app does, it tells the management server this Mac's name there, its
processor type, its local network addresses, and its macOS, kernel and NetBird versions. It doesn't name the Mac's
model, serial number or hardware addresses, and it doesn't report your traffic, also when the server asks for it. While
you sign in with a browser on a NetBird exit, for ten minutes at most, the sign-in host and the NetBird server skip
that exit in every app. If you let your browser connect directly, all its tabs use your own IP address for that time,
except for websites and names with a rule of their own.

The privacy policy, with every service the app talks to, is at
[unbraid.app/privacy](https://unbraid.app/privacy).

To report a security problem, use GitHub's private [Report a vulnerability](https://github.com/quiet-crafts/unbraid-mac/security/advisories/new)
form, as [SECURITY.md](SECURITY.md) describes. Please don't open a public issue for it.

## Check the download

Download the DMG and `SHA256SUMS` from the release into the same folder. From that folder, run:

```sh
shasum -a 256 -c SHA256SUMS
```

The line for the DMG should end in `OK`. The DMG is signed with the Developer ID of team `28PLDKCR52` and notarized by
Apple. To check, run `spctl --assess --type open --context context:primary-signature -v` with the DMG's name; it should
print `accepted` and `source=Notarized Developer ID`.

GitHub builds the app from the public code, and the developer's Mac signs and notarizes it. To check that the DMG holds
what GitHub built, follow [How releases are built and how to check one](CONTRIBUTING.md#how-releases-are-built-and-how-to-check-one).

## Support the project

unbraid is free and has no paid features. If it is useful to you, see
[unbraid.app/donate](https://unbraid.app/donate/) for ways to support it. A donation doesn't unlock anything.

Bug reports are welcome in the [issue tracker](https://github.com/quiet-crafts/unbraid-mac/issues). The project
doesn't take pull requests. [CONTRIBUTING.md](CONTRIBUTING.md) explains why and how else you can help.

## Thanks

**Ivan ([@ivkiwi](https://github.com/ivkiwi))** built unbraid's NetBird support on Android, and unbraid for Mac runs the
same NetBird engine code. Many fixes in the Mac app also started as Ivan's Android fixes, in routing, Tailscale,
backups, statistics and speed tests. We thank Ivan warmly for it.

Thanks too to the people whose reports and ideas changed the Mac app, among them
[djonesx](https://github.com/djonesx) (ping on *Direct*), [capiet](https://github.com/capiet) (dark mode and menu bar
speeds), [zQuasar](https://github.com/zQuasar) (route names and connections from the tailnet),
[sm86](https://github.com/sm86) (builds you can check) and [swwlqw-google](https://github.com/swwlqw-google) (OpenVPN
`tls-crypt-v2` import). And thank you to everyone else who reports a problem.

## License

unbraid is free software under the GNU General Public License, version 3 or (at your option) any later version.
See [LICENSE](LICENSE). sing-box, which unbraid is built on, is under the GPL as well.

unbraid includes or downloads work by other people under their own licences. [THIRD-PARTY.md](THIRD-PARTY.md)
lists them, and the full texts ship inside the app (`Resources/notices.txt`, generated by `tools/notices.sh` from the
Go modules that are actually linked). Each release publishes its complete source next to the DMG.

unbraid is an independent project and isn't affiliated with or endorsed by the VPN providers named here,
Tailscale, NetBird or SagerNet. Product names belong to their owners.

## About this repository

unbraid is published by [Quiet Crafts](https://quietcrafts.nl/). Parts of the code and of the text in this repository were written with the
help of AI tools. The developer reviews and tests every change before it is released.
