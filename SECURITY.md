# Security

unbraid handles VPN credentials and decides where every connection goes, so security reports matter a lot here.

## Reporting a problem

Please don't put a security problem in a public issue, discussion or pull request. Report it privately on GitHub
instead: open the [Security tab](https://github.com/quiet-crafts/unbraid-mac/security) and choose *Report a
vulnerability* ([direct link](https://github.com/quiet-crafts/unbraid-mac/security/advisories/new)). You need a free
GitHub account. The report goes privately to the maintainer, not to the public, and the fix is discussed there. If an advisory is
published after the fix, its description, affected versions and accepted credits become public; the discussion
stays private. Please don't send security
reports by email.

Describe what you found, which version you tested (Settings, About) and, if you can, the steps to
reproduce it. The maintainer aims to reply within a few days.

Please give a reasonable amount of time for a fix before you publish details. Fixed issues are mentioned in the
release notes, and with your permission you're credited in the advisory.

## What counts

Anything that could expose a user's traffic, DNS lookups, credentials or keys. Some examples: an app reaching the
internet outside its chosen route, a leak while the VPN connects, reconnects or pauses, secrets written to disk or
logs unencrypted, or a way for another app or another user on the Mac to read or change unbraid's settings or drive
its network extension.

Problems in sing-box itself are best reported privately to the [sing-box project](https://github.com/SagerNet/sing-box/security). If
you're not sure where a problem belongs, report it here.

## Known limits

### IVPN and Mullvad Disguise

This applies to IVPN's and Mullvad's *Disguise* alike. If a setup change fails and unbraid goes back to the previous
setup, it blocks routes that now need Disguise and
would otherwise run without it. The Mac can still use or keep the undisguised connection if a backup restore
fails to switch tunnels, a connection check reloads the tunnel between retries, a new setup times out before it
takes over, or unbraid reopens and takes over a running tunnel. This can also happen if you turn on Disguise
while unbraid is already preparing to go back to an older setup. WireGuard still encrypts the connection, but
the network can recognise it as VPN traffic. If you turn Disguise off again, a route blocked by the recovery
check may stay blocked until the next setup change.

### A stuck engine call during a reload

When the engine reloads or stops, it cancels calls still in progress (connection checks, Tailscale sign-out, exit
node changes) and waits up to two seconds for them before closing the old engine. If a call ignored the cancel and
kept running past that, the new engine would start while the old one is still closing, and for that short time the
old rules could still handle some traffic. Every call unbraid makes passes the cancel on to its network waits, so no
such case is known.

### Starting with an out-of-date setup

When macOS starts the VPN with unbraid closed and the extension knows the saved setup is out of date, it can
run a fallback that holds known VPN and proxy apps, including apps that follow a VPN or proxy default. Apps
installed since the saved copy, including apps installed while the VPN was off, can go Direct until unbraid
opens and scans again. The fallback can also let programs outside the app list go Direct. An app you move onto a
VPN while the VPN is running with Direct as the default can go Direct on an unattended start, before unbraid
saves a fresh copy. If you change the setup during the first app scan, the extension can still treat the saved
copy as current until the scan finishes.

During fallback, held VPN apps can still reach the local network if your settings allow it. While the kill switch
is on, held proxy apps lose local network access and the fallback blocks held apps from reaching addresses in
remote subnets configured under *Home*, even where those addresses overlap the local network. With the kill switch
off and local access enabled, macOS can send local traffic around the tunnel. A Direct app inside a held app's
bundle can be held too. A more specific Direct website rule still applies under a held parent website when the
app itself can connect.

The system DNS resolver keeps Direct access. If macOS makes a DNS lookup for a held app, some requests, such as
TXT and SRV lookups, can reach your local network's resolver. If the extension knows the saved copy is stale
and has no usable fallback rules, it refuses to start the tunnel from that copy.

### Reopening while the VPN runs

When unbraid reopens and takes over a running VPN, a route whose server is confirmed as no longer offered is blocked,
together with the routes that go through it with *Via*. The other routes keep running
only if unbraid can set them up again; if it can't, it stops the VPN rather than leave a route on a server it can't
vouch for. While a server list is temporarily unavailable, the running tunnel can stay up while unbraid retries.

### Proton and Gluetun's list

*Gluetun's list (third party)* is a copy of Proton's server addresses and public keys kept by a third party, not
by Proton. It stays on for Proton accounts added before unbraid for Mac had Proton sign-in, so their routes keep working,
and starts off for accounts added since. Turning it off reconnects the VPN and stops routes whose server is only on that list until you
choose a new location.

### Pauses and Connect on demand

The app runs the timer, so a start while unbraid is closed can bring up the full saved VPN during a timed pause.
If macOS stops a paused VPN and can't save the change that turns off *Connect on demand*, it can restart the VPN
while unbraid shows *Off*.

### Screen Sharing, File Sharing and Remote Login over Tailscale

macOS starts these three services itself, on ports 5900, 445 and 22. When you let your devices reach them, unbraid goes
by the port and by macOS holding it. If an administrator set up another program on one of these ports in the same way,
unbraid takes that program for macOS's own service and lets devices reach it too.

### Signing in to Tailscale with a browser on a Tailscale exit

unbraid asks before it lets your browser connect directly for the sign-in. If you allow it, every tab of that browser
uses your regular connection until you are signed in, for ten minutes at most. If another user is signed in on this Mac
at the same time, their copy of the same browser does too, because routes go by app and not by user. Websites with a
route of their own keep it.

### Signing in to NetBird with a browser

While a sign-in is open and a route uses a NetBird exit, the apps and websites on that exit reach the sign-in host and
the NetBird server directly, for ten minutes at most: otherwise the exit would wait for the sign-in and the sign-in for
the exit. Apps on other routes keep their route. If your browser itself uses that exit, unbraid asks first, and every
tab of it then connects directly until you are signed in. Websites with a route of their own keep it, except the
sign-in host and the NetBird server: those go direct unless you blocked them.

A new device whose browser sign-in finishes in the very moment it is cancelled can stay listed at the NetBird server.
Remove it there, on the server's *Peers* page.

### Saved settings and passwords

If unbraid writes a new proxy password to the Keychain and then can't save the setup, the unused password stays
in the Keychain. Pasted Shadowsocks links are limited to 8,192 UTF-16 code units, but a backup can hold
longer plugin settings, such as an inline certificate.

## Supported versions

Only the latest release gets security fixes.
