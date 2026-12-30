#!/bin/bash
# Reproducible build of Frameworks/Libbox.xcframework (sing-box v1.14.7, macOS arm64 + x86_64, unbraid patches): the
# same hash whoever builds it, wherever WORK is, given the same Xcode: the binary names the clang and SDK version it was
# built with, so another Xcode builds an equivalent engine with another hash. So does the same Xcode in another folder than
# /Applications/Xcode.app: the engine names that too.
# With --check it fails unless the result is the committed engine (Frameworks/Libbox.sha256), and never writes that file.
set -euo pipefail
CHECK=${1-}
case "$#$CHECK" in 0 | 1--check) ;; *) echo "usage: build-libbox.sh [--check]"; exit 1 ;; esac
export LC_ALL=C
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ -z "$CHECK" ] || WANT=$(cat "$ROOT/Frameworks/Libbox.sha256") # read before any downloaded code runs
WORK=${WORK:-$HOME/Development/unbraid/mac-deps}
# Absolute: the build changes folders, and the check below looks for "$WORK/" in the binary.
case "$WORK" in /*) ;; *) echo "WORK must be an absolute path"; exit 1 ;; esac
# The patched sing-openvpn (and sing-tun, gVisor, wireguard-go and tailscale, when tools/ holds patches for them) is built from a fixed path: Go
# records a replaced module's directory in the binary, so one under $WORK or $HOME would name the builder and make the
# hash depend on where the build ran. Taken whole by this build alone, before anything else, and removed when it ends.
OVPN_ROOT=/tmp/unbraid-libbox OVPN=/tmp/unbraid-libbox/sing-openvpn
mkdir -m 700 "$OVPN_ROOT" 2>/dev/null || { echo "$OVPN_ROOT exists: another build is running (or one was killed: remove it)"; exit 1; }
trap 'rm -rf "$OVPN_ROOT"' EXIT
# Spelled as the build sees it (no trailing slash, "." or ".."), so the check below finds it.
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
cd "$WORK"
WORK_REAL=$(pwd -P)
[ -d sing-box ] || git clone -q --depth 1 --branch v1.14.7 https://github.com/SagerNet/sing-box.git
cd sing-box
# Reset and cleaned only when it is a checkout of its own, not a folder inside some other repository.
[ "$(git rev-parse --show-toplevel)" = "$(pwd -P)" ] || { echo "$PWD is not a git checkout of its own"; exit 1; }
git reset -q --hard
git clean -qfdx
check_module_layout() {
  [ ! -e vendor ] && [ ! -L vendor ] && [ ! -e go.work ] && [ ! -L go.work ] \
    || { echo "sing-box checkout contains vendor or go.work"; exit 1; }
}
check_module_layout
# Pinned (tools/build-cli.sh and the tests read this line): v1.14.7
PIN=36c518d82febfc36a2ce65ab5557ab14948e9afa
[ "$(git rev-parse HEAD)" = "$PIN" ] || { echo "sing-box checkout is not v1.14.7"; exit 1; }
# The patches are read once, into this build's own folder: that copy is both what is applied and what is recorded, so
# a patch edited while this runs can't be recorded as one the engine came from.
PATCHES="$OVPN_ROOT/patches"
mkdir -m 700 "$PATCHES"
for p in "$ROOT"/tools/sing-box-*.patch "$ROOT"/tools/sing-openvpn-*.patch; do cp "$p" "$PATCHES/"; done
for p in "$ROOT"/tools/{sing-tun,gvisor,wireguard-go,tailscale,netbird}-*.patch; do if [ -f "$p" ]; then cp "$p" "$PATCHES/"; fi; done
mkdir -p "$ROOT/Frameworks"
FROM=$("$ROOT/tools/engine-manifest.sh" --provenance "$PATCHES")
git apply "$PATCHES"/sing-box-*.patch
check_module_layout
# ZERO_AR_DATE: libtool would stamp the archive's symbol table with the time of the build.
export GOTOOLCHAIN=go1.26.12 GOFLAGS=-mod=readonly GOWORK=off GOSUMDB=sum.golang.org \
  GOPROXY=https://proxy.golang.org,direct GONOSUMDB= GONOSUMCHECK= GOPRIVATE= GOINSECURE= GONOPROXY= ZERO_AR_DATE=1
# The pinned gomobile and gobind are installed into a folder of this build's own, first on PATH: whatever GOBIN or an older
# copy in GOPATH/bin says, neither can stand in for them (gomobile finds gobind by PATH).
export GOBIN="$OVPN_ROOT/bin"
mkdir -m 700 "$GOBIN"
export PATH="$GOBIN:$PATH"
# sing-openvpn at the version sing-box pins (go.sum checks the download), with unbraid's patches, built in its place.
go mod download github.com/sagernet/sing-openvpn
go mod verify
cp -R "$(go list -m -f '{{.Dir}}' github.com/sagernet/sing-openvpn)" "$OVPN"
chmod -R u+w "$OVPN"
(cd "$OVPN" && git init -q && git apply "$PATCHES"/sing-openvpn-*.patch)
go mod edit -replace github.com/sagernet/sing-openvpn="$OVPN"
# sing-tun, gVisor, wireguard-go and tailscale the same way, only when tools/ holds patches for them (sing-tun-*.patch, gvisor-*.patch): each
# applied in name order and checked to have landed before the next one changes the same file. A module without patches
# is built as sing-box pins it, with no replacement, so the engine is the same as one built before this step existed.
for m in sing-tun gvisor wireguard-go tailscale; do
  P=("$PATCHES"/"$m"-*.patch)
  [ -f "${P[0]}" ] || continue
  go mod download github.com/sagernet/"$m"
  go mod verify
  cp -R "$(go list -m -f '{{.Dir}}' github.com/sagernet/"$m")" "$OVPN_ROOT/$m"
  chmod -R u+w "$OVPN_ROOT/$m"
  (cd "$OVPN_ROOT/$m" && git init -q && for p in "${P[@]}"; do git apply "$p" && git apply --reverse --check "$p" || exit 1; done) \
    || { echo "the $m patches don't apply"; exit 1; }
  go mod edit -replace github.com/sagernet/"$m"="$OVPN_ROOT/$m"
done
# NetBird's client for the NetBird endpoint, and its own fork of wireguard-go (apart from sing-box's), both patched. Its
# own replaced modules don't carry over to a module that requires it: sing-box-*-netbird-mac.patch repeats them.
"$ROOT/tools/netbird-source.sh" "$OVPN_ROOT/netbird" "$PATCHES" "$WORK"
go mod edit -replace github.com/netbirdio/netbird="$OVPN_ROOT/netbird"
go mod download github.com/netbirdio/wireguard-go
cp -R "$(go list -m -f '{{.Dir}}' github.com/netbirdio/wireguard-go)" "$OVPN_ROOT/netbird-wireguard-go"
chmod -R u+w "$OVPN_ROOT/netbird-wireguard-go"
(cd "$OVPN_ROOT/netbird-wireguard-go" && git init -q && for p in "$PATCHES"/netbird-wireguard-go-*.patch; do git apply "$p" && git apply --reverse --check "$p" || exit 1; done) \
  || { echo "the netbird-wireguard-go patches don't apply"; exit 1; }
go mod edit -replace github.com/netbirdio/wireguard-go="$OVPN_ROOT/netbird-wireguard-go"
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13 github.com/sagernet/gomobile/cmd/gobind@v0.1.13
[ "$(command -v gomobile)" = "$GOBIN/gomobile" ] && [ "$(command -v gobind)" = "$GOBIN/gobind" ] \
  || { echo "gomobile or gobind is not the one just installed"; exit 1; }
rm -rf Libbox.xcframework
gomobile bind -o Libbox.xcframework -target macos -macosversion=26.0 -libname=box -trimpath -buildvcs=false \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.14.7 -X github.com/netbirdio/netbird/version.version=0.86.0 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid=" \
  -tags with_gvisor,with_wireguard,with_utls,with_tailscale,ts_omit_logtail,ts_omit_cachenetmap,ts_omit_ssh,ts_omit_drive,ts_omit_taildrop,ts_omit_webclient,ts_omit_doctor,ts_omit_capture,ts_omit_kube,ts_omit_aws,ts_omit_synology,ts_omit_bird,with_openvpn,grpcnotrace,badlinkname,tfogo_checklinkname0 \
  ./experimental/libbox
# Nothing in the engine may depend on who built it or where: the committed hash must come out of any checkout.
# A static archive records the builder's uid, gid and umask with each member: rewritten without them (libtool -D).
B=Libbox.xcframework/macos-arm64_x86_64/Libbox.framework/Versions/A/Libbox
[ -f "$B" ] && [ "$(find Libbox.xcframework -type f -name Libbox | wc -l)" -eq 1 ] || { echo "unexpected framework layout"; exit 1; }
T=$(mktemp -d "$WORK/libbox.XXXXXX")
trap 'rm -rf "$OVPN_ROOT" "$T"' EXIT
ARCHS=$(lipo -archs "$B")
SLICES=()
for a in $ARCHS; do
  lipo "$B" -thin "$a" -output "$T/$a.a"
  MEMBERS=$(ar -t "$T/$a.a" | grep -v '^__\.SYMDEF')
  [ -z "$(sort <<< "$MEMBERS" | uniq -d)" ] || { echo "$a: archive members with the same name"; exit 1; }
  mkdir "$T/$a"
  (
    cd "$T/$a"
    ar -x "../$a.a"
    [ -f go.o ] || { echo "$a: archive is missing go.o" >&2; exit 1; }
    # ar extraction can leave object modes masked. Keep Go's executable object mode.
    chmod -- 0644 $MEMBERS
    chmod 0755 go.o
    libtool -static -D -no_warning_for_no_symbols -o "../$a.norm.a" $MEMBERS
  )
  SLICES+=("$T/$a.norm.a")
done
lipo -create "${SLICES[@]}" -output "$B"
# The only paths the engine may name are the fixed ones above.
strings -a "$B" | sed -E 's#/tmp/unbraid-libbox/(sing-openvpn|sing-tun|gvisor|wireguard-go|tailscale|netbird-wireguard-go|netbird)##g' > "$T/strings"
# gomobile and go build work in temporary folders (gomobile-work-*, go-build*): a shared /tmp is no exemption.
LEAKS=("$HOME" "$WORK/" "$WORK_REAL/" /Users/ /var/folders/ gomobile-work go-build)
case "${TMPDIR:-/tmp}" in /tmp|/tmp/|/private/tmp|/private/tmp/) ;; *) LEAKS+=("$TMPDIR") ;; esac
for leak in "${LEAKS[@]}"; do
  rc=0; grep -qF -- "$leak" "$T/strings" || rc=$?
  [ "$rc" -eq 1 ] || { [ "$rc" -eq 0 ] && echo "the engine names a builder path ($leak)"; exit 1; }
done
mkdir -p "$ROOT/Frameworks"
# A check that fails puts back what was here.
[ -z "$CHECK" ] || [ ! -e "$ROOT/Frameworks/Libbox.xcframework" ] || mv "$ROOT/Frameworks/Libbox.xcframework" "$OVPN_ROOT/previous"
rm -rf "$ROOT/Frameworks/Libbox.xcframework"
mv Libbox.xcframework "$ROOT/Frameworks/"
# The Xcode build checks the whole framework and the patches it came from: commit Libbox.sha256 with the change that
# needs the new engine. It records the copy that was applied; tools/ changed since then fails that check.
[ "$("$ROOT/tools/engine-manifest.sh" --provenance)" = "$FROM" ] || { echo "the patches changed during the build: build again"; exit 1; }
if [ "$CHECK" ]; then
  got=$("$ROOT/tools/engine-manifest.sh")
  [ "$got" = "$WANT" ] || { diff <(echo "$got") <(echo "$WANT") || true; rm -rf "$ROOT/Frameworks/Libbox.xcframework"; [ ! -e "$OVPN_ROOT/previous" ] || mv "$OVPN_ROOT/previous" "$ROOT/Frameworks/Libbox.xcframework"; echo "the engine built here is not the committed one"; exit 1; }
else
  "$ROOT/tools/engine-manifest.sh" --write "$PATCHES"
fi
"$ROOT/tools/notices.sh"
