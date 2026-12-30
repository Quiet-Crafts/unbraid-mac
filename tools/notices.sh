#!/bin/bash
# Writes Resources/notices.txt: every licence the app must carry. Run after tools/build-libbox.sh (it does).
# Go modules are the ones actually linked into libbox, for the same build tags, and into the Kyber library.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-$HOME/Development/unbraid/mac-deps}
SB=$WORK/sing-box
TAGS=$(sed -n 's/.*-tags \([^ ]*\).*/\1/p' "$ROOT/tools/build-libbox.sh")
export GOTOOLCHAIN=go1.26.12 GOFLAGS=-mod=mod GOWORK=off GOSUMDB=sum.golang.org \
  GOPROXY=https://proxy.golang.org,direct GONOSUMDB= GONOSUMCHECK= GOPRIVATE= GOINSECURE= GONOPROXY=
OUT="$ROOT/Resources/notices.txt"
mkdir -p "$(dirname "$OUT")"
licence() { ls "$1" | grep -iE '^(LICEN[CS]E|COPYING)' | head -1; }
# A file printed whole, its last line ended even when the file doesn't end it, so the blank line before the next notice
# stays a blank line.
text() { awk 1 "$1"; }
# A plain Apache-2.0 text is printed once, at the end; a longer file (extra licences appended) is kept whole.
show() { if grep -q "Version 2.0, January 2004" "$1" && [ "$(wc -c < "$1")" -lt 11800 ]; then echo "Licensed under the Apache License, Version 2.0 (full text at the end)."; else text "$1"; fi; }
# The engine's packages, and those of the small Kyber library the app links (tools/kyber; its own module is left out).
deps() {
  { (cd "$SB" && GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 go list -modfile "$MOD/go.mod" -tags "$TAGS" -deps -f "$1" ./experimental/libbox)
    (cd "$ROOT/tools/kyber" && GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 GOFLAGS=-mod=readonly go list -deps -f "{{if or (not .Module) (not .Module.Main)}}$1{{end}}" .)
  } | grep . | sort -u
}
PKGS=$(mktemp); MOD=$(mktemp -d); trap 'rm -f "$PKGS"; rm -rf "$MOD"' EXIT
# Read through a copy of go.mod without the patched sing-openvpn, sing-tun and gVisor tools/build-libbox.sh builds in
# their place: those folders are gone once the build ends. The modules, their imports and their licences are the same
# unpatched; the checkout isn't written.
cp "$SB/go.mod" "$SB/go.sum" "$MOD/"
for m in sing-openvpn sing-tun gvisor wireguard-go tailscale; do go mod edit -dropreplace github.com/sagernet/"$m" "$MOD/go.mod"; done
# NetBird's client is not a download go.sum knows: its source is written again, as the build had it.
"$ROOT/tools/netbird-source.sh" "$MOD/netbird" "$ROOT/tools" "$WORK"
go mod edit -dropreplace github.com/netbirdio/wireguard-go -replace github.com/netbirdio/netbird="$MOD/netbird" "$MOD/go.mod"
deps '{{.Dir}}' > "$PKGS" # folders of the packages actually linked
{
  echo "=== unbraid"
  echo "Copyright (C) 2026 the unbraid authors. GNU General Public License v3.0 or later:"
  text "$ROOT/LICENSE"
  for f in "$ROOT"/tools/notices/*.txt; do [ "${f##*/}" = apache-2.0.txt ] || { echo; text "$f"; }; done
  echo; echo "=== Go standard library and runtime"; text "$(cd "$SB" && go env GOROOT)/LICENSE"
  # The Objective-C bindings: gobind's generated code links the gomobile in sing-box's go.mod.
  v=$(awk '$1 == "github.com/sagernet/gomobile" {print $2}' "$SB/go.mod"); d=$(go env GOMODCACHE)/github.com/sagernet/gomobile@$v
  echo; echo "=== github.com/sagernet/gomobile $v (Objective-C bindings)"; text "$d/$(licence "$d")"
  deps '{{with .Module}}{{.Path}} {{or .Version "-"}} {{.Dir}}{{end}}' | while read -r p v d; do
      [ "$v" = - ] && v= # the main module (sing-box) has no version
      echo; echo "=== $p${v:+ $v}"
      show "$d/$(licence "$d")"
      # NOTICE/COPYRIGHT files, and the licences in subfolders that hold (or sit above) linked code.
      { find "$d" -maxdepth 1 -type f \( -iname 'NOTICE*' -o -iname 'COPYRIGHT*' \)
        find "$d" -mindepth 2 -type f \( -iname 'LICEN[CS]E*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) ! -name '*.go' ! -path '*/.github/*' ! -path '*/testdata/*'
      } | sort | while read -r n; do grep -q "^${n%/*}\(/\|$\)" "$PKGS" || continue; echo; echo "--- ${n#$d/}"; show "$n"; done
    done
  echo; echo "=== Apache License 2.0"; text "$ROOT/tools/notices/apache-2.0.txt"
} > "$OUT"
echo "$(grep -c '^=== ' "$OUT") notices, $(wc -c < "$OUT") bytes in ${OUT#$ROOT/}"
