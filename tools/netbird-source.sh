#!/bin/bash
# NetBird's embeddable client v0.86.0 with unbraid's patches, for the engine's NetBird endpoint: written into a new
# folder. Usage: tools/netbird-source.sh <new folder> <folder of the patches> <cache folder>. tools/build-libbox.sh,
# tools/build-cli.sh and tools/source-archive.sh use it, so all three hold the same source. The checkout in the cache
# folder is only added to.
set -euo pipefail
export LC_ALL=C
[ $# -eq 3 ] && [ ! -e "$1" ] && [ -f "$2/netbird-embed.patch" ] && [ -f "$2/netbird-mac.patch" ] || { echo "usage: $0 <new folder> <patches> <cache>"; exit 1; }
# v0.86.0
NB_PIN=238c80ebf915cd3492dd06eac0d2db18592d8590
[ -d "$3/netbird" ] || git clone -q --depth 1 --branch v0.86.0 https://github.com/netbirdio/netbird.git "$3/netbird"
git -C "$3/netbird" cat-file -e "$NB_PIN^{commit}" 2>/dev/null || git -C "$3/netbird" fetch -q --depth 1 origin tag v0.86.0
git -C "$3/netbird" cat-file -e "$NB_PIN^{commit}" || { echo "no NetBird v0.86.0 in $3/netbird"; exit 1; }
mkdir "$1"
git -C "$3/netbird" archive "$NB_PIN" | tar -x -f - -C "$1"
cd "$1"
git init -q
for p in "$2/netbird-embed.patch" "$2/netbird-mac.patch"; do
  git apply "$p" && git apply --reverse --check "$p" || { echo "${p##*/} doesn't apply"; exit 1; }
done
rm -rf .git
# NetBird's daemon.proto and sing-box's own protocol file are both proto package "daemon" and both define
# daemon.LogLevel: Go's protobuf stops the program as it loads. NetBird's is renamed, to a name of the same length so the
# compiled-in description needs no other change. The service it describes is never run here.
python3 -I - client/proto <<'PY'
import pathlib, sys
proto = pathlib.Path(sys.argv[1])
pb, grpc = proto / "daemon.pb.go", proto / "daemon_grpc.pb.go"
text, package = pb.read_text(), r"\x12\x06daemon\x1a"
if text.count(package) != 1:
    sys.exit("NetBird's daemon.proto no longer reads as expected: check the rename of its package")
pb.write_text(text.replace(package, r"\x12\x06netbrd\x1a").replace(".daemon.", ".netbrd."))
grpc.write_text(grpc.read_text().replace('"/daemon.', '"/netbrd.').replace('"daemon.DaemonService"', '"netbrd.DaemonService"'))
PY
