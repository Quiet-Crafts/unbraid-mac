#!/bin/bash
# Compare the published app with the attested unsigned build on macOS.
set -euo pipefail
[ "$#" -eq 2 ] || { echo "usage: $0 <signed DMG or app> <unsigned.zip>" >&2; exit 2; }
exec /usr/bin/python3 -B "$(dirname "$0")/release_bundle.py" verify "$@"
