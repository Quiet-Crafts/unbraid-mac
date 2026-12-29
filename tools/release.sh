#!/bin/bash
# Release build: checks and tests → source archive → archive → Developer ID export → notarize → staple → DMG and the
# complete source next to it in dist/ (GPL-3.0 §6: tools/source-archive.sh).
# Needs the Developer ID provisioning profiles named in Config/Signing.xcconfig, a "Developer ID Application" identity
# for its team (SIGN_IDENTITY picks one when there are several), an App Store Connect team API key for notarization
# (ASC_KEY_ID, ASC_ISSUER_ID and ASC_KEY_PATH, from the environment or .secrets/asc.env: tools/asc.sh), and the engine's
# command-line build for its acceptance tests (tools/build-cli.sh; UNBRAID_SING_BOX names another).
# tools/release.sh --check-only runs every check up to the tests and stops: nothing is archived, signed, notarized or
# tagged. --from-github signs the attested ZIP in place of building and exporting locally. Add --sign-only to stop
# with the checked app or --experimental to use an experimental tag.
set -euo pipefail
CHECK_ONLY=0 SIGN_ONLY=0 EXPERIMENTAL=0 UNSIGNED=
usage() {
  echo "usage: $0 [--check-only | [--from-github unsigned.zip [--sign-only]] [--experimental]]" >&2
  exit 2
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check-only) [ "$CHECK_ONLY" = 0 ] || usage; CHECK_ONLY=1 ;;
    --from-github)
      [ "$#" -ge 2 ] && [ -z "$UNSIGNED" ] && [ -n "$2" ] || usage
      case "$2" in /*) UNSIGNED=$2 ;; *) UNSIGNED=$PWD/$2 ;; esac
      shift ;;
    --sign-only) [ "$SIGN_ONLY" = 0 ] || usage; SIGN_ONLY=1 ;;
    --experimental) [ "$EXPERIMENTAL" = 0 ] || usage; EXPERIMENTAL=1 ;;
    *) usage ;;
  esac
  shift
done
[ "$CHECK_ONLY" = 0 ] || { [ -z "$UNSIGNED" ] && [ "$SIGN_ONLY$EXPERIMENTAL" = 00 ]; } || usage
[ "$SIGN_ONLY" = 0 ] || [ -n "$UNSIGNED" ] || usage
# Xcode lets the xcconfig XCODE_XCCONFIG_FILE names override every other setting, the command line's included.
[ -z "${XCODE_XCCONFIG_FILE+set}" ] || { echo "Unset XCODE_XCCONFIG_FILE first: it would override the release's build settings"; exit 1; }
cd "$(dirname "$0")/.."
ROOT=$PWD
WORK=${WORK:-$HOME/Development/unbraid/mac-deps}
# A release is built from a commit, so it can be traced back to its source. Untracked files count: XcodeGen builds whole
# source folders, so a stray file would ship under a commit without it.
clean() {
  git diff --quiet && git diff --cached --quiet && [ -z "$(git status --porcelain --untracked-files=all)" ] || { echo "$1"; exit 1; }
}
clean "Commit, stash, remove or ignore your changes first"
# The project file is generated: one this Mac's XcodeGen writes differently would build the release from a project the
# commit doesn't have.
xcodegen -q
clean "XcodeGen here writes a different unbraid.xcodeproj than the commit's: commit the regenerated one first"
# Config/Local.xcconfig is ignored by git, so it changes the build without changing the commit. A release refuses one
# unless ALLOW_LOCAL_XCCONFIG=1, and then takes from it only the signing settings Config/Signing.xcconfig names, as plain
# values, prints it, and puts that copy in the source archive.
LOCAL=Config/Local.xcconfig HAD_LOCAL=0 LOCAL_COPY=
if [ -e "$LOCAL" ] || [ -L "$LOCAL" ]; then
  [ -z "$UNSIGNED" ] || { echo "Remove $LOCAL before signing a GitHub build: it uses the committed signing settings"; exit 1; }
  [ "${ALLOW_LOCAL_XCCONFIG:-0}" = 1 ] || { echo "$LOCAL changes what is built: remove it, or set ALLOW_LOCAL_XCCONFIG=1 to release with it"; exit 1; }
  [ ! -L "$LOCAL" ] && [ -f "$LOCAL" ] && [ -r "$LOCAL" ] || { echo "$LOCAL must be a readable file, not a link"; exit 1; }
  HAD_LOCAL=1
fi
COMMIT=$(git rev-parse HEAD) SHORT=$(git rev-parse --short HEAD)
# yymmddHHMMSS: 12 digits, so a release always sorts above the 11-digit development builds (tools/dev-install.sh). In
# UTC: local time steps back when summer time ends or the Mac changes time zone.
BUILD=${BUILD:-$(date -u +%y%m%d%H%M%S)}
# The installed app only replaces its extension with an equal or higher build (TunnelControl): a malformed or oversized
# number would strand every later release, and so would one at or below an earlier release's (its tag or files in dist/).
last_build_check() {
  local tags last
  [[ $BUILD =~ ^[0-9]{12}$ ]] || { echo "BUILD must be 12 digits (yymmddHHMMSS)"; exit 1; }
  if [ -n "$UNSIGNED" ]; then
    tags=$(git tag -l 'v*-*' 'experimental-*-*')
  else
    tags=$(git tag -l 'v*-*')
  fi
  last=$( { sed -nE 's/^(v|experimental-).*-([0-9]{12})$/\2/p' <<< "$tags"
    [ ! -d dist ] || ls dist | sed -nE 's/^unbraid-.*-([0-9]{12})(\.dmg|-source\.tar\.gz)$/\1/p'; } | sort | tail -1)
  [ -z "$last" ] || [[ $BUILD > $last ]] || { echo "BUILD $BUILD must be above the last release's, $last"; exit 1; }
}
if [ -z "$UNSIGNED" ]; then last_build_check; fi
if [ "$SIGN_ONLY" = 0 ]; then
  source tools/asc.sh
  asc_load
  [ "$ASC_READY" = 1 ] || { echo "Notarizing needs an App Store Connect team key: set ASC_KEY_ID, ASC_ISSUER_ID and ASC_KEY_PATH (environment or .secrets/asc.env)"; exit 1; }
fi

if [ -n "$UNSIGNED" ]; then
  mkdir -p build dist
  OUT=$(mktemp -d build/release-github.XXXXXX)
else
  OUT=build/release; rm -rf "$OUT"; mkdir -p "$OUT" dist
fi
if [ "$HAD_LOCAL" = 1 ]; then
  LOCAL_COPY="$ROOT/$OUT/Local.xcconfig"
  cp "$LOCAL" "$LOCAL_COPY"
  # NAME = value lines (letters, digits, spaces, '.', '-', '_'), each name once, and // comments: no #include, no
  # $(…), no conditions, no other setting. Only printable ASCII: Xcode also ends a line at a lone carriage return or a
  # Unicode line separator, which would hide a line inside a comment (and awk may stop reading a line at a NUL).
  [ "$(LC_ALL=C tr -d '\000' < "$LOCAL_COPY" | wc -c)" -eq "$(wc -c < "$LOCAL_COPY")" ] \
    && LC_ALL=C awk '{ sub(/\r$/, "") } /[^\t -~]/ { exit 1 } /^[ \t]*$/ || /^[ \t]*\/\// { next }
    !/^[ \t]*(DEVELOPMENT_TEAM|BUNDLE_PREFIX|RELEASE_PROFILE_APP|RELEASE_PROFILE_TUNNEL)[ \t]*=[ \t]*[A-Za-z0-9_. -]*[A-Za-z0-9_.-][ \t]*$/ { exit 1 }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]*/, "", k); if (seen[k]++) exit 1 }' "$LOCAL_COPY" \
    || { echo "A release takes only DEVELOPMENT_TEAM, BUNDLE_PREFIX, RELEASE_PROFILE_APP and RELEASE_PROFILE_TUNNEL from $LOCAL, each once as a plain value"; exit 1; }
  echo "$LOCAL (ALLOW_LOCAL_XCCONFIG=1):"; sed 's/^/  /' "$LOCAL_COPY"
fi
# The local override is the one copied above all along (or there is none, as at the start).
local_unchanged() {
  if [ "$HAD_LOCAL" = 1 ]; then
    [ ! -L "$LOCAL" ] && [ -f "$LOCAL" ] && cmp -s "$LOCAL_COPY" "$LOCAL" || { echo "$LOCAL changed during the release"; exit 1; }
  elif [ -e "$LOCAL" ] || [ -L "$LOCAL" ]; then
    echo "$LOCAL appeared during the release"; exit 1
  fi
}
# What the archive is signed with, read back from the Release build settings (Config/Signing.xcconfig and its local
# override), target by target. setting fails on anything it can't read; "optional" turns an unset one into "".
settings() {
  xcodebuild -project unbraid.xcodeproj -target "$1" -configuration Release -showBuildSettings -json > "$OUT/settings-$1.json" 2> "$OUT/settings-$1.log" \
    || { echo "Can't read $1's Release build settings ($OUT/settings-$1.log)"; exit 1; }
}
setting() {
  jq -er --arg k "$2" --arg optional "${3:-}" '
    if type == "array" and length == 1 and (.[0].buildSettings | type) == "object" then .[0].buildSettings else error("unreadable") end
    | if has($k) then .[$k] elif $optional == "optional" then "" else error("unset") end
    | if type == "string" then . else error("not text") end' "$OUT/settings-$1.json" \
    || { echo "Can't read $2 from $1's Release build settings" >&2; return 1; }
}
for t in unbraid UnbraidTunnel UnbraidWidgets UnbraidShare; do settings "$t"; done
TEAM=$(setting unbraid DEVELOPMENT_TEAM)
VERSION=$(setting unbraid MARKETING_VERSION)
APP_ID=$(setting unbraid PRODUCT_BUNDLE_IDENTIFIER)
APP_PROFILE=$(setting unbraid PROVISIONING_PROFILE_SPECIFIER)
TUNNEL_ID=$(setting UnbraidTunnel PRODUCT_BUNDLE_IDENTIFIER)
TUNNEL_PROFILE=$(setting UnbraidTunnel PROVISIONING_PROFILE_SPECIFIER)
WIDGET_ID=$(setting UnbraidWidgets PRODUCT_BUNDLE_IDENTIFIER)
SHARE_ID=$(setting UnbraidShare PRODUCT_BUNDLE_IDENTIFIER)
[[ $TEAM =~ ^[A-Z0-9]{10}$ ]] && [[ $APP_ID =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] && [ -n "$VERSION" ] && [ -n "$APP_PROFILE" ] && [ -n "$TUNNEL_PROFILE" ] \
  || { echo "Release signing settings incomplete or invalid (Config/Signing.xcconfig)"; exit 1; }
# The code finds the extension and the widgets by these names (Shared/AppGroup.swift).
[ "$TUNNEL_ID" = "$APP_ID.tunnel" ] && [ "$WIDGET_ID" = "$APP_ID.widgets" ] && [ "$SHARE_ID" = "$APP_ID.share" ] \
  || { echo "The tunnel, widgets and Share extension must be $APP_ID.tunnel, $APP_ID.widgets and $APP_ID.share"; exit 1; }
echo "Release signing: team $TEAM"
echo "  app      $APP_ID, profile \"$APP_PROFILE\""
echo "  tunnel   $TUNNEL_ID, profile \"$TUNNEL_PROFILE\""
echo "  widgets  $WIDGET_ID"
echo "  share    $SHARE_ID"
# Never the DEBUG code in a release: it trusts development-signed copies and keeps keys in a file (AppGroup, Sealed).
# OTHER_SWIFT_FLAGS must be empty, since a flag (or a response file) can define DEBUG in more ways than a pattern sees.
debug='(^|[[:space:]])(DEBUG|UNBRAID_TESTS)([[:space:]]|$)' conditions='^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*[[:space:]]*)*$'
for t in unbraid UnbraidTunnel UnbraidWidgets UnbraidShare; do
  [ "$(setting "$t" DEVELOPMENT_TEAM)" = "$TEAM" ] || { echo "$t is signed for another team"; exit 1; }
  [ "$(setting "$t" BUNDLE_PREFIX)" = "$APP_ID" ] || { echo "$t has another BUNDLE_PREFIX than $APP_ID"; exit 1; }
  c=$(setting "$t" SWIFT_ACTIVE_COMPILATION_CONDITIONS optional)
  f=$(setting "$t" OTHER_SWIFT_FLAGS optional)
  [[ $c =~ $conditions ]] && ! [[ $c =~ $debug ]] && [ -z "${f//[[:space:]]/}" ] \
    || { echo "$t's Release build would compile the DEBUG or test-only code, or flags this can't check (SWIFT_ACTIVE_COMPILATION_CONDITIONS: \"$c\", OTHER_SWIFT_FLAGS: \"$f\")"; exit 1; }
done
if [ -n "$UNSIGNED" ]; then
  ZIP_NAME=${UNSIGNED##*/}
  [[ $ZIP_NAME =~ ^unbraid-([0-9]+\.[0-9]+\.[0-9]+)-([0-9]{12})-unsigned\.zip$ ]] \
    || { echo "Expected the versioned unsigned ZIP from the Build workflow"; exit 1; }
  REF_VERSION=${BASH_REMATCH[1]} REF_BUILD=${BASH_REMATCH[2]}
  [ "$REF_VERSION" = "$VERSION" ] || { echo "Unsigned ZIP version differs from this commit's $VERSION"; exit 1; }
  REMOTE=$(git remote get-url origin)
  case "$REMOTE" in
    https://github.com/*) REPO=${REMOTE#https://github.com/} ;;
    git@github.com:*) REPO=${REMOTE#git@github.com:} ;;
    ssh://git@github.com/*) REPO=${REMOTE#ssh://git@github.com/} ;;
    *) echo "The GitHub build needs a github.com origin"; exit 1 ;;
  esac
  REPO=${REPO%.git}
  [[ $REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "Invalid GitHub origin repository"; exit 1; }
  [ -f "$UNSIGNED" ] && [ -r "$UNSIGNED" ] || { echo "Can't read the unsigned ZIP"; exit 1; }
  ZIP="$OUT/$ZIP_NAME"
  cp "$UNSIGNED" "$ZIP"
  gh attestation verify "$ZIP" --hostname github.com --repo "$REPO" --signer-workflow "$REPO/.github/workflows/build.yml" \
    --source-digest "$COMMIT" --signer-digest "$COMMIT" --source-ref "refs/heads/build/$VERSION-$REF_BUILD" --deny-self-hosted-runners
  mkdir "$OUT/unsigned"
  /usr/bin/python3 -B tools/release_bundle.py unpack "$ZIP" "$OUT/unsigned" unbraid.app
  APP="$OUT/unsigned/unbraid.app"
  app_info="$APP/Contents/Info.plist"
  plist_value() { /usr/bin/plutil -extract "$2" raw -expect string -o - "$1"; }
  BUILD=$(plist_value "$app_info" CFBundleVersion)
  [ "$BUILD" = "$REF_BUILD" ] || { echo "App build differs from the attested build branch"; exit 1; }
  last_build_check
  verify_info() {
    local info=$1 bundle_id=$2
    [ "$(plist_value "$info" CFBundleIdentifier)" = "$bundle_id" ] \
      && [ "$(plist_value "$info" CFBundleShortVersionString)" = "$VERSION" ] \
      && [ "$(plist_value "$info" CFBundleVersion)" = "$BUILD" ] \
      && [ "$(plist_value "$info" UnbraidBundlePrefix)" = "$APP_ID" ] \
      && [ "$(plist_value "$info" UnbraidTeam)" = "$TEAM" ] \
      || { echo "Unexpected bundle ID, team, version or build in $info"; exit 1; }
  }
  tunnel_info="$APP/Contents/Library/SystemExtensions/$TUNNEL_ID.systemextension/Contents/Info.plist"
  verify_info "$app_info" "$APP_ID"
  verify_info "$tunnel_info" "$TUNNEL_ID"
  verify_info "$APP/Contents/PlugIns/UnbraidWidgets.appex/Contents/Info.plist" "$WIDGET_ID"
  verify_info "$APP/Contents/PlugIns/UnbraidShare.appex/Contents/Info.plist" "$SHARE_ID"
  [ "$(plist_value "$tunnel_info" NetworkExtension.NEMachServiceName)" = "$TEAM.$TUNNEL_ID.$BUILD" ] \
    || { echo "Unexpected tunnel Mach service name"; exit 1; }
fi
TAG="v$VERSION-$BUILD" FINAL="dist/unbraid-$VERSION-$BUILD.dmg" SOURCE="dist/unbraid-$VERSION-$BUILD-source.tar.gz"
[ "$EXPERIMENTAL" = 0 ] || TAG="experimental-$VERSION-$BUILD"
! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || { echo "Tag $TAG exists already"; exit 1; }
[ ! -e "$FINAL" ] && [ ! -e "$SOURCE" ] || { echo "$FINAL or its source archive exists already"; exit 1; }
# The DMG's signature: the one valid Developer ID Application identity of that team, by its hash, or the one of them
# SIGN_IDENTITY names (by hash or full name).
IDS=$(security find-identity -v -p codesigning | sed -n "s/^ *[0-9]*) \([0-9A-F]\{40\}\) \"\(Developer ID Application: .* ($TEAM)\)\"\$/\1 \2/p")
IDENTITY=$(awk -v want="${SIGN_IDENTITY:-}" 'want == "" || toupper(want) == $1 || want == substr($0, 42) { print $1 }' <<< "$IDS")
[ -n "$IDENTITY" ] && [ "$(grep -c . <<< "$IDENTITY")" -eq 1 ] \
  || { echo "Need exactly one valid Developer ID Application identity for team $TEAM${SIGN_IDENTITY:+ named $SIGN_IDENTITY} (or set SIGN_IDENTITY)"; exit 1; }
echo "  DMG      signed by $(awk -v h="$IDENTITY" '$1 == h { print substr($0, 42) }' <<< "$IDS") ($IDENTITY)"

# The engine: the whole framework tools/build-libbox.sh recorded, built from this commit's patches.
tools/engine-manifest.sh --check
# The Kyber library the app links: the whole framework tools/build-kyber.sh recorded, built from tools/kyber as committed.
tools/kyber-manifest.sh --check
# Scan the patched engine with the same build tags before any release can be tagged.
WORK="$WORK" tools/vulncheck.sh || { echo "Engine vulnerability scan failed"; exit 1; }
# The tests, with the engine's command-line build required (missing, it fails the tests instead of skipping them), then
# their result read back: every test passed, none skipped, the check of every golden config by the engine among them.
if [ -z "$UNSIGNED" ]; then
  CLI=${UNBRAID_SING_BOX:-$WORK/sing-box-cli-mac}
  TEST_RUNNER_UNBRAID_SING_BOX="$CLI" xcodebuild test -project unbraid.xcodeproj -scheme UnbraidTests -destination 'platform=macOS' \
    -derivedDataPath "$OUT/tests" -resultBundlePath "$OUT/tests.xcresult" CODE_SIGNING_ALLOWED=NO > "$OUT/tests.log" 2>&1 \
    || { grep -E "error:|failed" "$OUT/tests.log" | head -20; echo "Tests failed ($OUT/tests.log)"; exit 1; }
  RESULT=$(xcrun xcresulttool get test-results summary --path "$OUT/tests.xcresult" | jq -r '"\(.result) \(.passedTests) \(.failedTests) \(.skippedTests)"')
  [[ $RESULT =~ ^Passed\ [1-9][0-9]*\ 0\ 0$ ]] || { echo "Tests: $RESULT (result, passed, failed, skipped)"; exit 1; }
  GOLDEN=$(xcrun xcresulttool get test-results tests --path "$OUT/tests.xcresult" \
    | jq -r '[.. | objects | select(.nodeType? == "Test Case" and .nodeIdentifier? == "CompilerTests/testThePinnedEngineAcceptsEveryGoldenConfig()") | .result] | join(",")')
  [ "$GOLDEN" = Passed ] || { echo "The engine didn't check every golden config (${GOLDEN:-not run})"; exit 1; }
  echo "Tests: ${RESULT#Passed } (passed, failed, skipped)"
fi
[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "HEAD moved during the release"; exit 1; }
clean "The tree changed during the release"
local_unchanged
if [ "$CHECK_ONLY" = 1 ]; then
  echo "Every check before the archive passed (--check-only: no source archive, archive, signature, notarization or tag)"
  exit 0
fi
# The complete source of this release, published next to the DMG: made before anything is signed, so a release never
# goes out without it. The local override goes in with it, and the build number for rebuilding it.
if [ "$SIGN_ONLY" = 0 ]; then
  RELEASE_BUILD_XCODE= RELEASE_BUILD_SDK=
  if [ -n "$UNSIGNED" ]; then
    RELEASE_BUILD_XCODE="Xcode build $(plist_value "$app_info" DTXcodeBuild)"
    RELEASE_BUILD_SDK=$(plist_value "$app_info" DTSDKName)
  fi
  LOCAL_XCCONFIG="$LOCAL_COPY" RELEASE_BUILD="$BUILD" RELEASE_BUILD_XCODE="$RELEASE_BUILD_XCODE" \
    RELEASE_BUILD_SDK="$RELEASE_BUILD_SDK" WORK="$WORK" tools/source-archive.sh "$COMMIT" "$OUT/unbraid-$VERSION-$BUILD-source.tar.gz"
fi

if [ -n "$UNSIGNED" ]; then
  NE_PROVIDER=$(setting unbraid NE_PROVIDER)
  [ "$NE_PROVIDER" = packet-tunnel-provider-systemextension ] || { echo "Wrong release NE_PROVIDER"; exit 1; }
  [ "$(setting UnbraidTunnel NE_PROVIDER)" = "$NE_PROVIDER" ] || { echo "Wrong tunnel NE_PROVIDER"; exit 1; }
  /usr/bin/python3 -B tools/sign-github-release.py "$APP" "$OUT" "$TEAM" "$IDENTITY" "$APP_ID" "$APP_PROFILE" "$TUNNEL_ID" "$TUNNEL_PROFILE" "$NE_PROVIDER"
else
  ./tools/xc.sh -project unbraid.xcodeproj -scheme unbraid -configuration Release -archivePath "$OUT/unbraid.xcarchive" \
    -derivedDataPath "$OUT/dd" CURRENT_PROJECT_VERSION="$BUILD" archive | grep -E "error:|ARCHIVE (SUCCEEDED|FAILED)"
  P="$OUT/export.plist" PB=/usr/libexec/PlistBuddy
  "$PB" -c "Add :method string developer-id" -c "Add :teamID string $TEAM" -c "Add :signingStyle string manual" \
    -c "Add :signingCertificate string Developer ID Application" -c "Add :provisioningProfiles dict" "$P" >/dev/null
  "$PB" -c "Add :provisioningProfiles:$APP_ID string $APP_PROFILE" -c "Add :provisioningProfiles:$TUNNEL_ID string $TUNNEL_PROFILE" "$P"
  ./tools/xc.sh -exportArchive -archivePath "$OUT/unbraid.xcarchive" -exportPath "$OUT/export" -exportOptionsPlist "$P" | grep -E "error:|EXPORT (SUCCEEDED|FAILED)"
  APP="$OUT/export/unbraid.app"
fi
local_unchanged
codesign --verify --deep --strict "$APP"
# Check each exported signature, including the entitlements actually embedded by signing.
check_signature() {
  local bundle=$1 declared=$2 label=$3
  local info="$OUT/signature-$label.txt" ent="$OUT/entitlements-$label.plist"
  [ -d "$bundle" ] || { echo "$label bundle missing: $bundle"; exit 1; }
  codesign --verify --strict "$bundle" || { echo "$label signature verification failed"; exit 1; }
  codesign -dvvv "$bundle" > "$info" 2>&1 || { echo "Can't read $label signature"; exit 1; }
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-fA-F]+\([^)]*runtime[^)]*\)' "$info" \
    && grep -Eq '^Timestamp=.+$' "$info" \
    && grep -Eq "^Authority=Developer ID Application: .+ \($TEAM\)$" "$info" \
    || { echo "$label lacks hardened runtime, a secure timestamp, or the team's Developer ID Application authority"; exit 1; }
  codesign -d --entitlements - --xml "$bundle" > "$ent" 2>/dev/null \
    || { echo "Can't read $label entitlements"; exit 1; }
  python3 - "$declared" "$ent" "$label" "$TEAM" "$APP_ID" <<'PY'
import plistlib
import sys

try:
    with open(sys.argv[1], 'rb') as f:
        declared = plistlib.load(f)
    with open(sys.argv[2], 'rb') as f:
        signed = plistlib.load(f)
    if not isinstance(declared, dict) or not isinstance(signed, dict):
        raise ValueError('entitlements are not dictionaries')
    # Signing adds the application and team identifiers to a bundle with a provisioning profile: allowed, and they
    # must name this team.
    added = {'com.apple.application-identifier', 'com.apple.developer.team-identifier'}
    keys = set(signed)
    if keys - added != set(declared) - added:
        raise ValueError(f'entitlement keys differ: expected {sorted(declared)}, got {sorted(keys)}')
    team = sys.argv[4]
    if 'com.apple.developer.team-identifier' in signed and signed['com.apple.developer.team-identifier'] != team:
        raise ValueError('another team identifier')
    if 'com.apple.application-identifier' in signed and not str(signed['com.apple.application-identifier']).startswith(team + '.'):
        raise ValueError('another application identifier')
    if any(k.startswith('com.apple.security.cs.') or k == 'get-task-allow' or
           k == 'com.apple.security.get-task-allow' for k in keys):
        raise ValueError('forbidden entitlement')
    ne = 'com.apple.developer.networking.networkextension'
    if ne in declared and signed[ne] != ['packet-tunnel-provider-systemextension']:
        raise ValueError('wrong network extension provider entitlement')
    # Every declared value as signed, its build settings filled in for this release (app group and keychain group
    # TEAM.APP_ID, sandbox on): same types too, so true is not 1.
    filled = {'$(TeamIdentifierPrefix)': team + '.', '$(AppIdentifierPrefix)': team + '.', '$(BUNDLE_PREFIX)': sys.argv[5],
              '$(NE_PROVIDER)': 'packet-tunnel-provider-systemextension'}
    def fill(v):
        if isinstance(v, str):
            for setting, value in filled.items():
                v = v.replace(setting, value)
            if '$(' in v:
                raise ValueError(f'unknown build setting in {v}')
            return v
        if isinstance(v, list):
            return [fill(x) for x in v]
        if isinstance(v, dict):
            return {k: fill(x) for k, x in v.items()}
        return v
    for k in set(declared) - added:
        if plistlib.dumps(signed[k]) != plistlib.dumps(fill(declared[k])):
            raise ValueError(f'{k} is {signed[k]!r}, expected {fill(declared[k])!r}')
except (OSError, ValueError, plistlib.InvalidFileException) as e:
    sys.exit(f'{sys.argv[3]} entitlements: {e}')
PY
}
check_signature "$APP" App/unbraid.entitlements app
check_signature "$APP/Contents/Library/SystemExtensions/$TUNNEL_ID.systemextension" Tunnel/Tunnel.entitlements tunnel
check_signature "$APP/Contents/PlugIns/UnbraidWidgets.appex" Widgets/Widgets.entitlements widgets
SHARE="$APP/Contents/PlugIns/UnbraidShare.appex"
check_signature "$SHARE" Share/Share.entitlements share
grep -Fxq "Identifier=$SHARE_ID" "$OUT/signature-share.txt" || { echo "Wrong Share signature identifier"; exit 1; }
python3 - "$SHARE/Contents/Info.plist" "$OUT/entitlements-share.plist" "$SHARE_ID" "$TEAM.$APP_ID" "$APP/Contents/Info.plist" <<'PY'
import plistlib
import sys

# Finder offers a share extension only for a rule it knows; the app must then claim the files the extension opens in it.
rule = {'NSExtensionActivationSupportsFileWithMaxCount': 100}
files = {'CFBundleTypeRole': 'Viewer', 'LSHandlerRank': 'None', 'LSItemContentTypes': ['public.data']}
with open(sys.argv[1], 'rb') as f:
    info = plistlib.load(f)
with open(sys.argv[2], 'rb') as f:
    entitlements = plistlib.load(f)
extension = info.get('NSExtension', {})
if (info.get('CFBundleIdentifier') != sys.argv[3] or info.get('CFBundleDisplayName') != 'unbraid'
    or extension.get('NSExtensionPointIdentifier') != 'com.apple.share-services'
    or extension.get('NSExtensionPrincipalClass') != 'UnbraidShare.ShareRequest'
    or extension.get('NSExtensionAttributes', {}).get('NSExtensionActivationRule') != rule):
    sys.exit('Wrong Share extension identifier, name, entry point or activation rule')
with open(sys.argv[5], 'rb') as f:
    kinds = plistlib.load(f).get('CFBundleDocumentTypes', [])
if not any(isinstance(kind.get('CFBundleTypeName'), str) and kind['CFBundleTypeName'].strip()
           and all(kind.get(k) == v for k, v in files.items()) for kind in kinds):
    sys.exit("The app doesn't claim the files its Share extension opens")
for k in ('com.apple.application-identifier', 'com.apple.developer.team-identifier'):
    entitlements.pop(k, None)
if entitlements != {
    'com.apple.security.app-sandbox': True,
    'com.apple.security.application-groups': [sys.argv[4]],
    'com.apple.security.files.user-selected.read-only': True,
}:
    sys.exit('Wrong Share extension entitlements')
PY
if [ "$SIGN_ONLY" = 1 ]; then
  tools/verify-release.sh "$APP" "$ZIP"
  echo "$APP signed and checked (--sign-only)"
  exit 0
fi
# Built under a working name: only a notarized, stapled DMG that passes Gatekeeper gets the release name in dist/.
DMG="$OUT/unbraid-$VERSION-$BUILD.dmg"
# The app beside an Applications shortcut, so installing is one drag.
STAGE="$OUT/dmg"; mkdir -p "$STAGE"; cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
codesign --verify --deep --strict "$STAGE/unbraid.app"
hdiutil create -volname unbraid -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
codesign --sign "$IDENTITY" --timestamp "$DMG"
local_unchanged
xcrun notarytool submit "$DMG" --key "$ASC_KEY_PATH" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID" --wait
xcrun stapler staple "$DMG"
spctl --assess --type open --context context:primary-signature -v "$DMG"
if [ -n "$UNSIGNED" ]; then
  tools/verify-release.sh "$DMG" "$ZIP"
fi
# Still the commit everything above was built and tested from.
[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "HEAD moved during the release"; exit 1; }
clean "The tree changed during the release"
local_unchanged
mv "$OUT/unbraid-$VERSION-$BUILD-source.tar.gz" "$SOURCE"
mv "$DMG" "$FINAL"
git tag "$TAG" "$COMMIT"
echo "$FINAL and its source, $SOURCE ($SHORT, tagged $TAG): publish both, side by side"
if [ -n "$UNSIGNED" ]; then
  echo "Publish the unchanged unsigned ZIP beside them: $ZIP"
  shasum -a 256 "$ZIP"
fi
(cd dist && shasum -a 256 "${FINAL#dist/}" "${SOURCE#dist/}")
