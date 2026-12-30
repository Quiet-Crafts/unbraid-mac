"""Sign the verified app in place with the maintainer's installed Developer ID profiles."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import plistlib
import re
import subprocess
import sys

from release_bundle import CODESIGN, plist, run, signature_arches, signature_info, unsigned_code


APPLICATION = 'com.apple.application-identifier'
TEAM = 'com.apple.developer.team-identifier'
NETWORK = 'com.apple.developer.networking.networkextension'


def profile_for(name, team, bundle_id, identity):
    home = Path.home() / 'Library'
    folders = (home / 'Developer/Xcode/UserData/Provisioning Profiles',
               home / 'MobileDevice/Provisioning Profiles',
               Path('/Library/MobileDevice/Provisioning Profiles'))
    candidates = []
    for folder in folders:
        if not folder.exists():
            continue
        for path in folder.iterdir():
            if path.suffix not in ('.provisionprofile', '.mobileprovision') or not path.is_file():
                continue
            encoded = path.read_bytes()
            decoded = subprocess.run(['/usr/bin/security', 'cms', '-D'], input=encoded, capture_output=True)
            if decoded.returncode:
                continue
            profile = plistlib.loads(decoded.stdout)
            if profile.get('Name') != name:
                continue
            ent = profile.get('Entitlements', {})
            expiry = profile.get('ExpirationDate')
            platforms = profile.get('Platform', [])
            if not (profile.get('TeamIdentifier') == [team]
                    and team in profile.get('ApplicationIdentifierPrefix', [])
                    and isinstance(expiry, datetime) and expiry.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
                    and any(platform in platforms for platform in ('OSX', 'macOS'))
                    and profile.get('ProvisionsAllDevices') is True and 'ProvisionedDevices' not in profile
                    and not any(ent.get(key) for key in ('get-task-allow', 'com.apple.security.get-task-allow'))
                    and ent.get(TEAM) == team and ent.get(APPLICATION) == f'{team}.{bundle_id}'
                    and any(hashlib.sha1(cert).hexdigest().upper() == identity
                            for cert in profile.get('DeveloperCertificates', []))):
                continue
            candidates.append((expiry, path, encoded, ent))
    if not candidates:
        raise ValueError(f'No installed unexpired Developer ID profile named {name!r} for {bundle_id} and the signing identity')
    _, _, encoded, ent = max(candidates, key=lambda candidate: candidate[:2])
    return encoded, ent


def expand(value, substitutions):
    if isinstance(value, str):
        for key, replacement in substitutions.items():
            value = value.replace(f'$({key})', replacement)
        if '$(' in value or '${' in value:
            raise ValueError(f'Unresolved entitlement setting: {value}')
    elif isinstance(value, list):
        value = [expand(item, substitutions) for item in value]
    elif isinstance(value, dict):
        value = {key: expand(item, substitutions) for key, item in value.items()}
    return value


def permits(granted, requested):
    if isinstance(granted, list) and isinstance(requested, list):
        return all(any(permits(allowed, item) for allowed in granted) for item in requested)
    if isinstance(granted, str) and isinstance(requested, str) and granted.endswith('*'):
        return requested.startswith(granted[:-1])
    return type(granted) is type(requested) and granted == requested


def sign(app, work, team, identity, app_id, app_profile, tunnel_id, tunnel_profile, provider):
    _, _, items = unsigned_code(app)
    tunnel = Path(f'Contents/Library/SystemExtensions/{tunnel_id}.systemextension')
    templates = {
        Path('.'): ('app', 'App/unbraid.entitlements'),
        tunnel: ('tunnel', 'Tunnel/Tunnel.entitlements'),
        Path('Contents/PlugIns/UnbraidWidgets.appex'): ('widgets', 'Widgets/Widgets.entitlements'),
        Path('Contents/PlugIns/UnbraidShare.appex'): ('share', 'Share/Share.entitlements'),
    }
    if not templates.keys() <= {item.path for item in items}:
        raise ValueError('Expected app, tunnel, widgets and Share code bundles')
    profiles = {
        Path('.'): profile_for(app_profile, team, app_id, identity),
        tunnel: profile_for(tunnel_profile, team, tunnel_id, identity),
    }
    substitutions = {'TeamIdentifierPrefix': f'{team}.', 'AppIdentifierPrefix': f'{team}.',
                     'BUNDLE_PREFIX': app_id, 'NE_PROVIDER': provider}
    entitlements = {}
    for path, (label, template) in templates.items():
        ent = expand(plist(Path(template)), substitutions)
        if path in profiles:
            _, granted = profiles[path]
            for key in (NETWORK, 'keychain-access-groups', 'com.apple.security.application-groups'):
                if key in ent and (key in granted or key != 'com.apple.security.application-groups'):
                    if not permits(granted.get(key), ent[key]):
                        raise ValueError(f'{label} profile does not grant {key}')
            ent.update({APPLICATION: granted[APPLICATION], TEAM: granted[TEAM]})
        file = work / f'github-entitlements-{label}.plist'
        with file.open('xb') as stream:
            plistlib.dump(ent, stream)
        entitlements[path] = file
    for item in items:
        options = []
        if item.path in profiles:
            profile = app / item.metadata / 'embedded.provisionprofile'
            with profile.open('xb') as stream:
                stream.write(profiles[item.path][0])
        if item.path in entitlements:
            options = ['--entitlements', entitlements[item.path], '--generate-entitlement-der']
        path = app / item.path
        run(CODESIGN, '--sign', identity, '--options', 'runtime', '--timestamp', *options, path)
        run(CODESIGN, '--verify', '--strict', '--all-architectures', path)
        arches = signature_arches(app / item.binary)
        if not arches:
            raise ValueError(f'Missing signature: {item.path}')
        for arch in arches:
            info = signature_info(path, arch)
            if (not re.search(r'^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*\bruntime\b', info, re.M)
                    or not re.search(r'^Timestamp=.+$', info, re.M)
                    or not re.search(rf'^Authority=Developer ID Application: .+ \({team}\)$', info, re.M)
                    or f'TeamIdentifier={team}' not in info.splitlines()):
                raise ValueError(f'{item.path} ({arch}) lacks the release signature, runtime or timestamp')
            raw = run(CODESIGN, '-d', '--entitlements', '-', '--xml', '--arch', arch, path, output=True)
            expected = plist(entitlements[item.path]) if item.path in entitlements else {}
            actual = plistlib.loads(raw) if raw else {}
            if plistlib.dumps(actual) != plistlib.dumps(expected):
                raise ValueError(f'{item.path} ({arch}) signed with different entitlements')


if __name__ == '__main__':
    try:
        _, app, work, *settings = sys.argv
        sign(Path(app).resolve(), Path(work), *settings)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f'Signing the GitHub app: {error}')
