"""Bundle checks shared by the unsigned build, the signer and the verifier."""

import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
import zipfile
from dataclasses import dataclass


CODESIGN = '/usr/bin/codesign'
DITTO = '/usr/bin/ditto'
HDIUTIL = '/usr/bin/hdiutil'
MACH_MAGIC = {bytes.fromhex(h) for h in (
    'feedface', 'cefaedfe', 'feedfacf', 'cffaedfe',
    'cafebabe', 'bebafeca', 'cafebabf', 'bfbafeca',
)}


def run(*args, output=False, quiet=False):
    result = subprocess.run(args, check=True, capture_output=output or quiet)
    return result.stdout if output else None


def plist(path):
    with path.open('rb') as stream:
        value = plistlib.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f'Expected a plist dictionary: {path}')
    return value


def inside_link(root, path, target):
    if not target or os.path.isabs(target):
        raise ValueError(f'Symlink leaves the app: {path} -> {target}')
    # Resolve links in each component before interpreting .. (including dangling links).
    resolved = (root / path.parent / target).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f'Symlink leaves the app: {path} -> {target}')


def inventory(root):
    entries = {}

    def visit(path):
        mode = path.lstat().st_mode
        name = path.relative_to(root)
        entries[name] = mode
        if stat.S_ISDIR(mode):
            for child in path.iterdir():
                visit(child)
        elif stat.S_ISLNK(mode):
            inside_link(root, name, os.readlink(path))
        elif not stat.S_ISREG(mode):
            raise ValueError(f'Unexpected file type: {name}')

    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError(f'Expected an app directory: {root}')
    visit(root)
    if len(entries) <= 1:
        raise ValueError(f'Empty app: {root}')
    return entries


def unpack(archive, destination, expected=None):
    if not destination.is_dir() or destination.is_symlink() or any(destination.iterdir()):
        raise ValueError('ZIP destination must be a new, empty directory')
    with zipfile.ZipFile(archive) as zipped:
        entries = {}
        aliases = set()
        for entry in zipped.infolist():
            name = entry.orig_filename.removesuffix('/')
            parts = name.split('/')
            path = PurePosixPath(name)
            mode = stat.S_IFMT(entry.external_attr >> 16)
            alias = unicodedata.normalize('NFD', name).casefold()
            if (any(p in ('', '.', '..') for p in parts) or '\\' in name or '\0' in name
                    or not parts[0].endswith('.app') or alias in aliases or entry.create_system != 3
                    or mode not in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK)
                    or entry.is_dir() != (mode == stat.S_IFDIR)):
                raise ValueError(f'Unexpected ZIP entry: {entry.orig_filename!r}')
            # Check that the local header matches the central directory before calling ditto.
            with zipped.open(entry):
                pass
            entries[path] = mode
            aliases.add(alias)
        roots = {p.parts[0] for p in entries}
        if len(roots) != 1 or (expected is not None and roots != {expected}):
            raise ValueError('Unsigned ZIP must contain exactly one app')
        for path in entries:
            for parent in path.parents:
                if parent != PurePosixPath('.') and entries.get(parent) != stat.S_IFDIR:
                    raise ValueError(f'ZIP parent is not a directory: {parent}')
        name = roots.pop()
        if entries.get(PurePosixPath(name)) != stat.S_IFDIR:
            raise ValueError('Unsigned ZIP has no app directory')
        run(DITTO, '-x', '-k', '--norsrc', archive, destination)
        if {p.name for p in destination.iterdir()} != {name}:
            raise ValueError('Unexpected top-level item after ZIP extraction')
        app = destination / name
        extracted = {PurePosixPath(name) / path: stat.S_IFMT(mode)
                     for path, mode in inventory(app).items()}
        for path in sorted(set(entries) | set(extracted)):
            if entries.get(path) != extracted.get(path):
                raise ValueError(f'ZIP extraction differs at: {path}')
        return app


def mach_binaries(root, entries):
    result = set()
    for path, mode in entries.items():
        if not stat.S_ISREG(mode):
            continue
        with (root / path).open('rb') as stream:
            magic = stream.read(4)
        if magic in MACH_MAGIC:
            # file distinguishes universal Mach-O from Java class files and static libraries.
            kind = run('/usr/bin/file', '-b', root / path, output=True)
            if b'Mach-O' in kind and any(word in kind for word in (
                    b'executable', b'shared library', b'dynamically linked', b'bundle', b'dylib stub')):
                result.add(path)
    if not result:
        raise ValueError(f'No Mach-O code in {root.name}')
    return result


@dataclass(frozen=True)
class Code:
    path: Path
    binary: Path
    metadata: Path = None


def code_items(root, entries, binaries):
    bundles = {}
    for path, mode in entries.items():
        if not stat.S_ISDIR(mode):
            continue
        # A versioned framework is signed at each Versions/<version> directory.
        versioned = path.parent.name == 'Versions' and path.parent.parent.suffix == '.framework'
        framework = versioned or path.suffix == '.framework'
        if path.suffix == '.framework' and stat.S_ISDIR(entries.get(path / 'Versions', 0)):
            continue
        if framework:
            layouts = [('Resources', '.')]
        else:
            layouts = [('Contents', 'Contents/MacOS')]
            if path.suffix:
                layouts.append(('.', '.'))
        for metadata, executable_dir in layouts:
            info_path = path / metadata / 'Info.plist'
            if not stat.S_ISREG(entries.get(info_path, 0)):
                continue
            executable = plist(root / info_path).get('CFBundleExecutable')
            if executable is None:
                continue
            if not isinstance(executable, str) or executable in ('', '.', '..') or '/' in executable:
                raise ValueError(f'Invalid CFBundleExecutable in {info_path}')
            binary = path / executable_dir / executable
            if binary not in binaries:
                raise ValueError(f'Bundle executable is missing or is not Mach-O: {binary}')
            if binary in bundles:
                raise ValueError(f'More than one bundle owns {binary}')
            seal = path if framework else path / metadata
            bundles[binary] = Code(path, binary, seal)
            break
    if not any(item.path == Path('.') for item in bundles.values()):
        raise ValueError(f'No app executable in {root.name}')
    items = [bundles.get(binary, Code(binary, binary)) for binary in binaries]
    return sorted(items, key=lambda item: (-len(item.path.parts), item.path))


def signature_arches(binary):
    arches = run('/usr/bin/lipo', '-archs', binary, output=True).decode().split()
    if not arches:
        raise ValueError(f'No architectures in {binary.name}')
    return [arch for arch in arches if re.search(rb'^\s*cmd LC_CODE_SIGNATURE\s*$',
            run('/usr/bin/otool', '-arch', arch, '-l', binary, output=True), re.M)]


def unsigned_code(app, remove_linker_signature=False):
    entries = inventory(app)
    for path in entries:
        if path.name in ('_CodeSignature', 'CodeResources', 'embedded.provisionprofile', 'embedded.mobileprovision'):
            raise ValueError(f'Unexpected signature or profile in unsigned app: {path}')
    binaries = mach_binaries(app, entries)
    items = code_items(app, entries, binaries)
    for binary in sorted(binaries):
        arches = signature_arches(app / binary)
        if not arches:
            continue
        if not remove_linker_signature:
            raise ValueError(f'Unexpected Mach-O signature in unsigned app: {binary}')
        for arch in arches:
            info = signature_info(app / binary, arch)
            if not re.search(r'^CodeDirectory .*flags=0x20002\(adhoc,linker-signed\)', info, re.M):
                raise ValueError(f'Unexpected non-linker signature: {binary} ({arch})')
        run(CODESIGN, '--remove-signature', app / binary)
        if signature_arches(app / binary):
            raise ValueError(f'Signature remains in unsigned app: {binary}')
    return entries, binaries, items


def signature_info(path, arch):
    return subprocess.run([CODESIGN, '-dvvv', '--arch', arch, path], check=True,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True).stderr


def signing_files(entries, items):
    additions = set()
    for item in items:
        if item.metadata is None:
            continue
        directory = item.metadata / '_CodeSignature'
        resources = directory / 'CodeResources'
        profile = item.metadata / 'embedded.provisionprofile'
        if directory in entries:
            if not stat.S_ISDIR(entries[directory]) or not stat.S_ISREG(entries.get(resources, 0)):
                raise ValueError(f'Invalid bundle signature files: {directory}')
            additions.update((directory, resources))
        if profile in entries:
            if not stat.S_ISREG(entries[profile]):
                raise ValueError(f'Invalid provisioning profile: {profile}')
            additions.add(profile)
    return additions


def normalize(source, target):
    shutil.copyfile(source, target)
    run(CODESIGN, '--force', '--sign', '-', '--timestamp=none', '--identifier', 'release-comparison', target, quiet=True)
    run(CODESIGN, '--remove-signature', target)


def same_bytes(before, after):
    with before.open('rb') as left, after.open('rb') as right:
        while True:
            block = left.read(1024 * 1024)
            if block != right.read(1024 * 1024):
                return False
            if not block:
                return True


def compare(signed, unsigned, work):
    base, binaries, items = unsigned_code(unsigned)
    actual = inventory(signed)
    # Ignore only signature files at known code bundle locations. Unexpected neighbours still get compared.
    additions = signing_files(actual, items)
    for path in additions:
        if stat.S_ISREG(actual[path]):
            with (signed / path).open('rb') as stream:
                if not stream.read(1):
                    raise ValueError(f'Empty signature or profile: {path}')
    for path in sorted(set(base) | (set(actual) - additions)):
        if path not in base:
            raise ValueError(f'Extra item: {path}')
        if path not in actual:
            raise ValueError(f'Missing item: {path}')
        if base[path] != actual[path]:
            raise ValueError(f'Type or mode differs: {path}')
        before, after = unsigned / path, signed / path
        if stat.S_ISLNK(base[path]) and os.readlink(before) != os.readlink(after):
            raise ValueError(f'Symlink target differs: {path}')
        if not stat.S_ISREG(base[path]):
            continue
        if path in binaries:
            left, right = work / 'before', work / 'after'
            try:
                normalize(before, left)
                normalize(after, right)
            except subprocess.CalledProcessError as error:
                detail = error.stderr.decode(errors='replace').strip() if error.stderr else str(error)
                raise ValueError(f'Could not normalize Mach-O at {path}: {detail}') from error
            before, after = left, right
        if not same_bytes(before, after):
            raise ValueError(f'File contents differ: {path}')
    return items


def report_signatures(app, items):
    for item in items:
        path = app / item.path
        run(CODESIGN, '--verify', '--strict', '--all-architectures', path)
        arches = run('/usr/bin/lipo', '-archs', app / item.binary, output=True).decode().split()
        if not arches:
            raise ValueError(f'No architectures in {item.path}')
        for arch in arches:
            info = signature_info(path, arch)
            flags = re.search(r'^CodeDirectory .*flags=(0x[0-9a-f]+)', info, re.M)
            if not flags:
                raise ValueError(f'Cannot read signature flags: {item.path} ({arch})')
            team = re.findall(r'^TeamIdentifier=(.+)$', info, re.M)
            authority = re.findall(r'^Authority=(.+)$', info, re.M)
            print(f'{item.path} ({arch})')
            print(f'  Team: {", ".join(team) or "none"}')
            print(f'  Authority: {", ".join(authority) or "none (ad hoc)"}')
            print(f'  Hardened runtime: {"yes" if int(flags[1], 16) & 0x10000 else "no"}')
            data = run(CODESIGN, '-d', '--entitlements', '-', '--xml', '--arch', arch, path, output=True)
            entitlements = plistlib.loads(data) if data else {}
            if not isinstance(entitlements, dict):
                raise ValueError(f'Cannot read entitlements: {item.path} ({arch})')
            for key, value in sorted(entitlements.items()):
                print(f'  Entitlement {key} = {value!r}')
            if not entitlements:
                print('  Entitlements: none')


def copy_app(source, target):
    if source.name != target.name:
        raise ValueError(f'App folder name differs: {source.name!r}, expected {target.name!r}')
    entries = inventory(source)
    run(DITTO, '--norsrc', source, target)
    copied = inventory(target)
    for path in sorted(set(entries) | set(copied)):
        if entries.get(path) != copied.get(path):
            raise ValueError(f'Copy changed a file type or mode: {path}')


def copy_signed(source, target, work):
    if source.suffix.lower() == '.dmg' and source.is_file():
        mount = work / 'mount'
        mount.mkdir()
        try:
            run(HDIUTIL, 'attach', '-readonly', '-nobrowse', '-noautoopen', '-mountpoint', mount, source, quiet=True)
        except subprocess.CalledProcessError as error:
            raise ValueError(f'Cannot mount {source.name}: {error.stderr.decode(errors="replace").strip()}') from error
        try:
            apps = [p for p in mount.iterdir() if p.suffix == '.app']
            if len(apps) != 1:
                raise ValueError('DMG must contain exactly one app at its root')
            copy_app(apps[0], target)
        finally:
            run(HDIUTIL, 'detach', mount)
    elif source.suffix == '.app':
        copy_app(source, target)
    else:
        raise ValueError('Signed input must be an app or DMG')


def verify(signed, archive):
    with tempfile.TemporaryDirectory(prefix='verify-release-') as temporary:
        work = Path(temporary).resolve()
        unsigned_dir = work / 'unsigned'
        unsigned_dir.mkdir()
        unsigned = unpack(archive, unsigned_dir)
        signed_dir = work / 'signed'
        signed_dir.mkdir()
        copy = signed_dir / unsigned.name
        copy_signed(signed, copy, work)
        items = compare(copy, unsigned, work)
        report_signatures(copy, items)
        print('Verified: the bundles match apart from code signatures and embedded provisioning profiles.')


def cli():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == 'prepare':
        app = Path(args[1]).absolute()
        unsigned_code(app.parent.resolve() / app.name, remove_linker_signature=True)
    elif len(args) == 4 and args[0] == 'unpack':
        app = unpack(Path(args[1]).absolute(), Path(args[2]).resolve(), args[3])
        unsigned_code(app)
    elif len(args) == 3 and args[0] == 'verify':
        signed = Path(args[1]).absolute()
        verify(signed.parent.resolve() / signed.name, Path(args[2]).absolute())
    else:
        raise ValueError('Expected prepare <app>, unpack <zip> <empty directory> <app name> or verify <app or dmg> <zip>')


if __name__ == '__main__':
    try:
        cli()
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(f'Release bundle: {error}')
