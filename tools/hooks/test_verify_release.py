"""Tests for release comparison: python3 tools/hooks/test_verify_release.py."""
from pathlib import Path
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest
import zipfile


TOOLS = Path(__file__).resolve().parents[1]
VERIFY = TOOLS / 'verify-release.sh'
MARKER = b'fixture text inside the executable'


class VerifyRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.fixtures = Path(temporary.name).resolve()
        cls.unsigned = cls.fixtures / 'Fixture.app'
        main = cls.bundle(cls.unsigned, 'Fixture', 'org.example.fixture')
        plugin = cls.bundle(cls.unsigned / 'Contents/PlugIns/Fixture.appex', 'Plugin', 'org.example.fixture.plugin')
        cls.framework = Path('Contents/Frameworks/FixtureKit.framework')
        framework = cls.unsigned / cls.framework
        version = framework / 'Versions/A'
        (version / 'Resources').mkdir(parents=True)
        (version / 'Resources/Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': 'org.example.fixture.framework', 'CFBundleExecutable': 'FixtureKit',
            'CFBundlePackageType': 'FMWK', 'CFBundleVersion': '1',
        }))
        (framework / 'Versions/Current').symlink_to('A')
        (framework / 'Resources').symlink_to('Versions/Current/Resources')
        (framework / 'FixtureKit').symlink_to('Versions/Current/FixtureKit')
        cls.library = cls.fixtures / 'sample.dylib'
        (cls.fixtures / 'main.c').write_text(f'const char sample[] = "{MARKER.decode()}";\n'
                                             'int main(int argc, char **argv) { return sample[argc]; }\n')
        cls.run_command('xcrun', 'clang', '-arch', 'arm64', '-arch', 'x86_64', cls.fixtures / 'main.c', '-o', main)
        cls.run_command('xcrun', 'clang', '-dynamiclib', '-arch', 'arm64', '-arch', 'x86_64',
                        cls.fixtures / 'main.c', '-o', cls.library)
        shutil.copy2(main, plugin)
        shutil.copy2(cls.library, version / 'FixtureKit')
        shutil.copy2(cls.library, framework.parent / 'sample.dylib')
        assets = cls.unsigned / 'Contents/Resources'
        assets.mkdir()
        (assets / 'message.txt').write_text('Some text\n')
        (assets / 'no entries').mkdir()
        (assets / 'link').symlink_to('message.txt')
        cls.run_command('/usr/bin/python3', '-B', TOOLS / 'release_bundle.py', 'prepare', cls.unsigned)
        cls.zip = cls.fixtures / 'unsigned.zip'
        cls.pack(cls.unsigned, cls.zip)
        cls.signed = cls.fixtures / 'signed' / cls.unsigned.name
        shutil.copytree(cls.unsigned, cls.signed, symlinks=True)
        cls.entitlements = cls.fixtures / 'entitlements.plist'
        cls.entitlements.write_bytes(plistlib.dumps({'com.apple.security.app-sandbox': True}))
        for item in ('Contents/PlugIns/Fixture.appex', cls.framework / 'Versions/A',
                     'Contents/Frameworks/sample.dylib'):
            cls.sign(cls.signed / item)
        (cls.signed / 'Contents/embedded.provisionprofile').write_bytes(b'fixture profile')
        cls.sign(cls.signed, '--options', 'runtime', '--entitlements', cls.entitlements)
        cls.run_command('codesign', '--verify', '--deep', '--strict', cls.signed)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.app = self.work / self.signed.name
        shutil.copytree(self.signed, self.app, symlinks=True)

    @staticmethod
    def run_command(*args):
        result = subprocess.run(args, capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(f'{args[0]} failed: {result.stdout}{result.stderr}')
        return result.stdout

    @staticmethod
    def bundle(path, executable, identifier):
        macos = path / 'Contents/MacOS'
        macos.mkdir(parents=True)
        (path / 'Contents/Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': identifier, 'CFBundleExecutable': executable,
            'CFBundlePackageType': 'XPC!' if path.suffix == '.appex' else 'APPL', 'CFBundleVersion': '1',
        }))
        return macos / executable

    @classmethod
    def sign(cls, path, *extra):
        cls.run_command('codesign', '--force', '--sign', '-', '--timestamp=none', *extra, path)

    @classmethod
    def pack(cls, app, path):
        cls.run_command('ditto', '-c', '-k', '--norsrc', '--keepParent', app, path)

    def verify(self, zip_path=None):
        return subprocess.run([VERIFY, self.app, zip_path or self.zip], capture_output=True, text=True)

    def assert_diff(self, message, zip_path=None):
        result = self.verify(zip_path)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn('Verified:', result.stdout)

    def test_identical(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in ('Verified:', 'Team:', 'Authority:', 'Hardened runtime: yes',
                     'Entitlement com.apple.security.app-sandbox = True', 'FixtureKit.framework/Versions/A',
                     'Contents/Frameworks/sample.dylib', 'Contents/PlugIns/Fixture.appex'):
            self.assertIn(line, result.stdout)

    def test_one_code_byte_changed_and_resigned(self):
        binary = self.app / 'Contents/MacOS/Fixture'
        original = binary.read_bytes()
        self.assertIn(MARKER, original)
        binary.write_bytes(original.replace(MARKER, b'F' + MARKER[1:], 1))
        self.sign(self.app, '--options', 'runtime', '--entitlements', self.entitlements)
        self.assert_diff('File contents differ: Contents/MacOS/Fixture')

    def test_resource_changed(self):
        (self.app / 'Contents/Resources/message.txt').write_text('New text\n')
        self.assert_diff('File contents differ: Contents/Resources/message.txt')

    def test_plist_changed(self):
        info = self.app / 'Contents/Info.plist'
        data = plistlib.loads(info.read_bytes())
        data['CFBundleVersion'] = '2'
        info.write_bytes(plistlib.dumps(data))
        self.assert_diff('File contents differ: Contents/Info.plist')

    def test_extra_file(self):
        (self.app / 'Contents/Resources/extra').touch()
        self.assert_diff('Extra item: Contents/Resources/extra')

    def test_missing_file(self):
        (self.app / 'Contents/Resources/message.txt').unlink()
        self.assert_diff('Missing item: Contents/Resources/message.txt')

    def test_mode_changed(self):
        (self.app / 'Contents/Resources/message.txt').chmod(0o600)
        self.assert_diff('Type or mode differs: Contents/Resources/message.txt')

    @unittest.skipIf(os.geteuid() == 0, 'root can read files without permission bits')
    def test_unreadable_file(self):
        resource = self.app / 'Contents/Resources/message.txt'
        resource.chmod(0)
        self.assert_diff('message.txt')

    def test_extra_nested_binary(self):
        library = self.app / 'Contents/Frameworks/extra.dylib'
        shutil.copy2(self.library, library)
        self.sign(library)
        self.assert_diff('Extra item: Contents/Frameworks/extra.dylib')

    def test_empty_zip(self):
        empty = self.work / 'empty.zip'
        with zipfile.ZipFile(empty, 'w'):
            pass
        self.assert_diff('Unsigned ZIP must contain exactly one app', empty)

    def test_file_beside_code_resources(self):
        (self.app / 'Contents/_CodeSignature/extra').touch()
        self.assert_diff('Extra item: Contents/_CodeSignature/extra')

    def test_outside_symlink(self):
        link = self.app / 'Contents/Resources/link'
        link.unlink()
        link.symlink_to('../../../outside')
        self.assert_diff('Symlink leaves the app: Contents/Resources/link')

    def test_symlink_target_changed(self):
        link = self.app / 'Contents/Resources/link'
        link.unlink()
        link.symlink_to('./message.txt')
        self.assert_diff('Symlink target differs: Contents/Resources/link')

    def test_extra_zip_root(self):
        extra = self.work / 'extra.zip'
        shutil.copy2(self.zip, extra)
        with zipfile.ZipFile(extra, 'a') as zipped:
            zipped.writestr('extra.txt', 'extra')
        self.assert_diff('Unexpected ZIP entry', extra)


if __name__ == '__main__':
    unittest.main()
