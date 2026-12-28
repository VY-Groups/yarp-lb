"""Synthetic byte fixtures only: no Redis binaries or credentials executed."""
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import warnings
import zipfile
from unittest.mock import patch

import windows_redis_package as package
from windows_redis_fixture import stage_redis, stage_verified_inventory


class WindowsRedisPackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "reviewed.zip"
        self.destination = self.root / package.ARTIFACT_NAME
        self.members = [("redis-server.exe", b"server bytes"), ("redis-cli.exe", b"client bytes"),
                        ("libcrypto.dll", b"native dependency")]

    def make_archive(self, entries=None):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as source:
                for name, content in self.members if entries is None else entries:
                    source.writestr(name, content)
        return package.sha(self.archive)

    def prepare(self, pin=None, entries=None):
        actual = self.make_archive(entries)
        return package.prepare_archive(self.archive, actual if pin is None else pin, self.destination)

    def test_deterministic_manifest_and_exact_readback(self):
        pin = self.prepare()
        self.assertEqual(set(package.validate_inventory(self.destination, pin)),
                         {name for name, _ in self.members})
        actual = (self.destination / package.MANIFEST_NAME).read_bytes()
        self.assertEqual(hashlib.sha256(actual).hexdigest().upper(), pin)
        expected = {name: hashlib.sha256(data).hexdigest().upper() for name, data in self.members}
        self.assertEqual(json.loads(actual), expected)
        other = self.root / "other"
        reversed_pin = self.make_archive(list(reversed(self.members)))
        self.assertEqual(package.prepare_archive(self.archive, reversed_pin, other), pin)

    def test_wrong_archive_pin_and_existing_destination_refused(self):
        for pin in ("A" * 64, "a" * 64, ""):
            with self.subTest(pin=pin), self.assertRaises(RuntimeError):
                self.prepare(pin)
            self.assertFalse(self.destination.exists())
        self.destination.mkdir()
        sentinel = self.destination / "old"
        sentinel.write_bytes(b"do not replace")
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual(sentinel.read_bytes(), b"do not replace")

    def test_missing_unexpected_traversal_and_case_collision_refused(self):
        for entries in (
            self.members[1:],
            self.members + [("other.exe", b"x")],
            self.members + [("../evil.dll", b"x")],
            self.members + [("C:\\evil.dll", b"x")],
            self.members + [("a.dll:stream", b"x")],
            self.members + [("CON.dll", b"x")],
            self.members + [("NUL.foo.dll", b"x")],
            self.members + [("LIBCRYPTO.DLL", b"x")],
            self.members + [("libcrypto.dll", b"x")],
            self.members + [("folder/", b"x")],
            self.members + [("sha256.json", b"{}")],
            self.members + [("empty.dll", b"")],
        ):
            with self.subTest(entries=entries), self.assertRaises(RuntimeError):
                self.prepare(entries=entries)
            self.assertFalse(self.destination.exists())
        self.assertFalse((self.root / "evil.dll").exists())

    def test_archive_link_and_reparse_refused(self):
        for mode, flags in ((stat.S_IFLNK | 0o777, 0), (stat.S_IFREG | 0o600, 0x400)):
            link = zipfile.ZipInfo("bad.dll")
            link.create_system = 3
            link.external_attr = (mode << 16) | flags
            with self.subTest(mode=mode, flags=flags), self.assertRaises(RuntimeError):
                self.prepare(entries=self.members + [(link, b"target")])
            self.assertFalse(self.destination.exists())

    def test_limits_and_partial_output_cleanup(self):
        with patch.object(package, "MAX_MEMBER_BYTES", 4), self.assertRaises(RuntimeError):
            self.prepare()
        self.assertFalse(self.destination.exists())
        with patch.object(package, "MAX_TOTAL_BYTES", 20), self.assertRaises(RuntimeError):
            self.prepare()
        self.assertFalse(self.destination.exists())
        with patch.object(package, "validate_inventory", side_effect=RuntimeError("injected")), self.assertRaises(RuntimeError):
            self.prepare()
        self.assertFalse(self.destination.exists())

    def test_consumer_negative_manifest_extra_and_modified_members(self):
        pin = self.prepare()
        with self.assertRaises(RuntimeError):
            package.validate_inventory(self.destination, "A" * 64)
        unexpected = self.destination / "extra.dll"
        unexpected.write_bytes(b"x")
        with self.assertRaises(RuntimeError):
            package.validate_inventory(self.destination, pin)
        unexpected.unlink()
        (self.destination / "redis-server.exe").write_bytes(b"modified")
        with self.assertRaises(RuntimeError):
            package.validate_inventory(self.destination, pin)

    def test_consumer_rejects_hard_link_and_duplicate_json_key(self):
        pin = self.prepare()
        source = self.destination / "libcrypto.dll"
        alias = self.root / "alias"
        os.link(source, alias)
        with self.assertRaises(RuntimeError):
            package.validate_inventory(self.destination, pin)
        alias.unlink()
        manifest = self.destination / package.MANIFEST_NAME
        raw = manifest.read_text().replace("\n}", ',\n  "LIBCRYPTO.DLL": "' + package.sha(source) + '"\n}')
        manifest.write_text(raw, encoding="ascii")
        with self.assertRaises(RuntimeError):
            package.validate_inventory(self.destination, package.sha(manifest))

    def local_source(self):
        source = self.root / "source-built"
        source.mkdir()
        for name, content in self.members:
            (source / name).write_bytes(content)
        return source

    def test_source_build_and_conventional_msys_layout(self):
        source = self.local_source()
        pin = package.prepare_local_build(source, self.destination)
        self.assertEqual(pin, package.sha(self.destination / package.MANIFEST_NAME))
        portable = self.root / "portable"
        server, client = stage_verified_inventory(self.destination, pin, portable)
        self.assertEqual(server, portable / "usr" / "bin" / "redis-server.exe")
        self.assertEqual(client, portable / "usr" / "bin" / "redis-cli.exe")
        self.assertEqual({p.name for p in server.parent.iterdir()}, {name for name, _ in self.members})
        for name, content in self.members:
            self.assertEqual((server.parent / name).read_bytes(), content)
        with self.assertRaises(FileExistsError):
            stage_verified_inventory(self.destination, pin, portable)

    def test_source_build_refuses_extra_and_hard_link(self):
        source = self.local_source()
        extra = source / "extra.exe"
        extra.write_bytes(b"x")
        with self.assertRaises(RuntimeError):
            package.prepare_local_build(source, self.destination)
        self.assertFalse(self.destination.exists())
        extra.unlink()
        os.link(source / "libcrypto.dll", self.root / "alias")
        with self.assertRaises(RuntimeError):
            package.prepare_local_build(source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_source_build_manifest_rejected_after_tampering(self):
        pin = package.prepare_local_build(self.local_source(), self.destination)
        (self.destination / "redis-cli.exe").write_bytes(b"different")
        portable = self.root / "portable"
        with self.assertRaises(RuntimeError):
            stage_verified_inventory(self.destination, pin, portable)
        self.assertFalse(portable.exists())

    def test_licensed_gate_does_not_accept_pull_request_event(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                                    "GITHUB_EVENT_NAME": "pull_request"}):
            with self.assertRaisesRegex(RuntimeError, "Explicit hosted Windows Redis acceptance"):
                stage_redis(self.root / "refused")


if __name__ == "__main__":
    unittest.main()
