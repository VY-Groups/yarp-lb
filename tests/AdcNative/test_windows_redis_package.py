"""Synthetic byte fixtures only: no Redis binaries or credentials executed."""
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import windows_redis_package as package
from windows_redis_fixture import stage_redis, stage_verified_inventory
from redis_binding_inventory import _reply, assert_empty_inventory, validate_inventory
from windows_redis_upgrade_evidence import require_paired_terminal


class PairedUpgradeEvidenceTests(unittest.TestCase):
    def result(self, outcome="ROLLBACK", split=True):
        lines = ["ADC_NATIVE_PAIRED_TWO_VERSION_" + outcome + "_PASS",
                 "ADC_NATIVE_TWO_VERSION_" + outcome + "_PASS",
                 "ADC_NATIVE_UPGRADE_SAME_BOOT_REFUSAL_PASS"]
        if split:
            lines.append("ADC_NATIVE_SPLIT_TWO_VERSION_" + outcome + "_PASS")
        return SimpleNamespace(returncode=0, stdout="\n".join(lines),
                               stderr="ADC_UPGRADE_STAGE fixture-gateway-boot\n"
                                      "ADC_UPGRADE_STAGE fixture-layer-four-boot\n"
                                      "ADC_UPGRADE_COMMAND_EXIT 78\nADC_UPGRADE_COMMAND_MARKER 1\n"
                                      "ADC_UPGRADE_STAGE secret-material\nraw-private-output")

    def test_exact_paired_and_split_evidence(self):
        for outcome, op in (("ROLLBACK", "upgrade-rollback"), ("COMMIT", "upgrade-commit")):
            for split in (False, True):
                with self.subTest(outcome=outcome, split=split), redirect_stdout(io.StringIO()) as capture:
                    require_paired_terminal(self.result(outcome, split), op, split)
                output = capture.getvalue()
                self.assertIn("ADC_UPGRADE_STAGE fixture-layer-four-boot", output)
                self.assertIn("ADC_UPGRADE_COMMAND_EXIT 78", output)
                self.assertIn("ADC_UPGRADE_COMMAND_MARKER 1", output)
                self.assertIn("same_boot=1", output)
                self.assertNotIn("secret-material", output)
                self.assertNotIn("raw-private-output", output)

    def test_each_required_marker_and_nonzero_exit_fail_closed(self):
        for marker in self.result().stdout.splitlines():
            with self.subTest(marker=marker), redirect_stdout(io.StringIO()) as capture:
                result = self.result()
                result.stdout = result.stdout.replace(marker, "not-exact " + marker)
                with self.assertRaisesRegex(RuntimeError, "terminal evidence missing"):
                    require_paired_terminal(result, "upgrade-rollback", True)
                self.assertIn("=0", capture.getvalue())
                self.assertNotIn("not-exact", capture.getvalue())
        result = self.result()
        result.returncode = 78
        with redirect_stdout(io.StringIO()) as capture:
            with self.assertRaisesRegex(RuntimeError, "terminal evidence missing"):
                require_paired_terminal(result, "upgrade-rollback", True)
        self.assertIn("exit=78", capture.getvalue())

    def test_pre_command_failure_reports_exit_and_missing_markers_only(self):
        result = SimpleNamespace(returncode=-6, stdout="private authority", stderr="private exception")
        with redirect_stdout(io.StringIO()) as capture:
            with self.assertRaisesRegex(RuntimeError, "terminal evidence missing"):
                require_paired_terminal(result, "upgrade-rollback", True)
        self.assertEqual(capture.getvalue().strip(),
                         "ADC_PAIRED_UPGRADE_RESULT ROLLBACK exit=-6 paired=0 generic=0 same_boot=0 split=0")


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


class AtomicRedisInventoryTests(unittest.TestCase):
    def setUp(self):
        self.expected = {}
        rows = []
        for protocol, scope, dest in (("HTTPS", b"A"*64, b"a"),
                                      ("TCP", b"B"*64, b"B"*64),
                                      ("UDP", b"C"*64, b"C"*64)):
            secret = protocol.encode() * 8
            self.expected[protocol] = dest, secret, scope if protocol == "HTTPS" else None
            member = hmac.new(secret, scope+b"\n::ffff:127.0.0.1", hashlib.sha256).hexdigest().upper().encode()
            rows.append([b"gatewaycore:persistence:v1:{"+scope+b"}:bindings", 2, 1,
                         [b"__policy", b"32:3600000", member, dest], [member, b"1800000000000"]])
        self.reply = [6, 3, 3, rows]

    def test_exact_inventory_and_order_independence(self):
        first = validate_inventory(self.reply, self.expected)
        self.assertEqual(len(first), 3)
        self.reply[3].reverse()
        for row in self.reply[3]:
            row[3] = row[3][2:] + row[3][:2]
        self.assertEqual(first, validate_inventory(self.reply, self.expected))
        # Real expiry changes must remain observable, not normalized away.
        self.reply[3][0][4][1] = b"1800000000001"
        self.assertNotEqual(first, validate_inventory(self.reply, self.expected))

    def test_missing_orphan_duplicate_and_mismatched_indexes_refuse(self):
        import copy
        for change in (
            lambda r: r.__setitem__(0, 7),
            lambda r: r[3].pop(),
            lambda r: r[3][0].__setitem__(2, 0),
            lambda r: r[3][0][4].__setitem__(0, b"D"*64),
            lambda r: r[3][0][3].__setitem__(1, b"bad-policy"),
            lambda r: r[3][0][3].__setitem__(3, b"wrong-dest"),
            lambda r: r[3][0][3].__setitem__(2, b"D"*64),
            lambda r: r[3][0][4].__setitem__(1, b"inf"),
            lambda r: r[3].__setitem__(1, r[3][0]),
            lambda r: r[3][0].__setitem__(3, [b"__policy", b"32:3600000", b"__policy", b"32:3600000"]),
            lambda r: r[3][0].__setitem__(1, 34),
        ):
            altered = copy.deepcopy(self.reply)
            change(altered)
            with self.assertRaises(RuntimeError):
                validate_inventory(altered, self.expected)

    def test_pristine_refusal_accepts_only_atomic_empty_namespace(self):
        # Exercise the exact public assertion invoked by the licensed paired
        # and split refusal branch, not a separate test-only implementation.
        with patch("redis_binding_inventory.atomic_inventory", return_value=[0, 0, 0, []]) as observe:
            self.assertIsNone(assert_empty_inventory(1234, "fixture-ca", "fixture-secret"))
            observe.assert_called_once_with(1234, "fixture-ca", "fixture-secret")
        with self.assertRaisesRegex(RuntimeError, "key categories differ"):
            validate_inventory([0, 0, 0, []], self.expected)

    def test_pristine_refusal_rejects_orphan_unknown_and_populated_namespace(self):
        for reply in ([1, 1, 0, []], [1, 0, 1, []], [1, 0, 0, []],
                      [2, 1, 1, []], [0, 0, 0, [b"unexpected"]], self.reply):
            with self.subTest(counts=reply[:3]), patch("redis_binding_inventory.atomic_inventory",
                    return_value=reply), self.assertRaisesRegex(RuntimeError, "rollback inventory not empty"):
                assert_empty_inventory(1234, "fixture-ca", "fixture-secret")

    def test_pristine_refusal_rejects_malformed_or_failed_read(self):
        for reply in (None, [], [0, 0, 0], [0, 0, 0, None], [0, 0, 0, ()],
                      [False, 0, 0, []], [0, "0", 0, []], [-1, 0, 0, []]):
            with self.subTest(reply=reply), patch("redis_binding_inventory.atomic_inventory",
                    return_value=reply), self.assertRaisesRegex(RuntimeError, "malformed snapshot envelope"):
                assert_empty_inventory(1234, "fixture-ca", "fixture-secret")
        for error in (OSError("transport refused"), TimeoutError("read timed out"),
                      RuntimeError("Redis inventory RESP command refused (authentication)"),
                      RuntimeError("Redis inventory RESP malformed or out of bounds (snapshot)")):
            with self.subTest(error=type(error)), patch("redis_binding_inventory.atomic_inventory",
                    side_effect=error), self.assertRaises(type(error)):
                assert_empty_inventory(1234, "fixture-ca", "fixture-secret")

    def test_length_framing_preserves_embedded_line_endings(self):
        self.assertEqual(_reply(io.BytesIO(b"*2\r\n$4\r\na\r\nb\r\n:2\r\n"), "test"), [b"a\r\nb", 2])

    def test_malformed_truncated_and_error_responses_are_redacted(self):
        for wire in (b"$5\r\nabc", b"$1025\r\n", b"*129\r\n", b"+OK\n",
                     b"-ERR private-fixture-secret\r\n", b"$-1\r\n"):
            with self.subTest(wire=wire), self.assertRaises(RuntimeError) as error:
                _reply(io.BytesIO(wire), "test")
            self.assertNotIn("private-fixture-secret", str(error.exception))


if __name__ == "__main__":
    unittest.main()
