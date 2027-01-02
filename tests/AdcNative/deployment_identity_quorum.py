#!/usr/bin/env python3
"""Hosted-only real controller independent quorum commissioning and refusal."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import stat
import sys

assert os.environ.get("GITHUB_ACTIONS") == "true"
assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
assert os.geteuid() == 0 and len(sys.argv) == 3
mode, source = sys.argv[1], Path(sys.argv[2])
authorized = mode.startswith("authority-")
if authorized:
    mode = mode.removeprefix("authority-")
controller = Path("/var/lib/gatewaycore-adc/controller")
fixture = Path("/opt/gatewaycore-identity-ci")
assembly = fixture / "gateway/GatewayCoreYarp.dll"
approval = controller / "deployment-identity/approval"
profile = "deployment-quorum-authority" if authorized else "deployment-quorum"
staging = controller / (profile + "-import")
installed = controller / profile
pins = controller / "ci-approval-pins"
pin_file = pins / (profile + "-manifest.pin")


def digest(value):
    return hashlib.sha256(value).hexdigest().upper()


def write_new(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(value)
        handle.flush()
        os.fsync(handle.fileno())


def read_pin(path):
    # Hosted CI pins are independent approval inputs, not executable fixtures.
    assert path.parent == pins
    directory = pins.lstat()
    assert stat.S_ISDIR(directory.st_mode) and directory.st_uid == 0 and stat.S_IMODE(directory.st_mode) == 0o700
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        assert stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and metadata.st_nlink == 1
        assert stat.S_IMODE(metadata.st_mode) == 0o600
        raw = handle.read(65)
    assert len(raw) == 64 and all(c in b"0123456789ABCDEF" for c in raw)
    return raw.decode("ascii")


def replace_fixture(path, value):
    # Only the disposable controller-owned staging fixture is editable.
    assert path.parent == staging
    path.unlink()
    write_new(path, value)


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode()


approved = approval.read_bytes()
approval_pin = read_pin(pins / "deployment-approval.pin")
assert digest(approved) == approval_pin, "Installed controller approval differs from independently pinned input"
parts = approved.decode("ascii").split(".")
assert len(parts) == 6 and parts[0] == "GCDI1"
scope = digest(("GatewayCore/ADC/deployment/v1\n" + parts[1]).encode("ascii"))

def command(*args, expected=None, refusal_type=None):
    if authorized:
        args = (args[0].replace("quorum-", "quorum-authority-", 1), *args[1:])
    result = subprocess.run(["dotnet", str(assembly), "--adc-controller", "deployment-identity", *args],
                            capture_output=True, text=True, timeout=65)
    if expected is None:
        assert result.returncode == 78 and not result.stdout.strip(), "Expected actual controller refusal"
        assert "ADC controller refused or incomplete:" in result.stderr, "Controller refusal evidence missing"
        if refusal_type:
            assert result.stderr.strip() == "ADC controller refused or incomplete: " + refusal_type, "Unexpected refusal classification"
    else:
        assert result.returncode == 0 and result.stdout.strip() == expected, (
            "Controller deployment quorum command refused", result.returncode)
    return result


def assert_no_license():
    assert not (controller / "commercial-license").exists()
    assert not (controller / "quorum").exists()


assert_no_license()
if mode == "commission":
    assert not installed.exists() and not staging.exists() and not pin_file.exists()
    command("quorum-prepare", "0" * 64)
    assert not staging.exists()
    command("quorum-prepare", approval_pin, expected="ADC_DEPLOYMENT_QUORUM_STAGING_READY")
    command("quorum-prepare", approval_pin)
    config = json.loads(source.read_bytes())
    files = {}
    if authorized:
        # No duplicate clear-text credential file in the unprivileged
        # fixture directory. Only the exact root-owned approved staging
        # input is written, using the existing exclusive 0600 creation.
        raw = sys.stdin.buffer.read(1025)
        assert 0 < len(raw) <= 1024, "Invalid bounded authority input"
        credential = json.loads(raw)
        assert set(credential) == {"access", "password"} and credential["access"] == "writer"
        assert isinstance(credential["password"], str) and len(credential["password"]) == 64
        assert all(c in "0123456789ABCDEF" for c in credential["password"])
        files["auth.json"] = raw
    for name, field in (("ca.pem", "caFile"), ("client.pem", "certFile"), ("client.key", "keyFile")):
        files[name] = Path(config[field]).read_bytes()
        config[field] = str(installed / name)
    # Reuse the actual disposable three-member mTLS authority; bind to the
    # independently approved identity rather than a licensing-derived scope.
    legacy_scope = config["scope"]
    config["scope"] = scope
    assert (legacy_scope == scope) if authorized else (legacy_scope != scope)
    files["quorum.json"] = encoded(config)
    for name, value in files.items():
        write_new(staging / name, value)
    manifest = {"schema": 2 if authorized else 1, "approvalSha256": approval_pin, "node": parts[2],
                "scope": scope, "files": {n: digest(v) for n, v in files.items()}}
    manifest_bytes = encoded(manifest)
    manifest_pin = digest(manifest_bytes)
    manifest_path = staging / "quorum-import.json"
    write_new(manifest_path, manifest_bytes)
    command("quorum-import", approval_pin, "0" * 64)
    assert not installed.exists()
    for field, changed in (("node", "wrong-node"), ("scope", "0" * 64 if authorized else legacy_scope), ("approvalSha256", "0" * 64)):
        bad = encoded(dict(manifest, **{field: changed}))
        replace_fixture(manifest_path, bad)
        command("quorum-import", approval_pin, digest(bad))
        assert not installed.exists()
    replace_fixture(manifest_path, manifest_bytes)
    key_path = staging / "client.key"
    replace_fixture(key_path, b"tampered disposable key")
    command("quorum-import", approval_pin, manifest_pin)
    assert not installed.exists()
    replace_fixture(key_path, files["client.key"])
    if authorized:
        auth_path = staging / "auth.json"
        replace_fixture(auth_path, b'{"access":"root","password":"bad"}')
        command("quorum-import", approval_pin, manifest_pin)
        assert not installed.exists()
        replace_fixture(auth_path, files["auth.json"])
    command("quorum-import", approval_pin, manifest_pin, expected="ADC_DEPLOYMENT_QUORUM_IMPORTED")
    command("quorum-verify", approval_pin, manifest_pin, expected="ADC_DEPLOYMENT_QUORUM_VERIFIED")
    command("quorum-verify", approval_pin, "0" * 64)
    command("quorum-import", approval_pin, manifest_pin)
    assert {p.name for p in installed.iterdir()} == {*files, "quorum-import.json", "commissioned"}
    write_new(pin_file, manifest_pin.encode("ascii"))
    print("ADC_DEPLOYMENT_QUORUM_REAL_COMMISSION_PASS", flush=True)
    print("ADC_DEPLOYMENT_QUORUM_SCOPE " + scope, flush=True)
elif mode in ("verify", "partition", "namespace-refusal", "permission-refusal"):
    pin = read_pin(pin_file)
    before = {p.name: (digest(p.read_bytes()), p.stat().st_mode, p.stat().st_mtime_ns) for p in installed.iterdir()}
    command("quorum-verify", approval_pin, pin,
            expected="ADC_DEPLOYMENT_QUORUM_VERIFIED" if mode == "verify" else None,
            refusal_type=("InvalidOperationException" if mode == "partition" else
                          "InvalidDataException" if mode in ("namespace-refusal", "permission-refusal") else None))
    assert before == {p.name: (digest(p.read_bytes()), p.stat().st_mode, p.stat().st_mtime_ns) for p in installed.iterdir()}
    print("ADC_DEPLOYMENT_QUORUM_" + mode.upper() + "_PASS", flush=True)
else:
    raise ValueError("Unsupported hosted deployment quorum test")
assert_no_license()
