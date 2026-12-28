"""Prepare and validate the exact, non-executed Windows Redis test inventory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

ARTIFACT_NAME = "adc-windows-redis-tls"
MANIFEST_NAME = "sha256.json"
REQUIRED = {"redis-server.exe", "redis-cli.exe"}
MAX_MEMBERS = 64
MAX_MEMBER_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_BYTES = MAX_TOTAL_BYTES + 1024 * 1024
MAX_MANIFEST_BYTES = 65536
PIN_PATTERN = re.compile(r"[0-9A-F]{64}")
DLL_PATTERN = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}\.dll", re.ASCII | re.IGNORECASE)
RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(10)
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest().upper()


def no_reparse(path):
    info = path.lstat()
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise RuntimeError("Linked Redis package path refused")
    return info


def regular_file(path, limit):
    info = no_reparse(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 1 <= info.st_size <= limit:
        raise RuntimeError("Invalid Redis package file")
    return info


def checked_names(names):
    names = list(names)
    if not 2 <= len(names) <= MAX_MEMBERS or len({name.casefold() for name in names}) != len(names):
        raise RuntimeError("Invalid or duplicate Redis inventory member")
    if not REQUIRED <= set(names):
        raise RuntimeError("Exact native Redis executable inventory required")
    for name in names:
        if name not in REQUIRED and (
            not DLL_PATTERN.fullmatch(name) or name.split(".", 1)[0].upper() in RESERVED
        ):
            raise RuntimeError("Unexpected Redis package member")
    return names


def unique_pairs(pairs):
    result = {}
    seen = set()
    for key, value in pairs:
        if key.casefold() in seen:
            raise RuntimeError("Duplicate Redis inventory member")
        seen.add(key.casefold())
        result[key] = value
    return result


def validate_inventory(source, expected):
    if not PIN_PATTERN.fullmatch(expected):
        raise RuntimeError("Independent Redis package manifest pin required")
    if not stat.S_ISDIR(no_reparse(source).st_mode):
        raise RuntimeError("Redis package directory required")
    manifest = source / MANIFEST_NAME
    regular_file(manifest, MAX_MANIFEST_BYTES)
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest().upper() != expected:
        raise RuntimeError("Redis manifest pin differs")
    items = json.loads(raw, object_pairs_hook=unique_pairs)
    if not isinstance(items, dict):
        raise RuntimeError("Exact native Redis inventory required")
    checked_names(items)
    if {path.name for path in source.iterdir()} != set(items) | {MANIFEST_NAME}:
        raise RuntimeError("Redis inventory differs")
    total = 0
    for name, pin in items.items():
        if not isinstance(pin, str) or not PIN_PATTERN.fullmatch(pin):
            raise RuntimeError("Invalid Redis package member pin")
        path = source / name
        total += regular_file(path, MAX_MEMBER_BYTES).st_size
        if total > MAX_TOTAL_BYTES or sha(path) != pin:
            raise RuntimeError("Redis member differs from independent inventory")
    return items


def prepare_archive(archive, expected_archive, destination):
    """Copy a previously reviewed ZIP into a fresh flat artifact. Never execute it."""
    if not PIN_PATTERN.fullmatch(expected_archive):
        raise RuntimeError("Independent Redis archive pin required")
    regular_file(archive, MAX_ARCHIVE_BYTES)
    # Hash and parse the same private byte snapshot, even if the input path changes.
    with tempfile.TemporaryFile() as snapshot, archive.open("rb") as source:
        digest = hashlib.sha256()
        count = 0
        while chunk := source.read(1024 * 1024):
            count += len(chunk)
            if count > MAX_ARCHIVE_BYTES:
                raise RuntimeError("Redis archive too large")
            digest.update(chunk)
            snapshot.write(chunk)
        if digest.hexdigest().upper() != expected_archive:
            raise RuntimeError("Redis archive pin differs")
        snapshot.seek(0)
        with zipfile.ZipFile(snapshot) as package:
            entries = package.infolist()
            checked_names(entry.orig_filename for entry in entries)
            total = 0
            for entry in entries:
                total += entry.file_size
                mode = (entry.external_attr >> 16) & 0xFFFF
                # Reject links, reparse flags, directories, special files, encryption,
                # unsupported compression, and overlarge declared output BEFORE writing.
                if (
                    entry.filename != entry.orig_filename
                    or entry.is_dir()
                    or entry.external_attr & (0x10 | 0x400)
                    or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1
                    or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or not 1 <= entry.file_size <= MAX_MEMBER_BYTES
                    or total > MAX_TOTAL_BYTES
                ):
                    raise RuntimeError("Invalid Redis archive member")
            destination.mkdir(mode=0o700)
            try:
                inventory = {}
                for entry in sorted(entries, key=lambda member: member.filename):
                    target = destination / entry.filename
                    digest = hashlib.sha256()
                    count = 0
                    # Explicit exclusive file creation; never use extractall().
                    with package.open(entry) as src, target.open("xb") as out:
                        while chunk := src.read(1024 * 1024):
                            count += len(chunk)
                            if count > entry.file_size:
                                raise RuntimeError("Redis member exceeds declared size")
                            digest.update(chunk)
                            out.write(chunk)
                    if count != entry.file_size:
                        raise RuntimeError("Redis member size differs")
                    inventory[entry.filename] = digest.hexdigest().upper()
                raw = (json.dumps(inventory, sort_keys=True, indent=2) + "\n").encode("ascii")
                manifest = destination / MANIFEST_NAME
                with manifest.open("xb") as out:
                    out.write(raw)
                pin = hashlib.sha256(raw).hexdigest().upper()
                validate_inventory(destination, pin)
                return pin
            except BaseException:
                shutil.rmtree(destination)
                raise


# Source-built mode is not an independently pinned binary archive. Its trust
# inputs are the independently reviewed exact candidate, recipe and verified
# toolchain inventory. The freshly generated manifest binds the in-run bytes.
def prepare_local_build(source, destination):
    if not stat.S_ISDIR(no_reparse(source).st_mode):
        raise RuntimeError("Source-built Redis directory required")
    names = checked_names(path.name for path in source.iterdir())
    total = sum(regular_file(source / name, MAX_MEMBER_BYTES).st_size for name in names)
    if total > MAX_TOTAL_BYTES:
        raise RuntimeError("Source-built Redis inventory too large")
    destination.mkdir(mode=0o700)
    try:
        inventory = {}
        for name in sorted(names):
            pin = sha(source / name)
            with (source / name).open("rb") as src, (destination / name).open("xb") as out:
                shutil.copyfileobj(src, out)
            if sha(destination / name) != pin:
                raise RuntimeError("Source-built Redis member changed during staging")
            inventory[name] = pin
        raw = (json.dumps(inventory, sort_keys=True, indent=2) + "\n").encode("ascii")
        with (destination / MANIFEST_NAME).open("xb") as out:
            out.write(raw)
        pin = hashlib.sha256(raw).hexdigest().upper()
        validate_inventory(destination, pin)
        return pin
    except BaseException:
        shutil.rmtree(destination)
        raise


RECIPE_FILES = (
    ".github/workflows/adc-windows-redis-build-probe.yml",
    ".github/workflows/adc-windows-redis-artifact.yml",
    ".github/workflows/adc-paired-two-version.yml",
    "tests/WindowsRedisBuild/probe.sh",
    "tests/WindowsRedisBuild/smoke.ps1",
    "tests/AdcNative/windows_redis_package.py",
    "tests/AdcNative/windows_redis_fixture.py",
    "tests/AdcNative/windows_redis_runtime_smoke.py",
    "tests/AdcNative/test_windows_redis_package.py",
    "tests/AdcNative/Assert-WindowsScriptSyntax.ps1",
    "tests/AdcNative/dual_engine.py",
    "tests/AdcNative/redis_binding_inventory.py",
    "tests/AdcNative/windows_role_license.ps1",
    "tests/AdcNative/windows_redis_upgrade_evidence.py",
    "control-center/tests/FleetConfigSignatureTests/AdcNativeDualEngineAcceptance.cs",
    "control-center/tests/FleetConfigSignatureTests/AdcNativeServiceControlTests.cs",
    "control-center/tests/FleetConfigSignatureTests/Program.cs",
)


def recipe_sha(root, revision):
    # Canonical Git blob bytes make the same review pin on Windows and Linux,
    # regardless of checkout line-ending conversion.
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise RuntimeError("Exact recipe source revision required")
    digest = hashlib.sha256()
    for name in sorted(RECIPE_FILES):
        raw = subprocess.check_output(["git", "-C", str(root), "show", f"{revision}:{name}"])
        digest.update(f"{name} {hashlib.sha256(raw).hexdigest()}\n".encode("ascii"))
    return digest.hexdigest().upper()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args()
    print(prepare_archive(args.archive, args.archive_sha256, args.destination))


if __name__ == "__main__":
    main()
