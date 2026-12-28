#!/usr/bin/env python3
"""Managed profile regression: real signed builds and pinned historical inventory.

Disposable signing keys only. Never executes or installs any candidate engine.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

if os.environ.get("CI") != "true" or os.environ.get("GITHUB_ACTIONS") != "true":
    raise SystemExit("Disposable CI fixture required.")

parser = argparse.ArgumentParser()
parser.add_argument("--paired-baseline", action="store_true",
                    help="Exercise the exact split-capable historical CI source used by paired Redis upgrades.")
args = parser.parse_args()
source = os.environ["GITHUB_SHA"]
previous = ("dd57db74a17338b6f08963fb83be46a8db0a0545" if args.paired_baseline
            else "8e9f69c6cc3cde29053d33f75a6baf34d4778b3c" if os.name == "nt"
            else "3d2adcd1fef1a046064c3797b147e19a63f48487")
assert source != previous
repo = Path.cwd()
projects = (("gateway", "control-center/GatewayCoreYarp.csproj", "GatewayCoreYarp"),
            ("l4", "engines/L4/L4Proxy.csproj", "L4Proxy"))
verifier_project = "tools/GatewayCore.ReleasePackageVerifier/GatewayCore.ReleasePackageVerifier.csproj"


def run(*args, status=0, reason=None):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=420)
    if result.returncode != status or (reason and reason not in result.stderr.splitlines()):
        raise AssertionError(f"Unexpected result {result.returncode}, expected {status} / {reason}\n"
                             f"{result.stdout[-6000:]}\n{result.stderr[-3000:]}")
    return result.stdout.strip()


def dotnet(*args, **kwargs):
    flags = ["--disable-build-servers", "-m:1"] if args[0] in ("build", "publish") else []
    return run("dotnet", *args, *flags, **kwargs)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


with tempfile.TemporaryDirectory(prefix="gc-managed-profile-") as directory:
    root = Path(directory)
    fixture = root / "fixture/OfflineLicensing.dll"
    release = root / "release"
    entitlement = root / "entitlement"
    dotnet("build", "tests/OfflineLicensing/OfflineLicensing.csproj", "-c", "Release", "-o", fixture.parent)
    dotnet(fixture, "--ci-release-key", release)
    dotnet(fixture, "--ci-engine-key", entitlement)
    trust = release / "release-trust.json"
    trust_pin = digest(trust)

    def build_verifier(name, *properties):
        output = root / name
        dotnet("build", verifier_project, "-c", "Release", "-o", output, *properties)
        return output / "GatewayCore.ReleasePackageVerifier.dll"

    def sign(package, revision):
        (package / "gatewaycore.integrity").unlink(missing_ok=True)
        dotnet(fixture, "--ci-release-manifest", release, package, revision)

    def publish(checkout, package, revision, managed=True):
        for role, project, _ in projects:
            props = ["-p:UseAppHost=true"]
            if managed:
                props += ["-p:GatewayCoreCommercial=true", "-p:GatewayCoreReleasePackage=true",
                          f"-p:GatewayCoreReleaseTrustFile={trust}",
                          f"-p:GatewayCoreTrustFile={entitlement / 'trust.json'}",
                          f"-p:GatewayCoreReleaseSourceCommit={revision}"]
            dotnet("publish", checkout / project, "-c", "Release", "-o", package / role, *props)
            sign(package / role, revision)

    def verify(verifier, package, revision, reason=None, pin=trust_pin):
        output = dotnet(verifier, "verify-adc", package, revision, trust, pin,
                        status=78 if reason else 0, reason=reason)
        assert output == ("" if reason else "ADC_RELEASE_PACKAGES_VERIFIED " + revision)

    strict = build_verifier("strict-verifier")
    managed = root / "managed"
    ordinary = root / "ordinary"
    publish(repo, managed, source)
    verify(strict, managed, source)
    print("PASS: explicitly profiled managed pair", flush=True)
    publish(repo, ordinary, source, managed=False)
    verify(strict, ordinary, source, "ADC_RELEASE_PROFILE_REFUSED missing-managed-profile")
    print("PASS: correctly signed ordinary noncommercial pair refused specifically for missing profile", flush=True)
    # Even a misconfigured verifier with the ordinary package's exact source
    # and signatures cannot treat it as a historical managed role.
    ordinary_pinned = build_verifier("ordinary-pinned-verifier",
        f"-p:GatewayCoreLegacyManagedSourceCommit={source}",
        f"-p:GatewayCoreLegacyManagedGatewayManifestSha256={digest(ordinary / 'gateway/gatewaycore.integrity')}",
        f"-p:GatewayCoreLegacyManagedL4ManifestSha256={digest(ordinary / 'l4/gatewaycore.integrity')}")
    verify(ordinary_pinned, ordinary, source, "ADC_RELEASE_PROFILE_REFUSED legacy-identity-refused")
    print("PASS: accidentally pinned ordinary pair still lacks historical managed identity", flush=True)

    # Invalid explicit profiles are never eligible for historical compatibility.
    # These minimal PE fixtures exercise the metadata parser without executing
    # either candidate or requiring a modification of the real engine projects.
    for profile_name, values, reason in (
        ("unknown", ["unknown-v9"], "not-managed"),
        ("duplicate", ["commercial-managed-v1", "commercial-managed-v2"], "ambiguous-profile"),
    ):
        project_dir = root / ("project-" + profile_name)
        project_dir.mkdir()
        # The SDK and C# compiler deduplicate identical attributes. Emit two
        # distinct values to ensure both genuinely exist in the PE.
        metadata = "\n".join(f'[assembly: System.Reflection.AssemblyMetadata("GatewayCoreReleaseProfile", "{v}")]' for v in values)
        (project_dir / "fixture.csproj").write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
            '<TargetFramework>net10.0</TargetFramework><AssemblyName>GatewayCoreYarp</AssemblyName>'
            '</PropertyGroup></Project>', encoding="utf-8")
        (project_dir / "Program.cs").write_text(metadata + '\nSystem.Console.WriteLine("not executed");', encoding="utf-8")
        pair = root / profile_name
        shutil.copytree(managed / "l4", pair / "l4")
        dotnet("publish", project_dir / "fixture.csproj", "-c", "Release", "-o", pair / "gateway")
        sign(pair / "gateway", source)
        verify(strict, pair, source, "ADC_RELEASE_PROFILE_REFUSED " + reason)
        print("PASS: " + profile_name + " profile refused", flush=True)
        if profile_name == "duplicate":
            # Simulate a PE containing identical duplicate attribute rows, not
            # a deduplicated C# source declaration. The fixture is unsigned
            # until its complete modified inventory is signed again.
            assembly = pair / "gateway/GatewayCoreYarp.dll"
            raw = assembly.read_bytes()
            old, new = b"commercial-managed-v2", b"commercial-managed-v1"
            assert raw.count(old) == 1
            assembly.write_bytes(raw.replace(old, new))
            sign(pair / "gateway", source)
            verify(strict, pair, source, "ADC_RELEASE_PROFILE_REFUSED ambiguous-profile")
            print("PASS: identical duplicate profile metadata rows refused", flush=True)

    # The same exact checked-out historical source used by the two-version
    # acceptance. Pin the signed pair only after its disposable fixture build.
    # This is not an authorization to trust historical production artifacts.
    if subprocess.run(["git", "cat-file", "-e", previous + "^{commit}"], capture_output=True).returncode:
        run("git", "fetch", "--no-tags", "--depth=1", "origin", previous)
    checkout = root / "historical-source"
    run("git", "worktree", "add", "--detach", checkout, previous)
    try:
        assert run("git", "-C", checkout, "rev-parse", "HEAD") == previous
        legacy = root / "legacy"
        publish(checkout, legacy, previous)
        verify(strict, legacy, previous, "ADC_RELEASE_PROFILE_REFUSED missing-managed-profile")
        gateway_pin = digest(legacy / "gateway/gatewaycore.integrity")
        l4_pin = digest(legacy / "l4/gatewaycore.integrity")
        props = [f"-p:GatewayCoreLegacyManagedSourceCommit={previous}",
                 f"-p:GatewayCoreLegacyManagedGatewayManifestSha256={gateway_pin}",
                 f"-p:GatewayCoreLegacyManagedL4ManifestSha256={l4_pin}"]
        approved = build_verifier("approved-verifier", *props)
        verify(approved, legacy, previous)
        verify(approved, managed, source)
        verify(approved, ordinary, source, "ADC_RELEASE_PROFILE_REFUSED missing-managed-profile")
        verify(approved, legacy, previous, "ADC release package verification failed: CryptographicException", pin="0"*64)
        print("PASS: exact independently pinned historical pair and current managed pair; wrong trust refused", flush=True)

        # A valid new signature from the same signer and source is insufficient,
        # even when the underlying role DLL is unchanged.
        extra = legacy / "l4/changed-inventory.txt"
        original = (legacy / "l4/gatewaycore.integrity").read_bytes()
        extra.write_text("different inventory", encoding="utf-8")
        sign(legacy / "l4", previous)
        verify(approved, legacy, previous, "ADC_RELEASE_PROFILE_REFUSED missing-managed-profile")
        extra.unlink()
        (legacy / "l4/gatewaycore.integrity").write_bytes(original)
        verify(approved, legacy, previous)
        # Explicitly swapped role pins must not authorize the original pair.
        swapped = build_verifier("swapped-verifier", props[0],
                                 f"-p:GatewayCoreLegacyManagedGatewayManifestSha256={l4_pin}",
                                 f"-p:GatewayCoreLegacyManagedL4ManifestSha256={gateway_pin}")
        verify(swapped, legacy, previous, "ADC_RELEASE_PROFILE_REFUSED missing-managed-profile")
        # Rebuilding with no pins must not retain a previously compiled approval.
        rebuilt = build_verifier("rebuilt-default")
        verify(rebuilt, legacy, previous, "ADC_RELEASE_PROFILE_REFUSED missing-managed-profile")
        print("PASS: re-signed changed inventory, swapped role pins and default rebuild refused", flush=True)
    finally:
        run("git", "worktree", "remove", "--force", checkout)

print("MANAGED_RELEASE_PROFILE_REGRESSION_PASS", flush=True)
