"""Verify signed commercial engine inventories using disposable keys."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


def dotnet(*arguments, expected_status=0):
    result = subprocess.run(
        ["dotnet", *map(str, arguments)], capture_output=True, text=True, timeout=420
    )
    if result.returncode != expected_status:
        raise RuntimeError(
            f"dotnet returned {result.returncode}, expected {expected_status}\n"
            f"{result.stdout[-8000:]}\n{result.stderr[-3000:]}"
        )
    return result.stdout.strip()


if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    raise SystemExit("Disposable GitHub-hosted runner required.")

source = os.environ["GITHUB_SHA"]
wrong_source = ("1" if source.startswith("0") else "0") + source[1:]
with tempfile.TemporaryDirectory(prefix="adc-release-ci-") as directory:
    root = Path(directory)
    fixture = root / "fixture" / "OfflineLicensing.dll"
    verifier = root / "verifier" / "GatewayCore.ReleasePackageVerifier.dll"
    dotnet("build", "tests/OfflineLicensing/OfflineLicensing.csproj", "-c", "Release", "-o", fixture.parent)
    dotnet("build", "tools/GatewayCore.ReleasePackageVerifier/GatewayCore.ReleasePackageVerifier.csproj",
           "-c", "Release", "-o", verifier.parent)
    release_keys = root / "release"
    entitlement_keys = root / "entitlements"
    dotnet(fixture, "--ci-release-key", release_keys)
    dotnet(fixture, "--ci-engine-key", entitlement_keys)
    trust = release_keys / "release-trust.json"
    pin = hashlib.sha256(trust.read_bytes()).hexdigest()
    payload = root / "payload"
    gateway, l4 = payload / "gateway", payload / "l4"
    properties = [
        "-p:GatewayCoreCommercial=true",
        "-p:GatewayCoreReleasePackage=true",
        f"-p:GatewayCoreTrustFile={entitlement_keys / 'trust.json'}",
        f"-p:GatewayCoreReleaseTrustFile={trust}",
        f"-p:GatewayCoreReleaseSourceCommit={source}",
        "-p:UseAppHost=true",
    ]
    for project, output in (
        ("control-center/GatewayCoreYarp.csproj", gateway),
        ("engines/L4/L4Proxy.csproj", l4),
    ):
        dotnet("publish", project, "-c", "Release", "-o", output, *properties)
        dotnet(fixture, "--ci-release-manifest", release_keys, output, source)

    def verify(commit=source, digest=pin, status=0):
        output = dotnet(verifier, "verify-adc", payload, commit, trust, digest, expected_status=status)
        expected = "ADC_RELEASE_PACKAGES_VERIFIED " + source if status == 0 else ""
        if output != expected:
            raise RuntimeError(f"Unexpected verifier output: {output!r}")

    verify()
    verify(commit=wrong_source, status=78)
    wrong_pin = ("1" if pin.startswith("0") else "0") + pin[1:]
    verify(digest=wrong_pin, status=78)

    binary = l4 / ("L4Proxy.exe" if os.name == "nt" else "L4Proxy")
    original = binary.read_bytes()
    binary.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    verify(status=78)
    binary.write_bytes(original)

    manifest = gateway / "gatewaycore.integrity"
    original = manifest.read_bytes()
    manifest.write_bytes(b"invalid signature")
    verify(status=78)
    manifest.write_bytes(original)

    unexpected = gateway / "unexpected.dll"
    unexpected.write_bytes(b"unexpected payload")
    verify(status=78)
    unexpected.unlink()
    verify()
    print("PASS: both signed commercial inventories, source and trust pins, modified binary, invalid manifest and extra file.")
