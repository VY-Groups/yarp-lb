"""Validate signed terminal upgrade recovery across a real disposable VM reboot.

Run before, reboot the disposable OS externally, then run after using the
identical independently recorded pins. No reboot is initiated by this script.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest().upper()


def pin(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-F0-9]{64}", value),
            "invalid SHA256 pin")
    return value


def pinned(path, expected):
    p = Path(path)
    require(p.is_absolute() and p.is_file() and not p.is_symlink(),
            "absolute regular file required")
    with p.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest().upper()
    require(actual == pin(expected), "independent pin mismatch")
    return p


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON property")
        result[key] = value
    return result


def document(path):
    require(path.stat().st_size <= 65536, "unexpected document size")
    return json.loads(path.read_bytes(), object_pairs_hook=unique_pairs)


def boot():
    if sys.platform.startswith("linux"):
        raw = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        value = uuid.UUID(raw)
        require(value.int != 0 and str(value) == raw, "invalid boot identity")
        return sha(("linux:" + raw).encode())
    require(sys.platform == "win32", "unsupported OS")
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    query = ("$ErrorActionPreference='Stop'; "
             "$o=@(Get-WmiObject -Namespace 'root\\cimv2' -Class Win32_OperatingSystem "
             "-Property LastBootUpTime); if($o.Count -ne 1){exit 45}; "
             "$stamp=[System.Management.ManagementDateTimeConverter]::ToDateTime("
             "[string]$o[0].LastBootUpTime); "
             "[Console]::WriteLine($stamp.ToUniversalTime().Ticks.ToString("
             "[Globalization.CultureInfo]::InvariantCulture))")
    result = subprocess.run([str(ps), "-NoLogo", "-NoProfile", "-NonInteractive",
                             "-Command", query], capture_output=True, text=True,
                            timeout=20, check=False)
    ticks = result.stdout.strip()
    require(result.returncode == 0 and re.fullmatch(r"[1-9][0-9]{0,18}", ticks),
            "Windows boot identity unavailable")
    return sha(("windows:" + ticks).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["before", "after"])
    parser.add_argument("--disposable-vm", action="store_true", required=True)
    for name in ("policy", "policy-pin", "receipt", "receipt-pin", "worker",
                 "launcher", "launcher-pin", "previous-source", "target-source"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--trust")
    parser.add_argument("--trust-pin")
    a = parser.parse_args()
    previous, target = a.previous_source, a.target_source
    require(previous != target and all(re.fullmatch(r"[a-f0-9]{40}", s)
            for s in (previous, target)), "distinct source commits required")
    policy_path = pinned(a.policy, a.policy_pin)
    receipt_path = pinned(a.receipt, a.receipt_pin)
    launcher = pinned(a.launcher, a.launcher_pin)
    worker = Path(a.worker)
    require(worker.is_absolute() and worker.is_dir() and not worker.is_symlink(),
            "absolute detached signed worker directory required")
    policy, receipt = document(policy_path), document(receipt_path)
    require(policy.get("schema") == 3 and
            policy.get("purpose") == "persistence-two-version-upgrade",
            "authority-bound policy required")
    upgrade = policy["upgrade"]
    require(upgrade["previousSource"] == previous and upgrade["targetSource"] == target and
            upgrade["gatewayBoot"] is True and upgrade["l4Boot"] is True,
            "exact sources and automatic startup required")
    intent, evidence = receipt["intent"], receipt["evidence"]
    require(receipt["schema"] == 2 and receipt["phase"] in (4, 5) and
            intent["previousSource"] == previous and intent["targetSource"] == target and
            intent["policySha256"] == a.policy_pin, "terminal receipt required")
    committed = receipt["phase"] == 4
    selected = intent["after"] if committed else intent["before"]
    for key in ("gatewayAuthoritySha256", "l4AuthoritySha256"):
        require(pin(intent["before"][key]) == pin(intent["after"][key]),
                "stable paired authority required")
    require(evidence["source"] == (target if committed else previous) and
            evidence["configuration"] == selected and evidence["gatewayReady"] is True and
            evidence["l4Ready"] is True, "exact terminal readiness required")
    dispatch, current = pin(receipt["dispatchBootIdentity"]), boot()
    require((dispatch == current) == (a.phase == "before"),
            "wrong OS boot for requested stage")
    if sys.platform == "win32":
        require(a.trust is None and a.trust_pin is None, "Setup owns embedded trust")

        def command(action):
            return [str(launcher), "upgrade", action, str(worker),
                    str(policy_path), a.policy_pin]

        env = None
    else:
        require(a.trust and a.trust_pin, "independent Linux trust required")
        trust = pinned(a.trust, a.trust_pin)

        def command(action):
            return [str(launcher), "run-upgrade-worker", str(worker), target,
                    str(trust), a.trust_pin, action, str(policy_path), a.policy_pin]

        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
               "DOTNET_BUNDLE_EXTRACT_BASE_DIR": str(launcher.parent / "bundle")}

    def invoke(action):
        def verify_pins():
            pinned(a.launcher, a.launcher_pin)
            pinned(a.policy, a.policy_pin)
            pinned(a.receipt, a.receipt_pin)
            if a.trust:
                pinned(a.trust, a.trust_pin)

        verify_pins()
        result = subprocess.run(command(action), env=env, capture_output=True,
                                text=True, timeout=1950, check=False)
        verify_pins()
        require(boot() == current, "boot changed during proof")
        return result.returncode, result.stdout.strip()

    if a.phase == "before":
        for action in ("verify-upgrade-reboot", "recover-upgrade-after-reboot"):
            code, out = invoke(action)
            require(code == 78 and "ADC_UPGRADE_POST_REBOOT_VERIFIED" not in out and
                    "ADC_TWO_VERSION_UPGRADE_COMMITTED" not in out and
                    "ADC_TWO_VERSION_UPGRADE_ROLLEDBACK" not in out,
                    "same-boot operation did not refuse")
        print("ADC_AUTHORITY_UPGRADE_NATIVE_SAME_BOOT_REFUSED")
    else:
        proof = f"ADC_UPGRADE_POST_REBOOT_VERIFIED previous={dispatch} current={current} {target}"
        require(invoke("verify-upgrade-reboot") == (0, proof),
                "signed distinct-boot readiness missing")
        outcome = "COMMITTED" if committed else "ROLLEDBACK"
        require(invoke("recover-upgrade-after-reboot") ==
                (0, f"ADC_TWO_VERSION_UPGRADE_{outcome} {target}"),
                "signed terminal reboot recovery missing")
        require(invoke("verify-upgrade-reboot") == (0, proof),
                "signed repeat readiness missing")
        print("ADC_AUTHORITY_UPGRADE_NATIVE_POST_REBOOT_RECOVERY_PASS " + outcome)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        # Never print policy paths, credentials, command arguments or raw output.
        print("ADC_AUTHORITY_UPGRADE_NATIVE_PROOF_REFUSED", file=sys.stderr)
        sys.exit(1)
