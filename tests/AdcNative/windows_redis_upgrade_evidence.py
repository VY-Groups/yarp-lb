"""Fail-closed paired upgrade evidence; never echo raw authority-bearing output."""
import re

# Exact stage labels, matching the signed verifier/Setup and test controller.
STAGES = frozenset({
    "ADC_UPGRADE_STAGE apply-configuration",
    "ADC_UPGRADE_STAGE apply-exchange",
    "ADC_UPGRADE_STAGE apply-start",
    "ADC_UPGRADE_STAGE apply-stop",
    "ADC_UPGRADE_STAGE authority",
    "ADC_UPGRADE_STAGE dispatch-candidate",
    "ADC_UPGRADE_STAGE dispatch-fence",
    "ADC_UPGRADE_STAGE dispatch-fence-held",
    "ADC_UPGRADE_STAGE dispatch-grant",
    "ADC_UPGRADE_STAGE dispatch-pair",
    "ADC_UPGRADE_STAGE fenced-grant",
    "ADC_UPGRADE_STAGE fixture-authority-pins",
    "ADC_UPGRADE_STAGE fixture-boot-verified",
    "ADC_UPGRADE_STAGE fixture-dispatch",
    "ADC_UPGRADE_STAGE fixture-entry",
    "ADC_UPGRADE_STAGE fixture-gateway-boot",
    "ADC_UPGRADE_STAGE fixture-layer-four-boot",
    "ADC_UPGRADE_STAGE fixture-policy-ready",
    "ADC_UPGRADE_STAGE fixture-prepare",
    "ADC_UPGRADE_STAGE fixture-read-bundles",
    "ADC_UPGRADE_STAGE fixture-recover",
    "ADC_UPGRADE_STAGE fixture-recover-reboot",
    "ADC_UPGRADE_STAGE fixture-release-pins",
    "ADC_UPGRADE_STAGE fixture-same-boot",
    "ADC_UPGRADE_STAGE fixture-service-pins",
    "ADC_UPGRADE_STAGE fixture-sign-grant",
    "ADC_UPGRADE_STAGE fixture-terminal-receipt",
    "ADC_UPGRADE_STAGE fixture-terminal-verified",
    "ADC_UPGRADE_STAGE fixture-verify-reboot",
    "ADC_UPGRADE_STAGE fixture-write-approval",
    "ADC_UPGRADE_STAGE grant",
    "ADC_UPGRADE_STAGE grant-sequence-mismatch",
    "ADC_UPGRADE_STAGE grant-signature-refused",
    "ADC_UPGRADE_STAGE grant-snapshot-mismatch",
    "ADC_UPGRADE_STAGE grant-window-low",
    "ADC_UPGRADE_STAGE grant-window-refused",
    "ADC_UPGRADE_STAGE history",
    "ADC_UPGRADE_STAGE history-baseline-refused",
    "ADC_UPGRADE_STAGE history-deployment-receipt",
    "ADC_UPGRADE_STAGE history-upgrade-receipt",
    "ADC_UPGRADE_STAGE observe-config",
    "ADC_UPGRADE_STAGE observe-final-inventory",
    "ADC_UPGRADE_STAGE observe-inventory",
    "ADC_UPGRADE_STAGE observe-previous",
    "ADC_UPGRADE_STAGE observe-readiness",
    "ADC_UPGRADE_STAGE observe-services",
    "ADC_UPGRADE_STAGE policy",
    "ADC_UPGRADE_STAGE prepare-backup",
    "ADC_UPGRADE_STAGE prepared-archive",
    "ADC_UPGRADE_STAGE runtime",
    "ADC_UPGRADE_STAGE runtime-authority-path",
    "ADC_UPGRADE_STAGE runtime-ready",
    "ADC_UPGRADE_STAGE runtime-service-pins",
    "ADC_UPGRADE_STAGE runtime-worker-acl",
    "ADC_UPGRADE_STAGE runtime-worker-path",
    "ADC_UPGRADE_STAGE storage",
    "ADC_UPGRADE_STAGE transaction-compensate",
    "ADC_UPGRADE_STAGE transaction-completion-recovery",
    "ADC_UPGRADE_STAGE transaction-fence-release",
    "ADC_UPGRADE_STAGE transaction-fence-released",
    "ADC_UPGRADE_STAGE transaction-observe-before",
    "ADC_UPGRADE_STAGE transaction-observe-target",
    "ADC_UPGRADE_STAGE transaction-reconcile",
    "ADC_UPGRADE_STAGE transaction-run",
    "ADC_UPGRADE_STAGE transaction-save-prepared",
    "ADC_UPGRADE_STAGE validate-candidate",
    "ADC_UPGRADE_STAGE verifier-post-inventory",
    "ADC_UPGRADE_STAGE verifier-post-tree",
    "ADC_UPGRADE_STAGE verifier-terminal-confirmed",
    "ADC_UPGRADE_STAGE verifier-worker-diagnostics-truncated",
    "ADC_UPGRADE_STAGE verifier-worker-marker-refused",
    "ADC_UPGRADE_STAGE verifier-worker-output-refused",
    "ADC_UPGRADE_STAGE verify-pair",
})

def require_paired_terminal(result, operation, split_credentials):
    if operation not in ("upgrade-rollback", "upgrade-commit"):
        raise ValueError("Unexpected paired upgrade operation")
    outcome = "ROLLBACK" if operation == "upgrade-rollback" else "COMMIT"
    markers = {
        "paired": "ADC_NATIVE_PAIRED_TWO_VERSION_" + outcome + "_PASS",
        "generic": "ADC_NATIVE_TWO_VERSION_" + outcome + "_PASS",
        "same_boot": "ADC_NATIVE_UPGRADE_SAME_BOOT_REFUSAL_PASS",
    }
    if split_credentials:
        markers["split"] = "ADC_NATIVE_SPLIT_TWO_VERSION_" + outcome + "_PASS"
    observed = set(result.stdout.splitlines())
    presence = {name: marker in observed for name, marker in markers.items()}
    for line in result.stderr.splitlines():
        if (line in STAGES or re.fullmatch(r"ADC_UPGRADE_COMMAND_EXIT -?[0-9]{1,10}", line)
                or line in ("ADC_UPGRADE_COMMAND_MARKER 0", "ADC_UPGRADE_COMMAND_MARKER 1")):
            print(line, flush=True)
    # Only bounded numeric exit codes and fixed marker presence flags, never
    # child output or exception text. Even a pre-launch refusal is observable.
    exit_code = result.returncode
    if type(exit_code) is not int or not -(2**31) <= exit_code < 2**32:
        raise RuntimeError("Invalid native acceptance process status")
    flags = " ".join(f"{name}={int(value)}" for name, value in presence.items())
    print(f"ADC_PAIRED_UPGRADE_RESULT {outcome} exit={exit_code} {flags}", flush=True)
    if exit_code or not all(presence.values()):
        raise RuntimeError("Paired native signed two-source terminal evidence missing")
    for line in sorted(markers.values()):
        print(line, flush=True)
