#!/bin/bash -p
# Final commissioning handoff. Authenticate this script independently of the
# engine packages. No credentials or issuer keys are accepted on argv.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV CDPATH
[[ $EUID == 0 && ( $# == 7 || $# == 8 ) ]] || { echo 'Expected root and SOURCE VERIFIER VERIFIER_SHA256 TRUST_JSON TRUST_SHA256 POLICY POLICY_SHA256 [before|after|prepare-migration|migrate-state|recover-migration|verify-reboot|persistence-import-gateway|persistence-import-l4|persistence-import-pair|persistence-import-pair-split]' >&2; exit 64; }
proof=${8:-}
[[ $# == 7 || $proof == before || $proof == after || $proof == prepare-migration || $proof == migrate-state || $proof == recover-migration || $proof == verify-reboot || $proof == persistence-import-gateway || $proof == persistence-import-l4 || $proof == persistence-import-pair || $proof == persistence-import-pair-split ]] || exit 64
source=$1
verifier=$2
verifier_pin=${3^^}
trust=$4
trust_pin=${5^^}
policy=$6
policy_pin=${7^^}
[[ $source =~ ^[a-f0-9]{40}$ && $verifier_pin =~ ^[A-F0-9]{64}$ && $trust_pin =~ ^[A-F0-9]{64}$ && $policy_pin =~ ^[A-F0-9]{64}$ ]] || exit 64
installed=/opt/gatewaycore/adc
controller=/var/lib/gatewaycore-adc/controller
lock=/run/gatewaycore-adc-install.lock
private_path() {
    local p=$1 kind=$2 mode uid
    [[ $p == /* && $(realpath -e -- "$p") == "$p" && ! -L "$p" ]] || return 1
    if [[ $kind == directory ]]; then
        [[ -d "$p" && $(stat -c %a -- "$p") == 700 ]] || return 1
    else
        [[ -f "$p" && $(stat -c %h -- "$p") == 1 ]] || return 1
        mode=$(stat -c %a -- "$p")
        (( (8#$mode & 077) == 0 )) || return 1
    fi
    while [[ $p != / ]]; do
        read -r uid mode < <(stat -c '%u %a' -- "$p")
        [[ $uid == 0 ]] && (( (8#$mode & 022) == 0 )) || return 1
        p=$(dirname -- "$p")
        [[ -d "$p" && ! -L "$p" ]] || return 1
    done
}
digest() { sha256sum -- "$1" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]'; }
# The policy itself and its linked inputs are checked by the shipping
# controller. Do not copy a policy with relative or rewritten references.
[[ $policy == /* && $(realpath -e -- "$policy") == "$policy" && -f "$policy" && ! -L "$policy" ]] || exit 78
private_path "$controller" directory && private_path "$verifier" file && private_path "$trust" file ||
    { echo 'Unprotected finalization inputs' >&2; exit 78; }
[[ $verifier != "$installed"/* && $trust != "$installed"/* && $policy != "$installed"/* && -x "$verifier" ]] || exit 78
[[ $(stat -c %s -- "$verifier") -le 536870912 && $(stat -c %s -- "$trust") -le 16384 ]] || exit 78
[[ -d /run && ! -L /run && $(stat -c %u /run) == 0 ]] || exit 78
mode=$(stat -c %a /run)
(( (8#$mode & 022) == 0 )) || exit 78
mkdir -m 0700 -- "$lock" || { echo 'Installation lock held or interrupted' >&2; exit 78; }
work=
cleanup() {
    if [[ -n $work ]]; then rm -rf -- "$work"; fi
    rmdir -- "$lock"
}
trap cleanup EXIT
[[ ! -e /var/lib/gatewaycore-adc-fresh.transaction && ! -L /var/lib/gatewaycore-adc-fresh.transaction ]] ||
    { echo 'Fresh installation recovery required' >&2; exit 78; }
work=$(mktemp -d /root/gatewaycore-adc-finalizer.XXXXXXXX)
install -m 0700 -- "$verifier" "$work/verifier"
install -m 0600 -- "$trust" "$work/trust.json"
[[ $(digest "$work/verifier") == "$verifier_pin" && $(digest "$work/trust.json") == "$trust_pin" ]] ||
    { echo 'Independent release authority mismatch' >&2; exit 78; }
mkdir -m 0700 -- "$work/bundle"
verify() {
    local output
    output=$(env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" DOTNET_BUNDLE_EXTRACT_BASE_DIR="$work/bundle" \
        "$work/verifier" verify-installed-adc "$installed" "$source" "$work/trust.json" "$trust_pin")
    [[ $output == "ADC_RELEASE_PACKAGES_VERIFIED $source" ]] ||
        { echo 'Unexpected installed package evidence' >&2; return 78; }
}
verify
if [[ $proof == persistence-import-gateway || $proof == persistence-import-l4 || $proof == persistence-import-pair || $proof == persistence-import-pair-split ]]; then
    role=${proof#persistence-import-}
    # Fixed protected inventory, no caller-selected authority destination.
    inventory=$role
    [[ $role != pair-split ]] || inventory=pair
    [[ $policy == "$controller/persistence-import/$inventory.json" ]] && private_path "$policy" file || exit 78
    [[ $(digest "$policy") == "$policy_pin" ]] || exit 78
    for unit in gatewaycore-yarp.service gatewaycore-l4.service; do
        [[ $(systemctl show "$unit" --property=ActiveState --value) == inactive &&
           $(systemctl show "$unit" --property=MainPID --value) == 0 &&
           $(systemctl show "$unit" --property=UnitFileState --value) == disabled ]] || exit 78
    done
    cd -- "$installed/gateway"
    observed=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TMPDIR="$work" \
        YARP_CONTROL_PLANE_DIR="$controller" "$installed/gateway/GatewayCoreYarp" --adc-import-persistence "$role" "$policy_pin")
    [[ $observed == ADC_MANAGED_PERSISTENCE_IMPORTED_NO_SERVICE_START ]] || exit 78
    verify
    for unit in gatewaycore-yarp.service gatewaycore-l4.service; do
        [[ $(systemctl show "$unit" --property=ActiveState --value) == inactive &&
           $(systemctl show "$unit" --property=MainPID --value) == 0 &&
           $(systemctl show "$unit" --property=UnitFileState --value) == disabled ]] || exit 78
    done
    echo "ADC_LINUX_SIGNED_PERSISTENCE_IMPORTED $source $role"
    exit 0
fi
# The shipping controller, not this script, owns the signed activation,
# distributed fence, license, rollback, readiness and boot receipts.
# Do not retry an interrupted controller command automatically.
command=complete-initial-install
if [[ $proof == before || $proof == after ]]; then command=verify-runtime-$proof
elif [[ -n $proof ]]; then command=$proof; fi
cd -- "$installed/gateway"
invoke_controller() {
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TMPDIR="$work" \
        YARP_CONTROL_PLANE_DIR="$controller" \
        "$installed/gateway/GatewayCoreYarp" --adc-controller "$command" "$policy" "$policy_pin"
}
if [[ -n $proof ]]; then
    observed=$(invoke_controller)
    case "$proof" in
        before|after) [[ $observed == "ADC_LICENSED_RUNTIME_VERIFIED $proof" ]] || exit 78 ;;
        prepare-migration) [[ $observed == ADC_CUSTOMER_MIGRATION_PREPARED ]] || exit 78 ;;
        migrate-state) [[ $observed == ADC_CUSTOMER_MIGRATION_COMMITTED ]] || exit 78 ;;
        recover-migration) [[ $observed == ADC_CUSTOMER_MIGRATION_COMMITTED || $observed == ADC_CUSTOMER_MIGRATION_ROLLEDBACK ]] || exit 78 ;;
        verify-reboot)
            [[ $observed =~ ^ADC_POST_REBOOT_VERIFIED\ previous=([A-F0-9]{64})\ current=([A-F0-9]{64})$ ]] || exit 78
            [[ ${BASH_REMATCH[1]} != "${BASH_REMATCH[2]}" ]] || exit 78 ;;
    esac
else
    invoke_controller
fi
verify
case "$proof" in
    before|after) echo "ADC_LINUX_SIGNED_RUNTIME_VERIFIED $source $proof" ;;
    verify-reboot) echo "ADC_LINUX_SIGNED_REBOOT_VERIFIED $source $observed" ;;
    prepare-migration|migrate-state|recover-migration) echo "ADC_LINUX_SIGNED_MIGRATION $source $observed" ;;
    '') echo "ADC_LINUX_SIGNED_INSTALL_FINALIZED $source" ;;
esac
