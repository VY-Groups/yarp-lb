#!/bin/bash -p
# Authenticated fresh installer candidate. Authenticate this script and its
# provisioning script independently of the engine payload.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV CDPATH
[[ $EUID == 0 && $# == 8 ]] || { echo 'Expected root and PAYLOAD SOURCE VERIFIER VERIFIER_SHA256 TRUST_JSON TRUST_SHA256 PROVISION_SCRIPT PROVISION_SHA256' >&2; exit 64; }
payload=$1
source=$2
verifier=$3
verifier_pin=${4^^}
trust=$5
trust_pin=${6^^}
provision=$7
provision_pin=${8^^}
[[ $source =~ ^[a-f0-9]{40}$ && $verifier_pin =~ ^[A-F0-9]{64}$ && $trust_pin =~ ^[A-F0-9]{64}$ && $provision_pin =~ ^[A-F0-9]{64}$ ]] || exit 64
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
private_path "$payload" directory && private_path "$verifier" file && private_path "$trust" file && private_path "$provision" file ||
    { echo 'Unprotected release inputs' >&2; exit 78; }
[[ $verifier != "$payload"/* && $trust != "$payload"/* && $provision != "$payload"/* && -x "$verifier" ]] || exit 78
[[ $(stat -c %s -- "$verifier") -le 536870912 && $(stat -c %s -- "$trust") -le 16384 && $(stat -c %s -- "$provision") -le 1048576 ]] || exit 78
[[ $(digest "$verifier") == "$verifier_pin" && $(digest "$trust") == "$trust_pin" && $(digest "$provision") == "$provision_pin" ]] ||
    { echo 'Independent release authority mismatch' >&2; exit 78; }
root=/var/lib/gatewaycore-adc
installed=/opt/gatewaycore/adc
lock=/run/gatewaycore-adc-install.lock
[[ -d /run && ! -L /run && $(stat -c %u /run) == 0 ]] || exit 78
mode=$(stat -c %a /run)
(( (8#$mode & 022) == 0 )) || exit 78
mkdir -m 0700 -- "$lock" || { echo 'Installation lock held or interrupted' >&2; exit 78; }
trap 'rmdir -- "$lock"' EXIT
for path in "$root" "$installed"; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo 'Existing installation or state: reviewed migration required' >&2; exit 78; }
done
for name in gateway-gateway gateway-l4; do
    if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then exit 78; fi
done
if getent group gateway-adc-read >/dev/null; then exit 78; fi
for unit in gatewaycore-yarp.service gatewaycore-l4.service; do
    state=$(systemctl show "$unit" --property=LoadState --value || true)
    [[ $state == not-found ]] || { echo 'Existing or unknown service definition' >&2; exit 78; }
done
work=$(mktemp -d /root/gatewaycore-adc-verifier.XXXXXXXX)
trap 'rm -rf -- "$work"; rmdir -- "$lock"' EXIT
install -m 0700 -- "$verifier" "$work/verifier"
install -m 0600 -- "$trust" "$work/trust.json"
install -m 0600 -- "$provision" "$work/provision.sh"
[[ $(digest "$work/verifier") == "$verifier_pin" && $(digest "$work/trust.json") == "$trust_pin" && $(digest "$work/provision.sh") == "$provision_pin" ]] || exit 78
mkdir -m 0700 -- "$work/bundle"
verify() {
    local action=$1 path=$2 expected=$3 output
    output=$(env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" DOTNET_BUNDLE_EXTRACT_BASE_DIR="$work/bundle"         "$work/verifier" "$action" "$path" "$source" "$work/trust.json" "$trust_pin")
    [[ $output == "$expected $source" ]] || { echo 'Unexpected release evidence' >&2; return 78; }
}
verify install-linux-adc "$payload" ADC_LINUX_RELEASE_INSTALLED
verify verify-installed-adc "$installed" ADC_RELEASE_PACKAGES_VERIFIED
# Preserve the direct commercial-source refusal. Only the authenticated
# orchestrator performs this identity-only step after package verification.
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$work" TMPDIR="$work" /bin/bash -p "$work/provision.sh"
verify verify-installed-adc "$installed" ADC_RELEASE_PACKAGES_VERIFIED
echo "ADC_LINUX_SIGNED_COMMISSIONING_READY $source"
