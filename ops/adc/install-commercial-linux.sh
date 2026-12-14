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
transaction=/var/lib/gatewaycore-adc-fresh.transaction
work=
transaction_active=0
record="ADC_FRESH_V1 $source $verifier_pin $trust_pin $provision_pin"
exists() { [[ -e "$1" || -L "$1" ]]; }
assert_absent_identity() {
    local status
    if getent "$1" "$2" >/dev/null; then return 1; else status=$?; fi
    [[ $status == 2 ]]
}
assert_no_units() {
    local unit observed
    for unit in gatewaycore-yarp.service gatewaycore-l4.service; do
        observed=$(systemctl show "$unit" --property=LoadState --value 2>/dev/null || true)
        [[ $observed == not-found ]] || return 1
    done
}
assert_fresh() {
    local path name
    for path in "$root" "$installed"; do
        if exists "$path"; then echo 'Existing installation or state: reviewed migration required' >&2; return 78; fi
    done
    for name in gateway-gateway gateway-l4; do
        assert_absent_identity passwd "$name" && assert_absent_identity group "$name" || return 78
    done
    assert_absent_identity group gateway-adc-read || return 78
    assert_no_units || { echo 'Existing or unknown service definition' >&2; return 78; }
}
# Exact protected intent; never infer ownership from product path names alone.
check_transaction() {
    private_path "$transaction" file && [[ $(stat -c %a -- "$transaction") == 600 ]] &&
        [[ $(stat -c %s -- "$transaction") == $(printf '%s\n' "$record" | wc -c) ]] &&
        [[ $(cat -- "$transaction") == "$record" ]]
}
clear_transaction() {
    check_transaction && rm -- "$transaction" && sync -f /var/lib
}
rollback_fresh() {
    local path relative name row uid gid home shell members gname group_gid ignored ids users status
    check_transaction && assert_no_units || return 1
    # Refuse mount points, including bind mounts. State cleanup is limited to
    # known EMPTY commissioning directories, never customer files.
    awk -v a="$root" -v b="$installed" '$5==a||index($5,a"/")==1||$5==b||index($5,b"/")==1{bad=1} END{exit bad?1:0}' /proc/self/mountinfo || return 1
    if exists "$root"; then
        [[ -d "$root" && ! -L "$root" && $(realpath -e -- "$root") == "$root" && $(stat -c %u -- "$root") == 0 ]] || return 1
        find -P "$root" -xdev -depth -print0 > "$work/rollback-dirs" || return 1
        while IFS= read -r -d '' path; do
            [[ -d "$path" && ! -L "$path" ]] || return 1
            relative=${path#"$root"}
            case "$relative" in
                ''|/controller|/controller/journal|/controller/backup|/controller/candidate|/controller/secrets|/controller/import|/shared|/gateway-gateway|/gateway-gateway/config|/gateway-gateway/secrets|/gateway-gateway/state|/gateway-l4|/gateway-l4/config|/gateway-l4/secrets|/gateway-l4/state) ;;
                *) return 1 ;;
            esac
        done < "$work/rollback-dirs"
    else
        : > "$work/rollback-dirs" || return 1
    fi
    if exists "$installed"; then
        verify verify-installed-adc "$installed" ADC_RELEASE_PACKAGES_VERIFIED || return 1
    fi
    # Only fixed local identities absent at the journaled preflight.
    users=$(getent passwd) || return 1
    for name in gateway-gateway gateway-l4 gateway-adc-read; do
        if row=$(getent group "$name"); then
            [[ $(getent -s files group "$name") == "$row" ]] || return 1
            IFS=: read -r gname ignored group_gid members <<< "$row"
            [[ $gname == "$name" && $group_gid =~ ^[1-9][0-9]*$ ]] || return 1
            case "$members" in ''|gateway-gateway|gateway-l4|gateway-gateway,gateway-l4|gateway-l4,gateway-gateway) ;; *) return 1 ;; esac
            awk -F: -v gid="$group_gid" -v name="$name" '$4==gid && ($1!=name || name=="gateway-adc-read"){bad=1} END{exit bad?1:0}' <<< "$users" || return 1
        else
            status=$?; [[ $status == 2 ]] || return 1
        fi
    done
    for name in gateway-gateway gateway-l4; do
        if row=$(getent passwd "$name"); then
            [[ $(getent -s files passwd "$name") == "$row" ]] || return 1
            IFS=: read -r gname ignored uid gid ignored home shell <<< "$row"
            [[ $gname == "$name" && $uid =~ ^[1-9][0-9]*$ && $home == /nonexistent && $shell == /usr/sbin/nologin ]] || return 1
            [[ $(getent group "$name" | cut -d: -f3) == "$gid" ]] || return 1
            ids=$(id -Gn "$name") || return 1
            for gname in $ids; do [[ $gname == "$name" || $gname == gateway-adc-read ]] || return 1; done
            if pgrep -u "$uid" >/dev/null; then return 1; else status=$?; [[ $status == 1 ]] || return 1; fi
        else
            status=$?; [[ $status == 2 ]] || return 1
        fi
    done
    # No recursive deletion of state or user homes. The package alone is
    # removed recursively, after exact signed inventory/protection readback.
    while IFS= read -r -d '' path; do rmdir -- "$path" || return 1; done < "$work/rollback-dirs"
    for name in gateway-gateway gateway-l4; do
        if getent passwd "$name" >/dev/null; then userdel -- "$name" || return 1; fi
        assert_absent_identity passwd "$name" || return 1
    done
    for name in gateway-gateway gateway-l4 gateway-adc-read; do
        if getent group "$name" >/dev/null; then groupdel -- "$name" || return 1; fi
        assert_absent_identity group "$name" || return 1
    done
    if exists "$installed"; then
        verify verify-installed-adc "$installed" ADC_RELEASE_PACKAGES_VERIFIED &&
            rm -rf --one-file-system -- "$installed" || return 1
    fi
    assert_fresh && sync -f /etc && sync -f /var/lib && sync -f /opt && clear_transaction || return 1
    echo ADC_LINUX_FRESH_ROLLBACK_PASS >&2
}
cleanup() {
    local status=$?
    trap - EXIT
    if (( transaction_active )); then
        if ! rollback_fresh; then
            echo 'ADC_LINUX_FRESH_RECOVERY_REQUIRED: preserve transaction and resources' >&2
            status=78
        fi
    fi
    if [[ -n $work ]]; then rm -rf -- "$work" || status=78; fi
    rmdir -- "$lock" || status=78
    exit "$status"
}
trap cleanup EXIT
[[ -d /var/lib && ! -L /var/lib && $(realpath -e /var/lib) == /var/lib && $(stat -c %u /var/lib) == 0 ]] || exit 78
mode=$(stat -c %a /var/lib)
(( (8#$mode & 022) == 0 )) || exit 78
if exists "$transaction"; then check_transaction || { echo 'Unrecognized fresh transaction: reviewed recovery required' >&2; exit 78; }
else assert_fresh; fi
work=$(mktemp -d /root/gatewaycore-adc-verifier.XXXXXXXX)
install -m 0700 -- "$verifier" "$work/verifier"
install -m 0600 -- "$trust" "$work/trust.json"
install -m 0600 -- "$provision" "$work/provision.sh"
[[ $(digest "$work/verifier") == "$verifier_pin" && $(digest "$work/trust.json") == "$trust_pin" && $(digest "$work/provision.sh") == "$provision_pin" ]] || exit 78
mkdir -m 0700 -- "$work/bundle"
verify() {
    local action=$1 path=$2 expected=$3 output
    output=$(env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" DOTNET_BUNDLE_EXTRACT_BASE_DIR="$work/bundle"         "$work/verifier" "$action" "$path" "$source" "$work/trust.json" "$trust_pin") || return $?
    [[ $output == "$expected $source" ]] || { echo 'Unexpected release evidence' >&2; return 78; }
}
# Retry an exact interrupted transaction only after the existing lock is
# safely acquired and all independently pinned inputs have been rechecked.
if exists "$transaction"; then
    rollback_fresh || { echo 'ADC_LINUX_FRESH_RECOVERY_REQUIRED' >&2; exit 78; }
fi
assert_fresh
( set -o noclobber; printf '%s\n' "$record" > "$transaction" ) || exit 78
check_transaction && sync -f /var/lib || exit 78
transaction_active=1
verify install-linux-adc "$payload" ADC_LINUX_RELEASE_INSTALLED
verify verify-installed-adc "$installed" ADC_RELEASE_PACKAGES_VERIFIED
# Preserve the direct commercial-source refusal. Only the authenticated
# orchestrator performs this identity-only step after package verification.
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$work" TMPDIR="$work" /bin/bash -p "$work/provision.sh"
verify verify-installed-adc "$installed" ADC_RELEASE_PACKAGES_VERIFIED
sync -f /etc && sync -f /var/lib && sync -f /opt || exit 78
clear_transaction || exit 78
transaction_active=0
echo "ADC_LINUX_SIGNED_COMMISSIONING_READY $source"
