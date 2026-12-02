#!/usr/bin/env bash
# Fresh offline ADC account and storage commissioning; no service activation.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { echo 'Run as root' >&2; exit 64; }
commercial_source=
if (( $# != 0 )); then
    [[ $# == 2 && $1 == --commercial-source-commit && $2 =~ ^[a-f0-9]{40}$ ]] ||
        { echo 'Expected --commercial-source-commit and approved lowercase source SHA' >&2; exit 64; }
    commercial_source=$2
fi
root=/var/lib/gatewaycore-adc
gw=gateway-gateway
l4=gateway-l4
shared=gateway-adc-read
[[ ! -e "$root" && ! -L "$root" ]] || { echo 'Existing ADC state: reviewed migration required' >&2; exit 78; }
for account in "$gw" "$l4"; do
    if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then
        echo 'Existing service account: reviewed migration required' >&2; exit 78
    fi
done
if getent group "$shared" >/dev/null; then echo 'Existing shared group' >&2; exit 78; fi
# Refuse an unexpected parent before creating identities or storage.
[[ -d /var/lib && ! -L /var/lib && $(stat -c %u /var/lib) == 0 ]] || exit 78
mode=$(stat -c %a /var/lib)
(( (8#$mode & 022) == 0 )) || exit 78
# The package must first be authenticated independently and staged by the
# elevated installer. A self-verifying executable is not an external trust root.
# This gate checks the fixed protected payload and its exact approved source
# before creating accounts, state or services. The ordinary lab path is separate.
if [[ -n "$commercial_source" ]]; then
    install_root=/opt/gatewaycore/adc
    refuse_package() { echo 'Commercial engine package verification or approved source mismatch' >&2; exit 78; }
    protected_entry() {
        local entry=$1 mode
        [[ ! -L "$entry" && $(stat -c %u -- "$entry") == 0 ]] || refuse_package
        mode=$(stat -c %a -- "$entry")
        (( (8#$mode & 022) == 0 )) || refuse_package
        if [[ -f "$entry" ]]; then
            [[ $(stat -c %h -- "$entry") == 1 ]] || refuse_package
        else
            [[ -d "$entry" ]] || refuse_package
        fi
    }
    for parent in / /opt /opt/gatewaycore "$install_root"; do
        [[ -d "$parent" ]] || refuse_package
        protected_entry "$parent"
    done
    for role in gateway l4; do
        directory="$install_root/$role"
        [[ -d "$directory" && ! -L "$directory" ]] || refuse_package
        [[ -f "$directory/gatewaycore.integrity" && ! -L "$directory/gatewaycore.integrity" ]] || refuse_package
        # find must finish successfully before any executable is invoked.
        entries=$(find "$directory" -print0 | base64 -w0) || refuse_package
        while IFS= read -r -d '' entry; do
            protected_entry "$entry"
        done < <(printf '%s' "$entries" | base64 -d)
    done
    for executable in "$install_root/gateway/GatewayCoreYarp" "$install_root/l4/L4Proxy"; do
        [[ -f "$executable" && -x "$executable" ]] || refuse_package
        result=$(cd / && timeout 60s env -i PATH="$PATH" HOME=/root "$executable" --verify-release) || refuse_package
        [[ "$result" == "COMMERCIAL_RELEASE_INTEGRITY_PASS $commercial_source" ]] || refuse_package
    done
fi
trap 'echo "ADC provisioning incomplete; preserve protected state and reconcile accounts before retrying" >&2' ERR
groupadd --system "$shared"
for account in "$gw" "$l4"; do
    groupadd --system "$account"
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \
        --gid "$account" --groups "$shared" "$account"
    passwd --lock "$account" >/dev/null
done
[[ $(id -u "$gw") != 0 && $(id -u "$l4") != 0 && $(id -u "$gw") != $(id -u "$l4") ]]
mkdir -m 0700 -- "$root"
chown root:root "$root"
install -d -o root -g root -m 0700 "$root/controller"
install -d -o root -g root -m 0700 "$root/controller/journal" "$root/controller/backup" "$root/controller/candidate" "$root/controller/secrets" "$root/controller/import"
install -d -o root -g "$shared" -m 0750 "$root/shared"
for account in "$gw" "$l4"; do
    install -d -o root -g "$account" -m 0750 "$root/$account"
    install -d -o root -g "$account" -m 0750 "$root/$account/config"
    install -d -o root -g "$account" -m 0750 "$root/$account/secrets"
    install -d -o "$account" -g "$account" -m 0700 "$root/$account/state"
done
# The no-follow private-file reader opens each directory for reading.
# Grant only the two commissioned readers access to the root directory.
chown root:"$shared" "$root"
chmod 0750 "$root"
echo 'ADC_IDENTITY_STORAGE_PROVISIONED: services not installed or started'
