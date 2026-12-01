#!/usr/bin/env bash
# Fresh offline ADC account and storage commissioning; no service activation.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $# == 0 && $EUID == 0 ]] || { echo 'Run as root without arguments' >&2; exit 64; }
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
