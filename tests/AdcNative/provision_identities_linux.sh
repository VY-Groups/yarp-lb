#!/usr/bin/env bash
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $EUID == 0 ]]
root=/var/lib/gatewaycore-adc
gw=gateway-gateway
l4=gateway-l4
# The absent commercial payload must fail closed before provisioning anything.
if output=$(bash ops/adc/provision-identities.sh --commercial-source-commit "$(printf '%040d' 0)" 2>&1); then
    echo 'Missing commercial payload accepted' >&2; exit 1
fi
[[ "$output" == *'Commercial engine package verification or approved source mismatch'* ]]
[[ ! -e "$root" && ! -L "$root" ]]
for account in "$gw" "$l4"; do
    if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then
        echo 'Commercial preflight mutated identity state' >&2; exit 1
    fi
done
if getent group gateway-adc-read >/dev/null; then exit 1; fi
bash ops/adc/provision-identities.sh
# Disposable files only; no actual credentials.
printf test > "$root/shared/manifest.json"
chown root:gateway-adc-read "$root/shared/manifest.json"; chmod 0640 "$root/shared/manifest.json"
for account in "$gw" "$l4"; do
    printf test > "$root/$account/config/config.json"
    chown root:"$account" "$root/$account/config/config.json"; chmod 0640 "$root/$account/config/config.json"
    printf test > "$root/$account/secrets/key"
    chown "$account":"$account" "$root/$account/secrets/key"; chmod 0600 "$root/$account/secrets/key"
done
printf test > "$root/controller/secrets/grant"; chmod 0600 "$root/controller/secrets/grant"
for account in "$gw" "$l4"; do
    other=$gw; [[ $account == "$gw" ]] && other=$l4
    runuser -u "$account" -- test -r "$root/shared/manifest.json"
    runuser -u "$account" -- test ! -w "$root/shared/manifest.json"
    runuser -u "$account" -- test ! -w "$root/shared"
    runuser -u "$account" -- test -r "$root/$account/config/config.json"
    runuser -u "$account" -- test ! -w "$root/$account/config/config.json"
    runuser -u "$account" -- test -r "$root/$account/secrets/key"
    runuser -u "$account" -- test -w "$root/$account/state"
    runuser -u "$account" -- test ! -r "$root/$other/secrets/key"
    runuser -u "$account" -- test ! -r "$root/$other/config/config.json"
    runuser -u "$account" -- test ! -r "$root/controller/secrets/grant"
done
if bash ops/adc/provision-identities.sh; then echo 'Existing install accepted' >&2; exit 1; fi
# Remove the disposable shared sample; the real import creates all four active files.
rm -- "$root/shared/manifest.json"
python3 tests/AdcNative/bootstrap_import.py
runuser -u "$gw" -- test -r "$root/$gw/secrets/traffic.password"
runuser -u "$l4" -- test ! -r "$root/$gw/secrets/traffic.password"
runuser -u "$gw" -- test ! -r "$root/controller/import/traffic.password"
dotnet control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll --disposable-provisioned-active-storage
echo 'PASS: actual Linux identities, shared readonly configuration, credential separation and existing-install refusal'
