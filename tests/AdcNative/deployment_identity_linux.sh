#!/usr/bin/env bash
# Actual non-root role accounts; this is NOT signed installer acceptance.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 && $# == 3 ]]
root=/var/lib/gatewaycore-adc
fixture=/opt/gatewaycore-identity-ci
pins="$root/controller/ci-approval-pins"
[[ ! -e "$fixture" && ! -L "$fixture" && ! -e "$root" && ! -L "$root" ]]
dotnet_bin="$(command -v dotnet)"
mkdir -m 0755 "$fixture"
cp -r -- "$1" "$fixture/gateway"
cp -r -- "$2" "$fixture/l4"
chown -R root:root "$fixture"
chmod -R a+rX,go-w "$fixture"
bash ops/adc/provision-identities.sh
# Keep approval inputs away from hosted executable/cache directory ancestors.
mkdir -m 0700 -- "$pins"

identity() {
    local role=$1
    shift
    case "$role" in
        controller) "$dotnet_bin" "$fixture/gateway/GatewayCoreYarp.dll" --adc-controller deployment-identity "$@" ;;
        gateway) runuser -u gateway-gateway -- "$dotnet_bin" "$fixture/gateway/GatewayCoreYarp.dll" --adc-role-identity "$@" ;;
        l4) runuser -u gateway-l4 -- "$dotnet_bin" "$fixture/l4/L4Proxy.dll" --adc-role-identity "$@" ;;
        *) return 64 ;;
    esac
}
refuse() {
    if "$@"; then echo 'Unexpected deployment identity success' >&2; exit 1; fi
}
declare -A key directory
directory[controller]="$root/controller/deployment-identity"
directory[gateway]="$root/gateway-gateway/state/deployment-identity"
directory[l4]="$root/gateway-l4/state/deployment-identity"
for role in controller gateway l4; do
    result=$(identity "$role" init)
    [[ "$result" =~ ^ADC_DEPLOYMENT_KEY_PIN\ ([A-F0-9]{64})$ ]]
    key[$role]=${BASH_REMATCH[1]}
    [[ $(identity "$role" key-pin) == "$result" ]]
    refuse identity "$role" init
    refuse identity "$role" verify "${key[$role]}"
done
# An administrator cannot use a role entry point as root; a sibling cannot
# impersonate the other permanent role.
refuse "$dotnet_bin" "$fixture/gateway/GatewayCoreYarp.dll" --adc-role-identity key-pin
refuse runuser -u gateway-l4 -- "$dotnet_bin" "$fixture/gateway/GatewayCoreYarp.dll" --adc-role-identity key-pin
runuser -u gateway-gateway -- test ! -r "${directory[l4]}/identity.key"
runuser -u gateway-l4 -- test ! -r "${directory[gateway]}/identity.key"
runuser -u gateway-gateway -- test ! -r "${directory[controller]}/identity.key"
runuser -u gateway-l4 -- test ! -r "${directory[controller]}/identity.key"
deployment=$(openssl rand -hex 32 | tr '[:lower:]' '[:upper:]')
challenge=$(openssl rand -hex 32 | tr '[:lower:]' '[:upper:]')
approval="$root/controller/deployment-identity/approval.in"
(umask 077; printf 'GCDI1.%s.hosted-node.%s.%s.%s' "$deployment" "${key[controller]}" "${key[gateway]}" "${key[l4]}" > "$approval")
pin=$(sha256sum "$approval" | cut -d ' ' -f 1 | tr '[:lower:]' '[:upper:]')
(umask 077; set -o noclobber; printf '%s' "$pin" > "$pins/deployment-approval.pin")
for role in gateway l4; do
    account="gateway-$role"
    install -o "$account" -g "$account" -m 0600 "$approval" "${directory[$role]}/approval.in"
done
scope=
for role in controller gateway l4; do
    refuse identity "$role" import "$(printf '%064d' 0)"
    [[ ! -e "${directory[$role]}/approval" ]]
    result=$(identity "$role" import "$pin")
    [[ "$result" =~ ^ADC_DEPLOYMENT_SCOPE\ [A-F0-9]{64}$ ]]
    if [[ -z "$scope" ]]; then scope=$result; fi
    [[ "$result" == "$scope" && $(identity "$role" verify "$pin") == "$scope" ]]
    proof=$(identity "$role" proof "$pin" "$challenge")
    [[ "$proof" == 'ADC_DEPLOYMENT_ROLE_PROOF '* ]]
    (umask 077; printf '%s' "${proof#ADC_DEPLOYMENT_ROLE_PROOF }" > "$fixture/proof")
    "$dotnet_bin" "$3" --ci-deployment-role-proof "$approval" "$pin" "$role" "$challenge" "$fixture/proof"
    refuse "$dotnet_bin" "$3" --ci-deployment-role-proof "$approval" "$pin" "$role" "$(printf '%064d' 0)" "$fixture/proof"
    refuse identity "$role" import "$pin"
done
[[ ! -e "$root/controller/commercial-license" && ! -e "$root/gateway-gateway/state/commercial-license" &&
   ! -e "$root/gateway-l4/state/commercial-license" ]]
echo 'ADC_INDEPENDENT_LINUX_ROLE_IDENTITIES_VERIFIED'
