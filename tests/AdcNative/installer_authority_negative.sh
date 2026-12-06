#!/bin/bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 ]]
umask 077
root=$(mktemp -d /root/adc-authority-negative.XXXXXXXX)
trap 'rm -rf -- "$root"' EXIT
source=$(printf '%040d' 1)
mkdir -m 0700 "$root/payload" "$root/payload/gateway" "$root/payload/l4"
printf 'invalid signature\n' > "$root/payload/gateway/gatewaycore.integrity"
printf 'invalid signature\n' > "$root/payload/l4/gatewaycore.integrity"
printf 'independently approved bytes\n' > "$root/approved"
printf '{}\n' > "$root/trust"
printf '#!/bin/bash\nprintf ran > "%s"\n' "$root/provision-ran" > "$root/provision"
cat > "$root/verifier" <<EOF
#!/bin/bash
printf ran > "$root/verifier-ran"
printf 'ADC_LINUX_RELEASE_INSTALLED %s\\n' "$source"
EOF
chmod 0700 "$root/verifier"
pin() { sha256sum "$1" | cut -d' ' -f1; }
[[ ! -e /var/lib/gatewaycore-adc && ! -e /opt/gatewaycore/adc ]]
if output=$(bash ops/adc/install-commercial-linux.sh "$root/payload" "$source" "$root/verifier" "$(pin "$root/approved")" "$root/trust" "$(pin "$root/trust")" "$root/provision" "$(pin "$root/provision")" 2>&1); then
    echo 'Untrusted verifier accepted' >&2; exit 1
fi
[[ $output == *'Independent release authority mismatch'* ]]
[[ ! -e "$root/verifier-ran" && ! -e "$root/provision-ran" && ! -e /var/lib/gatewaycore-adc && ! -e /opt/gatewaycore/adc ]]
for name in gateway-gateway gateway-l4; do
    if getent passwd "$name" || getent group "$name"; then exit 1; fi
done
for unit in gatewaycore-yarp.service gatewaycore-l4.service; do
    [[ $(systemctl show "$unit" --property=LoadState --value) == not-found ]]
done
echo ADC_LINUX_UNTRUSTED_VERIFIER_REFUSED_BEFORE_COMMISSIONING
