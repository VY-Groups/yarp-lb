#!/usr/bin/env bash
# Disposable hosted Windows build feasibility, not licensed ADC acceptance.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || "${RUNNER_OS:-}" != Windows || "${MSYSTEM:-}" != MSYS ]]; then
  echo "Hosted Windows MSYS environment required" >&2
  exit 1
fi
umask 077
workspace="$(pwd)"
evidence="$workspace/windows-redis-build-evidence"
mkdir "$evidence"
work="$(mktemp -d /tmp/adc-redis.XXXXXXXX)"
redis_pid=""
cleanup() {
  if [[ -n "$redis_pid" ]]; then
    kill "$redis_pid" 2>/dev/null || true
    wait "$redis_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
version=7.2.17
# Published independently in redis/redis-hashes for redis-7.2.17.tar.gz.
source_sha=07c679c013fd82513299733bddf91999bbbc830351ec9ea985a533b09a595d76
archive="$work/redis.tar.gz"
curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 --max-time 180 \
  "https://download.redis.io/releases/redis-$version.tar.gz" -o "$archive"
printf '%s  %s\n' "$source_sha" "$archive" | sha256sum --check --strict
tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$work"
src="$work/redis-$version"
# Build from verified upstream bytes; no prebuilt Redis executable is fetched.
# Redis enables GNU extensions in fmacros.h only on Linux. MSYS2's
# dlfcn.h declares Dl_info/dladdr only with GNU feature visibility.
# Enable the compiler feature macro instead of editing installed headers.
build_flags="-D_GNU_SOURCE -Wno-char-subscripts -O0"
printf '%s\n' '#include <dlfcn.h>' 'int main(void) { Dl_info info; return dladdr((void *)0, &info); }' |
  gcc -D_GNU_SOURCE -x c -fsyntax-only -
make -C "$src" -j2 BUILD_TLS=yes MALLOC=libc CFLAGS="$build_flags" redis-server redis-cli
stage="$work/stage"
mkdir "$stage"
cp -- "$src/src/redis-server.exe" "$src/src/redis-cli.exe" "$stage/"
# Enumerate transitive MSYS DLLs from the actual PE import tables. Only
# copy dependency files from the installed signed toolchain; do not add
# operating-system DLLs or unknown files. The resulting inventory is evidence.
declare -A scanned=()
queue=("$stage/redis-server.exe" "$stage/redis-cli.exe")
for ((i=0;i<${#queue[@]};i++)); do
  binary="${queue[i]}"
  [[ -f "$binary" ]]
  import_table="$(objdump -p "$binary")"
  mapfile -t dependencies < <(awk '/DLL Name:/{print $3}' <<< "$import_table")
  (( ${#dependencies[@]} > 0 ))
  for dll in "${dependencies[@]}"; do
    [[ "$dll" =~ ^[[:alnum:]_-][[:alnum:]_.-]*[.][dD][lL][lL]$ ]]
    key="${dll,,}"
    if [[ -v scanned["$key"] ]]; then continue; fi
    scanned["$key"]=1
    if [[ -f "/usr/bin/$dll" ]]; then
      cp -- "/usr/bin/$dll" "$stage/$dll"
      queue+=("$stage/$dll")
    elif [[ ! -f "/c/Windows/System32/$dll" && ! "$key" =~ ^(api-ms-win-|ext-ms-win-) ]]; then
      echo "Unresolved native dependency: $dll" >&2
      exit 1
    fi
  done
done
# Local TLS smoke: no plaintext listener, no public binding, no external
# Redis host or secrets. The redis-server and redis-cli are the freshly
# built test executables. This is only a source-build feasibility check.
cd "$work"
openssl req -x509 -nodes -newkey rsa:2048 -keyout ca.key -out ca.crt -days 1 -subj /CN=Disposable-Redis-Build-CA \
  -addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1
openssl req -nodes -newkey rsa:2048 -keyout server.key -out server.csr -subj /CN=localhost >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > tls.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 1 -extfile tls.ext >/dev/null 2>&1
credential="$(openssl rand -hex 24)"
# Report only bounded startup diagnostics, with the disposable ACL secret redacted.
report_startup_failure() {
  if [[ -f "$work/redis.log" ]]; then
    tail -n 30 "$work/redis.log" | sed "s/$credential/[REDACTED]/g" >&2
  fi
}
cat > redis.conf <<EOF
bind 127.0.0.1
protected-mode yes
port 0
tls-port 16379
tls-cert-file $work/server.crt
tls-key-file $work/server.key
tls-ca-cert-file $work/ca.crt
tls-auth-clients no
save ""
appendonly no
user default off
user fixture on >$credential ~* +ping +get +set
EOF
"$stage/redis-server.exe" "$work/redis.conf" > "$work/redis.log" 2>&1 &
redis_pid=$!
tls=(--tls --cacert "$work/ca.crt" -h 127.0.0.1 -p 16379 --user fixture --raw)
ready=false
for ((i=0;i<40;i++)); do
  if ! kill -0 "$redis_pid" 2>/dev/null; then
    status=0
    wait "$redis_pid" || status=$?
    redis_pid=""
    echo "Redis exited before TLS readiness (status=$status)" >&2
    report_startup_failure
    exit 1
  fi
  if result="$(REDISCLI_AUTH="$credential" "$stage/redis-cli.exe" "${tls[@]}" PING 2>/dev/null)" && [[ "${result//$'\r'/}" == PONG ]]; then
    ready=true
    break
  fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  echo "Redis TLS readiness timed out" >&2
  report_startup_failure
  exit 1
fi
[[ "$(REDISCLI_AUTH="$credential" "$stage/redis-cli.exe" "${tls[@]}" SET build-probe verified | tr -d '\r')" == OK ]]
[[ "$(REDISCLI_AUTH="$credential" "$stage/redis-cli.exe" "${tls[@]}" GET build-probe | tr -d '\r')" == verified ]]
wrong="$(REDISCLI_AUTH=wrong-fixture-password "$stage/redis-cli.exe" "${tls[@]}" PING 2>&1 || true)"
if [[ "$wrong" != *WRONGPASS* && "$wrong" != *NOAUTH* ]]; then
  echo "Missing authenticated refusal evidence" >&2
  exit 1
fi
plain="$(timeout 5s "$stage/redis-cli.exe" -h 127.0.0.1 -p 16379 --raw PING 2>/dev/null || true)"
[[ "${plain//$'\r'/}" != PONG ]]
unset credential wrong plain
# The repository is public. Upload only text, not executable/DLL bytes,
# fixture secrets, TLS material, or the upstream source archive. Separate
# review of source and runtime licenses/provenance precedes redistribution.
{
  printf 'Redis source: https://download.redis.io/releases/redis-%s.tar.gz\n' "$version"
  printf 'Source SHA256: %s\n' "$source_sha"
  printf 'Workflow source: %s\n' "$GITHUB_SHA"
  printf 'Toolchain: MSYS2 POSIX compatibility runtime on Windows Server 2022\n'
  printf 'Build CFLAGS: %s\n' "$build_flags"
  "$stage/redis-server.exe" --version
  printf 'TLS authenticated PING, SET, GET and refusal: PASS\n'
  printf 'Scope: disposable build feasibility only; no binary upload or licensed ADC acceptance.\n'
} > "$evidence/provenance.txt"
pacman -Q > "$evidence/msys2-package-versions.txt"
(
  cd "$stage"
  sha256sum -- *.exe *.dll
) > "$evidence/native-file-sha256.txt"
echo "WINDOWS_REDIS_TLS_SOURCE_BUILD_PROBE_PASS"
