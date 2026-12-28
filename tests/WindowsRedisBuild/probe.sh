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
# Fail closed before downloading or compiling if the reviewed inventory drifted.
pacman -Q > "$evidence/msys2-package-versions.txt"
if [[ "${GC_ADC_REDIS_TOOLCHAIN_SHA256:-}" != "" ]]; then
  [[ "$GC_ADC_REDIS_TOOLCHAIN_SHA256" =~ ^[0-9A-F]{64}$ ]]
  actual_toolchain="$(sha256sum "$evidence/msys2-package-versions.txt" | cut -d' ' -f1)"
  [[ "${actual_toolchain^^}" == "$GC_ADC_REDIS_TOOLCHAIN_SHA256" ]] || {
    echo "Independently reviewed toolchain inventory differs" >&2
    exit 1
  }
fi
work="$(mktemp -d /tmp/adc-redis.XXXXXXXX)"
cleanup() {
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
# Redis's Makefile defaults OPTIMIZATION to -O3 and adds -flto even
# when CFLAGS ends in -O0. An actual MSYS GCC 16.2 LTO link failed with
# an internal compiler resolution error. Select the intended non-LTO
# debug optimization explicitly for both the server and CLI; retain the
# same source, TLS settings, dependency inventory and smoke requirements.
make -C "$src" -j2 BUILD_TLS=yes MALLOC=libc OPTIMIZATION=-O0 CFLAGS="$build_flags" redis-server redis-cli
# Keep the relocated MSYS runtime in its conventional usr/bin layout.
# Start it from a native Windows parent, not a Bash fork using a different
# copy of msys-2.0.dll. Redis opens fixture files relative to its work directory.
stage="$work/portable/usr/bin"
mkdir -p "$stage"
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
cat > redis.conf <<EOF
bind 127.0.0.1
protected-mode yes
port 0
tls-port 16379
tls-cert-file server.crt
tls-key-file server.key
tls-ca-cert-file ca.crt
tls-auth-clients no
save ""
appendonly no
user default off
user fixture on >$credential ~* +ping +get +set
EOF
# The Windows parent checks the actual freshly built staged executables,
# retains native exit codes and owns cleanup of all child processes.
REDIS_BUILD_PROBE_CREDENTIAL="$credential" MSYS2_ARG_CONV_EXCL='*' \
  /c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -NoLogo -NoProfile -NonInteractive -File \
  "$(cygpath -aw "$workspace/tests/WindowsRedisBuild/smoke.ps1")" \
  -Stage "$(cygpath -aw "$stage")" -Work "$(cygpath -aw "$work")" \
  -VersionEvidence "$(cygpath -aw "$work/version.txt")"
unset credential
# The repository is public. Upload only text, not executable/DLL bytes,
# fixture secrets, TLS material, or the upstream source archive. Separate
# review of source and runtime licenses/provenance precedes redistribution.
{
  printf 'Redis source: https://download.redis.io/releases/redis-%s.tar.gz\n' "$version"
  printf 'Source SHA256: %s\n' "$source_sha"
  printf 'Workflow source: %s\n' "$GITHUB_SHA"
  printf 'Toolchain: MSYS2 POSIX compatibility runtime on Windows Server 2022\n'
  printf 'Build optimization: -O0 (no LTO)\n'
  printf 'Build CFLAGS: %s\n' "$build_flags"
  cat "$work/version.txt"
  printf 'TLS authenticated PING, SET, GET and refusal: PASS\n'
  printf 'Scope: disposable build feasibility only; no binary upload or licensed ADC acceptance.\n'
} > "$evidence/provenance.txt"
(
  cd "$stage"
  sha256sum -- *.exe *.dll
) > "$evidence/native-file-sha256.txt"
echo "WINDOWS_REDIS_TLS_SOURCE_BUILD_PROBE_PASS"

# Export only within this disposable runner, never to the artifact service.
if [[ "${GC_ADC_REDIS_EXPORT_LOCAL:-}" == true ]]; then
  local_stage="$(cygpath -u "$RUNNER_TEMP")/adc-redis-source-staging"
  mkdir "$local_stage"
  cp -- "$stage/"*.exe "$stage/"*.dll "$local_stage/"
fi
