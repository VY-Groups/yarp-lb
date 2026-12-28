"""Real hosted Windows staging/TLS/AOF regression, not licensed ADC acceptance."""
import os
import hashlib
import hmac
import re
import ssl
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

from windows_redis_fixture import stage_verified_inventory, start_redis, run_redis_cli
from windows_redis_package import ARTIFACT_NAME
from redis_binding_inventory import _command, _reply, binding_snapshot, legacy_raw_diagnostic


def main():
    if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise RuntimeError("Disposable hosted Windows only")
    parent = Path(os.environ["RUNNER_TEMP"])
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    with tempfile.TemporaryDirectory(prefix="adc-redis-runtime-", dir=parent) as temp:
        root = Path(temp)
        server, client = stage_verified_inventory(parent / ARTIFACT_NAME,
            os.environ["GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256"], root / "runtime")
        work = root / "work"
        work.mkdir()
        def crypto(*args):
            subprocess.run([openssl, *args], cwd=work, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        crypto("req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
               "-subj", "/CN=Disposable Redis Runtime CA", "-addext", "basicConstraints=critical,CA:TRUE",
               "-keyout", "ca.key", "-out", "ca.crt")
        crypto("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=localhost",
               "-keyout", "redis.key", "-out", "redis.csr")
        (work / "tls.ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        crypto("x509", "-req", "-in", "redis.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
               "-CAcreateserial", "-out", "redis.crt", "-days", "1", "-extfile", "tls.ext")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        credential = secrets.token_hex(32)
        with (work / "redis.conf").open("x", encoding="ascii") as config:
            config.write("\n".join(["bind 127.0.0.1", "port 0", "protected-mode yes",
                f"tls-port {port}", "tls-cert-file redis.crt", "tls-key-file redis.key",
                "tls-ca-cert-file ca.crt", "tls-auth-clients no", "dir .", 'save ""',
                "appendonly yes", "appendfsync always", "logfile redis.log",
                "user default on >" + credential + " ~* &* +@all", ""]))
        def cli(*args, password=credential, tls=True):
            return run_redis_cli(client, work, port, password, *args, tls=tls)
        def expect(result, answer):
            if result.returncode or result.stdout.strip() != answer:
                raise RuntimeError("Authenticated Redis operation failed")
        def wait_ready(process):
            end = time.monotonic() + 50
            while time.monotonic() < end:
                if process.poll() is not None:
                    raise RuntimeError("Staged Windows Redis exited before readiness")
                try:
                    result = cli("PING")
                    if result.returncode == 0 and result.stdout.strip() == "PONG":
                        return
                except subprocess.TimeoutExpired:
                    pass
                time.sleep(.5)
            raise RuntimeError("Staged Windows Redis TLS readiness timed out")
        def stop(process):
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
        # Exercise the same Lua schema and RESP observer as the licensed
        # harness, using disposable synthetic peers/destinations only.
        source=Path(__file__).resolve().parents[2]/"control-center/BoundedDistributedPersistence.cs"
        script=re.search(r'ResolveScript\s*=\s*"""(.*?)""";',source.read_text(encoding="utf-8"),re.S).group(1).encode("utf-8")
        expected={}
        context=ssl.create_default_context(cafile=str(work/"ca.crt"))
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        def seed_bindings():
            with socket.create_connection(("127.0.0.1",port),timeout=5) as plain:
                with context.wrap_socket(plain,server_hostname="localhost") as connection:
                    with connection.makefile("rb") as stream:
                        connection.sendall(_command(b"AUTH",credential.encode("ascii")))
                        if _reply(stream,"smoke-auth")!=b"OK":
                            raise RuntimeError("Redis smoke authentication refused")
                        for protocol,scope,dest in (("HTTPS",b"A"*64,b"a"),("TCP",b"B"*64,b"B"*64),("UDP",b"C"*64,b"C"*64)):
                            secret=secrets.token_bytes(32)
                            expected[protocol]=(dest,secret,scope if protocol=="HTTPS" else None)
                            key=hmac.new(secret,scope+b"\n::ffff:127.0.0.1",hashlib.sha256).hexdigest().upper().encode("ascii")
                            prefix=b"gatewaycore:persistence:v1:{"+scope+b"}:"
                            connection.sendall(_command(b"EVAL",script,b"2",prefix+b"bindings",
                                prefix+b"expiry",key,dest,b"32",b"3600000"))
                            if _reply(stream,"smoke-seed")!=b"C:"+dest:
                                raise RuntimeError("Redis smoke persistence assignment refused")
        def exact_snapshot():
            return binding_snapshot(port,work/"ca.crt",credential,expected)
        def raw_cli(*args):
            result=cli(*args)
            if result.returncode:
                raise OSError("Redis smoke raw-observer refused")
            return result.stdout.strip()
        value = secrets.token_hex(16)
        process = start_redis(server, work)
        try:
            wait_ready(process)
            expect(cli("SET", "fixture:recover", value), "OK")
            expect(cli("GET", "fixture:recover"), value)
            seed_bindings()
            baseline=exact_snapshot()
            legacy_raw_diagnostic(raw_cli,baseline)
            denied = cli("PING", password=secrets.token_hex(32))
            if "PONG" in denied.stdout or not any(marker in denied.stdout + denied.stderr
                    for marker in ("NOAUTH", "WRONGPASS")):
                raise RuntimeError("Unexpected invalid TLS credential behavior")
            # Plain RESP must never produce a working Redis session on the TLS port.
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=3) as plain:
                    plain.sendall(b"*1\r\n$4\r\nPING\r\n")
                    reply = plain.recv(256)
                    if reply.startswith((b"+", b"-", b":", b"$", b"*")):
                        raise RuntimeError("Plaintext Redis protocol accepted")
            except (ConnectionResetError, ConnectionAbortedError, socket.timeout):
                pass
        finally:
            stop(process)
        process = start_redis(server, work)
        try:
            wait_ready(process)
            expect(cli("GET", "fixture:recover"), value)
            if exact_snapshot()!=baseline:
                raise RuntimeError("Redis runtime smoke persistence changed after AOF restart")
        finally:
            stop(process)
    print("WINDOWS_REDIS_ATOMIC_PERSISTENCE_INVENTORY_SMOKE_PASS")
    print("WINDOWS_REDIS_STAGED_TLS_AUTH_AOF_RECOVERY_PASS")


if __name__ == "__main__":
    main()
