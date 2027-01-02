#!/usr/bin/env python3
"""Disposable Linux acceptance: two real L4 engines, TLS Redis and real TCP/UDP."""
import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
DLL = ROOT / "engines/L4/bin/Release/net10.0/L4Proxy.dll"

def check(ok, message):
    if not ok:
        raise AssertionError(message)

def eventually(operation, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if operation():
                return
        except (OSError, subprocess.SubprocessError):
            pass
        time.sleep(.15)
    raise AssertionError("Timed out waiting for disposable fixture")

_allocated_ports = set()

def port(kind):
    # Avoid reusing an ephemeral port already selected for this fixture.
    for _ in range(100):
        with socket.socket(socket.AF_INET, kind) as s:
            s.bind(("127.0.0.1", 0))
            selected = s.getsockname()[1]
        if selected not in _allocated_ports:
            _allocated_ports.add(selected)
            return selected
    raise AssertionError("Could not allocate distinct disposable ports")

def preferred_peer(a, b):
    def score(peer, p):
        return hashlib.sha256(ipaddress.IPv4Address(peer).packed +
            socket.inet_aton("127.0.0.1") + struct.pack("!H", p)).digest()[:8]
    for i in range(2, 250):
        peer = "127.0.0." + str(i)
        if score(peer, b) > score(peer, a):
            return peer
    raise AssertionError("No deterministic peer preferring B")

class TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(64)
            if not data:
                return
            self.request.sendall(self.server.marker + data)

class UdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"probe-ok" if data == b"probe" else self.server.marker + data, self.client_address)

class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

class UdpServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

def origin(kind, p, marker):
    server = (TcpServer if kind == "TCP" else UdpServer)(
        ("127.0.0.1", p), TcpHandler if kind == "TCP" else UdpHandler)
    server.marker = marker
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server

def tcp_connection(peer, p):
    return socket.create_connection(("127.0.0.1", p), timeout=3, source_address=(peer, 0))

def tcp_exchange(sock, marker):
    sock.sendall(b"x")
    received = bytearray()
    while len(received) < 2:
        part = sock.recv(2-len(received))
        if not part:
            break
        received.extend(part)
    return bytes(received) == marker + b"x"

def tcp_once(peer, p, marker):
    with tcp_connection(peer, p) as sock:
        return tcp_exchange(sock, marker)

def udp_connection(peer, p):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((peer, 0))
    sock.connect(("127.0.0.1", p))
    sock.settimeout(3)
    return sock

def udp_exchange(sock, marker):
    sock.send(b"x")
    return sock.recv(64) == marker + b"x"

def udp_once(peer, p, marker):
    with udp_connection(peer, p) as sock:
        return udp_exchange(sock, marker)

def tcp_refused(peer, p):
    try:
        with tcp_connection(peer, p) as sock:
            sock.sendall(b"x")
            return sock.recv(2) == b""
    except (ConnectionResetError, BrokenPipeError):
        return True

def udp_refused(peer, p):
    with udp_connection(peer, p) as sock:
        sock.send(b"x")
        try:
            sock.recv(64)
            return False
        except socket.timeout:
            return True

def sha(raw):
    # Exact configuration identity. Redis authentication material is
    # stored separately and verified with a salted PBKDF2 binding.
    return hashlib.sha256(raw).hexdigest().upper()

def legacy_scope(protocol, targets):
    # Frozen native-v1 policy shape before optional protocol monitor fields.
    # This is independent of the candidate engine serializer: real Redis keys
    # must match it exactly when no new monitor is configured.
    udp = protocol == "UDP"
    policy = {"Name": "shared-" + protocol.lower(), "ListenHost": "", "ListenPort": 0,
              "Backends": [{"Host": "127.0.0.1", "Port": target, "Weight": 1,
                            "Priority": 0, "MaxActiveFlows": 0, "DrainNewConnections": False}
                           for target in targets],
              "BalancingPolicy": "SourceIpHash", "RequireSharedPersistence": True,
              "SlowStartSeconds": 0, "TcpMaxConnections": 1024, "UdpMaxSessions": 1024,
              "TcpIdleTimeoutSeconds": 300, "UdpIdleTimeoutSeconds": 3 if udp else 30,
              "ProbeIntervalSeconds": 2 if udp else 1,
              "UdpProbePayload": "probe" if udp else None,
              "UdpProbeExpectedResponse": "probe-ok" if udp else None,
              "UdpProbeIntervalSeconds": 1 if udp else 2, "SendProxyProtocolV1": False}
    serialized = json.dumps(policy, separators=(",", ":"))
    return sha(("native-v1\ndisposable-native\n" + protocol + "\n" + serialized + "\n16\n45").encode("ascii"))


def private_create(path, raw):
    # Owner-only permissions exist from creation, not after a chmod window.
    # Do not follow links, replace a prior file, or expose data via argv.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise

def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

def main():
    check(sys.platform.startswith("linux") and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
          "Disposable hosted Linux runner required")
    certs = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="adc-native-persistence-") as td:
        work = pathlib.Path(td)
        redis_port = port(socket.SOCK_STREAM)
        ta, tb = port(socket.SOCK_STREAM), port(socket.SOCK_STREAM)
        ua, ub = port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
        a_tcp, b_tcp = port(socket.SOCK_STREAM), port(socket.SOCK_STREAM)
        a_udp, b_udp = port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
        check(len({redis_port, ta, tb, a_tcp, b_tcp}) == 5 and len({ua, ub, a_udp, b_udp}) == 4,
              "Disposable ports collided")
        tcp_peer, udp_peer = preferred_peer(ta, tb), preferred_peer(ua, ub)
        password = secrets.token_hex(32)
        hmac_key = base64.b64encode(secrets.token_bytes(32)).decode()
        cfg_path = work / "redis.conf"
        private_create(cfg_path, ("\n".join(["bind 127.0.0.1", "port 0", f"tls-port {redis_port}",
            f"tls-cert-file {certs / 'server.crt'}", f"tls-key-file {certs / 'server.key'}",
            f"tls-ca-cert-file {certs / 'ca.crt'}", "tls-auth-clients no", f"requirepass {password}",
            "appendonly yes", "appendfsync always", "maxmemory-policy noeviction",
            f"dir {work}", 'save ""', "logfile " + str(work / "redis.log")]) + "\n").encode())
        cli_env = dict(os.environ, REDISCLI_AUTH=password)
        def cli(*args):
            return subprocess.check_output(["redis-cli", "--tls", "--cacert", str(certs / "ca.crt"),
                "-h", "127.0.0.1", "-p", str(redis_port), "--raw", *args],
                env=cli_env, stderr=subprocess.DEVNULL, text=True, timeout=3).strip()
        def redis_start():
            p = subprocess.Popen(["redis-server", str(cfg_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                eventually(lambda: cli("PING") == "PONG")
                return p
            except BaseException:
                stop(p)
                raise
        def node(label, tcp_port, udp_port, with_authority=True, authority_fault=None):
            def listener(name, p, targets, udp=False):
                row = {"Name": name, "ListenHost": "127.0.0.1", "ListenPort": p,
                    "BalancingPolicy": "SourceIpHash", "RequireSharedPersistence":True, "Backends": [{"Host":"127.0.0.1","Port":t} for t in targets]}
                if udp:
                    row.update(UdpProbePayload="probe", UdpProbeExpectedResponse="probe-ok",
                               UdpProbeIntervalSeconds=1, UdpIdleTimeoutSeconds=3)
                else:
                    row.update(ProbeIntervalSeconds=1)
                return row
            config = work / (label + ".json")
            raw = json.dumps({"AllowNonLoopbackListeners":False,
                "Tcp":[listener("shared-tcp", tcp_port, [ta,tb])],
                "Udp":[listener("shared-udp", udp_port, [ua,ub], True)]}).encode()
            config.write_bytes(raw)
            private = work / (label + "-private.json")
            # Pin configuration and a salted PBKDF2 verifier, not the
            # plaintext authentication secret. The actual Redis credential
            # remains in a separate fixed owner-only file.
            credential_path = pathlib.Path(str(private) + ".redis-credential")
            salt = secrets.token_bytes(16)
            verifier = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, 600_000, dklen=32)
            authority = {"fleetScope":"disposable-native", "configurationSha256":sha(raw),
                "redis":f"localhost:{redis_port},ssl=true,sslHost=localhost",
                "redisCredentialSaltBase64":base64.b64encode(salt).decode("ascii"),
                "redisCredentialVerifierBase64":base64.b64encode(verifier).decode("ascii"),
                "hmacKeyBase64":hmac_key, "listenerNames":["shared-tcp","shared-udp"],
                "capacity":16,"lifetimeSeconds":45}
            check(authority_fault in (None, "configuration", "subset", "extra", "file-pin",
                                       "credential-missing", "credential-changed", "credential-mode",
                                       "credential-partial", "credential-mixed"),
                  "Unknown authority fixture fault")
            def different_digest(digest):
                return ("0" if digest[0] != "0" else "1") + digest[1:]
            if authority_fault == "configuration":
                authority["configurationSha256"] = different_digest(authority["configurationSha256"])
            elif authority_fault == "subset":
                authority["listenerNames"] = ["shared-tcp"]
            elif authority_fault == "extra":
                authority["listenerNames"].append("unapproved")
            if authority_fault == "credential-partial":
                del authority["redisCredentialVerifierBase64"]
            elif authority_fault == "credential-mixed":
                authority["redis"] += ",password=not-a-real-credential"
            if authority_fault != "credential-missing":
                credential_value = secrets.token_hex(32) if authority_fault == "credential-changed" else password
                private_create(credential_path, credential_value.encode("ascii"))
                if authority_fault == "credential-mode":
                    credential_path.chmod(0o644)
            settings = json.dumps(authority).encode()
            private_create(private, settings)
            env = {k:v for k,v in os.environ.items() if not k.startswith("GATEWAY_L4_PERSISTENCE_")}
            if with_authority:
                pin = sha(settings)
                if authority_fault == "file-pin":
                    pin = different_digest(pin)
                env.update(GATEWAY_L4_PERSISTENCE_FILE=str(private), GATEWAY_L4_PERSISTENCE_SHA256=pin)
            with (work / (label + ".log")).open("ab") as log:
                process = subprocess.Popen(["dotnet", str(DLL), str(config)], env=env, stdout=log, stderr=log)
            try:
                if not with_authority or authority_fault is not None:
                    check(process.wait(timeout=10)!=0,"Invalid shared authority started engine: "+label)
                    log_text = (work / (label + ".log")).read_text()
                    check("L4_ENGINE_READY" not in log_text,"Invalid authority published readiness: "+label)
                    check("InvalidDataException" in log_text,"Expected authority validation refusal: "+label)
                    # Check that neither transport was left reserved after refusal.
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", tcp_port))
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        probe.bind(("127.0.0.1", udp_port))
                    return None
                eventually(lambda: process.poll() is None and "L4_ENGINE_READY" in
                           (work / (label + ".log")).read_text())
                return process
            except BaseException:
                stop(process)
                raise

        redis = first = second = None
        servers = []
        existing_tcp = existing_udp = None
        try:
            servers.extend([origin("TCP",ta,b"A"), origin("UDP",ua,b"A")])
            redis = redis_start()
            node("missing-authority", a_tcp, a_udp, False)
            for fault in ("configuration", "subset", "extra", "file-pin",
                          "credential-missing", "credential-changed", "credential-mode",
                          "credential-partial", "credential-mixed"):
                node("authority-"+fault, a_tcp, a_udp, authority_fault=fault)
            check(cli("KEYS", "gatewaycore:persistence:v1:*") == "",
                  "Rejected native authority created persistence state")
            print("ADC_NATIVE_SHARED_PERSISTENCE_AUTHORITY_NEGATIVES_PASS")
            first = node("first", a_tcp, a_udp)
            eventually(lambda: tcp_once(tcp_peer,a_tcp,b"A"))
            eventually(lambda: udp_once(udp_peer,a_udp,b"A"))
            keys = cli("KEYS", "gatewaycore:persistence:v1:*:expiry").splitlines()
            check(len(keys)==2 and all(cli("ZCARD", k)=="1" for k in keys), "Expected real shared bindings")
            expected_scopes = [legacy_scope("TCP", [ta, tb]), legacy_scope("UDP", [ua, ub])]
            expected_keys = {"gatewaycore:persistence:v1:{" + scope + "}:" + kind
                             for scope in expected_scopes for kind in ("bindings", "expiry")}
            check(set(cli("KEYS", "gatewaycore:persistence:v1:*").splitlines()) == expected_keys,
                  "Optional monitor changed legacy native-v1 persistence scope")
            print("ADC_NATIVE_LEGACY_PERSISTENCE_SCOPE_COMPATIBILITY_PASS")
            initial_scores = [int(cli("ZRANGE", k, "0", "0", "WITHSCORES").splitlines()[1]) for k in keys]
            check(len(initial_scores)==2, "Initial expiry evidence absent")

            # Both peers prefer B by rendezvous when B is healthy, but the
            # actual stored A binding must win after B recovers on node two.
            servers.extend([origin("TCP",tb,b"B"), origin("UDP",ub,b"B")])
            second = node("second", b_tcp, b_udp)
            eventually(lambda: tcp_once(tcp_peer,b_tcp,b"A"))
            eventually(lambda: udp_once(udp_peer,b_udp,b"A"))
            # Wait for real probes, then validate live binding, not only startup.
            time.sleep(2)
            check(tcp_once(tcp_peer,b_tcp,b"A"), "TCP shared binding lost")
            check(udp_once(udp_peer,b_udp,b"A"), "UDP shared binding lost")
            stop(second)
            second = node("second-restarted", b_tcp, b_udp)
            eventually(lambda: tcp_once(tcp_peer,b_tcp,b"A"))
            eventually(lambda: udp_once(udp_peer,b_udp,b"A"))

            existing_tcp = tcp_connection(tcp_peer,a_tcp)
            existing_udp = udp_connection(udp_peer,a_udp)
            check(tcp_exchange(existing_tcp,b"A") and udp_exchange(existing_udp,b"A"), "Existing flow setup failed")
            stop(redis)
            redis = None
            check(tcp_exchange(existing_tcp,b"A"), "Existing TCP interrupted by Redis partition")
            check(udp_exchange(existing_udp,b"A"), "Existing UDP relay interrupted by Redis partition")
            eventually(lambda: tcp_refused(tcp_peer,b_tcp))
            check(udp_refused("127.0.0.250",b_udp), "New UDP session bypassed unavailable authority")
            redis = redis_start()
            eventually(lambda: tcp_once(tcp_peer,b_tcp,b"A"), 20)
            eventually(lambda: udp_once(udp_peer,b_udp,b"A"), 20)
            check(all(cli("ZCARD", k)=="1" for k in keys), "Shared table missing after durable Redis restart")

            # Wait for actual Redis clock expiration, then a fresh peer
            # flow must choose its deterministic B preference; no replay.
            deadline = time.monotonic()+55
            while True:
                tm = cli("TIME").splitlines()
                if int(tm[0])*1000+int(tm[1])//1000 > max(initial_scores)+500:
                    break
                check(time.monotonic()<deadline,"Redis expiry deadline")
                time.sleep(.25)
            eventually(lambda: tcp_once(tcp_peer,b_tcp,b"B"))
            eventually(lambda: udp_once(udp_peer,b_udp,b"B"))
            print("ADC_NATIVE_SHARED_PERSISTENCE_TWO_PROCESS_RESTART_PARTITION_EXPIRY_PASS")
        finally:
            if existing_tcp is not None: existing_tcp.close()
            if existing_udp is not None: existing_udp.close()
            stop(first); stop(second); stop(redis)
            for server in servers:
                server.shutdown(); server.server_close()

if __name__ == "__main__":
    main()
