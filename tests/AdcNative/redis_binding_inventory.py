"""Read-only, atomic persistence evidence from the disposable TLS Redis fixture."""
import hashlib
import hmac
import re
import socket
import ssl
import subprocess

# One server-side observation of both indexes and their cardinalities. This is
# a dedicated disposable DB, not a production keyspace scanner. EVAL_RO also
# ensures this diagnostic cannot repair or mutate the evidence it observes.
_SNAPSHOT = """
local keys = redis.call('KEYS', 'gatewaycore:persistence:v1:*')
local bindings, expiry, rows = {}, {}, {}
for _, name in ipairs(keys) do
    if string.sub(name, -9) == ':bindings' then
        table.insert(bindings, name)
    elseif string.sub(name, -7) == ':expiry' then
        expiry[name] = true
    end
end
local expiry_count = 0
for _ in pairs(expiry) do expiry_count = expiry_count + 1 end
if #keys == 6 and #bindings == 3 and expiry_count == 3 then
    for _, name in ipairs(bindings) do
        local index = string.sub(name, 1, -9) .. 'expiry'
        if not expiry[index] then return {#keys, #bindings, expiry_count, {}} end
        local hlen = redis.call('HLEN', name)
        local zcard = redis.call('ZCARD', index)
        if hlen > 33 or zcard > 32 then
            table.insert(rows, {name, hlen, zcard, {}, {}})
        else
            table.insert(rows, {name, hlen, zcard, redis.call('HGETALL', name),
                redis.call('ZRANGE', index, 0, -1, 'WITHSCORES')})
        end
    end
end
return {#keys, #bindings, expiry_count, rows}
"""
_DIGEST = re.compile(rb"[0-9A-F]{64}")
_NAME = re.compile(rb"gatewaycore:persistence:v1:\{([0-9A-F]{64})\}:bindings")


def _command(*parts):
    return (b"*" + str(len(parts)).encode("ascii") + b"\r\n" +
            b"".join(b"$" + str(len(part)).encode("ascii") + b"\r\n" + part + b"\r\n"
                     for part in parts))


def _reply(stream, stage):
    # RESP2 length framing, not locale/newline-dependent redis-cli text.
    # Bound every read and recursion; never include a server error or value
    # in exceptions (including authentication errors).
    remaining = 128 * 1024
    def malformed():
        return RuntimeError("Redis inventory RESP malformed or out of bounds (" + stage + ")")
    def line():
        nonlocal remaining
        value = stream.readline(1024)
        remaining -= len(value)
        if not value.endswith(b"\r\n") or remaining < 0:
            raise malformed()
        return value[:-2]
    def number(value):
        if not re.fullmatch(rb"0|[1-9][0-9]{0,8}", value):
            raise malformed()
        return int(value)
    def read(depth=0):
        nonlocal remaining
        if depth > 5:
            raise malformed()
        header = line()
        kind, value = header[:1], header[1:]
        if kind == b"-":
            raise RuntimeError("Redis inventory RESP command refused (" + stage + ")")
        if kind == b"+":
            return value
        if kind == b":":
            return number(value)
        if kind == b"*":
            size = number(value)
            if size > 128:
                raise malformed()
            return [read(depth + 1) for _ in range(size)]
        if kind == b"$":
            size = number(value)
            if size > 1024 or size + 2 > remaining:
                raise malformed()
            data = stream.read(size + 2)
            remaining -= len(data)
            if len(data) != size + 2 or not data.endswith(b"\r\n"):
                raise malformed()
            return data[:-2]
        raise malformed()
    return read()


def atomic_inventory(port, ca, credential):
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # Connect only to the local disposable server; verify its certificate
    # and hostname. The observer secret never appears in process arguments.
    with socket.create_connection(("127.0.0.1", port), timeout=5) as plain:
        with context.wrap_socket(plain, server_hostname="localhost") as connection:
            with connection.makefile("rb") as stream:
                connection.sendall(_command(b"AUTH", credential.encode("ascii")))
                if _reply(stream, "authentication") != b"OK":
                    raise RuntimeError("Redis inventory authentication refused")
                connection.sendall(_command(b"EVAL_RO", _SNAPSHOT.encode("ascii"), b"0"))
                return _reply(stream, "snapshot")


def _snapshot_envelope(reply):
    if (not isinstance(reply, list) or len(reply) != 4 or
            any(type(count) is not int or count < 0 for count in reply[:3])
            or not isinstance(reply[3], list)):
        raise RuntimeError("Redis inventory malformed snapshot envelope")
    return reply


def assert_empty_inventory(port, ca, credential):
    """Pristine refusal requires a successful atomic read of an empty namespace.

    Missing, orphaned or unrecognized namespace keys are not empty; transport,
    authentication and RESP errors propagate and cannot satisfy the assertion.
    This deliberately does not call (or weaken) the populated-state validator.
    """
    total, hashes, indexes, rows = _snapshot_envelope(atomic_inventory(port, ca, credential))
    if (total, hashes, indexes, len(rows)) != (0, 0, 0, 0):
        raise RuntimeError(f"Redis rollback inventory not empty: total={total}, bindings={hashes}, "
                           f"expiry={indexes}, paired={len(rows)}")


def validate_inventory(reply, expected):
    """Return the exact immutable comparison inventory; never log values.

    expected maps HTTPS/TCP/UDP to (destination bytes, HMAC key bytes, optional
    known revision). Each actual scope must belong to the expected loopback
    traffic, not just be one of three arbitrary hashes.
    """
    total, hashes, indexes, rows = _snapshot_envelope(reply)
    if (total, hashes, indexes, len(rows)) != (6, 3, 3, 3):
        raise RuntimeError(f"Redis inventory key categories differ: total={total}, bindings={hashes}, "
                           f"expiry={indexes}, paired={len(rows)}")
    result, protocols = {}, set()
    for row in rows:
        if (not isinstance(row, list) or len(row) != 5 or not isinstance(row[0], bytes) or
                any(type(count) is not int for count in row[1:3]) or
                any(not isinstance(items, list) for items in row[3:])):
            raise RuntimeError("Redis inventory malformed binding row")
        name, hlen, zcard, fields, scores = row
        counts = f"HLEN={hlen}, ZCARD={zcard}, parsed_fields={len(fields)}, parsed_scores={len(scores)}"
        match = _NAME.fullmatch(name)
        if not match or name in result:
            raise RuntimeError("Redis inventory invalid or duplicate binding key (" + counts + ")")
        if (not 1 <= zcard <= 32 or hlen != zcard + 1 or len(fields) != 2 * hlen or
                len(scores) != 2 * zcard or not all(isinstance(value, bytes) for value in fields + scores)):
            raise RuntimeError("Redis binding or expiration inventory differs (" + counts + ")")
        bindings = dict(zip(fields[::2], fields[1::2]))
        expiry = dict(zip(scores[::2], scores[1::2]))
        if len(bindings) != hlen or len(expiry) != zcard or bindings.get(b"__policy") != b"32:3600000":
            raise RuntimeError("Redis inventory duplicate fields or policy mismatch (" + counts + ")")
        members = set(bindings) - {b"__policy"}
        if (members != set(expiry) or any(not _DIGEST.fullmatch(key) for key in members) or
                any(not re.fullmatch(rb"[1-9][0-9]{0,15}", score) for score in expiry.values())):
            raise RuntimeError("Redis inventory binding/expiry identity mismatch (" + counts + ")")
        scope = match.group(1)
        matching = []
        for protocol, (destination, secret, revision) in expected.items():
            key = hmac.new(secret, scope + b"\n::ffff:127.0.0.1", hashlib.sha256).hexdigest().upper().encode("ascii")
            if (revision is None or scope == revision) and bindings.get(key) == destination and all(
                    bindings[member] == destination for member in members):
                matching.append(protocol)
        if len(matching) != 1 or matching[0] in protocols:
            raise RuntimeError("Redis inventory protocol identity mismatch (" + counts + ")")
        protocols.add(matching[0])
        result[name] = (sorted(bindings.items()), sorted(expiry.items()))
    if protocols != set(expected):
        raise RuntimeError("Redis inventory missing protocol binding")
    return result


def binding_snapshot(port, ca, credential, expected):
    return validate_inventory(atomic_inventory(port, ca, credential), expected)

def legacy_raw_diagnostic(cli, snapshot):
    """Compare the former CLI observation to validated atomic evidence.

    Only counts and a comparison classification are emitted. CLI output is
    untrusted and never required for a pass; it cannot replace the snapshot.
    """
    try:
        names = cli("KEYS", "gatewaycore:persistence:v1:*:bindings").splitlines()
        exact_names = sorted(names) == sorted(name.decode("ascii") for name in snapshot)
        print(f"ADC_REDIS_LEGACY_RAW key_lines={len(names)} expected={len(snapshot)} exact={int(exact_names)}", flush=True)
        for name, (fields, expiry) in sorted(snapshot.items()):
            key = name.decode("ascii")
            values = cli("HGETALL", key).splitlines()
            scores = cli("ZRANGE", key.removesuffix("bindings")+"expiry", "0", "-1", "WITHSCORES").splitlines()
            exact = (sorted(zip(values[::2], values[1::2])) == [(k.decode("ascii"), v.decode("ascii")) for k,v in fields]
                     and sorted(zip(scores[::2], scores[1::2])) == [(k.decode("ascii"), v.decode("ascii")) for k,v in expiry]
                     and len(values) == 2 * len(fields) and len(scores) == 2 * len(expiry))
            print(f"ADC_REDIS_LEGACY_RAW HLEN={len(fields)} ZCARD={len(expiry)} "
                  f"field_lines={len(values)} score_lines={len(scores)} exact={int(exact)}", flush=True)
    except (OSError, TimeoutError, UnicodeError, subprocess.SubprocessError):
        print("ADC_REDIS_LEGACY_RAW observation_unavailable", flush=True)
