"""Offline Linux credential staging. Run only independently authenticated code:
sudo /usr/bin/python3 -I stage-commercial-linux.py SOURCE VERIFIER VERIFIER_SHA256
    TRUST TRUST_SHA256 ITEM PRIVATE_INPUT INPUT_SHA256
No signing keys, credential contents, or customer state are emitted.
"""
import hashlib
import os
import pathlib
import pwd
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager

ROOT = "/var/lib/gatewaycore-adc"
CONTROLLER = ROOT + "/controller"
INSTALLED = "/opt/gatewaycore/adc"
LOCK = "/run/gatewaycore-adc-install.lock"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}

def require(condition):
    if not condition:
        raise ValueError("Unapproved staging input or state")

def parts(path):
    require(path.startswith("/") and path != "/" and
            os.path.normpath(path) == path and not path.startswith("//"))
    return path[1:].split("/")

@contextmanager
def directory(path, role=None, private=False):
    names = parts(path)
    fd = os.open("/", DIR)
    try:
        for i, name in enumerate(names):
            child = os.open(name, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            s = os.fstat(fd)
            current = "/" + "/".join(names[:i+1])
            owner = 0
            if role is not None and current in (
                    ROOT + "/" + role.pw_name + "/state",
                    ROOT + "/" + role.pw_name + "/state/license-exchange"):
                owner = role.pw_uid
            require(s.st_uid == owner and not stat.S_IMODE(s.st_mode) & 0o022)
            if i == len(names)-1 and private:
                require(stat.S_IMODE(s.st_mode) == 0o700)
        yield fd
    finally:
        os.close(fd)

def copy_pinned(source, target, pin, limit, mode):
    parent, name = os.path.split(source)
    parts(source)
    with directory(parent, private=True) as pfd:
        fd = os.open(name, FILE, dir_fd=pfd)
        with os.fdopen(fd, "rb") as inp:
            s = os.fstat(inp.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and
                    s.st_nlink == 1 and stat.S_IMODE(s.st_mode) & 0o077 == 0
                    and 0 < s.st_size <= limit)
            h = hashlib.sha256()
            count = 0
            with open(target, "xb") as out:
                os.fchmod(out.fileno(), mode)
                while True:
                    data = inp.read(65536)
                    if not data:
                        break
                    count += len(data)
                    require(count <= limit)
                    h.update(data)
                    out.write(data)
                require(count == s.st_size and h.hexdigest().upper() == pin)
                out.flush()
                os.fsync(out.fileno())

def destination(item):
    if item in ("gateway.lic", "l4.lic"):
        role = pwd.getpwnam("gateway-" + item[:-4])
        require(role.pw_uid != 0 and role.pw_gid != 0)
        return ROOT + "/" + role.pw_name + "/state/license-exchange", "activation.lic", role, 1048576
    if item == "controller.lic":
        return CONTROLLER + "/authority-import", item, None, 1048576
    if item in ("quorum.json", "quorum-import.json", "ca.pem", "client.pem", "client.key"):
        return CONTROLLER + "/authority-import", item, None, 65536
    if item in ("import.json", "manifest.json", "appsettings.json", "listeners.json",
                "l4.json", "traffic.pfx", "traffic.password", "management.pfx",
                "management.password", "ca.crt", "dp.pfx", "dp.password"):
        return CONTROLLER + "/import", item, None, 1048576
    raise ValueError("Unknown fixed item")

def stopped():
    for unit in ("gatewaycore-yarp.service", "gatewaycore-l4.service"):
        p = subprocess.run(["/usr/bin/systemctl", "show", unit, "--property=LoadState",
                            "--property=ActiveState", "--property=UnitFileState", "--property=MainPID"],
                           env=ENV, capture_output=True, text=True, timeout=15)
        values = dict(line.split("=", 1) for line in p.stdout.splitlines() if "=" in line)
        require(values.get("ActiveState") == "inactive" and values.get("MainPID") == "0")
        require(values.get("LoadState") == "not-found" or
                (p.returncode == 0 and values.get("LoadState") == "loaded" and
                 values.get("UnitFileState") == "disabled"))

def main(args):
    require(os.geteuid() == 0 and len(args) == 8)
    source, verifier, verifier_pin, trust, trust_pin, item, external, pin = args
    require(re.fullmatch("[a-f0-9]{40}", source) and
            all(re.fullmatch("[A-F0-9]{64}", x) for x in (verifier_pin, trust_pin, pin)))
    for path in (verifier, trust, external):
        parts(path)
        require(not any(path == base or path.startswith(base + "/") for base in (ROOT, INSTALLED)))
    parent, name, role, limit = destination(item)
    os.umask(0o077)
    with directory("/run") as runfd, directory(CONTROLLER, private=True):
        os.mkdir(os.path.basename(LOCK), 0o700, dir_fd=runfd)
        try:
            stopped()
            with tempfile.TemporaryDirectory(prefix=".adc-stage-", dir=CONTROLLER) as work:
                copy_pinned(verifier, work + "/verifier", verifier_pin, 536870912, 0o700)
                copy_pinned(trust, work + "/trust.json", trust_pin, 16384, 0o600)
                copy_pinned(external, work + "/input", pin, limit, 0o600)
                os.mkdir(work + "/bundle", 0o700)
                result = subprocess.run([work + "/verifier", "verify-installed-adc", INSTALLED,
                                         source, work + "/trust.json", trust_pin],
                                        env={**ENV, "HOME": work, "TMPDIR": work,
                                             "DOTNET_BUNDLE_EXTRACT_BASE_DIR": work + "/bundle"},
                                        capture_output=True, text=True, timeout=120)
                require(result.returncode == 0 and
                        result.stdout.strip() == "ADC_RELEASE_PACKAGES_VERIFIED " + source)
                stopped()
                with directory(parent, role, private=True) as dest, directory(work, private=True) as scratch:
                    fd = os.open("input", FILE, dir_fd=scratch)
                    try:
                        if role is not None:
                            os.fchown(fd, role.pw_uid, role.pw_gid)
                        os.fsync(fd)
                        # No overwrite, no following the role-owned destination name.
                        # The source is inaccessible until its verified bytes are published.
                        os.link("input", name, src_dir_fd=scratch, dst_dir_fd=dest, follow_symlinks=False)
                        os.unlink("input", dir_fd=scratch)
                        os.fsync(scratch)
                        os.fsync(dest)
                        s = os.stat(name, dir_fd=dest, follow_symlinks=False)
                        original = os.fstat(fd)
                        require((s.st_dev, s.st_ino) == (original.st_dev, original.st_ino)
                                and s.st_nlink == 1 and s.st_uid == (role.pw_uid if role else 0)
                                and stat.S_IMODE(s.st_mode) == 0o600)
                    finally:
                        os.close(fd)
                stopped()
        finally:
            os.rmdir(os.path.basename(LOCK), dir_fd=runfd)
    print("ADC_LINUX_PROTECTED_EXTERNAL_STAGING_PASS " + item)

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("Protected external staging refused or incomplete; inspect protected state before retry", file=sys.stderr)
        sys.exit(78)
