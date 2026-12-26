"""Operator-initiated HTTPS update. Never run instructions provided by the server."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
import urllib.parse

BIN = Path("/usr/local/bin/virtmirror-agent")
OLD = BIN.with_suffix(".previous")
SERVICE = "virtmirror-agent.service"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("redirect not allowed")


def systemctl(*args):
    return subprocess.check_output(
        ["systemctl", *args], text=True, timeout=60
    ).strip()


def restart():
    systemctl("restart", SERVICE)
    pid = systemctl("show", "-p", "MainPID", "--value", SERVICE)
    time.sleep(12)
    if pid == "0" or pid != systemctl("show", "-p", "MainPID", "--value", SERVICE):
        raise RuntimeError("Agent did not remain running")
    systemctl("is-active", SERVICE)


def stage(candidate, args):
    if args.action == "rollback":
        if OLD.is_symlink() or not OLD.is_file():
            raise ValueError("previous version unavailable")
        shutil.copyfile(OLD, candidate)
        return
    cfg = json.loads(Path("/var/lib/virtmirror-agent/config.json").read_text())
    origin = cfg["master_url"].rstrip("/")
    if urllib.parse.urlsplit(origin).scheme != "https":
        raise ValueError("trusted HTTPS required")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    client = urllib.request.build_opener(NoRedirect)
    with client.open(origin + "/api/agent/manifest.json", timeout=20) as resp:
        item = json.loads(resp.read(65536))["agents"][arch]
    if not re.fullmatch(r"/api/agent/binaries/virtmirror-agent(-amd64|-arm64)?", item["url"]):
        raise ValueError("unexpected download path")
    if not re.fullmatch("[a-f0-9]{64}", item["sha256"]):
        raise ValueError("invalid digest")
    print("manifest SHA256", item["sha256"])
    if args.action == "check":
        return
    if args.sha256 != item["sha256"]:
        raise ValueError("supply an independently verified release SHA256")
    digest = hashlib.sha256()
    with client.open(origin + item["url"], timeout=60) as resp, candidate.open("xb") as out:
        while chunk := resp.read(65536):
            if out.tell() + len(chunk) > 128 * 1024 * 1024:
                raise ValueError("unexpected binary size")
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != args.sha256:
        raise ValueError("binary digest mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "apply", "rollback"])
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if os.geteuid() or BIN.is_symlink() or not BIN.is_file():
        parser.error("requires root and an existing standard installation")
    with open("/run/virtmirror-upgrade.lock", "a") as lock, tempfile.TemporaryDirectory(dir=BIN.parent) as work:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        candidate = Path(work) / "candidate"
        stage(candidate, args)
        if args.action == "check":
            return
        systemctl("is-active", SERVICE)
        candidate.chmod(0o755)
        subprocess.run([candidate, "--help"], timeout=10, check=True, stdout=subprocess.DEVNULL)
        backup = Path(work) / "backup"
        shutil.copy2(BIN, backup)
        backup.replace(OLD)
        candidate.replace(BIN)
        try:
            restart()
        except (Exception, KeyboardInterrupt):
            OLD.replace(BIN)
            restart()
            raise
        print("Agent process stable for 12 seconds. Verify the latest accepted report.")


if __name__ == "__main__":
    main()
