#!/usr/bin/env python3
"""Deploy the vpngate-front Worker without exposing the API token or UUID in logs."""
import os
import pathlib
import re
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
REPO = BASE / "vpngate-auto-sub-main"
TOKEN_FILE = pathlib.Path("D:/cloudflared/home-dns-zone-token.txt")
ACCOUNT_ID = "685fdc9461a7182221a80f254f7dc145"
DOMAIN = "front.chataifree.eu.org"
WORKER_NAME = "vpngate-front"
UUID_FILE = BASE / "front-uuid.txt"

UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def main():
    token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    env = dict(os.environ, CF_API_TOKEN=token, CF_ACCOUNT_ID=ACCOUNT_ID)
    cmd = [
        sys.executable, str(REPO / "scripts" / "deploy_worker.py"),
        "--domain", DOMAIN, "--name", WORKER_NAME,
    ]
    if UUID_FILE.exists():
        existing = UUID_FILE.read_text(encoding="utf-8").strip()
        if re.fullmatch(UUID_RE, existing):
            cmd += ["--uuid", existing]
    proc = subprocess.run(cmd, cwd=str(REPO), env=env, capture_output=True, text=True)
    out = proc.stdout + proc.stderr
    match = re.search(r"uuid:\s*(" + UUID_RE + r")", out)
    if match:
        UUID_FILE.write_text(match.group(1), encoding="utf-8")
    safe = re.sub(UUID_RE, "<UUID-已存入 front-uuid.txt>", out)
    print("EXIT:", proc.returncode)
    print(safe.strip())
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
