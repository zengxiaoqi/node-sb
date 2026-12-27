#!/usr/bin/env python3
"""Refresh the VPN Gate home-broadband pool and merge it into a Clash subscription
served by node-sb on the Altare sandbox.

Runs entirely on the sandbox:
  1. read FRONT params from node-sb's own local subscription (http://127.0.0.1:3000/sub)
  2. rebuild the JP/KR TCP-only pool with build_clash.py (stdlib only, direct egress)
  3. merge FRONT + openvpn nodes (dialer-proxy) -> /root/world/hb-sub.yaml
"""
import base64
import os
import pathlib
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HB_DIR = pathlib.Path(__file__).resolve().parent
WORLD_DIR = pathlib.Path("/root/world")
SUB_LOCAL = "http://127.0.0.1:3000/sub"
POOL = HB_DIR / "vpngate-jp-kr.yaml"
BUILD = HB_DIR / "build_clash.py"
OUT = WORLD_DIR / "hb-sub.yaml"


def log(msg):
    print(time.strftime("[%Y-%m-%d %H:%M:%S] ") + msg, flush=True)


def fetch_local_sub():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(SUB_LOCAL, headers={"User-Agent": "Mozilla/5.0"})
    with opener.open(req, timeout=10) as r:
        return r.read().decode("utf-8", "replace").strip()


def parse_front(raw):
    txt = raw if "://" in raw else base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
    for ln in txt.splitlines():
        ln = ln.strip()
        if not ln.startswith("vless://"):
            continue
        u = urllib.parse.urlsplit(ln)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if q.get("type") != "ws" or q.get("security") != "tls":
            continue
        if not (u.username and u.hostname and q.get("sni") and q.get("path")):
            continue
        return {
            "server": u.hostname,
            "port": u.port or 443,
            "uuid": u.username,
            "sni": q["sni"],
            "path": q["path"],
            "host": q.get("host") or q["sni"],
        }
    raise SystemExit("local subscription has no VLESS WS+TLS node")


def run_build():
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [sys.executable, str(BUILD), "--country", "JP,KR", "--tcp-only", "--out", str(POOL)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    tail = "\n".join(r.stdout.strip().splitlines()[-3:])
    log("build_clash rc=%d | %s" % (r.returncode, tail[:600]))
    if r.returncode != 0:
        raise SystemExit("build_clash failed")


def _with_urltest_timeout(lines):
    out = []
    for line in lines:
        out.append(line)
        if line.strip() == "type: url-test":
            indent = line[: len(line) - len(line.lstrip())]
            out.append(indent + "timeout: 8000")
    return out


def build_merged(front):
    lines = POOL.read_text(encoding="utf-8").splitlines()
    front_block = [
        '- name: "FRONT"',
        "  type: vless",
        f"  server: {front['server']}",
        f"  port: {front['port']}",
        f'  uuid: "{front["uuid"]}"',
        "  tls: true",
        f"  servername: {front['sni']}",
        "  network: ws",
        "  udp: false",
        "  ws-opts:",
        f"    path: {front['path']}",
        "    headers:",
        f"      Host: {front['host']}",
    ]
    proxies_idx = next(i for i, l in enumerate(lines) if l == "proxies:")
    end_idx = next(i for i in range(proxies_idx + 1, len(lines))
                   if lines[i] and not lines[i].startswith((" ", "\t")))

    body = lines[proxies_idx + 1:end_idx]
    entries, cur = [], []
    for line in body:
        if line.startswith("  - "):
            if cur:
                entries.append(cur)
            cur = [line]
        elif cur:
            cur.append(line)
    if cur:
        entries.append(cur)

    merged = []
    for entry in entries:
        if any("dialer-proxy:" in l for l in entry):
            merged.append(entry)
            continue
        joined = "\n".join(entry)
        if "type: openvpn" not in joined:
            raise SystemExit("non-openvpn entry in pool: " + entry[0])
        if "proto: udp" in joined:
            raise SystemExit("udp node leaked into pool: " + entry[0])
        entry.append('    dialer-proxy: "FRONT"')
        merged.append(entry)

    out_lines = (lines[:proxies_idx + 1]
                 + ["  " + l for l in front_block]
                 + [l for e in merged for l in e]
                 + lines[end_idx:])
    out_lines = _with_urltest_timeout(out_lines)

    groups_idx = next(i for i, l in enumerate(out_lines) if l == "proxy-groups:")
    groups_text = "\n".join(out_lines[groups_idx:])
    assert '"FRONT"' not in groups_text, "FRONT must not appear in proxy-groups"
    dialer_count = sum(1 for l in out_lines if 'dialer-proxy: "FRONT"' in l)
    ovpn_count = sum(1 for l in out_lines if "    type: openvpn" in l)
    assert dialer_count == ovpn_count and ovpn_count > 0, \
        f"dialer-proxy {dialer_count} != openvpn {ovpn_count}"

    tmp = OUT.with_name(OUT.name + ".tmp")
    tmp.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    log(f"merged OK: openvpn={ovpn_count} dialer={dialer_count} front={front['server']}:{front['port']} path={front['path']} -> {OUT}")


def main():
    log("refresh start")
    front = parse_front(fetch_local_sub())
    log(f"front parsed: server={front['server']} sni={front['sni']} path={front['path']}")
    run_build()
    build_merged(front)
    log("refresh done")


if __name__ == "__main__":
    main()
