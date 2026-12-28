#!/usr/bin/env python3
"""Refresh the VPN Gate home-broadband pool and merge it into a Clash subscription
served by node-sb on the Altare sandbox.

Runs entirely on the sandbox:
  1. read FRONT params from node-sb's own local subscription (http://127.0.0.1:3000/sub)
  2. rebuild the TCP-only pool with build_clash.py (stdlib only, direct egress):
     JP / KR main pools + every other country currently listed by VPN Gate
  3. merge FRONT + openvpn nodes (dialer-proxy) -> /root/world/hb-sub.yaml
     proxy-groups: 自动切换-JP / 自动切换-KR / other (all non-JP/KR countries) / 自动切换 fallback
"""
import base64
import csv
import io
import json
import os
import pathlib
import re
import ssl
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
API_URLS = (("https://www.vpngate.net/api/iphone/", False),
            ("https://www.vpngate.jp/api/iphone/", True))
TEST_URL = "http://www.gstatic.com/generate_204"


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


def _fetch_text(url, insecure=False):
    handlers = [urllib.request.ProxyHandler({})]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with opener.open(req, timeout=25) as r:
        return r.read().decode("utf-8", "replace")


def parse_country_codes(raw):
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    codes = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        c = (row.get("CountryShort") or "").strip().upper()
        if c and c not in ("JP", "KR") and c not in codes:
            codes.append(c)
    return sorted(codes)


def discover_other_countries():
    """Country codes besides JP/KR present in the live VPN Gate list (TH, US, ...)."""
    for url, insecure in API_URLS:
        try:
            return parse_country_codes(_fetch_text(url, insecure=insecure))
        except Exception as e:
            log(f"country discovery via {url} failed: {type(e).__name__}: {e}")
    log("country discovery failed; pool stays JP/KR only")
    return []


def run_build(country_spec):
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [sys.executable, str(BUILD), "--country", country_spec, "--tcp-only", "--out", str(POOL)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    tail = "\n".join(r.stdout.strip().splitlines()[-3:])
    log("build_clash rc=%d countries=%s | %s" % (r.returncode, country_spec, tail[:600]))
    if r.returncode != 0:
        raise SystemExit("build_clash failed")


def _m(name):
    return name if name == "REJECT" else json.dumps(name, ensure_ascii=False)


def _group(name, kind, members):
    lines = [f'  - name: {json.dumps(name, ensure_ascii=False)}',
             f"    type: {kind}"]
    if kind == "url-test":
        lines.append("    timeout: 12000")
    if kind in ("url-test", "fallback"):
        # Free OpenVPN-over-FRONT handshakes take 3-9s; a lightweight 204 probe with a
        # 300s interval / lazy probing avoids the constant handshake storm.
        lines += [f'    url: "{TEST_URL}"',
                  "    expected-status: 204",
                  "    interval: 300"]
    if kind == "url-test":
        lines.append("    tolerance: 200")
    if kind in ("url-test", "fallback"):
        lines.append("    lazy: true")
    lines.append("    proxies:")
    lines += ["      - " + _m(n) for n in members]
    return lines


def make_groups(names):
    jp = [n for n in names if n.startswith("JP-")]
    kr = [n for n in names if n.startswith("KR-")]
    other = [n for n in names if not n.startswith(("JP-", "KR-"))]
    groups, auto = [], []
    if jp:
        groups += _group("自动切换-JP", "url-test", jp)
        auto.append("自动切换-JP")
    if kr:
        groups += _group("自动切换-KR", "url-test", kr)
        auto.append("自动切换-KR")
    if other:
        groups += _group("other", "url-test", other)
        auto.append("other")
    if not auto:
        raise SystemExit("no usable VPN Gate nodes in pool")
    groups += _group("自动切换", "fallback", auto + ["REJECT"])
    groups += _group("节点选择", "select", ["自动切换"] + auto + names)
    return groups, len(jp), len(kr), other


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

    merged, names = [], []
    for entry in entries:
        m = re.match(r'\s*-\s*name:\s*"?([^"]+)"?\s*$', entry[0])
        if not m:
            raise SystemExit("cannot parse proxy name: " + entry[0])
        names.append(m.group(1))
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

    groups_idx = next(i for i, l in enumerate(out_lines) if l == "proxy-groups:")
    groups, n_jp, n_kr, other = make_groups(names)
    next_idx = next((i for i in range(groups_idx + 1, len(out_lines))
                     if out_lines[i] and not out_lines[i][0].isspace()), len(out_lines))
    out_lines = out_lines[:groups_idx + 1] + groups + out_lines[next_idx:]

    # Keep subscription/panel traffic direct so updating the subscription while the
    # VPN/TUN is active does not loop back through (possibly dead) proxy nodes.
    rules_idx = next((i for i, l in enumerate(out_lines) if l == "rules:"), None)
    if rules_idx is not None:
        out_lines = out_lines[:rules_idx + 1] + [
            "  - DOMAIN-SUFFIX,chataifree.eu.org,DIRECT",
            "  - MATCH,节点选择",
        ]

    groups_text = "\n".join(out_lines[groups_idx:])
    assert '"FRONT"' not in groups_text, "FRONT must not appear in proxy-groups"
    dialer_count = sum(1 for l in out_lines if 'dialer-proxy: "FRONT"' in l)
    ovpn_count = sum(1 for l in out_lines if "    type: openvpn" in l)
    assert dialer_count == ovpn_count and ovpn_count > 0, \
        f"dialer-proxy {dialer_count} != openvpn {ovpn_count}"
    assert n_jp + n_kr + len(other) == len(names), "node partition mismatch"

    tmp = OUT.with_name(OUT.name + ".tmp")
    tmp.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    log("merged OK: openvpn=%d dialer=%d jp=%d kr=%d other=%d%s -> %s" % (
        ovpn_count, dialer_count, n_jp, n_kr, len(other),
        (" [" + ",".join(other) + "]") if other else "",
        OUT))


def main():
    log("refresh start")
    front = parse_front(fetch_local_sub())
    log(f"front parsed: server={front['server']} sni={front['sni']} path={front['path']}")
    extra = discover_other_countries()
    if extra:
        log("extra countries: " + ",".join(extra))
    run_build(",".join(["JP", "KR"] + extra))
    build_merged(front)
    log("refresh done")


if __name__ == "__main__":
    main()
