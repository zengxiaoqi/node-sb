#!/usr/bin/env python3
"""Refresh the VPN Gate home-broadband pool and merge it into a Clash subscription
served by node-sb on the Altare sandbox.

Runs entirely on the sandbox:
  1. read FRONT params from node-sb's own local subscription (http://127.0.0.1:3000/sub)
  2. rebuild the TCP-only pool with build_clash.py (stdlib only, direct egress):
     JP / KR main pools + every other country currently listed by VPN Gate
  3. merge FRONT + openvpn nodes (dialer-proxy) -> /root/world/hb-sub.yaml
     proxy-groups: 自动切换-JP / 自动切换-KR / other (all non-JP/KR countries) / 自动切换 fallback
  4. active probe: run the local mihomo kernel against the merged config (FRONT pointed at
     the local VLESS inbound 127.0.0.1:10001 so the VPN Gate servers see the same altare
     egress IP) and drop nodes that fail the real OpenVPN handshake. Free VPN Gate nodes
     decay within hours, and dead nodes left in url-test groups made FlClash show a wave
     of 超时/失败.
  5. observe-only IP quality scoring (ip_quality.py): score every node in the full pool
     against free OSINT sources and record the distribution + survival rate to
     ip-quality.json / ip-quality-history.jsonl. Never edits the published subscription.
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
from concurrent.futures import ThreadPoolExecutor

import ip_quality

HB_DIR = pathlib.Path(__file__).resolve().parent
WORLD_DIR = pathlib.Path("/root/world")
SUB_LOCAL = "http://127.0.0.1:3000/sub"
POOL = HB_DIR / "vpngate-jp-kr.yaml"
BUILD = HB_DIR / "build_clash.py"
MIHOMO = HB_DIR / "mihomo"
PROBE_DIR = HB_DIR / "probe"
OUT = WORLD_DIR / "hb-sub.yaml"
API_URLS = (("https://www.vpngate.net/api/iphone/", False),
            ("https://www.vpngate.jp/api/iphone/", True))
TEST_URL = "http://www.gstatic.com/generate_204"
PROBE_API = "http://127.0.0.1:19099"
PROBE_TIMEOUT_MS = 12000
PROBE_MAX_DELAY_MS = 10000   # slow handshakes tend to die within minutes; drop them
PROBE_PASSES = 2             # must pass a second probe right after the first
PROBE_WORKERS = 3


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
        lines.append("    timeout: 15000")
    if kind in ("url-test", "fallback"):
        # Free OpenVPN-over-FRONT handshakes take 3-12s; a lightweight 204 probe with a
        # 600s interval / lazy probing avoids the constant handshake storm.
        lines += [f'    url: "{TEST_URL}"',
                  "    expected-status: 204",
                  "    interval: 600"]
    if kind == "url-test":
        lines.append("    tolerance: 300")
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


def split_proxy_entries(body):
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
    return entries


def entry_name(entry):
    m = re.match(r'\s*-\s*name:\s*"?([^"]+)"?\s*$', entry[0])
    if not m:
        raise SystemExit("cannot parse proxy name: " + entry[0])
    return m.group(1)


def build_merged(front, keep=None, label="merged"):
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
    entries = split_proxy_entries(body)

    merged, names = [], []
    for entry in entries:
        name = entry_name(entry)
        if keep is not None and name not in keep:
            continue
        names.append(name)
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
    log("%s: openvpn=%d dialer=%d jp=%d kr=%d other=%d%s -> %s" % (
        label, ovpn_count, dialer_count, n_jp, n_kr, len(other),
        (" [" + ",".join(other) + "]") if other else "",
        OUT))
    return out_lines, names


def make_probe_config(text):
    """Point FRONT at the local VLESS inbound and give the kernel private ports."""
    out, in_front = [], False
    for line in text.splitlines():
        s = line.strip()
        if s == '- name: "FRONT"':
            in_front = True
        elif in_front and line.startswith("  - "):
            in_front = False
        if in_front:
            if s.startswith("server:"):
                line = "    server: 127.0.0.1"
            elif s.startswith("port:"):
                line = "    port: 10001"
            elif s.startswith("tls:"):
                line = "    tls: false"
            elif s.startswith("servername:"):
                line = "    # servername dropped for local probe"
            elif s.startswith("Host:"):
                line = "        Host: 127.0.0.1"
        if line.startswith("mixed-port:"):
            line = "mixed-port: 17899"
        elif line.startswith("external-controller:"):
            line = "external-controller: 127.0.0.1:19099"
        elif line.startswith("log-level:"):
            line = "log-level: warning"
        out.append(line)
    if not any(l.startswith("external-controller:") for l in out):
        idx = next(i for i, l in enumerate(out) if l == "proxies:")
        out.insert(idx, "external-controller: 127.0.0.1:19099")
    return "\n".join(out) + "\n"


def _api_get(path, timeout=20):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(PROBE_API + path, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _probe_one(name):
    q = urllib.parse.quote
    path = "/proxies/%s/delay?timeout=%d&url=%s" % (
        q(name, safe=""), PROBE_TIMEOUT_MS, q(TEST_URL, safe=""))
    try:
        d = _api_get(path, timeout=PROBE_TIMEOUT_MS / 1000.0 + 8)
        return name, int(d.get("delay", 0) or 0)
    except Exception:
        return name, 0


def probe_pool(text, names):
    """Return {name: delay_ms} for nodes that complete the real OpenVPN handshake."""
    if not MIHOMO.exists():
        log("probe skipped: mihomo binary missing")
        return None
    PROBE_DIR.mkdir(parents=True, exist_ok=True)
    cfg = PROBE_DIR / "probe.yaml"
    cfg.write_text(make_probe_config(text), encoding="utf-8")
    logf = open(PROBE_DIR / "probe.log", "wb")
    proc = subprocess.Popen([str(MIHOMO), "-d", str(PROBE_DIR), "-f", str(cfg)],
                            stdout=logf, stderr=subprocess.STDOUT)
    result = None
    try:
        up = False
        for _ in range(25):
            time.sleep(1)
            if proc.poll() is not None:
                break
            try:
                _api_get("/version", timeout=3)
                up = True
                break
            except Exception:
                continue
        if not up:
            log("probe failed: mihomo did not start (see probe/probe.log)")
        else:
            alive = {}
            pool = list(names)
            for rnd in range(1, PROBE_PASSES + 1):
                with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as ex:
                    pairs = list(ex.map(_probe_one, pool))
                good = [(n, d) for n, d in pairs if 0 < d <= PROBE_MAX_DELAY_MS]
                log("probe pass%d: alive=%d/%d delays=[%s]" % (
                    rnd, len(good), len(pool),
                    ", ".join("%s:%d" % (n.split("-")[0] + n.split("-")[1] if "-" in n else n, d)
                              for n, d in sorted(good, key=lambda kv: kv[1]))[:500]))
                if not good:
                    if rnd == 1:
                        alive = {}
                        break
                    log("probe pass2 wiped everything; falling back to pass1")
                    break
                alive = {n: d for n, d in good}
                pool = [n for n in pool if n in alive]
            result = alive
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        logf.close()
    return result


def parse_pool_nodes(text):
    """Extract (name, server IP, country) from build_clash.py's YAML pool."""
    nodes, name = [], None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r'^-\s*name:\s*"?([^"]+)"?\s*$', s)
        if m:
            name = m.group(1)
            continue
        if name and s.startswith("server:"):
            ip = s.split(":", 1)[1].strip()
            nodes.append({"name": name, "ip": ip, "country": name.split("-", 1)[0]})
            name = None
    return nodes


def main():
    log("refresh start")
    front = parse_front(fetch_local_sub())
    log(f"front parsed: server={front['server']} sni={front['sni']} path={front['path']}")
    extra = discover_other_countries()
    if extra:
        log("extra countries: " + ",".join(extra))
    run_build(",".join(["JP", "KR"] + extra))
    out_lines, names = build_merged(front, label="full pool")
    text = "\n".join(out_lines) + "\n"
    alive = probe_pool(text, names)
    if alive is None:
        log("probe unavailable; keeping full pool")
    elif not alive:
        log("probe: 0/%d nodes alive; keeping full pool as-is" % len(names))
    elif len(alive) < len(names):
        dropped = [n for n in names if n not in alive]
        log("probe: alive=%d/%d dropped=%d [%s]" % (
            len(alive), len(names), len(dropped), ", ".join(dropped)[:500]))
        build_merged(front, keep=set(alive), label="pruned pool")
    else:
        log("probe: all %d nodes alive" % len(names))
    try:
        nodes = parse_pool_nodes(POOL.read_text(encoding="utf-8"))
        ip_quality.log_summary(ip_quality.run(nodes, alive or {}))
    except Exception as e:
        log("ip-quality skipped: %s: %s" % (type(e).__name__, e))
    log("refresh done")


if __name__ == "__main__":
    main()
