#!/usr/bin/env python3
"""One-shot refresh for form-1 config.

1) Pull the altaresb subscription (altare VPN Gate tunnel) and refresh FRONT params.
2) Rebuild the TCP-only VPN Gate pool: JP/KR + every other country in the live list
   (free nodes decay in ~1-2 weeks; non-JP/KR nodes go into the "other" group).
3) Merge into vpngate-form1-config.yaml.
"""
import base64
import csv
import datetime
import io
import json
import os
import pathlib
import subprocess
import sys
import urllib.parse
import urllib.request

BASE = pathlib.Path(__file__).resolve().parent
REPO = BASE / "vpngate-auto-sub-main"
SUB_URL = os.environ.get("ALTARESB_SUB_URL", "https://altaresb.chataifree.eu.org/sub")
FRONT_JSON = BASE / "front-node.json"
POOL = BASE / "vpngate-jp-kr.yaml"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"


def http_get(url, proxy=None, timeout=25):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})
    )
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with opener.open(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def fetch_sub():
    try:
        return http_get(SUB_URL)
    except Exception as e:
        env_proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
        if env_proxy:
            print(f"[sub] direct failed ({type(e).__name__}), retry via env proxy")
            return http_get(SUB_URL, proxy=env_proxy)
        raise


def parse_front(raw):
    raw = raw.strip()
    txt = raw
    if "://" not in raw:
        txt = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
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
            "name": urllib.parse.unquote(u.fragment or ""),
            "source": SUB_URL,
            "fetched_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        }
    raise SystemExit("订阅中没有可用的 VLESS WS+TLS 节点")


def pick_pool_proxy():
    candidates = []
    if os.environ.get("VPG_PROXY"):
        candidates.append(os.environ["VPG_PROXY"])
    candidates += ["http://127.0.0.1:10808", "http://127.0.0.1:50081"]
    for p in candidates:
        try:
            body = http_get("https://www.vpngate.net/api/iphone/", proxy=p, timeout=20)
            if body.lstrip().startswith(("*vpn_servers", "*VPN Gate")):
                print(f"[pool] proxy OK: {p}")
                return p, body
        except Exception:
            continue
    # last resort: direct
    try:
        body = http_get("https://www.vpngate.net/api/iphone/", timeout=20)
        if body.lstrip().startswith(("*vpn_servers", "*VPN Gate")):
            print("[pool] direct OK")
            return None, body
    except Exception:
        pass
    raise SystemExit("无法连通 VPN Gate 清单（10808/50081/直连均失败），检查代理后重试")


def extra_countries(body):
    """Country codes besides JP/KR present in the fetched VPN Gate list."""
    lines = [l for l in body.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    codes = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        c = (row.get("CountryShort") or "").strip().upper()
        if c and c not in ("JP", "KR") and c not in codes:
            codes.append(c)
    return sorted(codes)


def main():
    sub = fetch_sub()
    front = parse_front(sub)
    old = json.loads(FRONT_JSON.read_text(encoding="utf-8")) if FRONT_JSON.exists() else {}
    changed = any(old.get(k) != front.get(k) for k in ("server", "port", "uuid", "sni", "path"))
    FRONT_JSON.write_text(json.dumps(front, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[sub] FRONT={front['server']}:{front['port']} sni={front['sni']} path={front['path']} "
          f"{'(CHANGED)' if changed else '(unchanged)'}")

    proxy, list_body = pick_pool_proxy()
    extras = extra_countries(list_body)
    country_spec = ",".join(["JP", "KR"] + extras)
    if extras:
        print(f"[pool] other countries: {','.join(extras)}")
    env = dict(os.environ)
    if proxy:
        env["http_proxy"] = env["https_proxy"] = proxy
    else:
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            env.pop(k, None)
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [sys.executable, str(REPO / "scripts" / "build_clash.py"),
           "--country", country_spec, "--tcp-only", "--out", str(POOL)]
    print("[pool] rebuilding ...")
    r = subprocess.run(cmd, cwd=REPO, env=env)
    if r.returncode != 0:
        raise SystemExit(f"build_clash.py failed rc={r.returncode}")

    print("[merge] rebuilding form-1 config ...")
    r = subprocess.run([sys.executable, str(BASE / "build_form1_config.py")], cwd=BASE)
    if r.returncode != 0:
        raise SystemExit(f"build_form1_config.py failed rc={r.returncode}")
    print(f"[done] {BASE / 'vpngate-form1-config.yaml'}")


if __name__ == "__main__":
    main()
