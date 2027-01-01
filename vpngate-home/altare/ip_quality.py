#!/usr/bin/env python3
"""Observe-only IP quality scoring for the VPN Gate home-broadband pool.

Runs from refresh_hb.py after active probing. Collects free OSINT signals with
no API key, caches them locally, and writes a per-node report plus a history
line so the distribution can be reviewed over several days.

IMPORTANT: this module NEVER edits /root/world/hb-sub.yaml and never removes,
reorders or demotes nodes. It is a measurement pass only.

Signals (proxy/vpn/risk labels are deliberately ignored: VPN Gate exits are
always seen as proxies, so those labels measure "is a VPN", not "is home broadband"):
  - ip-api.com /json/<ip>       : isp, org, as, hosting, proxy
  - proxycheck.io /v2/<ip>      : hostname (PTR), provider, asn, type, risk
  - dns.google/resolve          : PTR fallback when proxycheck has no hostname
  - api.greynoise.io/v3/community: scanning/malicious reputation
  - api.stopforumspam.com/api   : spam/abuse appearances
  - isc.sans.edu/api/ip         : attack reports
  - /24 exit density            : several VPN Gate exits in one /24 suggests a server rack
  - existing ip_check_cache.json from build_clash.py (reused, no extra request)
"""
import collections
import ipaddress
import json
import os
import pathlib
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HB_DIR = pathlib.Path(__file__).resolve().parent
CACHE_PATH = HB_DIR / "ip-quality-cache.json"
STATE_PATH = HB_DIR / "vpngate-jp-kr.yaml.state.json"
BUILD_CACHE_PATH = HB_DIR / "ip_check_cache.json"
REPORT_PATH = HB_DIR / "ip-quality.json"
HISTORY_PATH = HB_DIR / "ip-quality-history.jsonl"

# Per-source cache TTLs (seconds). proxycheck.io free tier is ~100 IPs/day.
TTL = {
    "ipapi": 24 * 3600,
    "proxycheck": 48 * 3600,
    "ptr": 48 * 3600,
    "greynoise": 24 * 3600,
    "sfs": 24 * 3600,
    "sans": 24 * 3600,
}
FAIL_BACKOFF = 24 * 3600  # do not hammer a rate-limited/failing source
HTTP_TIMEOUT = 7
WORKERS = 4

HOME_PTR = re.compile(
    r"(pppoe|dynamic|broadband|adsl|vdsl|docsis|cable|home|residential|mobile|"
    r"[34g]\b|5g\b|zaq|ocn\.ne\.jp|nifty\.com|plala\.or\.jp|dion\.ne\.jp|"
    r"kddi|softbank|docomo|hinet|seed\.net\.tw|cht\.com\.tw|fetnet\.net|"
    r"hanafos|skbroadband|lguplus|kt\.com|okcatv|btcentral|talktalk|virginmedia|"
    r"sky\.com|comcast|verizon|att\.net|charter|spectrum|cox\.net|rogers|bell\.net)",
    re.I,
)
DC_PTR = re.compile(
    r"(aws|amazonaws|azure|googlecloud|gcp|ovh|hetzner|digitalocean|linode|vultr|"
    r"cloudflare|datacenter|data-center|datacentre|colocation|rackspace|leaseweb|"
    r"contabo|scaleway|upcloud|oraclecloud|alibabacloud|tencentcloud|hosting)",
    re.I,
)
HOME_ASN = re.compile(
    r"(broadband|cable|telecom|communications|access|wireless|mobile|4g|5g|"
    r"internet service|isp\b|jcom|zaq|kddi|softbank|docomo|nifty|ocn|plala|"
    r"hinet|chunghwa|korea telecom|kt corp|sk telecom|lg uplus|comcast|verizon|"
    r"charter|at&t|rogers|bt group|talktalk|sky broadband|vodafone|orange|deutsche telekom)",
    re.I,
)
DC_ASN = re.compile(
    r"(hosting|cloud|data\s?center|datacentre|vps|dedicated|colocation|server|"
    r"amazon|aws|azure|google cloud|ovh|hetzner|digitalocean|linode|vultr|"
    r"rackspace|leaseweb|contabo|scaleway|alibaba cloud|tencent cloud|oracle cloud)",
    re.I,
)
RESIDENTIAL_TYPE = re.compile(r"(residential|mobile|isp|broadband|cable|dsl|home)", re.I)
DC_TYPE = re.compile(r"(hosting|datacenter|data center|cloud|server|colocation|vps)", re.I)


def _get(url, timeout=HTTP_TIMEOUT):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with opener.open(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _atomic_json(path, obj):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def _cache_valid(entry, source):
    if not isinstance(entry, dict) or "ts" not in entry:
        return False
    age = time.time() - entry["ts"]
    if "err" in entry:
        return age < FAIL_BACKOFF
    return age < TTL.get(source, 24 * 3600)


def _ptr_query(ip):
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    d = json.loads(_get("https://dns.google/resolve?name=" + rev + "&type=PTR"))
    ans = d.get("Answer") or []
    for a in ans:
        if a.get("type") == 12 and a.get("data"):
            return a["data"].rstrip(".").lower()
    return ""


def _fetch_source(ip, source):
    if source == "ipapi":
        u = "http://ip-api.com/json/%s?fields=query,status,isp,org,as,hosting,proxy" % ip
        d = json.loads(_get(u))
        return d if d.get("status") == "success" else {}
    if source == "proxycheck":
        u = "https://proxycheck.io/v2/%s?vpn=1&asn=1&risk=1" % ip
        d = json.loads(_get(u))
        if d.get("status") != "ok" or not isinstance(d.get(ip), dict):
            raise RuntimeError(str(d.get("status")))
        return d[ip]
    if source == "ptr":
        return {"hostname": _ptr_query(ip)}
    if source == "greynoise":
        try:
            d = json.loads(_get("https://api.greynoise.io/v3/community/" + ip))
        except urllib.error.HTTPError as e:
            if e.code == 404:  # 404 = never observed scanning the internet
                return {"noise": False, "riot": False, "classification": "unknown", "name": "not observed"}
            raise
        return d
    if source == "sfs":
        d = json.loads(_get("https://api.stopforumspam.com/api?ip=%s&json" % ip))
        return d.get("ip") or {}
    if source == "sans":
        d = json.loads(_get("https://isc.sans.edu/api/ip/%s?json" % ip))
        return d.get("ip") or {}
    raise ValueError("unknown source: " + source)


def _load_build_verdicts():
    """Reuse ip_check_cache.json written by build_clash.py (6h TTL)."""
    out = {}
    d = _load_json(BUILD_CACHE_PATH, {})
    now = time.time()
    for ip, ent in d.items():
        if isinstance(ent, dict) and now - ent.get("ts", 0) < 6 * 3600:
            v = ent.get("v") or {}
            if isinstance(v, dict):
                out[ip] = v
    return out


def _load_state_meta():
    """Extra ip_check verdicts + Operator from the last build's state.json."""
    out = {}
    d = _load_json(STATE_PATH, {})
    if isinstance(d, dict):
        for entries in d.values():
            if not isinstance(entries, dict):
                continue
            for ip, ent in entries.items():
                if not isinstance(ent, dict):
                    continue
                row = ent.get("row") or {}
                out[ip] = {
                    "operator": row.get("Operator") or "",
                    "score": row.get("Score") or "",
                    "ip_check": ent.get("ip_check"),
                }
    return out


def refresh_cache(ips, cache, errors):
    """Fetch only missing/expired sources; cache is mutated in place."""
    todo = []
    for ip in ips:
        ent = cache.setdefault(ip, {"ts": time.time(), "src": {}})
        src = ent.setdefault("src", {})
        for name in TTL:
            if not _cache_valid(src.get(name), name):
                todo.append((ip, name))

    def work(item):
        ip, name = item
        try:
            return ip, name, {"ts": time.time(), "data": _fetch_source(ip, name)}
        except Exception as e:
            return ip, name, {"ts": time.time(), "err": "%s: %s" % (type(e).__name__, str(e)[:120])}

    # GreyNoise community has a tight per-minute limit; probe it slowly, one at a time.
    slow = [(ip, name) for ip, name in todo if name == "greynoise"]
    fast = [(ip, name) for ip, name in todo if name != "greynoise"]

    def store(res):
        ip, name, entry = res
        cache[ip]["src"][name] = entry
        if "err" in entry:
            errors[name] = errors.get(name, 0) + 1

    if fast:
        with ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for res in ex.map(work, fast):
                store(res)
    for i, item in enumerate(slow):
        store(work(item))
        if i + 1 < len(slow):
            time.sleep(0.25)
    return cache


def _as_text(*vals):
    return " ".join(str(v) for v in vals if v)


def score_ip(ip, src, build_verdict, state_meta, exits_24):
    """Return (score_or_None, signals, details). Higher = more like home broadband."""
    get = lambda k: ((src.get(k) or {}).get("data") or {}) if isinstance(src.get(k), dict) else {}
    ipapi = get("ipapi")
    pc = get("proxycheck")
    ptr = get("ptr")
    gn = get("greynoise")
    sfs = get("sfs")
    sans = get("sans")

    hostname = str(pc.get("hostname") or ptr.get("hostname") or "").strip().lower()
    asn_text = _as_text(ipapi.get("isp"), ipapi.get("org"), ipapi.get("as"),
                        pc.get("provider"), pc.get("organisation"), sans.get("asname"))
    pc_type = str(pc.get("type") or "")
    hosting = bool(ipapi.get("hosting"))
    if hosting is False and build_verdict and "hosting" in build_verdict:
        hosting = bool(build_verdict.get("hosting"))
    if hosting is False and state_meta.get("ip_check"):
        hosting = bool(state_meta["ip_check"].get("hosting"))

    signals = []
    score = 50
    if hosting:
        score -= 35
        signals.append("hosting")
    if hostname and HOME_PTR.search(hostname):
        score += 14
        signals.append("home_ptr")
    elif hostname and DC_PTR.search(hostname):
        score -= 25
        signals.append("dc_ptr")
    if RESIDENTIAL_TYPE.search(pc_type):
        score += 12
        signals.append("residential_type")
    elif DC_TYPE.search(pc_type):
        score -= 30
        signals.append("dc_type")
    if asn_text:
        if HOME_ASN.search(asn_text):
            score += 8
            signals.append("home_asn")
        elif DC_ASN.search(asn_text):
            score -= 25
            signals.append("dc_asn")
    if exits_24 > 1:
        score -= min(16, 8 * (exits_24 - 1))
        signals.append("exits_24")
    if gn:
        if gn.get("riot") or gn.get("classification") == "malicious":
            score -= 25
            signals.append("gn_malicious")
        elif gn.get("noise"):
            score -= 10
            signals.append("gn_noise")
    if sfs:
        freq = int(sfs.get("frequency") or 0)
        if sfs.get("appears") == 1 or sfs.get("appears") is True:
            score -= 10 + (10 if freq >= 5 else 0)
            signals.append("sfs_appears")
    if sans:
        attacks = int(sans.get("attacks") or 0)
        count = int(sans.get("count") or 0)
        maxrisk = int(sans.get("maxrisk") or 0)
        if attacks > 0 or count > 0:
            score -= 10 + (10 if maxrisk >= 3 else 0)
            signals.append("sans_attacks")

    covered = sum(1 for k in ("ipapi", "proxycheck", "ptr", "greynoise", "sfs", "sans")
                  if isinstance(src.get(k), dict) and "data" in src[k])
    score = max(0, min(100, score)) if covered else None
    details = {
        "hostname": hostname,
        "asn": pc.get("asn") or "",
        "provider": pc.get("provider") or ipapi.get("isp") or sans.get("asname") or "",
        "pc_type": pc_type,
        "risk": pc.get("risk"),          # recorded, NOT scored
        "proxy_flags": {"ipapi": ipapi.get("proxy"), "proxycheck": pc.get("proxy")},
        "sources": covered,
        "devices": pc.get("devices"),
        "exits_24": exits_24,
    }
    return score, signals, details


def tier(score):
    if score is None:
        return "?"
    if score >= 75:
        return "A"
    if score >= 60:
        return "B"
    if score >= 45:
        return "C"
    if score >= 30:
        return "D"
    return "E"


def run(nodes, alive=None):
    """nodes: [{name, ip, country}]; alive: {name: delay_ms}. Returns report dict."""
    alive = alive or {}
    ips = sorted({n["ip"] for n in nodes if n.get("ip")})
    cache = _load_json(CACHE_PATH, {})
    if not isinstance(cache, dict):
        cache = {}
    errors = {}
    refresh_cache(ips, cache, errors)
    _atomic_json(CACHE_PATH, cache)

    build_verdicts = _load_build_verdicts()
    state_meta = _load_state_meta()
    net24 = collections.Counter(
        str(ipaddress.ip_address(n["ip"]).exploded).rsplit(".", 1)[0]
        for n in nodes if n.get("ip") and _is_v4(n["ip"])
    )

    rows = []
    for n in nodes:
        ip = n.get("ip") or ""
        ent = cache.get(ip, {})
        src = ent.get("src") or {}
        sc, sig, det = score_ip(ip, src, build_verdicts.get(ip),
                                state_meta.get(ip, {}), net24.get(ip.rsplit(".", 1)[0], 1))
        rows.append({
            "name": n["name"], "ip": ip, "country": n.get("country", ""),
            "alive": n["name"] in alive, "delay_ms": alive.get(n["name"], 0),
            "score": sc, "tier": tier(sc), "signals": sig, "details": det,
        })

    scored = [r for r in rows if r["score"] is not None]
    def alive_rate(pred):
        sub = [r for r in rows if pred(r)]
        sc = [r["score"] for r in sub if r["score"] is not None]
        return {"n": len(sub), "alive": sum(1 for r in sub if r["alive"]),
                "avg_score": round(sum(sc) / len(sc), 1) if sc else None}

    dist = dict(sorted(collections.Counter(r["tier"] for r in rows).items()))
    by_country = {}
    for r in rows:
        c = r["country"]
        by_country.setdefault(c, {"n": 0, "alive": 0, "scores": []})
        by_country[c]["n"] += 1
        by_country[c]["alive"] += int(r["alive"])
        if r["score"] is not None:
            by_country[c]["scores"].append(r["score"])
    for c, v in by_country.items():
        v["avg_score"] = round(sum(v["scores"]) / len(v["scores"]), 1) if v["scores"] else None
        del v["scores"]

    summary = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "nodes": len(rows), "alive": len(alive), "scored": len(scored),
        "avg_score": round(sum(r["score"] for r in scored) / len(scored), 1) if scored else None,
        "tiers": dist,
        "signal_counts": dict(sorted(collections.Counter(
            s for r in rows for s in r["signals"]).items())),
        "source_errors": errors,
        "by_country": by_country,
        "alive_by_tier": {t: alive_rate(lambda r, t=t: r["tier"] == t)
                          for t in ["A", "B", "C", "D", "E", "?"]},
        "alive_by_hosting": {
            "hosting": alive_rate(lambda r: "hosting" in r["signals"]),
            "non_hosting": alive_rate(lambda r: "hosting" not in r["signals"]),
        },
    }
    report = {"summary": summary, "nodes": rows}
    _atomic_json(REPORT_PATH, report)
    with HISTORY_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(summary, ensure_ascii=False, separators=(",", ":")) + "\n")
    return report


def _is_v4(ip):
    try:
        return ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


def log_summary(report):
    s = report["summary"]
    tiers = " ".join("%s:%d" % (k, v) for k, v in s["tiers"].items())
    sigs = " ".join("%s:%d" % (k, v) for k, v in s["signal_counts"].items())
    print("[%s] ip-quality: nodes=%d alive=%d scored=%d avg=%s tiers=[%s] signals=[%s] errs=%s"
          % (s["ts"], s["nodes"], s["alive"], s["scored"], s["avg_score"],
             tiers, sigs, s["source_errors"]), flush=True)
