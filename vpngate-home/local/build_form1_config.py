#!/usr/bin/env python3
"""Build form-1 (airport/front merge) config: altaresb WS front + VPN Gate TCP pool.

Proxy groups: 自动切换-JP (JP nodes), 自动切换-KR (KR nodes), other (all non-JP/KR
country nodes), 自动切换 (fallback over those + REJECT), 节点选择 (select).
"""
import json
import pathlib
import re

BASE = pathlib.Path(__file__).resolve().parent
POOL = BASE / "vpngate-jp-kr.yaml"
OUT = BASE / "vpngate-form1-config.yaml"
FRONT_JSON = BASE / "front-node.json"
TEST_URL = "http://www.gstatic.com/generate_204"

# Fallback values if front-node.json is absent. When present (written by
# refresh_form1.py from the altaresb subscription), it always wins.
DEFAULT_FRONT = {
    "server": "cdns.doon.eu.org",
    "sni": "altaresb.chataifree.eu.org",
    "uuid": "0ef4cec9-5293-413f-8900-571e80ef0c0d",
    "path": "/fengyue-vl",
}


def load_front():
    if FRONT_JSON.exists():
        d = json.loads(FRONT_JSON.read_text(encoding="utf-8"))
        for k in ("server", "sni", "uuid", "path"):
            if not d.get(k):
                raise SystemExit(f"front-node.json 缺少字段 {k}，请重跑 refresh_form1.py")
        return d
    return dict(DEFAULT_FRONT)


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
        raise SystemExit("池内没有可用节点")
    groups += _group("自动切换", "fallback", auto + ["REJECT"])
    groups += _group("节点选择", "select", ["自动切换"] + auto + names)
    return groups, len(jp), len(kr), other


def build():
    front = load_front()
    FRONT_SERVER = front["server"]
    FRONT_SNI = front["sni"]
    FRONT_UUID = front["uuid"]
    FRONT_PATH = front["path"]
    lines = POOL.read_text(encoding="utf-8").splitlines()
    front_block = [
        '- name: "FRONT"',
        "  type: vless",
        f"  server: {FRONT_SERVER}",
        "  port: 443",
        f'  uuid: "{FRONT_UUID}"',
        "  tls: true",
        f"  servername: {FRONT_SNI}",
        "  network: ws",
        "  udp: false",
        "  ws-opts:",
        f"    path: {FRONT_PATH}",
        "    headers:",
        f"      Host: {FRONT_SNI}",
    ]
    try:
        proxies_idx = next(i for i, l in enumerate(lines) if l == "proxies:")
    except StopIteration:
        raise SystemExit("未找到顶层 proxies:")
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
            raise SystemExit("解析节点名失败: " + entry[0])
        names.append(m.group(1))
        if any("dialer-proxy:" in l for l in entry):
            merged.append(entry)
            continue
        if "type: openvpn" not in "\n".join(entry):
            raise SystemExit("非 openvpn 节点，拒绝盲目追加 dialer-proxy: " + entry[0])
        if "proto: udp" in "\n".join(entry):
            raise SystemExit("池内混有 UDP 节点，需重跑 --tcp-only: " + entry[0])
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
    OUT.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    # Self-check
    groups_text = "\n".join(out_lines[groups_idx:])
    assert '"FRONT"' not in groups_text, "FRONT 不应出现在任何 proxy-groups"
    dialer_count = sum(1 for l in out_lines if 'dialer-proxy: "FRONT"' in l)
    ovpn_count = sum(1 for l in out_lines if "    type: openvpn" in l)
    assert dialer_count == ovpn_count, f"dialer-proxy {dialer_count} != openvpn {ovpn_count}"
    assert n_jp + n_kr + len(other) == len(names), "节点分组划分不一致"
    print(f"OK: {OUT.name} | openvpn={ovpn_count} | dialer-proxy={dialer_count} | "
          f"JP={n_jp} KR={n_kr} other={len(other)}"
          + (f" [{','.join(other)}]" if other else "")
          + f" | FRONT=altaresb/{FRONT_PATH}")


if __name__ == "__main__":
    build()
