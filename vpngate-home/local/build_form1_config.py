#!/usr/bin/env python3
"""Build form-1 (airport/front merge) config: altaresb WS front + VPN Gate TCP pool."""
import json
import pathlib

BASE = pathlib.Path(__file__).resolve().parent
POOL = BASE / "vpngate-jp-kr.yaml"
OUT = BASE / "vpngate-form1-config.yaml"
FRONT_JSON = BASE / "front-node.json"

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


def _with_urltest_timeout(lines):
    """Add timeout: 8000 to every url-test group that lacks an explicit timeout."""
    out = []
    for line in lines:
        out.append(line)
        if line.strip() == "type: url-test":
            indent = line[: len(line) - len(line.lstrip())]
            out.append(indent + "timeout: 8000")
    return out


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

    merged = []
    for entry in entries:
        if any("dialer-proxy:" in l for l in entry):
            merged.append(entry)
            continue
        if "type: openvpn" not in "\n".join(entry):
            raise SystemExit("非 openvpn 节点，拒绝盲目追加 dialer-proxy: " + entry[0])
        if "proto: udp" in "\n".join(entry):
            raise SystemExit("池内混有 UDP 节点，需重跑 --tcp-only: " + entry[0])
        entry.append('    dialer-proxy: "FRONT"')
        merged.append(entry)

    # OpenVPN-over-FRONT handshakes take 3-7s; default 5s url-test timeout marks most nodes dead.
    out_lines = (lines[:proxies_idx + 1]
                 + ["  " + l for l in front_block]
                 + [l for e in merged for l in e]
                 + lines[end_idx:])
    out_lines = _with_urltest_timeout(out_lines)
    OUT.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    # Self-check
    groups_idx = next(i for i, l in enumerate(out_lines) if l == "proxy-groups:")
    groups_text = "\n".join(out_lines[groups_idx:])
    assert '"FRONT"' not in groups_text, "FRONT 不应出现在任何 proxy-groups"
    dialer_count = sum(1 for l in out_lines if 'dialer-proxy: "FRONT"' in l)
    ovpn_count = sum(1 for l in out_lines if "    type: openvpn" in l)
    assert dialer_count == ovpn_count, f"dialer-proxy {dialer_count} != openvpn {ovpn_count}"
    print(f"OK: {OUT.name} | openvpn={ovpn_count} | dialer-proxy={dialer_count} | FRONT=altaresb/{FRONT_PATH}")


if __name__ == "__main__":
    build()
