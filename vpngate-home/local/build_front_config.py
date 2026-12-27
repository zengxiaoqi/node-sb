#!/usr/bin/env python3
"""Merge the FRONT Worker proxy into a generated VPN Gate pool config."""
import pathlib
import re
import sys

BASE = pathlib.Path(__file__).resolve().parent
POOL = BASE / "vpngate-jp-kr.yaml"
UUID_FILE = BASE / "front-uuid.txt"
OUT = BASE / "vpngate-front-config.yaml"
DOMAIN = "front.chataifree.eu.org"


def build():
    uid = UUID_FILE.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uid):
        raise SystemExit("front-uuid.txt 内容不是合法 UUID")
    lines = POOL.read_text(encoding="utf-8").splitlines()
    front_block = [
        '- name: "FRONT"',
        "  type: vless",
        f"  server: {DOMAIN}",
        "  port: 443",
        f'  uuid: "{uid}"',
        "  tls: true",
        f"  servername: {DOMAIN}",
        "  network: ws",
        "  udp: false",
        "  ws-opts:",
        "    path: /",
        "    headers:",
        f"      Host: {DOMAIN}",
    ]
    try:
        proxies_idx = next(i for i, l in enumerate(lines) if l == "proxies:")
    except StopIteration:
        raise SystemExit("未找到顶层 proxies:")
    end_idx = next(i for i in range(proxies_idx + 1, len(lines))
                   if lines[i] and not lines[i].startswith((" ", "\t")))

    # Split proxy entries by top-level list item under proxies: (two-space indent)
    body = lines[proxies_idx + 1:end_idx]
    entries = []
    cur = []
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
        name = entry[0]
        if any("dialer-proxy:" in l for l in entry):
            merged.append(entry)
            continue
        if "type: openvpn" not in "\n".join(entry):
            raise SystemExit("非 openvpn 节点，拒绝盲目追加 dialer-proxy: " + name)
        entry.append('    dialer-proxy: "FRONT"')
        merged.append(entry)

    out_lines = (lines[:proxies_idx + 1]
                 + ["  " + l for l in front_block]
                 + [l for e in merged for l in e]
                 + lines[end_idx:])
    OUT.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    # Self-check
    groups_text = "\n".join(out_lines[next(i for i, l in enumerate(out_lines)
                                            if l == "proxy-groups:"):])
    assert '"FRONT"' not in groups_text, "FRONT 不应出现在任何 proxy-groups"
    dialer_count = sum(1 for l in out_lines if 'dialer-proxy: "FRONT"' in l)
    ovpn_count = sum(1 for l in out_lines if "    type: openvpn" in l)
    assert dialer_count == ovpn_count, f"dialer-proxy {dialer_count} != openvpn {ovpn_count}"
    print(f"OK: {OUT.name} | openvpn={ovpn_count} | dialer-proxy={dialer_count} | FRONT 仅作 dialer-proxy")


if __name__ == "__main__":
    build()
