# vpngate-home

node-sb 的家宽节点扩展：用 VPN Gate（TCP）家宽出口池作为节点，所有家宽节点经 FRONT（自建进站）作 `dialer-proxy` 出网。

代理组：`自动切换-JP`（JP 节点）、`自动切换-KR`（KR 节点）、`other`（其余所有国家/地区的节点合并成一组）、`自动切换`（fallback：以上三组 + REJECT）、`节点选择`（select）。
刷新时自动抓 VPN Gate 实时清单发现 JP/KR 以外的国家码并建池，`other` 组随之增减（当前源里出现过 TH/RO/US/GB/MY/VN/TW 等单节点小池）。
规则固定为 `DOMAIN-SUFFIX,chataifree.eu.org,DIRECT` + `MATCH,节点选择`：让订阅/面板域名直连，避免客户端开着 TUN/系统代理时更新自己的订阅被绕进代理链（节点全挂时更新会报 TLS/证书拦截错误）。
原样放在工作区里的两份代码，现统一收进 node-sb 仓库。

## 目录

### `altare/` —— 部署在 Altare 沙箱（`ssh altare-nodesb`）

远端路径 `/root/hb/`，由 `/root/nsb-up.sh`（`*/5 * * * *`）触发：

| 文件 | 远端位置 / 用途 |
|---|---|
| `refresh_hb.py` | `/root/hb/refresh_hb.py`：从本机 `http://127.0.0.1:3000/sub` 解析 FRONT → 发现非 JP/KR 国家 → 跑 `build_clash.py --country JP,KR,... --tcp-only` 重建池 → 合并 `dialer-proxy: FRONT` 并重写 proxy-groups（含 `other` 组）→ 原子写 `/root/world/hb-sub.yaml` |
| `ensure.sh` | `/root/hb/ensure.sh`：12h TTL（`HB_TTL` 可调），过期且无刷新进程时后台启动上一项；`pgrep` 锚定 `^python3 /root/hb/refresh_hb\.py` |
| `build_clash.py` | `/root/hb/build_clash.py`：VPN Gate 家宽池生成（纯标准库，来自 `vpngate-auto-sub`） |
| `index.js.new` / `index.js.orig` | 远端 `/root/node-sb/index.js` 补丁后 / 原始备份；补丁为新增分支 `else if (url === SUB_PATH + '-clash')` 读 `hb-sub.yaml`（503 兜底） |
| `nsb-up.sh.new` / `nsb-up.sh.orig` | 远端 `/root/nsb-up.sh` 补丁后 / 原始备份；补丁为 exec 启动前挂 `bash /root/hb/ensure.sh` |

订阅：

- `https://altaresb.chataifree.eu.org/sub-clash` → Clash YAML（FRONT + JP/KR + other 家宽池）
- `https://altaresb.chataifree.eu.org/sub` → 原 node-sb base64 订阅，未改动

部署/重建沙箱时：把 `refresh_hb.py`、`ensure.sh`、`build_clash.py` 传到 `/root/hb/`，`index.js.new` → `/root/node-sb/index.js`，`nsb-up.sh.new` → `/root/nsb-up.sh`（保留 `.orig` 备份）。

### `local/` —— 本地 Windows 端形态一（不依赖沙箱的合并配置）

| 文件 | 用途 |
|---|---|
| `refresh_form1.py` | 一键刷新：拉 `https://altaresb.chataifree.eu.org/sub` 解析 FRONT → 重建 `vpngate-jp-kr.yaml` → 合并出 `vpngate-form1-config.yaml`（代理顺序 `VPG_PROXY` → 10808 → 50081 → 直连） |
| `build_form1_config.py` | 只做合并：FRONT（优先读 `front-node.json`）+ 家宽节点 `dialer-proxy: FRONT`，重建代理组（JP/KR/other）并设 `timeout: 12000`、`interval: 300`、`lazy: true`、204 探测 |
| `front-node.json` | 当前 FRONT 参数缓存（每次刷新自动重写） |
| `vpngate-jp-kr.yaml` / `vpngate-form1-config.yaml` | 家宽池 / 最终 Clash 配置（生成物） |
| `vpngate-auto-sub-main/` | 上游源码（`build_clash.py` 出处）、`README.md` 等 |

## 备注

- `local/` 里 `build_front_config.py`、`deploy_front.py`、`front-uuid.txt`、`worker-front-ready.js`、`vpngate-front-config.yaml`、`build.log`、`vpngate-jp-kr.yaml.state.json` 属形态四（CF Worker 前置）遗留，用户 CF 账号被 abuse 缓解下线 Worker，已弃用待删。
