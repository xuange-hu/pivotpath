# pivotpath


[![ci](https://github.com/xuange-hu/pivotpath/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/pivotpath/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/pivotpath/releases/tag/v1)

**CyberStrikeAI 13 分钟打穿 3 台服务器,枢轴只是配置文件里的一把密钥。pivotpath 从密钥落点出发算 BFS 最短路径,告诉你哪把 key 两跳就能到核心主机。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd pivotpath
python -m pip install "pivotpath @ git+https://github.com/xuange-hu/pivotpath@v1"
python -m pivotpath --topology config/topology.json
python -m pivotpath --topology config/topology.json --format json
python -m pivotpath --topology config/topology.json --fail-on critical
```

第一条命令输出：

```text
pivotpath report
  scanned   : 2
  findings  : 4
  [critical] PV001 topology.json:1 critical asset within two hops
             evidence: secret=db_backup hops=2 to=core-db
  [critical] PV001 topology.json:2 critical asset within two hops
             evidence: secret=ci_token hops=1 to=core-db
  [high    ] PV004 topology.json:1 secret shared across hosts
             evidence: secret=db_backup hosts=['dev', 'ci']
  [high    ] PV002 topology.json:2 wildcard secret scope
             evidence: secret=ci_token scope=*
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| PV001 | critical | a leaked secret reaches a critical host in at most two hops |
| PV002 | high | secret scope contains a wildcard, so its blast radius is unbounded |
| PV003 | medium | secret reaches a host in three to four hops |
| PV004 | high | the same secret is present on more than one host |

## 设计要点

- Graph is directed: a reachable edge means the credential can move in that direction, matching real pivot chains.
- BFS is hand-written so the tool stays dependency-free and the hop count is reproducible.
- A wildcard scope is a finding even without a path, because it makes every future host implicitly reachable.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：Microsoft Threat Intelligence 记录的 ISP 入侵中,配置文件 secrets 是横向移动枢轴,13 分钟完成三台服务器 web shell。blast-radius 量静态爆炸半径,pivotpath 算可达路径。

## 许可

MIT — xuange-hu
