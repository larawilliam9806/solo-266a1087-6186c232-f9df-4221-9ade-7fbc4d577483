# 内网 DNS 转发演示（FastAPI + dnslib）

一个面向运维场景的 DNS 小工具：网页上维护 **后缀 → 上游** 规则，试查 A 记录，
页面展示应答地址或 NXDOMAIN、命中的上游以及缓存命中情况。配套两个本地上游，
一条 `docker compose up` 即可启动整套环境。其中 **upstream-a 是主上游**
（从挂载的本地区文件读取固定测试区，经 TCP AXFR 多消息传区），
**upstream-b 是备上游**（持有“在用区”并给权威应答，网页可发起整区刷新、
查看在用序列号，并可绕开转发缓存直查它的 A 记录）。

## 备上游整区刷新（AXFR）

固定测试区为 `corp.local`，区文件在 [`zones/test.zone`](zones/test.zone)：

- **主上游 upstream-a**：每次收到 AXFR（以及每次普通查询）都重新读区文件，
  因此直接改宿主机上的 `zones/test.zone`（改 serial、增删 A）后，
  下一次刷新立即生效，无需重建镜像。AXFR 默认每条 DNS 消息只放 1 条 RR
  （`AXFR_CHUNK_SIZE` 可调），整区传送天然跨多条 TCP DNS 消息。
- **备上游 upstream-b**：
  - 初始 **无副本**，网页状态显示“无副本”，DNS 对该区回 `SERVFAIL`（区外名字仍走 mock 派生应答）；
  - 刷新时通过 TCP AXFR 收齐整区，按 TCP 2 字节长度前缀重组任意多条消息；
  - 只有校验 **第一条和最后一条都是 `corp.local` 的 SOA、且内容完全一致**
    （owner/mname/rname/五段 times/TTL/CLASS）后，才把新快照整体切换为“在用区”；
  - **传送期间 DNS 照常由旧区权威应答**（不可变快照 + 引用原子切换）；
  - 传送中断、超时、首尾 SOA 缺失/不一致 → 本次失败，**继续沿用旧区**；
  - **刷新可重叠**：每次刷新独立收区，收齐后不必等待其他传送，立刻进入短临界区，
    以 **启用那一刻的在用序列号** 为基准决定是否换区；
  - 序列号按 **RFC 1982 的 32 位循环序号** 比较（`dns_forwarder/rfc1982.py` /
    `serial_relation`）：只启用明确更新的副本；**相同**、或 **恰差半圈（2³¹）**
    （比较未定义）时一律沿用在用副本。
- **网页**：顶部“备上游整区刷新”面板可一键刷新、查看结果原因、在用序列号 / 无副本、
  在途刷新数和当前在用 A 记录；旁边的“直查备上游 A”直接发 DNS 到 upstream-b，
  **完全不经过转发解析器和 TTL 缓存**，并显示 AA 权威标志。

### 不启动 Docker 的本地端到端验证

```bash
pip install -r requirements.txt pytest httpx

# 主上游（终端 1）
ROLE=primary DNS_PORT=5353 CONTROL_PORT=18081 BIND_ADDR=127.0.0.1 \
  ZONE_FILE=$PWD/zones/test.zone AXFR_CHUNK_SIZE=1 \
  python -m mock_upstream.server

# 备上游（终端 2）
ROLE=secondary DNS_PORT=5354 CONTROL_PORT=18082 BIND_ADDR=127.0.0.1 \
  PRIMARY_HOST=127.0.0.1 PRIMARY_DNS_PORT=5353 ZONE_NAME=corp.local \
  python -m mock_upstream.server

curl -X POST http://127.0.0.1:18082/zone/refresh
curl http://127.0.0.1:18082/zone/status
```

## 功能与语义

| 需求 | 实现方式 |
| --- | --- |
| 最长后缀匹配选上游 | `RuleStore.match()`，空后缀 `*` 为默认规则，始终兜底 |
| TTL 缓存地址 | A 记录取应答 RR 的最小 TTL（RFC 2181），惰性过期 |
| TTL 缓存 NXDOMAIN | 取权威区 SOA 的 MINIMUM（且不超过 SOA 自身 TTL，RFC 2308）；无 SOA 时兜底 30s；NODATA 同样否定缓存 |
| 改规则只清受影响缓存 | 比对改动前后每个缓存域名的**有效上游**，只剔除真正换了上游的条目 |
| 等待期间可改规则、可查别的域名 | 阻塞 UDP 查询放线程池（`run_in_executor`），事件循环不阻塞 |
| 等待期间规则变过（含改回原样）则丢弃旧回包 | 每个后缀带单调递增版本号；回包后 `is_stale()` 校验，陈旧即丢弃并按现行规则重查，且绝不写缓存 |
| 可调答复延迟的本地上游 | mock 上游带 HTTP 控制口 `GET/POST /delay`，页面直接调 |

### 陈旧回包判定（关键设计）

每条规则后缀持有一个 **version**，仅当该后缀的上游**真实变更**时 +1（新建、改上游、
删除均算；指向同一上游的重复保存不产生任何变化）。删除后缀时保留版本墓碑，
删了又建回版本继续递增。查询发出时记录 `(命中后缀, version)`，回包后：

1. 该后缀已不存在或版本对不上 → 陈旧；
2. 重新做最长匹配，命中的后缀变了（中途插入/删除了更长规则）→ 陈旧。

因此"改到 B 又改回 A"时版本号已递增，A 的旧回包照样作废，保证结果只来自现行规则。

## 目录结构

```
dns_forwarder/
  main.py        FastAPI 入口（页面 + 规则/上游/缓存/解析/整区同步 API）
  rules.py       规则表：最长匹配、版本号、陈旧判定
  cache.py       TTL 缓存（正向 + 否定）、惰性过期、精确剔除
  resolver.py    异步解析编排：线程池查询、陈旧丢弃重查
  dns_query.py   dnslib UDP/TCP 查询、RCODE/TTL/AA 解析
  zone_transfer.py  32 位循环序列号、区模型/区文件、TCP AXFR 收发与首尾 SOA 校验、
                    SecondaryZone 在用区与可重叠刷新、主 AXFR TCP 服务、权威 Resolver
  rfc1982.py     循环序列号工具的兼容入口（规范实现在 zone_transfer.py）
  upstream.py    上游注册表与延迟控制口客户端
  static/index.html  单页前端（无构建步骤）
zones/test.zone  固定测试区（主上游每次 AXFR 重新读取，compose 挂载 ./zones）
mock_upstream/
  server.py      三种角色：mock（默认）/ primary（区文件 + AXFR）/ secondary（在用区权威）
tests/           79 个 pytest 用例（规则/缓存/TTL/陈旧丢弃/精确清缓存/API/
                 循环序列号/AXFR 多消息/首尾 SOA/重叠刷新/换区与删记录）
docker-compose.yml
Dockerfile
```

## 启动

### Docker Compose（推荐）

```bash
docker compose up --build
# 页面：http://localhost:8000
# 上游 A（主）控制口：localhost:8301 ，上游 B（备）控制口：localhost:8302
# 上游 DNS（可选调试）：A=localhost:5301/udp+tcp，B=localhost:5302/udp+tcp
#
# 命令行触发整区刷新 / 查看状态：
curl -X POST http://localhost:8000/api/zone/refresh
curl http://localhost:8000/api/zone/status
curl "http://localhost:8000/api/zone/query?name=git.corp.local"   # 绕开缓存直查备上游
# 也可直接打备上游控制口：
curl -X POST http://localhost:8302/zone/refresh
```

改 `zones/test.zone` 后（例如把 serial 加一、删掉某条 A），到网页点
“从主上游刷新整区”，或 `POST /api/zone/refresh`，即可看到新序列号与记录变化。

### 本地直接运行

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# 两个 mock 上游（各开一个终端）
UPSTREAM_ID=upstream-a IP_BASE=10  python -m mock_upstream.server
UPSTREAM_ID=upstream-b IP_BASE=172 python -m mock_upstream.server

# Web 服务（第三个终端）
UPSTREAM1_HOST=127.0.0.1 UPSTREAM1_DNS_PORT=53 UPSTREAM1_CONTROL_PORT=8080 \
UPSTREAM2_HOST=127.0.0.1 UPSTREAM2_DNS_PORT=53 UPSTREAM2_CONTROL_PORT=8080 \
uvicorn dns_forwarder.main:app --port 8000
```

> 本地裸跑时两个上游不能占用同一组端口，可用 `DNS_PORT` / `CONTROL_PORT`
> 环境变量错开，并相应调整 Web 侧的 `UPSTREAM*_*_PORT`。

## 页面操作说明

1. **上游与延迟**：给 upstream-a / upstream-b 设置答复延迟（0–30 秒，支持小数）；
2. **后缀规则**：输入后缀（留空表示默认规则）选择上游后保存，可删除非默认规则，
   保存后提示本次精确清除了哪些域名的缓存；
3. **试查 A 记录**：普通域名返回 A 记录，`nx.` 开头的域名 mock 上游回 NXDOMAIN。
   结果区显示状态、地址、命中上游与后缀、缓存命中/回源、TTL 与剩余时间、耗时，
   以及等待期间被丢弃的陈旧回包数量；
4. **缓存**：每 3 秒自动刷新，展示 TTL 倒计时进度条，可手动清空。

## HTTP API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/upstreams` | 上游列表及当前延迟 |
| GET/POST | `/api/upstreams/{id}/delay` | 读取/设置答复延迟 |
| GET | `/api/rules` | 规则列表（含版本号） |
| PUT | `/api/rules` | 新增/修改规则，返回精确剔除的缓存域名 |
| DELETE | `/api/rules?suffix=` | 删除非默认规则 |
| GET | `/api/resolve?name=` | 试查 A 记录（走规则 + TTL 缓存） |
| POST/GET | `/api/zone/refresh` | 备上游整区 AXFR 刷新；可带 `primary_host`/`primary_port`/`zone` 临时指定主上游 |
| GET | `/api/zone/status` | 副本状态：`has_replica`、在用 `serial`/`in_use_serial`、A 记录、最近结果、在途刷新数 |
| GET | `/api/zone/lookup?name=` | 直接从 Web 进程内在用区查权威 A（无副本时 `NO_REPLICA`） |
| GET | `/api/zone/query?name=` | **绕开转发缓存**直接 DNS 查询备上游 A，返回地址/TTL/AA 标志 |
| GET | `/api/upstreams/{id}/query?name=` | 同上，指定任意注册上游直查 |
| GET | `/api/cache` | 缓存条目与统计 |
| DELETE | `/api/cache` | 清空缓存 |

> 整区接口另提供常见路径别名：`/api/secondary/refresh|status|query`、
> `/api/zones/...`、`/api/replica/...`、`/api/direct-query`、`/api/axfr` 等。
> compose 中 Web 的刷新/状态通过 `SECONDARY_CONTROL_URL` 代理给备上游控制口
> （`POST/GET :8080/zone/refresh`、`GET :8080/zone/status`），由真正对外权威应答的
> upstream-b 换区；未配置该变量时由 Web 进程内的 `SecondaryZone` 直接 AXFR。

## 测试

```bash
pip install pytest httpx
pytest
```

重点用例：

- `test_stale_reply_discarded_when_rule_changes_midflight`：在途改规则，旧回包丢弃、按新规则重查；
- `test_change_back_still_discards_old_reply`：改过去又改回，旧回包仍作废；
- `test_longer_suffix_inserted_midflight`：在途插入更长后缀规则触发重选上游；
- `test_concurrent_queries_and_edits_do_not_block_each_other`：慢查询在途时 API 不阻塞；
- `test_rule_change_evicts_only_affected_domains`：只清实际换了上游的域名缓存；
- `test_nxdomain_cached_with_soa_minimum_ttl`：NXDOMAIN 按 SOA MINIMUM 否定缓存。
