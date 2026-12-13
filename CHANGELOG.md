# 更新日志

本项目的所有重要变更都记录在此文件。

**版本号规则**:末位 +1,逢十进位 —— `1.0.0 → 1.0.1 → … → 1.0.9 → 1.1.0 → … → 1.9.9 → 2.0.0`。
当前版本见仓库根目录 [`VERSION`](VERSION),每次发布对应同名 git tag `vX.Y.Z`。

## [1.0.8] - 2026-12-13

### 变更（重大）
- **存储层从 SQLite 全面迁移到 MongoDB**(官方 `go.mongodb.org/mongo-driver/v2`)。移除 `modernc.org/sqlite` 及其整条依赖链;新增 `PALOG_MONGO_*` 环境变量配置连接 URI/库名/集合名/池大小/TTL 天数,启动时 `Ping` 验证、`Disconnect` 优雅关闭。
- **API 契约零改动**:24 条路由、请求参数与返回 JSON 结构完全不变。日志/用户/设备 `id` 仍为**自增 int64 JSON number**——由 `counters` 集合 `$inc` **批量发号**(每 100 条一次),对外不暴露 ObjectId;时间字段在 BSON 中为 ISODate、JSON 中仍为 Unix 秒(`UnixSeconds` 自定义类型)。
- **TTL 自动过期**:`logs.ts` 单字段 TTL 索引,`expireAfterSeconds` = 数据保留天数 × 86400;Web 配置修改保留天数时经 `collMod` 热更新。另有 `sessions.expires` TTL=0 索引自动清理过期令牌。
- **复合索引**:启动时幂等创建 `{ts,-id}`、`{device,ts}`、`{kind,ts}`、`{src_ip,ts}`、`{dst_ip,ts}`、`{domain,ts}`、`{appid,ts}`、`{device,kind,ts}` 与全文索引;用户/设备/会话唯一索引。
- **批量写入**:`InsertBatch` 改为 `InsertMany`,配合 counters 批量发号,规避全局发号热点。
- **预聚合保留**:`agg_hour`/`agg_dim`/`rollup_state` 映射为 MongoDB 集合,通过 `$inc` + upsert 幂等推进;`rollup_state` 为单文档。
- **磁盘配额**:`ApplyDiskQuota` 按 `_id` 从 oldest 删除,检查 `PALOG_MONGO_DATA_DIR` 所在文件系统,不再依赖 WAL checkpoint。
- 新增 `docker-compose.yml`(本地 MongoDB 8.0)与 `.env.example`。
- 新增一次性迁移工具 `tools/migrate_sqlite_to_mongo`(独立 Go module):分批复制历史日志并**保留原整数 id**,同步迁移配置与设备,自动推进 `counters.next`。
- 文档全面更新:README 架构/快速开始/部署/FAQ、`docs/API.md` 数据模型与索引说明。
- `main.go`:`-db` 废弃为 no-op(兼容旧 systemd),`Warmup` goroutine 移除(MongoDB 自管缓存)。

### 测试
- store/api/receiver 测试改为连接 `PALOG_MONGO_TEST_URI` 的隔离数据库;未设置时自动跳过,保证 `go test ./...` 在任意环境可运行。
- `go build ./...`、`go vet ./...` 通过。

## [1.0.7] - 2026-12-05

### 新增
- **磁盘占用阈值保护**:「系统管理 → 服务配置」新增「磁盘占用阈值(%)」配置项(`disk_threshold_pct`)。`0` = 禁用(默认);填入 `1-99` 后后台每 5 分钟检查一次数据库所在文件系统,一旦占用超过阈值即按日志 `id` 从 oldest 开始删除(并同步清理空桶的 `agg_hour` / `agg_dim`),再截断 WAL。SQLite 删除后页会被 freelist 复用,**主数据库文件不会自动缩小**——该功能的定位是**阻止数据库继续膨胀、避免写满磁盘**,而非立即释放已有空间;如需立即回收主文件体积,需离线执行 `VACUUM`。
- `POST /api/maintenance/disk`:手动触发一次磁盘检查,返回 `{"usage_pct","threshold_pct","deleted","enabled"}`。
- `store.Config` 新增 `DiskThresholdPct` 字段;`GetConfig` / `SetConfig` 同步持久化;`handleConfigPut` 对缺失该键的部分 PUT 自动沿用旧值(因为 `0` 是合法「禁用」值)。

### 变更
- 「立即执行保留期清理」按钮旁新增「检查磁盘并清理」按钮(`#c-disk-clean`),点击后 toast 当前占用百分比、阈值与删除条数;阈值未配置时给出明确提示。
- `cmd/server/main.go` 新增 5 分钟磁盘巡检 goroutine,每次 tick 重新 `GetConfig` 读取阈值,因此**配置热生效,无需重启服务**。

### 测试
- `internal/store`: 新增 `TestDiskThresholdConfig`(配置 0/85 双向往返 + 0 不被误判为「未设置」)、`TestDiskUsagePct`、`TestPruneOldest`、`TestPruneOldestPrunesOnlyEmptyRollupBuckets`、`TestApplyDiskQuotaDisabledDoesNotDelete`、`TestApplyDiskQuotaOverThresholdPrunesOldest`。
- `internal/api`: 新增 `TestDiskCleanupApi` 覆盖「阈值 0 不删除」与「阈值 1 清空种子行」两种形态。

## [1.0.6] - 2026-10-18

### 修复
- **「系统概况 → 流量概况」上下行流量装反**。PNB 会话字段 `bytesIn` 实为**源→目的**方向、`bytesOut` 实为**目的→源**方向(经 DNS「响应必大于查询」的物理铁律实测确认),而前端却把 `bytes_out` 当作上行(流出)、`bytes_in` 当作下行(流入),导致占绝大多数(约 94%)的「内网发起」会话上下行完全颠倒——表面上办公网上传(980GB)反超下载(494GB)。现将呈现层的方向归属改正:**上行(流出)= `bytes_in`,下行(流入)= `bytes_out`**;详情抽屉的字节方向、日志审计表的「流入/流出」列(改为「上行/下行」)一并修正。**仅改前端呈现**,数据库存储语义与全部历史数据不变。
- `docs/PROTOCOL.md` 补充 `bytesIn/bytesOut` 的方向语义(以会话首包方向为准),避免再次误读为「内网流入/流出」。

## [1.0.5] - 2026-10-17

### 新增
- **设备管理:设备在线状态灯**。设备列表在「名称」与「端口」之间新增「在线」列——绿色 = 最近 60 秒内收到过该设备的数据;红色 = 60 秒内无数据(设备可能已掉线);灰色 = 设备已禁用(不监听端口,属正常状态,不用红色误报);悬停显示「最后数据 N 秒前」。前端每 30 秒刷新一次,且只在「设备管理」子页可见时轮询。

### 变更
- receiver 为每个设备监听器记录**最近一次收到数据的时间**(`Listener.LastRecv`,原子读写),`GET /api/health` 的 `listeners` 与 `GET /api/devices` 均可见;`Active` 只表示「socket 已绑定」,`LastRecv` 才表示「仍在发数据」——两者含义不同,不可混用。
- `GET /api/devices` 新增 `online` / `last_recv` 字段,且**仅对调用者范围内的设备返回**;范围外设备仍只返回 `id` / `name` / `enabled`(与既有「不暴露端口」的策略一致)。

## [1.0.4] - 2026-10-17

### 修复
- **长窗口实际没有走预聚合**:1.0.3 的完整性判据要求「整个整点区间都落后折叠前沿至少 1 小时」,而「最近 7 天 / 30 天」的窗口末尾必然是当前时刻——最后一个整点(上一个小时)距前沿不足 1 小时,于是整个窗口被判为「不可用」而**整体回退到原始查询**,预聚合形同虚设。现改为**裁剪**而不是拒绝:把落在信任边界之外(临近折叠前沿,或低于 `MIN(hour)` 下界)的小时交还给原始查询,只把可证明完整的整点小时交给预聚合(`clipRollupWindow`、`rollupWindowFor`)。「最近 7 天」等请求因此仍能取得绝大部分小时的预聚合收益,仅窗口末尾约 2 小时走原始查询;两条路径在 Go 侧合并,结果不变。

### 测试
- `TestClipRollupWindow` 新增两个关键用例:`ending-at-frontier`(窗口结束于最新已折叠行——最常见的形态,必须裁剪而非拒绝)与 `floor-clips-head`(窗口起点落在最旧的小时桶,下界把首小时退回原始查询)。
- `TestOfficialStatsRollupMatchesRaw` 增加 `ending-at-frontier` 窗口,保证该形态下预聚合路径与原始路径逐字节一致。

## [1.0.3] - 2026-10-17

### 新增
- **按小时预聚合(rollup),长窗口「系统概况 / 流量分析」提速**:新增两张派生表——`agg_hour`(`小时 + 设备 + 日志类型` 的条数与上下行字节)与 `agg_dim`(`小时` 上的域名 / 源 IP / IP 排名键 / 应用 ID 取值计数),外加记录折叠进度的 `rollup_state`。后台 worker 每秒按 `logs.id` 单调推进折叠,首次启动自动回填全部历史(约 2950 万行,约 25 分钟)。`logs` 表及其 11 个索引完全不受影响,仍是唯一事实来源,rollup 可随时由 id 重放重建(`internal/store`、`cmd/server`)。
- 系统概况的 7 天 / 30 天窗口不再需要扫描上千万行:整点小时从 rollup 读取,窗口首尾不完整的小时仍走原查询,两者在 Go 侧合并。

### 变更
- rollup 只覆盖**可证明完整**的整点小时:读取前校验 `MIN(hour)` 下界(数据保留可能只部分清理最早的小时桶,使该桶计数偏高)与折叠前沿(落后最新已折叠行至少 1 小时,避免迟到/回填的行改变某个小时)。不满足条件即整个面板回退到原始查询——**启用 rollup 永远不会改变任何一个数字**。
- 数据保留清理在删除 `logs` 的同时删除对应的 `agg_hour` / `agg_dim` 桶,避免长窗口统计到已被清理的行。
- 读连接池为 `query_only`,rollup 写入一律走单写连接(`writeTx`),与接收端共用同一把写锁;折叠与 `last_id` 推进在同一事务内提交,崩溃后重放该批即可(聚合可加,故幂等)。

### 测试
- 新增 `TestSplitRollupWindow`:锁定窗口切分边界(整点 / 非整点、头 / 尾 / 整体、退化输入),要求各段恰好覆盖 `[from,to]` 且互不重叠——一个 off-by-one 就会让行在 rollup 与原查询之间错位。
- 新增 `TestOfficialStatsRollupMatchesRaw`:同一批数据在「rollup 为空」与「rollup 已折叠完」两种状态下各跑一次完整读路径,要求完整响应逐字节一致;窗口刻意**不**按整点对齐,即「小时桶无法单独回答任意秒级窗口」这一陷阱。
- 新增 `TestRollupMatchesRaw` / `TestRollupIncrementalAndIdempotent` / `TestRollupRetentionPrunesAggregates`。

## [1.0.2] - 2026-10-17

### 修复
- **系统概况 / 流量分析长窗口加载失败(`context deadline exceeded`)**:`OfficialStats` 的 8 个聚合查询原本共用同一个 15s 上下文,各查询耗时之和(12GB 库上 24h 窗口约 25s、更长窗口更久)必然超出预算,因此选择「最近 24 小时」或更长的自定义范围时整个接口返回 500。现改为每个聚合使用独立上下文并发执行(受读连接池限流,单查询 60s),24h full 从「15s 超时失败」变为约 15s 成功返回(`internal/store`)。
- **超出计算能力的窗口不再整体失败**:新增 60s 总预算,超时的面板不再让请求报错,而是返回 200 并在 `warnings` 中列出未完成项;前端提示「部分统计项超时未完成」。48h 约 38s 完整返回,72h 约 60s 返回且仅缺失 IP 排名。

### 变更
- 系统概况响应按 `device+from+to+full+rank` 缓存 30s(此前仅缓存默认空窗调用),避免 10s 自动刷新重复触发整套重查询。
- 「系统概况」增加进行中指示,并保证同一时刻只有一个刷新在飞行中,防止重查询排队叠加。

## [1.0.1] - 2026-10-17

### 新增
- 二进制内嵌发布版本号(构建时读取仓库根目录 `VERSION`);`GET /api/health` 新增 `version` 字段,控制台顶栏与「系统管理 → 运行状态」显示当前版本。
- 新增本更新日志 `CHANGELOG.md`。

## [1.0.0] - 2026-10-17

首个版本化发布,整合以下修复。

### 修复
- **接口列(iface)乱码**:部分 PNB 记录的 28 字节不透明区被误判为接口字符串,导致 `iface` 显示 `U+FFFD` 乱码。现以「接口字符集 + 源 MAC 单播位」的合理性判据区分两种记录布局(`internal/parse`,含 golden 语料与真实抓包回归测试,`a382ed7`)。
- **应用 ID 乱码**:前端以 `fetch(..., {cache:'force-cache'})` 缓存应用名字典,导致曾加载过修复前乱码字典的浏览器永久显示错误名称(如 `寰俊鑱婂ぉ` 而非 `微信聊天`)。改为 `no-store`,并让内嵌静态资源统一带 `Cache-Control: no-cache`,确保客户端内容始终与运行中的二进制一致(`90a3282`)。
- **文本字段乱码**:设备名/路径等 GBK/GB18030 字段转 UTF-8 输出,新增 `internal/xcharset`(`a3bd7e5`);并修正日志路径中 URI 编码的中文(`44b7539`)。

### 变更
- `store`:拆分读写连接池、增加单查询超时、聚合强制走 `ts` 索引、限制大表 `COUNT`(`cba9aef`)。

## 版本维护

每次更新:修改 `VERSION` → 提交 → 打 tag `vX.Y.Z` 并推送。规则为**末位 +1、逢十进位**。
