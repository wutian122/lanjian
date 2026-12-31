# 蓝鉴（lanjian）

> **AI 驱动的本地化代码安全审计平台**  —— 项目导入 → 规则审计 → Multi-Agent AI 分析 → Docker 沙箱验证 → 报告导出

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-v6.9.2-brightgreen.svg)](https://github.com/wutian122/lanjian/releases)
[![Docker Hub](https://img.shields.io/badge/docker-hub-2496ED?logo=docker)](https://hub.docker.com/u/wutian449)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Node 18+](https://img.shields.io/badge/node-18+-green.svg)](https://nodejs.org/)

## 核心功能

- **项目导入**：Git 仓库克隆或 ZIP 上传，支持多语言项目
- **AI 审计引擎**：LLM 驱动的 Multi-Agent 编排（Recon / Analysis / Verification）
- **审计记忆系统**：跨任务漏洞记忆 —— 新审计任务自动加载同项目历史已确认漏洞（类型 / 位置 / 验证状态），作为复查线索注入 Agent 上下文，聚焦历史问题点
- **外部工具集成**：Semgrep、Bandit、Gitleaks、npm audit、Safety、TruffleHog、OSV Scanner
- **RAG 语义检索**：tree-sitter AST 拆分 + ChromaDB 向量存储 + 7 提供商 embedding 适配
- **Docker 沙箱验证**：动态 PoC 生成 + 多语言执行环境（PHP/Python/JS/Java/Go/Ruby/Shell）
- **确定性验证证据引擎**（v5.4.0）：验证结论由运行时沙箱证据代码化推导，不信任 LLM 自述；伪造/模拟沙箱输出被识别排除；证据按 finding 强制绑定；门禁连续拒绝达上限后确定性终止
- **验证证据链根治**（v6.0.0）：失败沙箱尝试如实绑定（未复现 → not_reproducible，不再误报 needs_context）；失败标记按退出码与输出段收窄判定（exit 0 + 铁证不再被 incidental 子串误杀）；LLM 空 Final Answer 时按 finding_id 回填运行时证据；确定性沙箱执行直写证据索引；verification 会话有界（单条截断 + 历史压缩）；模板 PoC 源码断言 + 演示性证据降档 static_confirmed
- **验证完整性修复**（v6.0.1）：待验清单全量送验（不再按数量截断/不再漏掉多轮 analysis 早期发现）；verification 交接用全量发现（含轮次耗尽与验证门禁双路径程序化补验，杜绝全量零证据收尾）；验证器（预生成模板 PoC）正则转义修复 + 崩溃分档（`poc_error` → needs_context 注明，不冒充未复现）；模板演示确认挂源码 sink 断言（无对应 sink 不确认，收敛假阳性）；static_confirmed 必须有沙箱证据才计入验证门禁；证据摘要保尾 + 去重证据优先
- **验证引擎 PoC 质量修复**（v6.2.0）：预生成 PoC 检测 pattern 按目标文件语言分流（Java 反序列化识别 ObjectInputStream/readObject，不再用 Python pattern grep 空转误判未复现）；确定性沙箱执行发射 sandbox_start/sandbox_result 事件（前端可见 PoC 命令与退出码）；理论风险 finding（缺精确定位但 confidence≥0.7 且有描述）保留落库不再整条消失；运行时沙箱证据三级兜底绑定（路径后缀+漏洞类型组合，修复 Tribes 类证据丢失）
- **验证模板覆盖补全**（v6.2.1）：修复 command_injection 模板缩进 bug（PoC 不再崩溃）；扩展 xxe/other 等类型语言 sink 检测（WebDAV XXE/WebSocket CSWSH 不再空转）；default 模板输出 STATIC_CONFIRMED/NO_SINK 判定；poc_error 识别 IndentationError（崩溃正确分档 needs_context）
- **验证过程四缺陷修复**（v6.2.2）：空 file_path 崩溃防御；铁证匹配丢弃修复；证据绑定 ID 回填；SSRF 死循环修复
- **语言 sink pattern 正则转义**（v6.2.3）：path_traversal/command_injection 模板未转义括号致 re.error 崩溃修复 + 防回归测试
- **任务临时目录清理**（v6.2.4）：agent 审计任务进入终态后自动清理 `/tmp/lanjian/<task_id>` 临时源码目录（此前 46 个历史目录累积 13G 塞满 tmpfs 致任务 No space 失败、db/redis 误报 unhealthy）；重验 finding（reverify）在目录已清理时 ZIP 项目自动重新解压源码、仓库项目返回明确提示；删除任务同步清理临时目录
- **E2E 六项缺陷修复**（v6.2.5）：EventQueue 生产端零阻塞 + thinking_token 聚合降频（消除 1493 条事件各等满 5s ≈ 124 分钟阻塞）；reverify 接入确定性证据引擎（重放真实沙箱证据，PoC 崩溃不再误降 not_reproducible）；统一路径解析器修复多语言 finding 落库丢失（src/ 层级误杀）；沙箱项目源码挂载一律只读；仪表盘统计聚合 agent_tasks；删除任务前取消收尾协程
- **大项目审计时间预算治理**（v6.3.0）：根治"大项目审计正常结束但漏洞为 0"的结构性缺陷（nacos/tomcat 5 千文件级任务实证诊断）——任务超时 watchdog 化（到点先优雅收口 + 45s 宽限 + hard-cancel 兜底，修复 Python 3.12 吞取消导致超时兜底失效）；analysis 时间预算将尽**软停止交卷**（已完成的调查强制总结为 findings，不再被硬杀清零）；子 Agent 调度超时 = min(类型上限, 剩余预算) 且调度前复位取消锁存（一次超时不再永久废掉同类型 Agent 的补发调度）；失败子 Agent 已声明的发现保全落库；0 发现 + 调度失败如实标 `completed_with_gaps`（不再误报"发现 0 个漏洞"）
- **沙箱验证硬门禁与产出下限**（v6.5.0）：封堵十条绕过沙箱直达终态的豁免路径（Semgrep 静态短路先执行确定性 PoC、软证据升级前置真实尝试、弹性退出/预算耗尽/兜底遍历三路径收口、三次放行未验证清单强制标记并在报告呈现"未沙箱验证"段落）；基础设施故障分离 `infra_error` 语义（Docker 缺席/镜像缺失不再伪装"漏洞未复现"）；Analysis 分层候选制（低置信候选交沙箱验证，替代"宁可漏报"）+ 维度级产出下限 + Semgrep 兜底落库（配置类不送沙箱防预算拖垮）；audit_trace 全链路闭环（工具/LLM/验证写点补全 + volume 持久化 + 执行轨迹摘要注入子 Agent 上下文）；LLM 调用韧性（空响应分型重试、无效 tool_calls 强引导自愈、litellm 出站线程池剥离根治事件循环同步阻塞、watchdog 强杀补丁）；LLM 预算治理（按 Agent 类型分阶段 max_tokens、repetition_penalty 治理、llmConfig 保存防回写陷阱）；任务管理（pending 搁浅任务手动启动入口、verification 预算预留）；前端预算输入项 / 时间预算显示 / 沙箱证据三标记可视化
- **LLM 输出韧性与过载治理**（v6.6.0）：思考策略差异化（recon/analysis 恢复思考+预算 8192、verification 思考注入适配 agent 类型）；输出崩坏萌芽检测+静默重试与乱码墙治理（根治双机 0 发现）；tool_calls 通道健壮化（中间工具泛化执行+坏 JSON 抢救+name 修复）；空响应救援序列（分型退避重试扛过过载窗口）+ 止损阈值 3→5 + 空响应形态归因写 observations；评分输入改用落库口径（幻觉列表扣爆归零根治）；dispatch 预算守卫；前端 LLM 健康度横幅与指标面板（审计结论不可信时前端可见）+ 验证状态"静态确认"徽标
- **空参失效簇根治**（v6.7.0）：无标签 JSON 提取 helper 接入四个解析器（LLM 省略 `Action Input:` 标签时不再静默丢参——工具失败真根因）；格式纠正 nudge（前端可见 warning + audit_trace marker + 连续 8 次止损豁免收口）；缺参错误模式组+短路防双份引导；R1 必填校验重写（pydantic v2 `is_required()` 权威+v1 回退）；映射参数形状防御 `coerce_mapping_arg`（六语言沙箱叶子+Universal+HTTP headers，坏形状不再直达 TypeError）；沙箱 wrapper 六语言注入加固（json.dumps/var_export 字面量，杜绝畸形 key/value 伪造 stdout 标记产生假确认）；files_read 只计成功读取（跨轮禁读约束不再饿死真实未读文件）
- **验证证据绑定簇根治**（v6.7.0）：merge 阶段 poc/code_snippet/description 三字段安全归一+逐条 try/except 隔离（dict poc 不再 KeyError 中断 merge——dispatch_complete 必达，消除每轮仅首条 merge 成功引发的 verification 反复重调度与百万级 token 空烧）；verdict→verification_status 归一映射+证据前置防洗白（confirmed/likely 仅在 ≥1 个非伪造非基础设施真实沙箱尝试时采信，否则维持 needs_context）；finding_id 三级优先跨轮稳定；本体回写局部闸门清理+拼接统一 `_merge_attempts_deduped`+sandbox_exec 去重键纳入 finding_id（消除跨 finding 误拦）；报告空身份条目顺序对齐（confirmed→static_confirmed 降级+「请人工复核」标注+aligned 分桶不参与真验证口径）；fingerprint 落库接线（规范化 sha1，同指纹标 `duplicate_of` 不静默删，历史不回填）；持久证据归档（FIFO 2000）+落库前 `_final_evidence_sweep` 反查绑定（单调只升+幂等+gate marking 前时序）；显式 false_positive 遇新证据维持、推导型如实重算（D10）
- **端点软熔断与观测**（v6.7.0）：EndpointHealth 按 base_url 滑动窗口（20 帧/10 样本/空率 50%）空响应+崩坏记账——degraded 全局降速（throttle 5s+退避放大，救援帧免收）+持续 30s 有序收口（复用 finish 流保留证据+120s 冷却），无物理调用帧不计窗；LLM 全局并发 6→4；崩坏/格式 warning 前端 amber 类型可见化+`garbled_drops` 如实归账；`agent_events.tokens_used` 写事件级当轮 usage（崩坏轮写 0）；verification N 进 N 出核对（缺条 metadata 标注 missing_conclusions）；MD 报告漏洞段渲染「验证说明」（verification_note 三格式可见补齐）；测试基建 endpoint_health autouse 重置 fixture
- **崩坏（degenerate）优化**（v6.8.0）：崩坏采集钩子（F1-F4 形态枚举 + 掐断置空前 JSONL 留存独立诊断通道，严禁进 SSE 报告，目录 0700/文件 0600/保留 30 天）；8 类红方反例误杀防护（行级分隔线/缩进/引号字面量/Latin-1 等精确形态豁免，49 例语料 + 变异测试）；检测器硬化（跨轮失明修复、content 盲段反向搜索等价实现、节流 64→24）；验证计数口径统一（`VERIFIED_COUNT_STATUSES` 单一真相谓词 = confirmed+static_confirmed 且 is_verified，前端"动态确认 N·合计 M（含静态）"双标，breakdown 实时聚合）
- **崩坏重试差异化采样 + 丢失链根治**（v6.9.0）：P11 崩坏（F1-F4 命中）后重试请求注入 `repetition_penalty = 基线 + 0.15×boost`（封顶 +0.45，请求级 extra_params 优先，成功轮归零）——打破同 prompt 确定性再崩的连续簇（P10 spike 实证 59% 崩坏落连续重试簇），rp 定值回 1.1；P12 交卷候选保全（文本协议 submit_findings 终态桥接、0 成功工具步拒绝裸交卷、空卷矛盾门禁纠正轮、error 分支确定性保全 failed_zero_output）+ `_unified_closeout` 四挂点统一收口（失败返回体补 observations/findings/steps，防 completed 伪装）+ 口径硬化（floor 粘滞位可撤销、预扫描排除 docs/CHANGELOG 噪声漏斗、Semgrep 去重键加行号、max_dispatch 抽常量）
- **验证呈现口径根治**（v6.9.1）：静态证据标记口径统一（模板裸 `STATIC_CONFIRMED` 变体纳入状态引擎识别，静态确认证据不再空转跌 not_reproducible；伪造检测与 static_evidence 解耦，封堵 Simulated+STATIC_CONFIRMED 洗白路径）；软证据兜底分层放宽（强档五项齐 0.75 保持 / 中档类型白名单+snippet+dataflow 阈值 0.6 / 弱档不升，防洗白前置不放松）；沙箱联网开关接线（`resolve_sandbox_network_enabled` 用户配置优先 → env 兜底，四消费点接线；`sandboxNetworkEnabled` 为安全策略键，非超管写入剔除防越权开网）
- **验证与交付口径根治**（v6.9.2）：覆盖率门禁删除（覆盖率仅作参考、不参与门禁放行/重试调度/评分缩放；0 发现正常完成不再显示 100 分，防呆记 0 分并在 observations 落 `scoring_gap=zero_findings_no_evidence`）；F2/F4 实盘修复（F2 跨行/结构化输出误判修复与真实循环守卫、F4 标点漂移反向重复惩罚、目标源码驱动确定性动态 PoC （`NO_SINK`/`MITIGATION_BLOCKED` 不确认、白名单模板直跑）、压缩保留 findings）；P0 验证防伪造信任边界（`evidence_level` 证据分级入 finding 终态与尝试级；服务端随机 nonce + 派生 `proof_token` 铁证注册表，LLM 自述模板元数据一律剥离；reverify 服务端 provenance 防污染）；前端补充审计按钮并入标题栏同列、缺口文案统一「已完成(有缺口)」、条件确认单列与前提/缓解核查展示；版本统一 6.9.2（backend/frontend/sandbox 三仓库多架构镜像）
- **实时 SSE 流**：断线重连 + 心跳监控 + Last-Event-ID 语义
- **暂停/恢复**：任务级 checkpoint + 自动周期检查点
- **报告导出**：Markdown / PDF / JSON 多格式导出

## 技术栈

| 层 | 技术 |
|----|------|
| 后端 | Python 3.11+ · FastAPI · SQLAlchemy 2.0 Async · PostgreSQL 15 · Redis 7 |
| 前端 | React 18 · TypeScript 5.7 · Vite 5 · Tailwind CSS · Radix UI (shadcn/ui) |
| AI | LiteLLM 多提供商适配 · ChromaDB RAG · tree-sitter-language-pack |
| 部署 | Docker Compose 3 文件（默认 / override / prod） |

## 目录结构

```
lanjian/
├── backend/                    # FastAPI 后端
│   ├── app/
│   │   ├── api/v1/endpoints/  # 13 个 API 端点模块
│   │   ├── core/              # 配置、安全、RBAC、Redis
│   │   ├── db/                # 异步会话工厂 + seed
│   │   ├── models/            # 9 个 model 模块（16 张表）
│   │   ├── schemas/           # Pydantic schemas
│   │   ├── services/
│   │   │   ├── agent/         # Multi-Agent 审计引擎（orchestrator / recon / analysis / verification）
│   │   │   ├── llm/           # LLM 适配器工厂（LiteLLM + 百度/豆包/MiniMax 原生）
│   │   │   ├── rag/           # ChromaDB RAG 管道
│   │   │   └── scanner.py     # 传统 SAST 扫描器
│   │   └── main.py            # FastAPI 入口
│   ├── alembic/               # 数据库迁移（001 → 023）
│   ├── tests/                 # 200 个 pytest 文件（约 760+ 用例）
│   └── pyproject.toml
├── frontend/                   # React 前端
│   ├── src/
│   │   ├── app/               # 应用入口与路由
│   │   ├── pages/             # 17 个业务页面
│   │   ├── components/
│   │   │   ├── ui/            # shadcn/ui 组件（37 个）
│   │   │   ├── agent/, audit/, reports/, database/, system/, layout/, common/
│   │   ├── features/          # 领域服务（analysis / projects / reports）
│   │   └── shared/            # api / config / hooks / utils
│   ├── scripts/
│   ├── nginx.conf
│   └── package.json
├── docker/sandbox/             # 沙箱镜像构建（Dockerfile + seccomp）
├── docker-compose.yml         # 默认部署
├── docker-compose.override.yml # 开发热更覆盖
├── docker-compose.prod.yml    # 生产部署
├── docker-compose.b-amd64.yml # 历史存档（旧 B 机专用，不再使用）
├── openspec/                  # 规格驱动开发（changes/ + specs/）
├── docs/                      # 代码级流程分析（agent-execution-flow / audit-data-flow）
├── rules/                     # ast-grep 静态规则
└── README.md
```

## 环境依赖

- **Docker & Docker Compose v2**（推荐部署方式）
- **Python 3.11+** + [uv](https://docs.astral.sh/uv/)（本地后端开发）
- **Node 18+** + [pnpm 9+](https://pnpm.io/)（本地前端开发）
- **PostgreSQL 15** + **Redis 7**（可用 docker compose 起）
- **外部工具**（可选，在容器内已预装）：semgrep、bandit、gitleaks、safety、trufflehog、osv-scanner

## 快速开始

### 方式 A：Docker Compose 一键启动（推荐）

```bash
# 1. 克隆项目
git clone https://github.com/wutian122/lanjian.git
cd lanjian

# 2. 准备后端环境变量
cp backend/env.example backend/.env
# ⚠️ 必须设置以下 4 个强变量，否则后端拒绝启动（P0-1/P0-3/P0-4/P3-1 强制注入）：
#   SECRET_KEY           ≥32 位，用 `python -c "import secrets; print(secrets.token_urlsafe(48))"` 生成
#   CORS_ALLOWED_ORIGINS 逗号分隔的前端域名（如 http://192.168.1.10）
#   SUPERADMIN_PASSWORD  ≥12 位、大小写+数字+特殊字符
#   POSTGRES_PASSWORD    ≥12 位、非弱值黑名单

# 3. 拉取 Docker Hub 上的最新镜像并启动全部服务
docker compose pull
docker compose up -d

# 4. 访问
#    前端: http://localhost
#    后端 API 文档: http://localhost:8000/docs
```

**镜像版本控制**：`docker-compose.yml` 中的 `image` 显式锁版本（生产已禁用 `:latest` 浮动 tag）。v6.9.2 统一发布：**backend `v6.9.2`**、**frontend `v6.9.2`**、**sandbox `v6.9.2`**（三份 compose 锁定已同步，历史 v6.7.0 锁定漂移消除）。上述镜像均为 **多架构镜像**（`linux/amd64` + `linux/arm64`，manifest 已合并），`docker compose pull` 自动匹配宿主机架构，无需手动指定架构。

锁定到具体版本：

```bash
IMAGE_TAG=v6.9.2 docker compose pull
IMAGE_TAG=v6.9.2 docker compose up -d
```

可选：在部署机根目录建 `.env` 永久锁版本 —— `echo "IMAGE_TAG=v6.9.2" > .env`。

> **镜像说明**：backend / frontend / sandbox 三镜像均发布多架构清单（manifest list）。前端镜像基于 `nginx:1.31.2-alpine`（锁定版本，兼容旧内核如 CentOS 7 / 3.10，避免浮动 tag 重建引入不兼容）。

**Docker Hub 镜像仓库**（组织 [`wutian449`](https://hub.docker.com/u/wutian449)）：

| 镜像 | Docker Hub |
|------|-----------|
| 后端 | [`wutian449/lanjian-backend`](https://hub.docker.com/r/wutian449/lanjian-backend) |
| 前端 | [`wutian449/lanjian-frontend`](https://hub.docker.com/r/wutian449/lanjian-frontend) |
| 沙箱 | [`wutian449/lanjian-sandbox`](https://hub.docker.com/r/wutian449/lanjian-sandbox) |

### 方式 B：本地开发

**后端**：

```bash
cd backend
uv sync                                            # 安装依赖
uv run alembic upgrade head                        # 数据库迁移
uv run uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**前端**：

```bash
cd frontend
pnpm install
pnpm dev                                           # 开发服务器（:5173）
```

**仅启动基础设施（本地开发时）**：

```bash
docker compose up -d db redis
```

## 常用脚本

### 后端

```bash
uv sync                                            # 安装依赖
uv run uvicorn app.main:app --reload               # 开发服务器
uv run alembic upgrade head                        # 运行迁移
uv run alembic revision --autogenerate -m "描述"    # 生成迁移
uv run pytest                                      # 运行全部测试
uv run pytest tests/agent/test_file_search_tool_contract.py -v  # 单个测试
uv run ruff check .                                # Lint
uv run black --check .                             # 格式检查
uv run mypy app/                                   # 类型检查
```

### 前端

```bash
pnpm install                                       # 安装依赖
pnpm dev                                           # 开发服务器 (:5173)
pnpm build                                         # 生产构建
pnpm lint                                          # Biome + tsgo + ast-grep 三层 lint
pnpm type-check                                    # tsc --noEmit
pnpm format                                        # Biome 格式化
```

### Docker

```bash
docker compose up -d                               # 默认部署
docker compose -f docker-compose.prod.yml up -d    # 生产部署
docker compose --profile tools up -d               # 附加 Adminer 管理界面
docker compose up -d db redis                      # 仅启动基础设施
docker compose logs -f backend                     # 追踪日志
```

## 关键设计

- **覆盖率门禁**：D1-D10 十维度覆盖率矩阵（注入 / 认证 / 授权 / 反序列化 / 文件 / SSRF / 加密 / 配置 / 业务逻辑 / 供应链）。达标条件为覆盖 ≥6/10（浅覆盖计入）且核心三角 D1/D2/D3 深度覆盖；硬拦截最多 3 次后安全阀放行（`COMPLETED_WITH_GAPS`）
- **确定性验证状态**（v5.4.0）：`verification_status`/`is_verified` 由 `sandbox_attempts` 证据经 `compute_verification_status` 纯函数推导（confirmed > static_confirmed > not_reproducible > needs_context）；伪造证据（Simulated/模拟输出/源码缺失）标记 `fabricated` 并排除出判定与门禁；验证门禁连续拒绝 `verification_max_force_redispatch`（默认 3）次后终止重派，缺口原因写入 `agent_tasks.observations`
- **统一北京时间输出**（v5.4.0）：API/SSE 时间字段统一由 `app/core/timeutil.py` 序列化为北京时间（Asia/Shanghai, UTC+8），消除"数据库 UTC vs 页面本地时间"的 8 小时观感差异
- **审计记忆注入**：任务启动时从 `agent_findings` 加载同项目历史 confirmed/static_confirmed 发现，按 fingerprint 去重后作为线索注入编排上下文（复用 Semgrep 线索注入范式，零表结构变更）
- **暂停恢复**：Orchestrator 通过 `request_pause()` 落 checkpoint，`resume_state` 序列化编排状态
- **Token 预算**：默认 60M，超限降级为 `COMPLETED_WITH_GAPS`
- **SSE 弹性流**：`useResilientStream` 心跳 45s、指数退避 1s→30s、Last-Event-ID 断点续传；历史事件回放显示事件真实发生时间
- **RBAC**：三级角色（super_admin / admin / user），Fernet 加密敏感字段

## 贡献规范

1. **分支命名**：`feat/<topic>`、`fix/<issue>`、`chore/<task>`、`refactor/<area>`、`docs/<scope>`
2. **提交信息**：Conventional Commits 风格（`feat:`、`fix:`、`chore(cleanup):` 等）
3. **代码规范**：
   - 后端：Python 3.11+、行宽 100、mypy 类型注解、ruff + black
   - 前端：TypeScript 严格模式、禁止 `as any`、Biome + tsgo + ast-grep 三层 lint
   - 数据库：模型变更必须配套 Alembic 迁移
4. **提交前必做**：`pnpm build` + `pnpm lint`（前端）、`uv run pytest -x` + `uv run ruff check .`（后端）
5. **PR 描述**：说明背景、方案、风险、验证方式；关联 OpenSpec 变更时贴上 change ID
6. **审查**：默认 draft PR，通过 review + CI 后合并到 `main`

## OpenSpec 规格驱动

大任务实施前应先创建 OpenSpec change，产物齐全后再落码：

```bash
openspec new change <kebab-case-name>
openspec status --change "<name>" --json
openspec instructions apply --change "<name>" --json
```

规格产物位于 `openspec/specs/`，活动变更位于 `openspec/changes/`，归档位于 `openspec/changes/archive/`。

## 许可证

本项目采用 [AGPL-3.0-only](LICENSE) 许可。

## 相关文档

- [后端详细架构](backend/AGENTS.md)
- [前端详细架构](frontend/AGENTS.md)
- [Agent 引擎架构](backend/app/services/agent/AGENTS.md)
- [RAG 管道设计](backend/app/services/rag/AGENTS.md)
- [审计引擎规格](openspec/specs/audit-engine/spec.md)
