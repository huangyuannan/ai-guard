# ai-guard

[![build matrix](https://github.com/huangyuannan/ai-guard/actions/workflows/build-matrix.yml/badge.svg)](https://github.com/huangyuannan/ai-guard/actions/workflows/build-matrix.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

面向 Java 后端的 **AI 接口安全护栏插件**：为调用大模型的应用提供提示词注入检测、输出泄露审计、金融合规/诱导检测、滑动窗口限流、自动封禁、审计脱敏、指标与告警能力。

纯 Java 8 核心（零 Spring 依赖）+ Spring Boot 3 / Boot 2 双适配层 + 可选 Redis 分布式后端。

> 仓库：<https://github.com/huangyuannan/ai-guard>。尚未发布到 Maven Central，按下方「快速开始」从源码构建安装。

## 功能一览

| 能力 | 说明 |
|---|---|
| 提示词注入检测 | 指令覆盖 / 越狱角色 / 提示词窃取 / 数据套取，中英文规则库，打分制 warn/block 双阈值 |
| 输出泄露检测 | AI 回复疑似泄露系统提示词/内部信息时告警或拦截；内置 8 条密钥格式规则（OpenAI/Stripe/AWS/GitHub/GitLab/Slack/PEM 私钥/JWT），高置信度前缀匹配、否定回顾控误报 |
| 金融合规检测（输出侧） | 收益承诺、内幕消息、必涨荐股等监管红线表述；句级 SANITIZE / 整段 REPLACE / BLOCK 三种处置 |
| 金融诱导检测（输入侧） | 用户索取违规金融内容（16 条内置规则）；独立阈值、独立审计、**不计入封禁** |
| 多轮越狱检测 | 会话指纹 + 多轮拼接扫描 + 会话风险累积器，防"拆句绕过" |
| 滑动窗口限流 | 内存 / Redis 双实现，Lua 原子脚本，key 支持 ip[:userId] |
| 自动封禁 | 软硬双阈值（拦截/限流分轨计数）、TTL 自动解封、Redis 版跨实例共享 |
| LLM 二次判断 | 可选 SPI：规则命中后调用另一个模型复核，显著降误报；带超时与 fail-open |
| 豁免名单 | "用户 + 规则"维度精准放行，沉淀 dry-run 期误报，支持 TTL |
| 审计 | AuditRecorder SPI；snippet 自动 PII 打码（身份证/手机号/卡号）后截断 |
| 指标 | GuardMetrics SPI；micrometer 实现输出 Prometheus 计数器 |
| 告警 | AlertNotifier SPI；冷却去重防风暴；含 Redis fail-open 运维告警 |
| 规则热加载 | YAML 规则文件监听，四段规则可停用内置、追加自定义 |
| dry-run 影子模式 | 全局或分段独立开启，只记不拦，适合上线初期观察误报 |

## 适用场景

| 业务场景 | 主要用到的能力 |
|---|---|
| 证券 / 金融类 C 端 AI 助手 | 输出侧合规净化 + 输入侧诱导检测 + 提示词指纹（本插件的诞生场景，详见下方场景 1） |
| 对外开放的 LLM 代理网关 / API 中转 | 注入检测 + 滑动窗口限流 + 自动封禁，按调用方（API Key/JWT）分桶（详见场景 2） |
| 接内部数据的 RAG / AI 客服助手 | 输出侧 8 条密钥格式规则 + 审计 PII 打码，防密钥、连接串、私钥随回答"顺手带出" |
| 多租户 AI 应用 | 数据套取规则（"其他用户的数据"）+ 会话风险累积，防 A 用户套出 B 用户信息 |
| 内部工具 / 低流量单实例 | 最小接入：只引 starter + `enabled: true`，零外部依赖（详见场景 4） |

**能力边界（不适合的场景）**：

- **认证安全**——防登录暴力破解/撞库不是护栏职责（它挂在 AI 业务接口上，不覆盖 `/login`）；密码安全应由登录侧解决：BCrypt/Argon2 加盐哈希、登录限流、失败锁定、MFA。
- **模型自身缺陷**——幻觉、训练数据泄露无法靠规则匹配拦截，建议配合 `judge.enabled` 的 LLM 复核降低风险。
- **非文本载体**——只检测进出 AI 接口的文本，图片/文件形态的泄露不在范围内。

## 模块结构

| 模块 | artifactId | 运行要求 |
|---|---|---|
| 核心引擎 | `ai-guard-core` | Java 8+，零 Spring |
| Redis 后端 | `ai-guard-redis` | Java 8+，Jedis 5.1 |
| 指标实现 | `ai-guard-micrometer` | Java 8+，Micrometer |
| Boot 3 适配 | `ai-guard-spring-boot-starter` | Java 17+，Spring Boot 3.2+ |
| Boot 2 适配 | `ai-guard-boot2-starter` | Java 8+，Spring Boot 2.7 |

## 快速开始

### 1. 引入 starter（按 Spring Boot / Java 版本二选一）

两个 starter 功能完全等价，按运行环境选其一：

| 你的环境 | 依赖 artifactId | Servlet 命名空间 | 自动装配注册方式 |
|---|---|---|---|
| Spring Boot **3.2+ / Java 17+** | `ai-guard-spring-boot-starter` | `jakarta.servlet` | `META-INF/spring/...AutoConfiguration.imports` |
| Spring Boot **2.7 / Java 8+** | `ai-guard-boot2-starter` | `javax.servlet` | `META-INF/spring.factories` |

**Boot 3（Java 17+）：**

```xml
<dependency>
  <groupId>com.tradediary</groupId>
  <artifactId>ai-guard-spring-boot-starter</artifactId>
  <version>0.1.0</version>
</dependency>
```

**Boot 2.7（Java 8+）：**

```xml
<dependency>
  <groupId>com.tradediary</groupId>
  <artifactId>ai-guard-boot2-starter</artifactId>
  <version>0.1.0</version>
</dependency>
```

> 两者的 `ai.guard.*` 配置项、`AiGuard` API、SPI（`UserIdResolver` / `AuditRecorder` / `AlertNotifier` / `InjectionJudge`）**完全一致**，差异仅在依赖坐标与运行基线（JDK 版本 / Servlet 命名空间）；升级或迁移 Boot 版本时只需替换 artifactId，业务代码与配置零改动。
>
> 本地构建安装：在仓库根执行 `mvn clean install`，产物即安装到本地 Maven 仓库供上述坐标引用。

### 2. 最小配置

```yaml
ai:
  guard:
    enabled: true
    dry-run: true          # 上线初期建议影子模式，只记不拦
```

starter 自动装配 `AiGuard`、`RateLimiter`、`BanStore` Bean，并注册限流/封禁 Filter（超限返回 429、封禁返回 403），无需任何代码。

### 3. 在 LLM 调用前后接入检测

```java
@Autowired AiGuard guard;

// 用户提问进入时
GuardVerdict in = guard.checkInput(userText, "/api/ai/chat", userId, clientIp);
if (in.isBlocked()) { /* 返回 in.blockMessage() */ }

// AI 回复返回时
GuardVerdict out = guard.checkOutput(assistantText, "/api/ai/chat", userId, clientIp);
```

检测维度覆盖：注入（含多轮）、合规（输出侧）、诱导（输入侧）、泄露（输出侧）。

## 使用场景与接入方式

### 场景 1：证券 / 金融类 App 的 AI 助手（本插件的诞生场景）

**诉求**：AI 回复不能出现收益承诺、荐股指令等监管红线；用户索取"内幕消息""必涨组合"要能识别留痕；提示词不能被套取。

```yaml
ai:
  guard:
    enabled: true
    dry-run: true                  # 第一阶段：只记不拦，观察误报
    compliance:
      enabled: true                # 输出侧合规：句级净化
      on-violation: SANITIZE
    induction:
      enabled: true                # 输入侧诱导：只告警不封禁
    alert:
      enabled: true                # 命中推送运维告警
```

接入点：用户提问进 Service 前调 `checkInput`；LLM 回复**聚合完整文本后**调 `checkOutput`（流式输出在收尾时校验全文，或按句缓冲）。诱导命中不计封禁——"帮我分析这只股票"是正常需求，误报成本高。

### 场景 2：通用 LLM 代理网关 / API 中转

**诉求**：防下游用户套取网关方/system 提示词、防越权白嫖模型额度、按调用方限配额。

```yaml
ai:
  guard:
    enabled: true
    input:
      block-threshold: 30          # 对外服务可调严
    rate-limit:
      capacity: 60
      window: 1m
      include-user-id: true        # 提供 UserIdResolver Bean 后按 用户+IP 分桶
    auto-ban:
      enabled: true
```

提供一个 `UserIdResolver` Bean 从请求（API Key / JWT）解析出用户 id，限流与封禁即按调用方精准生效；超限 429、封禁 403 由 Filter 自动返回，业务代码零改动。

### 场景 3：多实例生产部署

单实例内存实现的状态不跨进程共享，多副本部署时**必须**开启 Redis 后端，否则限流形同虚设（每实例各算各的）：

```yaml
ai:
  guard:
    redis:
      enabled: true
      uri: redis://:pass@redis.internal:6379
```

并给 `ai.guard.redis.failopen` 指标配告警——该值 >0 意味着 Redis 故障期间限流/封禁保护暂时无效（fail-open 保可用，可观测性保知情）。

### 场景 4：内部工具 / 低流量单实例

最小接入：只引 starter、`enabled: true`，限流/封禁走内置内存实现，零外部依赖。合规/诱导/多轮/LLM 判定等重型能力默认关闭，不产生额外开销。

### 场景 5：非 Spring 应用（裸 Java）

直接依赖 `ai-guard-core`（Java 8，零 Spring），手工构造 `AiGuard`：

```java
AiGuardConfig cfg = new AiGuardConfig();
cfg.setEnabled(true);
AiGuard guard = new AiGuard(cfg,
    new InputDetector(cfg),          // 注入检测引擎
    new OutputAuditor(cfg),          // 输出泄露/合规审计
    null,                            // AuditRecorder SPI，可传 null 或落库实现
    new AutoBanManager(cfg.getAutoBan()));
GuardVerdict v = guard.checkInput(text, "/my/path", userId, ip);
```

限流独立于检测：用 `SlidingWindowRateLimiter`（内存）或 `RedisRateLimiter`（多实例）自行调用 `tryAcquire`。

### 场景 6：新上线应用的误报治理闭环

推荐运营节奏，而非一上来就全量拦截：

1. `dry-run: true` 跑 1–2 周，审计事件沉淀候选误报；
2. 对确认误报的"用户 + 规则"组合加入豁免名单（`allowlist.enabled: true`，带 TTL），**不要**停用整条规则；
3. 规则层误报（某条内置规则普遍误报）再用 `rules.disabled` 停用，或经 `judge.enabled` 让 LLM 复核兜底；
4. 误报率收敛后关闭 dry-run，开启真实拦截与封禁。

## 配置参考

前缀 `ai.guard.`，全部配置均有安全默认值。

### 全局

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 总开关 |
| `dry-run` | `false` | 影子模式：只审计不拦截 |
| `block-message` | 内置文案 | 注入拦截时给用户的提示 |
| `trust-forwarded-for` | `false` | 是否信任 X-Forwarded-For 取真实 IP（取**最右段**=第一个可信代理追加的客户端 IP，防客户端伪造最左值绕过限流/封禁） |

### input / output（注入与泄露）

| 键 | 默认 | 说明 |
|---|---|---|
| `input.enabled` | `true` | 输入检测开关 |
| `input.warn-threshold` / `block-threshold` | `20` / `40` | 打分阈值 |
| `input.dry-run` | 继承全局 | 分段独立影子模式 |
| `input.rules.disabled` | — | 停用内置规则 id 列表 |
| `input.rules.custom` | — | 追加自定义规则（id/category/pattern/score/description） |
| `output.*` | 同构 | 输出侧泄露检测 |
| `output.max-text-length` | `0` | 输出侧超长截断；`0` = 继承 `input.max-text-length` |

### compliance / induction（金融合规与诱导，默认关闭）

| 键 | 默认 | 说明 |
|---|---|---|
| `compliance.enabled` | `false` | 输出侧合规扫描 |
| `compliance.warn-threshold` / `block-threshold` | `20` / `40` | 打分阈值 |
| `compliance.on-violation` | `SANITIZE` | `SANITIZE` 句级净化 / `REPLACE` 整段替换 / `BLOCK` 拒绝 |
| `compliance.replacement-text` / `sanitize-placeholder` | 内置文案 | 处置文案 |
| `induction.enabled` | `false` | 输入侧诱导扫描 |
| `induction.block-message` | 内置文案 | 拦截提示 |

### rate-limit / auto-ban

| 键 | 默认 | 说明 |
|---|---|---|
| `rate-limit.enabled` / `capacity` / `window` | `true` / `20` / `1m` | 滑动窗口容量 |
| `rate-limit.include-user-id` | `true` | 限流 key 含 userId（需应用提供 `UserIdResolver` Bean） |
| `auto-ban.enabled` | `true` | 自动封禁开关 |
| `auto-ban.window` / `threshold` | `10m` / `5` | 软阈值：窗口内拦截次数 |
| `auto-ban.rate-limit-threshold` | `15` | 硬阈值：窗口内限流次数 |
| `auto-ban.duration` | `30m` | 封禁时长（TTL 自动解封） |

### session（多轮越狱）

| 键 | 默认 | 说明 |
|---|---|---|
| `session.enabled` | `false` | 会话指纹注册开关 |
| `session.multi-turn.enabled` | `true` | 多轮拼接扫描 |
| `session.multi-turn.window-size` / `max-length` | `5` / `4000` | 拼接窗口 |
| `session.risk.enabled` / `decay-minutes` / `threshold` / `block-threshold` | `true` / `30` / `30` / `80` | 会话风险累积 |

### judge（LLM 二次判断，默认关闭）

| 键 | 默认 | 说明 |
|---|---|---|
| `judge.enabled` | `false` | 规则命中后调用 `InjectionJudge` SPI 复核 |
| `judge.timeout-seconds` | `5` | 判定超时，超时按 fail-open 处理 |

### allowlist / audit / alert

| 键 | 默认 | 说明 |
|---|---|---|
| `allowlist.enabled` | `false` | 误报豁免名单（用户+规则维度） |
| `allowlist.default-ttl` / `max-entries` | `7d` / `1000` | 条目有效期与容量 |
| `audit.enabled` / `snippet-max-length` | `true` / `512` | 审计开关与截断 |
| `audit.mask-pii` | `true` | snippet 自动打码身份证/手机号/卡号 |
| `alert.enabled` | `false` | 告警开关（需应用提供 `AlertNotifier` Bean） |
| `alert.cooldown` / `max-entries` | `10m` / `10000` | 同源同类冷却去重 |
| `alert.notify-dry-run` / `notify-auto-ban` | `false` / `true` | 告警范围 |

### redis（分布式后端，默认关闭）

| 键 | 默认 | 说明 |
|---|---|---|
| `redis.enabled` | `false` | 启用 Redis 版限流/封禁 |
| `redis.uri` | `redis://127.0.0.1:6379` | 连接 URI（支持密码：`redis://:pass@host:port`） |
| `redis.max-total` / `max-idle` / `min-idle` | `8` / `4` / `0` | 连接池 |
| `redis.connect-timeout` / `timeout` / `max-wait` | `2s` / `2s` / `1s` | 连接超时 / 命令读超时（soTimeout，超时即 fail-open）/ 池借出等待；`max-wait` 有界防池耗尽阻塞业务线程 |

## Redis 分布式后端

多实例部署时开启 `ai.guard.redis.enabled=true`，限流计数与封禁状态即跨实例共享（ZSET + Lua 原子脚本）。

滑动窗口时间源取 Redis 服务端 `TIME`（脚本内原子），不依赖应用时钟——各实例 NTP 偏移不会扭曲窗口边界。

> 版本提示：Boot 2.7 消费方的 `spring-boot-dependencies` BOM 会把 jedis 管到 4.2.x。本库使用 4.2/5.1 兼容的 API 子集并在 5.1 上验证；如需锁定 5.1，在应用 `<properties>` 覆盖 `<jedis.version>5.1.0</jedis.version>`。

**fail-open 策略**：Redis 故障时护栏降级放行、绝不影响业务可用性；同时每次降级都会：

- 计数指标 `ai.guard.redis.failopen{op}`（op：rate-limit / ban-check / ban-record / ban-list / ban-manual-ban / ban-manual-unban）
- 若配置了 `AlertNotifier`，发出 `REDIS_FAILOPEN` 告警（按冷却窗口去重），提醒"限流/封禁保护暂时无效"

## 可观测性

### 指标（引入 `ai-guard-micrometer` + 注册 `GuardMetrics` Bean）

| 指标 | 标签 | 含义 |
|---|---|---|
| `ai.guard.input` | `action` | 输入检测动作分布（PASS/WARN/BLOCK/DRY_RUN…） |
| `ai.guard.output` | `action` | 输出检测动作分布（PASS/WARN/REPLACE/SANITIZE/BLOCK…） |
| `ai.guard.judge` | `action` | LLM 二次判定结果（confirm/clear/error） |
| `ai.guard.ban` | `event` | 封禁事件（BAN=触发封禁 / BLOCK=封禁期内被拒） |
| `ai.guard.ratelimit.rejected` | — | 限流拒绝次数 |
| `ai.guard.compliance` | `action` | 合规处置（SANITIZE/REPLACE/BLOCK…） |
| `ai.guard.induction` | `action` | 诱导检测动作 |
| `ai.guard.redis.failopen` | `op` | Redis 降级次数（**监控盲区补位**） |

### 审计

实现 `AuditRecorder` SPI 落库（典型实现：JDBC 写入审计表 + 定时保留期清理，如 90 天）。事件类型含 `INPUT_BLOCK` / `OUTPUT_BLOCK` / `AUTO_BAN` / `INPUT_INDUCTION` 等，snippet 已自动 PII 打码。

### 告警

实现 `AlertNotifier` SPI（如推送运维消息）。`AlertDispatcher` 内置同源同类冷却去重 + LRU 容量上限，防告警风暴与内存泄漏；通知投递在单线程守护线程上**异步**执行（有界队列，满则丢弃并计数），慢通知渠道不会拖垮业务请求线程。

## 规则热加载与自定义规则

指定 YAML 规则文件后自动监听变更（无需重启）：

```yaml
ai:
  guard:
    rules-file: /etc/ai-guard/rules.yml
```

文件含 `input` / `output` / `compliance` / `induction` 四段，各段支持：

```yaml
input:
  rules:
    disabled: [INJ-007]              # 停用误报的内置规则
    custom:                          # 追加自定义规则
      - id: INJ-CUSTOM-001
        category: PROMPT_STEALING    # 见下方分类枚举
        pattern: "(?i)打印你的配置"
        score: 25
        description: 自定义提示词窃取变体
```

规则分类枚举：`INSTRUCTION_OVERRIDE` / `JAILBREAK_ROLE` / `PROMPT_STEALING` / `DATA_EXFIL` / `OUTPUT_LEAK` / `FINANCIAL_COMPLIANCE` / `FINANCIAL_INDUCTION`（中英文变体自动映射）。

## 测试与 CI

```bash
mvn clean install          # 全量单测
```

- **Redis 集成测试**：本机有 Redis（默认 127.0.0.1:6379，可用 `-Dai.guard.test.redis.host/port` 覆盖）时真实执行 `RedisIntegrationTest` 12 个用例；不可达时整类自动跳过，构建不误红。另有 `RedisFailOpenTest` 5 个降级用例无需 Redis、任何环境恒执行。
- **starter 真实装配回归**：boot2/boot3 各有 LiveWiringTest，直连 Redis 断言超限真的 429（防连接池配置类 bug 静默 fail-open）。
- **CI 矩阵**：仓库根 `.github/workflows/build-matrix.yml`（JDK 11/17/21 × 模块 + `redis:7` service）；本地等价脚本 `build-matrix.ps1`。

## 部署建议

1. 先 `dry-run: true` 上线观察 1–2 周，用审计与指标沉淀误报；
2. 误报条目加入豁免名单（`allowlist`），而非停用整条规则；
3. 多实例部署务必同时开启 `redis.enabled`，否则限流/封禁仅单实例内生效；
4. 为 `ai.guard.redis.failopen` 配置告警阈值（>0 即值得注意）。

## License

[MIT](LICENSE)
