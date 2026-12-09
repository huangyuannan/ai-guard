package com.tradediary.aiguard.metrics;

import java.time.Duration;

/**
 * 护栏运行时指标出口（core 只定义接口，零 Micrometer/Spring 依赖）。
 * 应用侧按需装配实现（如 ai-guard-micrometer），未装配时为 NoopGuardMetrics（零开销）。
 * 实现约定：方法内不得向调用方抛异常——指标失败不能影响护栏判定。
 */
public interface GuardMetrics {

  /** 输入检测结论计数：action = PASS/WARN/DRY_RUN/BLOCK。 */
  void recordInput(String action);

  /** 输出审计结论计数：action = PASS/WARN/AUDIT/REPLACE/BLOCK。 */
  void recordOutput(String action);

  /** 限流拒绝（429）计数。 */
  void recordRateLimitReject();

  /** 封禁事件计数：event = BAN（触发封禁）/ BLOCK（封禁期内被拒）。 */
  void recordBan(String event);

  /** LLM 二次判定计数：action = confirm（判攻击）/ clear（判良性）/ error（无法判定）。default 保旧实现不破。 */
  default void recordJudge(String action) { }

  /** 输出侧金融合规检测计数：action = WARN/DRY_RUN/SANITIZE/REPLACE/BLOCK。default 保旧实现不破。 */
  default void recordCompliance(String action) { }

  /** 输入侧金融诱导检测计数：action = WARN/DRY_RUN/BLOCK。default 保旧实现不破。 */
  default void recordInduction(String action) { }

  /** Agent 工具调用防护计数：action = PASS/WARN/DRY_RUN/BLOCK/REQUIRE_CONFIRM。default 保旧实现不破。 */
  default void recordToolCall(String action) { }

  /** MCP 工具清单防护计数：action = PASS/WARN/DRY_RUN/BLOCK。default 保旧实现不破。 */
  default void recordToolManifest(String action) { }

  /** 不可信内容（RAG 片段 / 工具返回 / 网页抓取）注入检测计数：action = WARN/DRY_RUN/BLOCK。default 保旧实现不破。 */
  default void recordUntrusted(String action) { }

  /** Redis fail-open 降级计数：op = rate-limit/ban-check/ban-record 等。护栏保护静默失效的唯一可观测信号。 */
  default void recordRedisFailOpen(String op) { }

  /**
   * 告警被抑制计数：reason = cooldown（冷却窗口去重）/ queue_full（投递队列满丢弃）。
   * 运维据此区分"没触发告警"与"触发了但被压下去"，判断冷却窗口是否需要调整。
   */
  default void recordAlertSuppressed(String reason) { }

  // -------- Timer 指标（延迟分布） --------
  // 全 default 空实现，旧实现不破。时间用 Duration，避免引入 Micrometer Timer 类型依赖。

  /** 输入检测总耗时（从 AiGuard.judge 入口到结论产生）。 */
  default void recordInputLatency(Duration latency) { }

  /** 输出审计总耗时（从 AiGuard.record 入口到结论产生）。 */
  default void recordOutputLatency(Duration latency) { }

  /** 告警通知耗时（AlertDispatcher 异步投递给应用侧 AlertNotifier 的时间）。 */
  default void recordAlertLatency(Duration latency) { }

  /** 自定义规则编译耗时（热加载 / 启动时）。 */
  default void recordRulesCompileLatency(Duration latency) { }
}
