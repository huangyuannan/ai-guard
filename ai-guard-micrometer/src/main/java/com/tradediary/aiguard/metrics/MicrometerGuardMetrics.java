package com.tradediary.aiguard.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * GuardMetrics 的 Micrometer 实现：把护栏动作转为 Counter/Timer，供 Prometheus/Grafana 等消费。
 * <p>
 * Meter 实例按 name+tag 缓存，避免每次调用重复构建；任何注册表抛出的 RuntimeException 一律吞掉——
 * 指标失败不能影响护栏判定。只使用 {@code registry.counter/timer} 基础 API，兼容 micrometer 1.9（Boot 2）
 * 与 1.12+（Boot 3）。
 * <p>
 * Timer 默认开启 percentile histogram（publishPercentileHistogram = true），让 Grafana 能看到 P95/P99 延迟。
 */
public class MicrometerGuardMetrics implements GuardMetrics {

  private final MeterRegistry registry;
  private final ConcurrentHashMap<String, Counter> counterCache = new ConcurrentHashMap<>();
  private final ConcurrentHashMap<String, Timer> timerCache = new ConcurrentHashMap<>();

  public MicrometerGuardMetrics(MeterRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void recordInput(String action) {
    increment("ai.guard.input", "action", action);
  }

  @Override
  public void recordOutput(String action) {
    increment("ai.guard.output", "action", action);
  }

  @Override
  public void recordRateLimitReject() {
    increment("ai.guard.ratelimit.rejected", null, null);
  }

  @Override
  public void recordBan(String event) {
    increment("ai.guard.ban", "event", event);
  }

  @Override
  public void recordJudge(String action) {
    increment("ai.guard.judge", "action", action);
  }

  @Override
  public void recordCompliance(String action) {
    increment("ai.guard.compliance", "action", action);
  }

  @Override
  public void recordInduction(String action) {
    increment("ai.guard.induction", "action", action);
  }

  @Override
  public void recordToolCall(String action) {
    increment("ai.guard.toolcall", "action", action);
  }

  @Override
  public void recordToolManifest(String action) {
    increment("ai.guard.toolmanifest", "action", action);
  }

  @Override
  public void recordUntrusted(String action) {
    increment("ai.guard.untrusted", "action", action);
  }

  @Override
  public void recordRedisFailOpen(String op) {
    increment("ai.guard.redis.failopen", "op", op);
  }

  @Override
  public void recordAlertSuppressed(String reason) {
    increment("ai.guard.alert.suppressed", "reason", reason);
  }

  @Override
  public void recordInputLatency(Duration latency) {
    recordTimer("ai.guard.input.latency", latency);
  }

  @Override
  public void recordOutputLatency(Duration latency) {
    recordTimer("ai.guard.output.latency", latency);
  }

  @Override
  public void recordAlertLatency(Duration latency) {
    recordTimer("ai.guard.alert.latency", latency);
  }

  @Override
  public void recordRulesCompileLatency(Duration latency) {
    recordTimer("ai.guard.rules.compile.latency", latency);
  }

  private void increment(String name, String tagKey, String tagValue) {
    String key = (tagKey == null) ? name : name + "|" + tagKey + "=" + tagValue;
    try {
      Counter counter = counterCache.computeIfAbsent(key, k -> tagKey == null
          ? registry.counter(name)
          : registry.counter(name, tagKey, tagValue));
      counter.increment();
    } catch (RuntimeException ignored) {
      // 注册表异常静默吞掉，不影响护栏主流程
    }
  }

  private void recordTimer(String name, Duration latency) {
    try {
      Timer timer = timerCache.computeIfAbsent(name, n -> Timer.builder(n)
          .publishPercentileHistogram()
          .publishPercentiles(0.5, 0.75, 0.95, 0.99)
          .minimumExpectedValue(Duration.ofNanos(1000)) // 1 微秒起步，避免 P99 直方图 0 刻度
          .maximumExpectedValue(Duration.ofSeconds(1))
          .register(registry));
      timer.record(latency.toNanos(), TimeUnit.NANOSECONDS);
    } catch (RuntimeException ignored) {
      // 注册表异常静默吞掉，不影响护栏主流程
    }
  }
}
