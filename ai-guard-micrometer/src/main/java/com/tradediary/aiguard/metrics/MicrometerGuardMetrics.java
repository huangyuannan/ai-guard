package com.tradediary.aiguard.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;

import java.util.concurrent.ConcurrentHashMap;

/**
 * GuardMetrics 的 Micrometer 实现：把护栏动作转为 Counter，供 Prometheus/Grafana 等消费。
 * <p>
 * Counter 实例按 name+tag 缓存，避免每次调用重复构建 meter；任何注册表抛出的
 * RuntimeException 一律吞掉——指标失败不能影响护栏判定。
 * 只使用 {@code registry.counter(name, tags...)} 基础 API，兼容 micrometer 1.9（Boot 2）
 * 与 1.12（Boot 3）。
 */
public class MicrometerGuardMetrics implements GuardMetrics {

  private final MeterRegistry registry;
  private final ConcurrentHashMap<String, Counter> cache = new ConcurrentHashMap<>();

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
  public void recordRedisFailOpen(String op) {
    increment("ai.guard.redis.failopen", "op", op);
  }

  private void increment(String name, String tagKey, String tagValue) {
    String key = (tagKey == null) ? name : name + "|" + tagKey + "=" + tagValue;
    try {
      Counter counter = cache.computeIfAbsent(key, k -> tagKey == null
          ? registry.counter(name)
          : registry.counter(name, tagKey, tagValue));
      counter.increment();
    } catch (RuntimeException ignored) {
      // 注册表异常静默吞掉，不影响护栏主流程
    }
  }
}
