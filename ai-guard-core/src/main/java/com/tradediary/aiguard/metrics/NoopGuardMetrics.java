package com.tradediary.aiguard.metrics;

/**
 * 空实现：未引入指标后端时的默认值，方法体为空，调用零开销。
 */
public class NoopGuardMetrics implements GuardMetrics {

  @Override
  public void recordInput(String action) {
  }

  @Override
  public void recordOutput(String action) {
  }

  @Override
  public void recordRateLimitReject() {
  }

  @Override
  public void recordBan(String event) {
  }
}
