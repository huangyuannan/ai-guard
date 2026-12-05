package com.tradediary.aiguard.rate;

import java.time.Duration;

/** 限流器接口（便于将来换 Redis 等分布式实现，只需替换 bean）。 */
public interface RateLimiter {
  /** 尝试为 key 在 window 窗口内占用一个配额（capacity 上限）；成功 true，超限 false。 */
  boolean tryAcquire(String key, int capacity, Duration window);
}
