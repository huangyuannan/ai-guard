package com.tradediary.aiguard;

import com.tradediary.aiguard.rate.SlidingWindowRateLimiter;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/** 滑动窗口限流：假时钟验证窗口滑动与 key 驱逐。 */
class SlidingWindowRateLimiterTest {

  static final Duration W = Duration.ofSeconds(60);

  @Test
  void allowsUpToCapacityThenRejects() {
    AtomicLong now = new AtomicLong(0);
    SlidingWindowRateLimiter rl = new SlidingWindowRateLimiter(100, now::get);
    for (int i = 0; i < 5; i++) assertTrue(rl.tryAcquire("k", 5, W));
    assertFalse(rl.tryAcquire("k", 5, W));
  }

  @Test
  void windowSlides() {
    AtomicLong now = new AtomicLong(0);
    SlidingWindowRateLimiter rl = new SlidingWindowRateLimiter(100, now::get);
    for (int i = 0; i < 5; i++) rl.tryAcquire("k", 5, W);
    assertFalse(rl.tryAcquire("k", 5, W));
    now.set(Duration.ofSeconds(61).toMillis());
    assertTrue(rl.tryAcquire("k", 5, W)); // 旧时间戳全部滑出
  }

  @Test
  void keysAreIndependent() {
    AtomicLong now = new AtomicLong(0);
    SlidingWindowRateLimiter rl = new SlidingWindowRateLimiter(100, now::get);
    for (int i = 0; i < 3; i++) rl.tryAcquire("a:1", 3, W);
    assertFalse(rl.tryAcquire("a:1", 3, W));
    assertTrue(rl.tryAcquire("b:2", 3, W));
  }

  @Test
  void evictsBeyondMaxKeys() {
    AtomicLong now = new AtomicLong(0);
    SlidingWindowRateLimiter rl = new SlidingWindowRateLimiter(2, now::get);
    rl.tryAcquire("k1", 1, W);
    now.set(1000);
    rl.tryAcquire("k2", 1, W);
    now.set(2000);
    rl.tryAcquire("k3", 1, W); // 触发驱逐：最旧活跃 key k1 被清
    // k1 被驱逐后重新计数 → 还能拿 1 个配额
    assertTrue(rl.tryAcquire("k1", 1, W));
  }

  @Test
  void sweepRemovesIdleKeys() {
    AtomicLong now = new AtomicLong(0);
    SlidingWindowRateLimiter rl = new SlidingWindowRateLimiter(1000, now::get);
    for (int i = 0; i < 200; i++) rl.tryAcquire("k" + i, 5, W);
    assertEquals(200, rl.keyCount());
    now.set(Duration.ofSeconds(61).toMillis());
    rl.tryAcquire("fresh", 5, W); // 超过一个窗口 → 惰性清扫移除全部过期死 key
    assertEquals(1, rl.keyCount(), "清扫后只应剩刚访问的 fresh key");
  }
}
