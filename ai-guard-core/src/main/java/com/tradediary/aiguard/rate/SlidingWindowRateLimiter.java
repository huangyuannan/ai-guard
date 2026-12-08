package com.tradediary.aiguard.rate;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * 内存滑动窗口限流：每 key 一个时间戳队列，进入时先弹出窗口外的旧时间戳。
 * maxKeys 超限时驱逐"最近一次访问最旧"的 key，防内存膨胀。
 * 重启清零、多实例不共享——需要时换 Redis 实现（接口已隔离）。
 */
public class SlidingWindowRateLimiter implements RateLimiter {

  private final ConcurrentHashMap<String, ArrayDeque<Long>> windows = new ConcurrentHashMap<>();
  private final int maxKeys;
  private final LongSupplier clockMillis;
  /** 上次惰性清扫时刻：每窗口至多一次全表扫描，修复"只增 key 不删"的内存泄漏 */
  private final AtomicLong lastSweep = new AtomicLong(0);

  public SlidingWindowRateLimiter(int maxKeys) {
    // 单调时钟：窗口时长判定不受 NTP 回拨影响（时间戳不对外展示，可安全替换 epoch 源）
    this(maxKeys, () -> System.nanoTime() / 1_000_000L);
  }

  /** 测试可注入假时钟。 */
  public SlidingWindowRateLimiter(int maxKeys, LongSupplier clockMillis) {
    this.maxKeys = Math.max(1, maxKeys);
    this.clockMillis = clockMillis;
  }

  @Override
  public boolean tryAcquire(String key, int capacity, Duration window) {
    long now = clockMillis.getAsLong();
    long windowMs = Math.max(1, window.toMillis());
    long last = lastSweep.get();
    if (now - last >= windowMs && lastSweep.compareAndSet(last, now)) {
      sweepIdleKeys(now, windowMs);
    }
    evictStaleOrOldest(now, windowMs);
    ArrayDeque<Long> dq = windows.computeIfAbsent(key, k -> new ArrayDeque<>());
    synchronized (dq) {
      while (!dq.isEmpty() && now - dq.peekFirst() >= windowMs) dq.pollFirst();
      if (dq.size() >= capacity) return false;
      dq.addLast(now);
      return true;
    }
  }

  /**
   * 惰性清扫：移除窗口内已无任何时间戳的死 key（队首全部过期且清空后为空）。
   * O(n) 但每窗口至多执行一次，单实例规模下开销可忽略。
   */
  private void sweepIdleKeys(long now, long windowMs) {
    windows.entrySet().removeIf(e -> {
      ArrayDeque<Long> dq = e.getValue();
      synchronized (dq) {
        while (!dq.isEmpty() && now - dq.peekFirst() >= windowMs) dq.pollFirst();
        return dq.isEmpty();
      }
    });
  }

  /** 当前 key 数（测试/运维观察用）。 */
  public int keyCount() {
    return windows.size();
  }

  /**
   * 超容量时：优先清窗口内已无记录的死 key，仍超限则一次性批量驱逐到 maxKeys 的 90%
   * （滞回水位，与 SessionAccumulator 同方案）：单趟收集+排序，且触顶后不会
   * "每来一个新 key 就再全表扫描一趟"——攻击流量下驱逐成本被 10% 容量摊薄。
   */
  private void evictStaleOrOldest(long now, long windowMs) {
    if (windows.size() <= maxKeys) return;
    // key → 最后访问时间；死 key（窗口内无记录）直接删除
    Map<String, Long> lastSeen = new java.util.HashMap<>(windows.size() * 2);
    windows.entrySet().removeIf(e -> {
      ArrayDeque<Long> dq = e.getValue();
      long last;
      synchronized (dq) {
        while (!dq.isEmpty() && now - dq.peekFirst() >= windowMs) dq.pollFirst();
        if (dq.isEmpty()) return true;
        last = dq.peekLast();
      }
      lastSeen.put(e.getKey(), last);
      return false;
    });
    int target = Math.max(1, maxKeys - Math.max(1, maxKeys / 10));
    int excess = windows.size() - target;
    if (excess <= 0) return;
    List<Map.Entry<String, Long>> order = new java.util.ArrayList<>(lastSeen.entrySet());
    order.sort(Map.Entry.comparingByValue()); // 最旧访问在前
    for (int i = 0; i < excess && i < order.size(); i++) windows.remove(order.get(i).getKey());
  }
}
