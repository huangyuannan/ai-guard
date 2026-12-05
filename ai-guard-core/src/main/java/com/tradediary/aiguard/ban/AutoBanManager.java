package com.tradediary.aiguard.ban;

import com.tradediary.aiguard.AiGuardConfig;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * 自动封禁（内存实现，BanStore 默认落地）：同一来源 key 软硬双轨计数——
 * 硬事件（输入注入 BLOCK）累计 threshold 次、软事件（限流 429）累计 rateLimitThreshold 次，
 * 任一达标即在 window 内封禁 duration（dry-run 的 DRY_RUN 不计入）。
 * 内存实现，重启清零、多实例不共享（跨进程共享换 ai-guard-redis 的 RedisBanStore）；
 * maxEntries 超限驱逐已死条目，防膨胀。
 */
public class AutoBanManager implements BanStore, BanAdmin {

  private static final class Entry {
    final ArrayDeque<Long> soft = new ArrayDeque<>(); // 软事件（限流 429）时间戳
    final ArrayDeque<Long> hard = new ArrayDeque<>(); // 硬事件（输入 BLOCK）时间戳
    /** volatile：isBanned 无锁读，需保证写侧（synchronized(e) 内）对读线程可见且 long 读写原子 */
    volatile long bannedUntil;
  }

  private final AiGuardConfig.AutoBan cfg;
  private final LongSupplier clockMillis;
  private final ConcurrentHashMap<String, Entry> entries = new ConcurrentHashMap<>();

  public AutoBanManager(AiGuardConfig.AutoBan cfg) {
    this(cfg, System::currentTimeMillis);
  }

  /** 测试可注入假时钟。 */
  public AutoBanManager(AiGuardConfig.AutoBan cfg, LongSupplier clockMillis) {
    this.cfg = cfg;
    this.clockMillis = clockMillis;
  }

  @Override
  public boolean isBanned(String key) {
    Entry e = entries.get(key);
    return e != null && e.bannedUntil > clockMillis.getAsLong();
  }

  /** 记一次拦截事件（默认硬事件）；返回 true 表示本次记录恰好触发了封禁（调用方据此记审计）。 */
  @Override
  public boolean recordBlock(String key, boolean hard) {
    long now = clockMillis.getAsLong();
    evictIfNeeded(now);
    Entry e = entries.computeIfAbsent(key, k -> new Entry());
    synchronized (e) {
      if (e.bannedUntil > now) return false; // 已在封禁期，不重复触发
      long windowMs = Math.max(1, cfg.getWindow().toMillis());
      sweepWindow(e.soft, now, windowMs);
      sweepWindow(e.hard, now, windowMs);
      (hard ? e.hard : e.soft).addLast(now);
      if (e.hard.size() < Math.max(1, cfg.getThreshold())
          && e.soft.size() < Math.max(1, cfg.getRateLimitThreshold())) return false;
      e.bannedUntil = now + Math.max(1, cfg.getDuration().toMillis());
      e.soft.clear();
      e.hard.clear();
      return true;
    }
  }

  private static void sweepWindow(ArrayDeque<Long> q, long now, long windowMs) {
    while (!q.isEmpty() && now - q.peekFirst() >= windowMs) q.pollFirst();
  }

  /** 当前处于封禁期的来源数（测试/运维观察用）。 */
  public int bannedCount() {
    long now = clockMillis.getAsLong();
    int n = 0;
    for (Entry e : entries.values()) {
      synchronized (e) {
        if (e.bannedUntil > now) n++;
      }
    }
    return n;
  }

  // ---------- BanAdmin（管理端） ----------

  @Override
  public List<BanEntry> listBanned() {
    long now = clockMillis.getAsLong();
    List<BanEntry> out = new ArrayList<>();
    for (java.util.Map.Entry<String, Entry> me : entries.entrySet()) {
      Entry e = me.getValue();
      synchronized (e) {
        if (e.bannedUntil > now) {
          out.add(new BanEntry(me.getKey(), e.bannedUntil, e.bannedUntil - now));
        }
      }
    }
    out.sort(Comparator.comparingLong(BanEntry::getRemainingMillis).reversed());
    return out;
  }

  @Override
  public boolean ban(String key, Duration duration) {
    if (key == null || key.trim().isEmpty()) return false;
    long now = clockMillis.getAsLong();
    long durMs = duration == null ? 0L : duration.toMillis();
    if (durMs <= 0) durMs = Math.max(1, cfg.getDuration().toMillis()); // 未指定时长用默认封禁时长
    Entry e = entries.computeIfAbsent(key.trim(), k -> new Entry());
    synchronized (e) {
      e.bannedUntil = now + durMs;
      e.soft.clear();
      e.hard.clear();
    }
    return true;
  }

  @Override
  public boolean unban(String key) {
    if (key == null || key.trim().isEmpty()) return false;
    Entry e = entries.remove(key.trim());
    if (e == null) return false;
    synchronized (e) {
      boolean wasBanned = e.bannedUntil > clockMillis.getAsLong();
      e.bannedUntil = 0L;
      e.soft.clear();
      e.hard.clear();
      return wasBanned;
    }
  }

  private void evictIfNeeded(long now) {
    int max = Math.max(1, cfg.getMaxEntries());
    if (entries.size() <= max) return;
    // 一轮扫描：死条目直接删；活条目按最后活动时间取最旧驱逐（不随机删，
    // 防攻击者用海量新 key 把仍在封禁期的来源挤出去）
    java.util.Map<String, Long> alive = new java.util.HashMap<>();
    entries.entrySet().removeIf(en -> {
      Entry e = en.getValue();
      synchronized (e) {
        if (e.bannedUntil <= now && e.soft.isEmpty() && e.hard.isEmpty()) return true;
        long last = e.bannedUntil;
        Long s = e.soft.peekLast();
        Long h = e.hard.peekLast();
        if (s != null && s > last) last = s;
        if (h != null && h > last) last = h;
        alive.put(en.getKey(), last);
        return false;
      }
    });
    int excess = entries.size() - max;
    if (excess <= 0) return;
    List<String> order = new ArrayList<>(alive.keySet());
    order.sort(java.util.Comparator.comparingLong(alive::get)); // 最旧活动在前
    for (int i = 0; i < excess && i < order.size(); i++) entries.remove(order.get(i));
  }
}
