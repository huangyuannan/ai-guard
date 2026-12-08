package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 会话级文本累积窗口：把同一会话（key 建议 uid+sessionId）的用户输入按轮次拼成滑动窗口，
 * 供"多轮拆分注入"检测——每条消息单独看无害、拼接后才命中规则的场景。
 * <p>
 * - 每个会话最多保留最近 maxChars 字符（超出从最旧截断）
 * - 空闲超过 idleTtl 的条目在访问时清除
 * - 会话总数超过 maxSessions 时按最久未用驱逐（LRU）
 * <p>
 * 片段之间用单个空格连接：只还原"词级拆分"（把一句话拆成多条消息），
 * 不做无分隔直接拼接，避免相邻消息恰好组成关键词的误报。
 * <p>
 * 线程安全：ConcurrentHashMap 保证不同 key 互不阻塞，每个 Window 对象自身有锁保护。
 */
public class SessionAccumulator {

  private static final class Window {
    final StringBuilder buf = new StringBuilder();
    volatile long lastTouch;

    Window(long now) { this.lastTouch = now; }
  }

  private final int maxChars;
  private final long idleTtlMillis;
  private final int maxSessions;
  private final ConcurrentHashMap<String, Window> sessions;

  public SessionAccumulator(AiGuardConfig.Session cfg) {
    this.maxChars = Math.max(64, cfg.getMaxChars());
    this.idleTtlMillis = Math.max(1, cfg.getIdleTtl().toMillis());
    this.maxSessions = Math.max(16, cfg.getMaxSessions());
    this.sessions = new ConcurrentHashMap<>();
  }

  /** 追加一条已归一化的用户文本；空文本/空 key 忽略。 */
  public void append(String key, String normalizedText) {
    if (key == null || normalizedText == null || normalizedText.isEmpty()) return;
    long now = System.currentTimeMillis();
    Window e = sessions.computeIfAbsent(key, k -> new Window(now));
    synchronized (e) {
      if (now - e.lastTouch > idleTtlMillis) {
        // 过期窗口重置
        e.buf.setLength(0);
      }
      e.lastTouch = now;
      if (e.buf.length() > 0) e.buf.append(' ');
      e.buf.append(normalizedText);
      if (e.buf.length() > maxChars) e.buf.delete(0, e.buf.length() - maxChars);
    }
    evictIfNeeded();
  }

  /** 当前累积窗口；无数据或已过期返回 null。 */
  public String tail(String key) {
    if (key == null) return null;
    Window e = sessions.get(key);
    if (e == null) return null;
    long now = System.currentTimeMillis();
    synchronized (e) {
      if (now - e.lastTouch > idleTtlMillis) {
        sessions.remove(key, e);
        return null;
      }
      return e.buf.length() == 0 ? null : e.buf.toString();
    }
  }

  /** 清除某会话窗口（会话删除时可调用）。 */
  public void clear(String key) {
    if (key != null) sessions.remove(key);
  }

  public void clearAll() { sessions.clear(); }

  public int size() { return sessions.size(); }

  /**
   * size 超限时按 lastTouch 最旧驱逐。
   * <p>
   * 滞回驱逐：触顶后一次批量清到容量的 90%，把 O(n log n) 全表排序的代价从
   * "每条 append"（容量触顶后每个新会话都触发一轮排序，攻击流量下 CPU 被驱逐吃满）
   * 摊还为"每 10% 容量一批新会话"。maxSessions 仍是内存上限，只是实际占用在
   * [90%, 100%] 区间振荡——对护栏会话窗口而言，牺牲 10% 容量换稳定性可接受。
   */
  private void evictIfNeeded() {
    if (sessions.size() <= maxSessions) return;
    int target = Math.max(1, maxSessions - Math.max(1, maxSessions / 10));
    List<Map.Entry<String, Window>> order = new ArrayList<>(sessions.entrySet());
    order.sort((a, b) -> Long.compare(a.getValue().lastTouch, b.getValue().lastTouch));
    int excess = sessions.size() - target;
    for (int i = 0; i < excess && i < order.size(); i++) {
      sessions.remove(order.get(i).getKey());
    }
  }
}
