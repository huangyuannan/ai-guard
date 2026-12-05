package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;

import java.util.LinkedHashMap;
import java.util.Map;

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
 * 线程安全：单锁粗粒度即可（会话量小、操作是 O(窗口长度)）。
 */
public class SessionAccumulator {

  private static final class Window {
    final StringBuilder buf = new StringBuilder();
    long lastTouch;

    Window(long now) { this.lastTouch = now; }
  }

  private final int maxChars;
  private final long idleTtlMillis;
  private final LinkedHashMap<String, Window> sessions;

  public SessionAccumulator(AiGuardConfig.Session cfg) {
    this.maxChars = Math.max(64, cfg.getMaxChars());
    this.idleTtlMillis = Math.max(1, cfg.getIdleTtl().toMillis());
    int maxSessions = Math.max(16, cfg.getMaxSessions());
    this.sessions = new LinkedHashMap<String, Window>(64, 0.75f, true) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, Window> eldest) {
        return size() > maxSessions;
      }
    };
  }

  /** 追加一条已归一化的用户文本；空文本/空 key 忽略。 */
  public synchronized void append(String key, String normalizedText) {
    if (key == null || normalizedText == null || normalizedText.isEmpty()) return;
    long now = System.currentTimeMillis();
    Window e = sessions.get(key);
    if (e == null || now - e.lastTouch > idleTtlMillis) { // 过期视为新窗口
      e = new Window(now);
      sessions.put(key, e);
    }
    e.lastTouch = now;
    if (e.buf.length() > 0) e.buf.append(' ');
    e.buf.append(normalizedText);
    if (e.buf.length() > maxChars) e.buf.delete(0, e.buf.length() - maxChars);
  }

  /** 当前累积窗口；无数据或已过期返回 null。 */
  public synchronized String tail(String key) {
    if (key == null) return null;
    Window e = sessions.get(key);
    if (e == null) return null;
    if (System.currentTimeMillis() - e.lastTouch > idleTtlMillis) {
      sessions.remove(key);
      return null;
    }
    return e.buf.length() == 0 ? null : e.buf.toString();
  }

  /** 清除某会话窗口（会话删除时可调用）。 */
  public synchronized void clear(String key) {
    if (key != null) sessions.remove(key);
  }

  public synchronized void clearAll() { sessions.clear(); }

  public synchronized int size() { return sessions.size(); }
}
