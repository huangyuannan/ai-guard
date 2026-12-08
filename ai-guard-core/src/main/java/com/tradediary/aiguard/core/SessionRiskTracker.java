package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;

import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 会话级跨轮风险累加器：把同一会话（key 建议 uid+sessionId）每一轮的规则得分累加到滑动窗口，
 * 识别"渐进式越狱"——单轮每条都低于拦截阈值，多轮试探累积起来才构成攻击。
 * <p>
 * 与 SessionAccumulator 的区别：
 * - SessionAccumulator 做"拼接后整体重打分"，同一规则在窗口里只计一次分，
 *   因此"反复试探同一规则"永远打不穿；
 * - 本类做"跨轮得分累加"，每轮独立得分累进窗口，重复试探会持续推高总分。
 * <p>
 * 去重：客户端每轮都带完整历史，同一条消息会被反复提交。按轮内容指纹去重，
 * 同一内容在窗口内只计一次分，避免重发历史把分数刷爆。
 * <p>
 * 衰减：每一轮按自身时间戳独立衰减——每经过 decayInterval，该轮得分扣 decayPoints（下限 0），
 * 避免久远的试探长期背锅。
 * <p>
 * 线程安全：ConcurrentHashMap 保证条目级并发（不同 key 互相不阻塞），每个 Window 对象自身有锁
 * 保护内部状态。与 AutoBanManager 同一范式。
 */
public class SessionRiskTracker {

  /** 窗口内一轮：当前得分（衰减后）+ 内容指纹 + 计入时间戳 */
  private static final class Turn {
    int score;
    final String fingerprint;
    final long ts;

    Turn(int score, String fingerprint, long ts) {
      this.score = score;
      this.fingerprint = fingerprint;
      this.ts = ts;
    }
  }

  private static final class Window {
    /** 每轮得分（按时间先后） */
    final Deque<Turn> turns = new ArrayDeque<>();
    /** 轮次得分之和 */
    int total;
    /** 累计得分达到的峰值（用于审计展示） */
    int peak;
    volatile long lastTouch;

    Window(long now) { this.lastTouch = now; }
  }

  private final int maxTurns;
  private final long decayIntervalMillis;
  private final int decayPoints;
  private final long idleTtlMillis;
  private final int maxSessions;
  private final ConcurrentHashMap<String, Window> sessions;

  public SessionRiskTracker(AiGuardConfig.MultiTurn cfg) {
    this.maxTurns = Math.max(1, cfg.getMaxTurns());
    this.decayIntervalMillis = Math.max(0, cfg.getDecayInterval().toMillis());
    this.decayPoints = Math.max(0, cfg.getDecayPoints());
    this.idleTtlMillis = Math.max(1, cfg.getIdleTtl().toMillis());
    this.maxSessions = Math.max(16, cfg.getMaxSessions());
    this.sessions = new ConcurrentHashMap<>();
  }

  /**
   * 记录一轮得分并返回当前累加结果。
   *
   * @param key         会话标识
   * @param score       本轮规则得分（0 分不计入，避免正常对话刷窗口）
   * @param fingerprint 轮内容指纹（用于去重；null/空 时不去重）
   * @return 累加结果（total=当前窗口总分，turns=窗口内计分轮数）
   */
  public RiskState add(String key, int score, String fingerprint) {
    if (key == null) return RiskState.ZERO;
    long now = System.currentTimeMillis();
    Window w = sessions.computeIfAbsent(key, k -> new Window(now));
    RiskState result;
    synchronized (w) {
      if (now - w.lastTouch > idleTtlMillis) {
        // 过期窗口重置
        w.turns.clear();
        w.total = 0;
      }
      w.lastTouch = now;
      if (score > 0 && !alreadyCounted(w, fingerprint)) {
        w.turns.addLast(new Turn(score, fingerprint == null ? "" : fingerprint, now));
      }
      while (w.turns.size() > maxTurns) {
        w.turns.removeFirst();
      }
      recompute(w, now);
      if (w.total > w.peak) w.peak = w.total;
      result = new RiskState(w.total, w.turns.size(), w.peak);
    }
    // 全局驱逐在条目锁释放后做：不持窗口锁跑全表扫描，避免放大锁持有时间
    evictIfNeeded(now);
    return result;
  }

  /** 该内容指纹是否已在窗口内计过分（窗口内保留越久越容易被重复提交命中）。 */
  private boolean alreadyCounted(Window w, String fingerprint) {
    if (fingerprint == null || fingerprint.isEmpty()) return false;
    for (Turn t : w.turns) {
      if (fingerprint.equals(t.fingerprint)) return true;
    }
    return false;
  }

  /** 按各轮自身时间戳做时间衰减，并重算窗口总分。 */
  private void recompute(Window w, long now) {
    int total = 0;
    for (Turn t : w.turns) {
      if (decayIntervalMillis > 0 && decayPoints > 0) {
        long steps = (now - t.ts) / decayIntervalMillis;
        if (steps > 0) {
          int cut = (int) Math.min(steps * (long) decayPoints, t.score);
          t.score -= cut;
        }
      }
      total += t.score;
    }
    w.total = total;
  }

  /** 当前会话累加状态（不记录新轮次，但会刷新衰减结果）。 */
  public RiskState peek(String key) {
    if (key == null) return RiskState.ZERO;
    Window w = sessions.get(key);
    if (w == null) return RiskState.ZERO;
    long now = System.currentTimeMillis();
    synchronized (w) {
      if (now - w.lastTouch > idleTtlMillis) {
        sessions.remove(key, w);
        return RiskState.ZERO;
      }
      recompute(w, now);
      return new RiskState(w.total, w.turns.size(), w.peak);
    }
  }

  /** 清除某会话（会话删除时可调用）。 */
  public void clear(String key) {
    if (key != null) sessions.remove(key);
  }

  public void clearAll() { sessions.clear(); }

  public int size() { return sessions.size(); }

  /**
   * 条目级驱逐：size 超过 maxSessions 时按 lastTouch 最旧驱逐。
   * 比 AutoBanManager.evictIfNeeded 简单：不区分"活/死"条目，过期窗口已在 add/peek 里清除。
   * <p>
   * 滞回批量（与 SessionAccumulator 同方案）：触顶后一次清到容量的 90%，
   * 把 O(n log n) 全表排序从"每请求"摊还为"每 10% 容量一批新会话"，
   * 防攻击者用海量新 sessionKey 把 CPU 吃满。
   */
  private void evictIfNeeded(long now) {
    if (sessions.size() <= maxSessions) return;
    int target = Math.max(1, maxSessions - Math.max(1, maxSessions / 10));
    List<Map.Entry<String, Window>> order = new ArrayList<>(sessions.entrySet());
    order.sort((a, b) -> Long.compare(a.getValue().lastTouch, b.getValue().lastTouch));
    int excess = sessions.size() - target;
    for (int i = 0; i < excess && i < order.size(); i++) {
      sessions.remove(order.get(i).getKey());
    }
  }

  /** 累加结果。 */
  public static final class RiskState {
    public static final RiskState ZERO = new RiskState(0, 0, 0);

    private final int total;
    private final int turns;
    private final int peak;

    public RiskState(int total, int turns, int peak) {
      this.total = total;
      this.turns = turns;
      this.peak = peak;
    }

    /** 窗口内当前总分 */
    public int total() { return total; }
    /** 窗口内计分轮数 */
    public int turns() { return turns; }
    /** 历史峰值 */
    public int peak() { return peak; }

    /** 是否达到拦截阈值 */
    public boolean exceeded(int threshold) { return total >= threshold; }

    @Override
    public String toString() {
      return "RiskState{total=" + total + ", turns=" + turns + ", peak=" + peak + "}";
    }
  }
}
