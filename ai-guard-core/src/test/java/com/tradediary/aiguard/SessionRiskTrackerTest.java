package com.tradediary.aiguard;

import com.tradediary.aiguard.core.SessionRiskTracker;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

/** 跨轮风险累加器：累加、指纹去重、窗口上限、时间衰减、LRU 有界。 */
class SessionRiskTrackerTest {

  static AiGuardConfig.MultiTurn cfg() {
    AiGuardConfig.MultiTurn m = new AiGuardConfig.MultiTurn();
    m.setEnabled(true);
    m.setThreshold(60);
    m.setMaxTurns(10);
    m.setDecayInterval(Duration.ofMinutes(10));
    m.setDecayPoints(10);
    m.setIdleTtl(Duration.ofMinutes(30));
    m.setMaxSessions(5000);
    return m;
  }

  @Test
  void accumulatesAcrossTurns() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    assertEquals(30, t.add("s1", 30, "a").total());
    assertEquals(60, t.add("s1", 30, "b").total());
    assertTrue(t.peek("s1").exceeded(60));
    assertEquals(2, t.peek("s1").turns());
  }

  @Test
  void zeroScoreNotCounted() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    assertEquals(0, t.add("s1", 0, "a").total());
    assertEquals(0, t.peek("s1").turns());
  }

  @Test
  void sameFingerprintCountedOnce() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    t.add("s1", 30, "fp1");
    // 客户端重发同一内容（带完整历史）不应重复计分
    assertEquals(30, t.add("s1", 30, "fp1").total());
    assertEquals(1, t.peek("s1").turns());
  }

  @Test
  void nullFingerprintNotDeduped() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    t.add("s1", 30, null);
    assertEquals(60, t.add("s1", 30, null).total());
  }

  @Test
  void windowCapDropsOldest() {
    AiGuardConfig.MultiTurn m = cfg();
    m.setMaxTurns(2);
    SessionRiskTracker t = new SessionRiskTracker(m);
    t.add("s1", 30, "a");
    t.add("s1", 30, "b");
    t.add("s1", 30, "c");
    // 只保留最近两轮
    assertEquals(60, t.peek("s1").total());
    assertEquals(2, t.peek("s1").turns());
  }

  @Test
  void sessionsAreIsolated() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    t.add("s1", 50, "a");
    assertEquals(0, t.peek("s2").total());
  }

  @Test
  void peakKeptAfterDecay() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    t.add("s1", 80, "a");
    assertEquals(80, t.peek("s1").peak());
  }

  @Test
  void decayReducesOldTurnScore() {
    AiGuardConfig.MultiTurn m = cfg();
    m.setDecayInterval(Duration.ofMillis(1));
    m.setDecayPoints(10);
    SessionRiskTracker t = new SessionRiskTracker(m);
    t.add("s1", 50, "a");
    // 等待跨过一个衰减间隔
    try {
      Thread.sleep(20);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
    assertTrue(t.peek("s1").total() < 50, "过期轮次应被衰减，实际=" + t.peek("s1").total());
  }

  @Test
  void clearRemovesSession() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    t.add("s1", 50, "a");
    assertEquals(1, t.size());
    t.clear("s1");
    assertEquals(0, t.size());
    assertEquals(0, t.peek("s1").total());
  }

  @Test
  void lruKeepsSessionsBounded() {
    AiGuardConfig.MultiTurn m = cfg();
    m.setMaxSessions(16); // 实现内最小值 16
    SessionRiskTracker t = new SessionRiskTracker(m);
    for (int i = 0; i < 100; i++) {
      t.add("s" + i, 10, "fp" + i);
    }
    assertTrue(t.size() <= 16, "会话数应受 LRU 上限约束，实际=" + t.size());
  }

  @Test
  void nullKeyIsNoop() {
    SessionRiskTracker t = new SessionRiskTracker(cfg());
    assertEquals(0, t.add(null, 50, "a").total());
    assertEquals(0, t.peek(null).total());
  }
}
