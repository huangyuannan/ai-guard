package com.tradediary.aiguard;

import com.tradediary.aiguard.core.SessionRiskTracker;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** SessionRiskTracker 并发正确性：不同 sessionKey 完全并发，互不阻塞。 */
class SessionRiskTrackerConcurrencyTest {

  private static AiGuardConfig.MultiTurn cfg(int maxSessions) {
    AiGuardConfig.MultiTurn mt = new AiGuardConfig.MultiTurn();
    mt.setEnabled(true);
    mt.setMaxSessions(maxSessions);
    // decayInterval/idleTtl 用默认值（足够大），避免测试期间窗口滚动
    return mt;
  }

  @Test
  void differentSessionKeys_doNotBlockEachOther() throws Exception {
    SessionRiskTracker tracker = new SessionRiskTracker(cfg(64));
    int threads = 16;
    int perThread = 200;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);

    for (int t = 0; t < threads; t++) {
      final String key = "sess-" + t; // 每个线程独立 sessionKey
      pool.submit(() -> {
        try {
          start.await();
          for (int i = 0; i < perThread; i++) {
            tracker.add(key, 1, null);
          }
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        } finally {
          done.countDown();
        }
      });
    }

    long begin = System.nanoTime();
    start.countDown();
    assertTrue(done.await(5, TimeUnit.SECONDS), "并发操作超时——锁粒度可能太大导致串行化");
    long elapsedMs = (System.nanoTime() - begin) / 1_000_000;

    // 并发执行应明显小于串行预估（16 线程 3200 次 add 不应超 300ms）
    assertTrue(elapsedMs < 300, "16 线程并发 3200 次 add 应在 300ms 内完成，实际 " + elapsedMs + "ms");

    // 每个独立 key 都至少有数据（窗口足够大，不会过期）
    for (int t = 0; t < threads; t++) {
      assertTrue(tracker.peek("sess-" + t).total() > 0, "sess-" + t + " 应有累计分");
    }
    // session 数量 = thread 数（互不阻塞，每个 key 独立建条目）
    assertTrue(tracker.size() == threads, "应创建 " + threads + " 个 session");
    pool.shutdownNow();
  }

  @Test
  void sameSessionKey_isThreadSafe() throws Exception {
    SessionRiskTracker tracker = new SessionRiskTracker(cfg(64));
    int threads = 8;
    int perThread = 200;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);

    for (int t = 0; t < threads; t++) {
      pool.submit(() -> {
        try {
          start.await();
          for (int i = 0; i < perThread; i++) {
            tracker.add("shared-key", 1, null);
          }
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        } finally {
          done.countDown();
        }
      });
    }

    start.countDown();
    assertTrue(done.await(5, TimeUnit.SECONDS));

    SessionRiskTracker.RiskState st = tracker.peek("shared-key");
    assertTrue(st.total() > 0, "同一个 sessionKey 并发 add 后应有累计分");
    assertTrue(tracker.size() == 1); // 所有操作同一个 key
    pool.shutdownNow();
  }
}
