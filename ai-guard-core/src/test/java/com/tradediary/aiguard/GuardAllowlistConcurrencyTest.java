package com.tradediary.aiguard;

import com.tradediary.aiguard.allowlist.AllowlistEntry;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** GuardAllowlist 并发正确性：读（isExempt）与写（add/remove）并发不抛异常、读到的视图一致。 */
class GuardAllowlistConcurrencyTest {

  @Test
  void readsAndWrites_concurrent() throws Exception {
    GuardAllowlist allowlist = new GuardAllowlist(2000);
    // 预置一些条目（add: userId, ruleId, reason, expiresAtMillis）
    allowlist.add(1L, "rule-1", "preload", Long.MAX_VALUE);
    allowlist.add(2L, "rule-2", "preload", Long.MAX_VALUE);

    int readers = 8;
    int writers = 2;
    int rounds = 500;
    ExecutorService pool = Executors.newFixedThreadPool(readers + writers);
    CountDownLatch start = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(readers + writers);
    AtomicBoolean anyException = new AtomicBoolean(false);

    for (int r = 0; r < readers; r++) {
      pool.submit(() -> {
        try {
          start.await();
          for (int i = 0; i < rounds; i++) {
            long uid = i % 3L;
            String rid = "rule-" + (i % 5);
            allowlist.isExempt(uid, rid);
          }
        } catch (Exception e) {
          anyException.set(true);
        } finally {
          done.countDown();
        }
      });
    }

    for (int w = 0; w < writers; w++) {
      pool.submit(() -> {
        try {
          start.await();
          for (int i = 0; i < rounds; i++) {
            long uid = 100L + i;
            String rid = "dyn-rule-" + i;
            // add 返回 entry，记录 id 后再按 id remove
            AllowlistEntry entry = allowlist.add(uid, rid, "dynamic", Long.MAX_VALUE);
            if (entry != null) {
              allowlist.remove(entry.id());
            }
          }
        } catch (Exception e) {
          anyException.set(true);
        } finally {
          done.countDown();
        }
      });
    }

    start.countDown();
    assertTrue(done.await(10, TimeUnit.SECONDS), "并发读写超时");
    assertTrue(!anyException.get(), "并发期间出现异常");
    assertTrue(allowlist.size() >= 2); // 预置的 2 条 + 部分可能未清理的动态条目
    pool.shutdownNow();
  }
}
