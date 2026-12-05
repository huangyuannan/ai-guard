package com.tradediary.aiguard;

import com.tradediary.aiguard.audit.AsyncAuditRecorder;
import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.audit.AuditRecorder;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** 异步审计装饰器：close 冲刷完整、delegate 异常吞掉、队列满丢弃不阻塞主流程。 */
class AsyncAuditRecorderTest {

  private static AuditEvent event(int score) {
    return new AuditEvent(Instant.now(), "INPUT", 1, "1.2.3.4", "/api/ai/chat",
        Collections.singletonList("io-cn-1"), score, "PASS", "snippet");
  }

  @Test
  void closeFlushesAllAndSwallowsDelegateErrors() throws Exception {
    AtomicInteger count = new AtomicInteger();
    AuditRecorder counting = e -> {
      count.incrementAndGet();
      if (e.score() == 999) throw new IllegalStateException("poison"); // 单条异常不得中断批次
    };
    AsyncAuditRecorder rec = new AsyncAuditRecorder(counting);
    for (int i = 0; i < 250; i++) rec.record(event(i == 100 ? 999 : 10));
    rec.close();
    assertEquals(250, count.get(), "close 后 250 条应全部冲刷到 delegate");
  }

  @Test
  void fullQueueDropsWithoutBlocking() throws Exception {
    AtomicInteger count = new AtomicInteger();
    AuditRecorder slow = e -> {
      try {
        Thread.sleep(20);
      } catch (InterruptedException ie) {
        Thread.currentThread().interrupt();
      }
      count.incrementAndGet();
    };
    AsyncAuditRecorder rec = new AsyncAuditRecorder(slow, 1);
    long t0 = System.currentTimeMillis();
    for (int i = 0; i < 50; i++) rec.record(event(10)); // 队列满 → offer 失败静默丢弃
    long elapsed = System.currentTimeMillis() - t0;
    assertTrue(elapsed < 2000, "record 不得被慢 delegate 反压，实际耗时 " + elapsed + "ms");
    rec.close();
    assertTrue(count.get() < 50, "队列满时应有事件被丢弃");
    assertTrue(count.get() >= 1, "至少队首事件被处理");
  }
}
