package com.tradediary.aiguard.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * 异步审计装饰器：有界队列 + 单守护线程批量落库，把慢 I/O（如 JDBC）与主请求链路解耦。
 * 队列满时丢弃并告警——审计只是观察手段，绝不反压 AI 请求；
 * delegate 抛出的异常一律吞掉。close() 中断 worker 并最多等 2 秒，最后冲刷队列残留。
 */
public class AsyncAuditRecorder implements AuditRecorder, Closeable {

  private static final Logger log = LoggerFactory.getLogger(AsyncAuditRecorder.class);
  private static final int DEFAULT_CAPACITY = 1000;
  /** 单批最大条数（poll 1 条 + drainTo 至多 99 条） */
  private static final int BATCH_MAX = 100;

  private final AuditRecorder delegate;
  private final LinkedBlockingQueue<AuditEvent> queue;
  private final Thread worker;
  private volatile boolean running = true;
  /** 队列满被丢弃的审计事件数（运维观察：审计静默失效的唯一信号） */
  private final java.util.concurrent.atomic.AtomicLong droppedCount = new java.util.concurrent.atomic.AtomicLong();

  public AsyncAuditRecorder(AuditRecorder delegate) {
    this(delegate, DEFAULT_CAPACITY);
  }

  public AsyncAuditRecorder(AuditRecorder delegate, int queueCapacity) {
    this.delegate = delegate;
    this.queue = new LinkedBlockingQueue<>(Math.max(1, queueCapacity));
    this.worker = new Thread(this::run, "ai-guard-audit");
    this.worker.setDaemon(true);
    this.worker.start();
  }

  @Override
  public void record(AuditEvent event) {
    if (event == null) return;
    if (!queue.offer(event)) {
      droppedCount.incrementAndGet();
      log.warn("[ai-guard] 审计队列已满（capacity={}），丢弃 1 条 {} 事件", queue.size() + 1, event.type());
    }
  }

  /** 队列满被丢弃的审计事件数（测试/运维观察用）。 */
  public long droppedCount() { return droppedCount.get(); }

  private void run() {
    List<AuditEvent> batch = new ArrayList<>(BATCH_MAX);
    while (running) {
      try {
        AuditEvent first = queue.poll(1, TimeUnit.SECONDS);
        if (first == null) continue;
        batch.clear();
        batch.add(first);
        queue.drainTo(batch, BATCH_MAX - 1);
        flush(batch);
      } catch (InterruptedException e) {
        // close() 中断：退出循环，残留由 close 最终冲刷
        break;
      } catch (Throwable t) {
        log.warn("[ai-guard] 审计 worker 异常（不影响主流程）: {}", t.toString());
      }
    }
  }

  private void flush(List<AuditEvent> batch) {
    for (AuditEvent e : batch) {
      try {
        delegate.record(e);
      } catch (Throwable t) {
        // 单条失败不影响同批其余事件
      }
    }
  }

  @Override
  public void close() throws IOException {
    running = false;
    worker.interrupt();
    try {
      worker.join(2000);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
    List<AuditEvent> rest = new ArrayList<>();
    queue.drainTo(rest);
    flush(rest);
  }
}
