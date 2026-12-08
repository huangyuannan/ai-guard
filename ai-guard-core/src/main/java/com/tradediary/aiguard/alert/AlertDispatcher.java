package com.tradediary.aiguard.alert;

import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.NoopGuardMetrics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 告警分发器：冷却去重 + 异步投递 + 异常兜底，包装应用侧的 AlertNotifier。
 * <p>
 * 冷却按"来源 + 事件类型"维度去重：同一来源在冷却窗口内重复触发只告警一次，
 * 防止连续攻击把通知渠道刷爆。冷却记录使用有界 LRU（maxEntries），超限淘汰最旧条目；
 * 冷却表由本实例锁保护（护栏嵌入并发 Web 请求，LinkedHashMap 非线程安全）。
 * <p>
 * 通知投递在单线程守护线程上异步执行（有界队列，满则丢弃并计数）：
 * 慢通知渠道（IM/HTTP 推送）不会拖垮业务请求线程。
 * <p>
 * 所有异常一律兜底并限频记日志——告警是旁路能力，失败绝不影响护栏主链路与 AI 请求。
 */
public class AlertDispatcher {

  private static final Logger log = LoggerFactory.getLogger(AlertDispatcher.class);

  /** 异步投递队列容量：攻击风暴下超出即丢弃（冷却去重已把速率压到窗口级，正常远用不满） */
  private static final int QUEUE_CAPACITY = 256;
  /** 通知失败日志限频：同一 dispatcher 每 30 秒最多一条 */
  private static final long FAILURE_LOG_INTERVAL_MS = 30_000L;

  private final AlertNotifier delegate;
  private final Duration cooldown;
  private final int maxEntries;
  /** 来源+类型 → 上次告警时间戳（毫秒），LRU 有界；所有访问持 this 锁 */
  private final LinkedHashMap<String, Long> recent;
  private final ThreadPoolExecutor executor;
  private final AtomicLong droppedCount = new AtomicLong();
  private final AtomicLong failureCount = new AtomicLong();
  /** 冷却窗口内被去重抑制的告警数（运维观察：触发≠通知） */
  private final AtomicLong cooldownCount = new AtomicLong();
  private final AtomicLong lastFailureLog = new AtomicLong(0);
  /** 指标出口：默认 Noop（零开销），适配层可注入 Micrometer 等实现 */
  private volatile GuardMetrics metrics = new NoopGuardMetrics();

  public AlertDispatcher(AlertNotifier delegate, Duration cooldown, int maxEntries) {
    this.delegate = delegate;
    this.cooldown = cooldown == null ? Duration.ZERO : cooldown;
    this.maxEntries = Math.max(1, maxEntries);
    this.recent = new LinkedHashMap<String, Long>(16, 0.75f, true) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
        return size() > AlertDispatcher.this.maxEntries;
      }
    };
    this.executor = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
        new LinkedBlockingQueue<Runnable>(QUEUE_CAPACITY),
        r -> {
          Thread t = new Thread(r, "ai-guard-alert");
          t.setDaemon(true);
          return t;
        },
        (r, e) -> { // 队列满：丢弃并计数，不阻塞业务线程
          droppedCount.incrementAndGet();
          metrics.recordAlertSuppressed("queue_full");
        });
  }

  /** 注入指标实现（null 忽略，保持 Noop）。 */
  public void setMetrics(GuardMetrics m) {
    if (m != null) this.metrics = m;
  }

  /** 触发告警：冷却命中则静默丢弃，否则入队异步委派给应用侧实现（绝不阻塞调用线程）。 */
  public void dispatch(AlertEvent event) {
    if (event == null || delegate == null) return;
    try {
      if (!shouldNotify(event)) {
        cooldownCount.incrementAndGet();
        metrics.recordAlertSuppressed("cooldown");
        return;
      }
      executor.execute(() -> notifyQuietly(event));
    } catch (Throwable t) {
      // 入队失败也不影响主流程
      logFailure(t);
    }
  }

  /** 冷却判定：同一 key 在窗口内已告警过则不再重复通知（持锁，冷却表非线程安全）。 */
  synchronized boolean shouldNotify(AlertEvent event) {
    if (cooldown.isZero() || cooldown.isNegative()) return true;
    String key = event.getType() + "|" + event.getIp() + "|" + event.getUserId();
    long now = Instant.now().toEpochMilli();
    Long last = recent.get(key);
    if (last != null && now - last < cooldown.toMillis()) return false;
    recent.put(key, now);
    return true;
  }

  /** 实际投递（异步线程）：异常兜底 + 限频日志，渠道持续失败不再完全静默；记录投递延迟。 */
  private void notifyQuietly(AlertEvent event) {
    long startNanos = System.nanoTime();
    try {
      delegate.notify(event);
    } catch (Throwable t) {
      failureCount.incrementAndGet();
      logFailure(t);
    } finally {
      metrics.recordAlertLatency(Duration.ofNanos(System.nanoTime() - startNanos));
    }
  }

  private void logFailure(Throwable t) {
    long now = Instant.now().toEpochMilli();
    long last = lastFailureLog.get();
    if (now - last >= FAILURE_LOG_INTERVAL_MS && lastFailureLog.compareAndSet(last, now)) {
      log.warn("[ai-guard] 告警投递失败（{} 次），限频日志: {}", failureCount.get(), t.toString());
    }
  }

  /** 队列满被丢弃的告警数（运维观察用）。 */
  public long droppedCount() { return droppedCount.get(); }

  /** 投递失败的告警数（运维观察用）。 */
  public long failureCount() { return failureCount.get(); }

  /** 冷却窗口内被去重抑制的告警数（运维观察用）。 */
  public long cooldownCount() { return cooldownCount.get(); }

  /** 停止异步投递（适配层 destroy 时调用；守护线程，不调用也不会阻止 JVM 退出）。 */
  public void shutdown() {
    executor.shutdown();
  }
}
