package com.tradediary.aiguard.rate;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.exceptions.JedisException;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * 基于 Redis ZSET 滑动窗口的分布式限流：计数跨进程共享，Lua 脚本保证原子性。
 * Redis 不可用时 fail-open（放行并节流告警），保证业务可用性优先。
 */
public class RedisRateLimiter implements RateLimiter {

  private static final Logger log = LoggerFactory.getLogger(RedisRateLimiter.class);
  private static final String KEY_PREFIX = "ai-guard:rl:";
  private static final long WARN_INTERVAL_MS = 30_000L;

  /**
   * 滑动窗口计数 + 占额一次完成，避免并发下超限。
   * 时间源用 Redis 服务端 TIME（而非应用时钟）：多实例间 NTP 偏移不会再扭曲窗口；
   * Redis >= 5 默认 script effects replication，脚本内 TIME 的非确定性安全。
   * ARGV: [1]=windowMs [2]=capacity [3]=member。
   */
  private static final String SLIDING_WINDOW_SCRIPT =
      "local t = redis.call('TIME')\n"
          + "local now = t[1] * 1000 + math.floor(t[2] / 1000)\n"
          + "redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now - tonumber(ARGV[1]))\n"
          + "if redis.call('ZCARD', KEYS[1]) < tonumber(ARGV[2]) then\n"
          + "  redis.call('ZADD', KEYS[1], now, ARGV[3])\n"
          + "  redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[1]) * 2)\n"
          + "  return 1\n"
          + "end\n"
          + "return 0";

  private final JedisPool pool;
  private final AtomicLong lastWarn = new AtomicLong(0);
  private volatile Consumer<String> failOpenListener;

  public RedisRateLimiter(JedisPool pool) {
    this.pool = pool;
  }

  /** fail-open 事件回调（op=组件名）：适配层用它上报指标/告警，异常绝不影响放行路径。 */
  public void setFailOpenListener(Consumer<String> failOpenListener) {
    this.failOpenListener = failOpenListener;
  }

  @Override
  public boolean tryAcquire(String key, int capacity, Duration window) {
    try (Jedis jedis = pool.getResource()) {
      // now 由脚本内 redis.call('TIME') 取得，不再传应用时钟
      Object r = jedis.eval(SLIDING_WINDOW_SCRIPT, 1, KEY_PREFIX + key,
          Long.toString(window.toMillis()), Integer.toString(capacity),
          UUID.randomUUID().toString());
      return ((Long) r) == 1L; // member 用 UUID，防多实例同毫秒被 ZADD 去重
    } catch (JedisException | IllegalStateException e) { // ISE：池 close 后 getResource()，停机在途请求同样降级
      warnThrottled(e);
      notifyFailOpen("rate-limit");
      return true; // fail-open：Redis 故障不阻断业务
    }
  }

  private void notifyFailOpen(String op) {
    Consumer<String> l = failOpenListener;
    if (l == null) return;
    try {
      l.accept(op);
    } catch (RuntimeException ignored) {
      // 观测回调异常静默吞掉
    }
  }

  /** 同一异常 30 秒内只记一次，防 Redis 挂掉时日志风暴。 */
  private void warnThrottled(Throwable e) {
    long now = System.currentTimeMillis();
    long last = lastWarn.get();
    if (now - last >= WARN_INTERVAL_MS && lastWarn.compareAndSet(last, now)) {
      log.warn("[ai-guard] Redis 限流不可用,降级放行: {}", e.toString());
    }
  }
}
