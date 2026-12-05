package com.tradediary.aiguard.ban;

import com.tradediary.aiguard.AiGuardConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.Pipeline;
import redis.clients.jedis.Response;
import redis.clients.jedis.exceptions.JedisException;
import redis.clients.jedis.params.ScanParams;
import redis.clients.jedis.resps.ScanResult;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * 封禁状态的 Redis 实现：拦截计数（ZSET 滑动窗口）与封禁标记（带 TTL 的 key）跨进程共享。
 * 语义与内存版 AutoBanManager 一致：recordBlock 返回 true 表示本次恰好触发封禁。
 * Redis 不可用时 fail-open（视为未封禁/不触发，放行并节流告警）。
 */
public class RedisBanStore implements BanStore, BanAdmin {

  private static final Logger log = LoggerFactory.getLogger(RedisBanStore.class);
  private static final String BAN_PREFIX = "ai-guard:ban:";
  private static final String BLOCKS_PREFIX = "ai-guard:blocks:";
  private static final long WARN_INTERVAL_MS = 30_000L;

  /**
   * 记一次拦截事件（软硬双轨：KEYS[1]=软计数 ZSET，KEYS[2]=硬计数 ZSET，KEYS[3]=封禁 key）。
   * 时间源用 Redis 服务端 TIME（而非应用时钟）：消除多实例 NTP 偏移对窗口的影响；
   * Redis >= 5 默认 script effects replication，脚本内 TIME 的非确定性安全。
   * ARGV: [1]=windowMs [2]=硬阈值 [3]=软阈值 [4]=durationMs [5]=hard 标志 [6]=member UUID。
   * 任一轨达标即 PSETEX 封禁 key 并清两轨计数。
   */
  private static final String RECORD_BLOCK_SCRIPT =
      "local t = redis.call('TIME')\n"
          + "local now = t[1] * 1000 + math.floor(t[2] / 1000)\n"
          + "redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now - tonumber(ARGV[1]))\n"
          + "redis.call('ZREMRANGEBYSCORE', KEYS[2], 0, now - tonumber(ARGV[1]))\n"
          + "if ARGV[5] == '1' then\n"
          + "  redis.call('ZADD', KEYS[2], now, ARGV[6])\n"
          + "else\n"
          + "  redis.call('ZADD', KEYS[1], now, ARGV[6])\n"
          + "end\n"
          + "if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[2])\n"
          + "    or redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then\n"
          + "  redis.call('PSETEX', KEYS[3], ARGV[4], '1')\n"
          + "  redis.call('DEL', KEYS[1], KEYS[2])\n"
          + "  return 1\n"
          + "end\n"
          + "redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[1]) * 2)\n"
          + "redis.call('PEXPIRE', KEYS[2], tonumber(ARGV[1]) * 2)\n"
          + "return 0";

  /** 手动封禁原子化（KEYS: 封禁 key、软计数、硬计数）：PSETEX 与清计数一条脚本完成，消除两步间竞态。 */
  private static final String BAN_SCRIPT =
      "redis.call('PSETEX', KEYS[1], ARGV[1], '1')\n"
          + "redis.call('DEL', KEYS[2], KEYS[3])\n"
          + "return 1";

  /** 解封原子化（KEYS 同上）：返回封禁 key 的删除数，>0 表示原本处于封禁。 */
  private static final String UNBAN_SCRIPT =
      "local n = redis.call('DEL', KEYS[1])\n"
          + "redis.call('DEL', KEYS[2], KEYS[3])\n"
          + "return n";

  private final JedisPool pool;
  private final AiGuardConfig.AutoBan cfg;
  private final AtomicLong lastWarn = new AtomicLong(0);
  private volatile Consumer<String> failOpenListener;

  public RedisBanStore(JedisPool pool, AiGuardConfig.AutoBan cfg) {
    this.pool = pool;
    this.cfg = cfg;
  }

  /** fail-open 事件回调（op=动作名）：适配层用它上报指标/告警，异常绝不影响降级路径。 */
  public void setFailOpenListener(Consumer<String> failOpenListener) {
    this.failOpenListener = failOpenListener;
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

  @Override
  public boolean isBanned(String key) {
    try (Jedis jedis = pool.getResource()) {
      // EXISTS 是单命令天然原子，无需再包一层 EVAL
      return jedis.exists(BAN_PREFIX + key);
    } catch (JedisException | IllegalStateException e) { // ISE：池 close 后 getResource()，停机在途请求同样降级
      warnThrottled("Redis 封禁状态查询不可用,降级放行", e);
      notifyFailOpen("ban-check");
      return false;
    }
  }

  @Override
  public boolean recordBlock(String key, boolean hard) {
    // 显式关闭 auto-ban 时不再记账/触发封禁（isBanned 仍可用，手动封禁不受影响），与内存版语义一致
    if (!cfg.isEnabled()) return false;
    try (Jedis jedis = pool.getResource()) {
      // now 由脚本内 redis.call('TIME') 取得，不再传应用时钟
      Object r = jedis.eval(RECORD_BLOCK_SCRIPT, 3,
          BLOCKS_PREFIX + key + ":soft", BLOCKS_PREFIX + key + ":hard", BAN_PREFIX + key,
          Long.toString(cfg.getWindow().toMillis()),
          Integer.toString(Math.max(1, cfg.getThreshold())),
          Integer.toString(Math.max(1, cfg.getRateLimitThreshold())),
          Long.toString(Math.max(1, cfg.getDuration().toMillis())),
          hard ? "1" : "0", UUID.randomUUID().toString());
      return ((Long) r) == 1L;
    } catch (JedisException | IllegalStateException e) { // ISE：池 close 后 getResource()，停机在途请求同样降级
      warnThrottled("Redis 封禁记账不可用,降级放行", e);
      notifyFailOpen("ban-record");
      return false;
    }
  }

  /** 同一异常 30 秒内只记一次，防 Redis 挂掉时日志风暴。 */
  private void warnThrottled(String msg, Throwable e) {
    long now = System.currentTimeMillis();
    long last = lastWarn.get();
    if (now - last >= WARN_INTERVAL_MS && lastWarn.compareAndSet(last, now)) {
      log.warn("[ai-guard] {}: {}", msg, e.toString());
    }
  }

  // ---------- BanAdmin（管理端） ----------

  @Override
  public List<BanEntry> listBanned() {
    List<BanEntry> out = new ArrayList<>();
    try (Jedis jedis = pool.getResource()) {
      // SCAN 增量遍历替代 KEYS：KEYS 是 O(N) 全库阻塞扫描，生产键多时会卡死实例
      ScanParams params = new ScanParams().match(BAN_PREFIX + "*").count(200);
      String cursor = ScanParams.SCAN_POINTER_START;
      long now = System.currentTimeMillis();
      do {
        ScanResult<String> res = jedis.scan(cursor, params);
        List<String> keys = res.getResult();
        if (!keys.isEmpty()) {
          // 每批用 pipeline 批量 pttl，消除逐 key 一次往返的 N+1；返回语义与排序不变
          Pipeline pipe = jedis.pipelined();
          List<Response<Long>> ttls = new ArrayList<>(keys.size());
          for (String k : keys) {
            ttls.add(pipe.pttl(k));
          }
          pipe.syncAndReturnAll();
          for (int i = 0; i < keys.size(); i++) {
            String k = keys.get(i);
            Long ttl = ttls.get(i).get();
            if (ttl == null || ttl <= 0) continue; // 已过期或无 TTL
            long bannedUntil = now + ttl;
            out.add(new BanEntry(k.substring(BAN_PREFIX.length()), bannedUntil, ttl));
          }
        }
        cursor = res.getCursor();
      } while (!ScanParams.SCAN_POINTER_START.equals(cursor));
    } catch (JedisException | IllegalStateException e) { // ISE：池 close 后 getResource()，停机在途请求同样降级
      warnThrottled("Redis 封禁列表查询不可用", e);
      notifyFailOpen("ban-list");
      return new ArrayList<>();
    }
    out.sort(Comparator.comparingLong(BanEntry::getRemainingMillis).reversed());
    return out;
  }

  @Override
  public boolean ban(String key, Duration duration) {
    if (key == null || key.trim().isEmpty()) return false;
    long durMs = duration == null ? 0L : duration.toMillis();
    if (durMs <= 0) durMs = Math.max(1, cfg.getDuration().toMillis());
    try (Jedis jedis = pool.getResource()) {
      String k = key.trim();
      // 单脚本原子写封禁 + 清两轨计数（与内存版 ban 语义一致），消除 psetex/del 两步间竞态
      jedis.eval(BAN_SCRIPT, 3, BAN_PREFIX + k,
          BLOCKS_PREFIX + k + ":soft", BLOCKS_PREFIX + k + ":hard", Long.toString(durMs));
      return true;
    } catch (JedisException | IllegalStateException e) { // ISE：池 close 后 getResource()，停机在途请求同样降级
      warnThrottled("Redis 手动封禁写入失败", e);
      notifyFailOpen("ban-manual-ban");
      return false;
    }
  }

  @Override
  public boolean unban(String key) {
    if (key == null || key.trim().isEmpty()) return false;
    try (Jedis jedis = pool.getResource()) {
      String k = key.trim();
      // 单脚本原子删封禁 + 清两轨计数，返回封禁 key 删除数判定"原本是否被封禁"
      Object r = jedis.eval(UNBAN_SCRIPT, 3, BAN_PREFIX + k,
          BLOCKS_PREFIX + k + ":soft", BLOCKS_PREFIX + k + ":hard");
      return ((Long) r) > 0;
    } catch (JedisException | IllegalStateException e) { // ISE：池 close 后 getResource()，停机在途请求同样降级
      warnThrottled("Redis 解封操作失败", e);
      notifyFailOpen("ban-manual-unban");
      return false;
    }
  }
}
