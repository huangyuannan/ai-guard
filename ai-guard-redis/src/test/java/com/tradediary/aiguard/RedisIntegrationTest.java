package com.tradediary.aiguard;

import com.tradediary.aiguard.ban.BanAdmin.BanEntry;
import com.tradediary.aiguard.ban.RedisBanStore;
import com.tradediary.aiguard.rate.RedisRateLimiter;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.JedisPoolConfig;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.abort;

/**
 * Redis 真实集成测试：滑动窗口限流、软硬双阈值封禁、TTL 自动解封、
 * 跨实例状态共享（分布式语义）、管理端列举/手动封禁/解封。
 *
 * <p>连接参数：-Dai.guard.test.redis.host / -Dai.guard.test.redis.port（默认 127.0.0.1:6379，
 * 属性名与 README 及其他模块的 Redis 测试统一）。
 * Redis 不可达时整类跳过（assumption），保证无 Redis 环境下构建依然全绿；
 * CI 里挂了 redis service 时自动真实执行。
 *
 * <p>所有用例使用随机唯一 key，互不干扰；key 均带 TTL，残留数据自行过期。
 */
class RedisIntegrationTest {

  private static JedisPool pool;

  @BeforeAll
  static void setUp() {
    String host = System.getProperty("ai.guard.test.redis.host", "127.0.0.1");
    int port;
    try {
      port = Integer.parseInt(System.getProperty("ai.guard.test.redis.port", "6379"));
    } catch (NumberFormatException e) {
      // 属性值非法时整类跳过（assumption），而非让构建失败
      abort("Redis 端口属性非法，跳过集成测试: " + e.getMessage());
      return;
    }
    try (Jedis probe = new Jedis(host, port, 500)) {
      probe.ping();
    } catch (Exception e) {
      abort("Redis " + host + ":" + port + " 不可达，跳过集成测试: " + e);
    }
    // 必须走 URI 构造：(cfg, String, int) 重载是 (host, port)
    pool = new JedisPool(new JedisPoolConfig(), java.net.URI.create("redis://" + host + ":" + port), 2000);
  }

  @AfterAll
  static void tearDown() {
    if (pool != null) pool.close();
  }

  /** 每个用例独立来源 key，避免互相污染。 */
  private static String freshKey() {
    return "it-" + UUID.randomUUID();
  }

  private static AiGuardConfig.AutoBan banConfig(int hard, int soft, Duration window, Duration duration) {
    AiGuardConfig.AutoBan c = new AiGuardConfig.AutoBan();
    c.setThreshold(hard);
    c.setRateLimitThreshold(soft);
    c.setWindow(window);
    c.setDuration(duration);
    return c;
  }

  private static BanEntry findEntry(List<BanEntry> list, String key) {
    for (BanEntry e : list) {
      if (e.getKey().equals(key)) return e;
    }
    return null;
  }

  // ---------- 限流 ----------

  @Test
  void rateLimiterEnforcesCapacity() {
    RedisRateLimiter rl = new RedisRateLimiter(pool);
    String key = freshKey();
    for (int i = 0; i < 3; i++) {
      assertTrue(rl.tryAcquire(key, 3, Duration.ofMinutes(1)), "前 3 次应放行");
    }
    assertFalse(rl.tryAcquire(key, 3, Duration.ofMinutes(1)), "第 4 次应被限流");
  }

  @Test
  void rateLimiterIsolatesKeys() {
    RedisRateLimiter rl = new RedisRateLimiter(pool);
    String a = freshKey();
    String b = freshKey();
    assertTrue(rl.tryAcquire(a, 1, Duration.ofMinutes(1)));
    assertFalse(rl.tryAcquire(a, 1, Duration.ofMinutes(1)), "a 已耗尽");
    assertTrue(rl.tryAcquire(b, 1, Duration.ofMinutes(1)), "b 不受 a 影响");
  }

  @Test
  void rateLimiterSharesStateAcrossInstances() {
    // 两个实例模拟两个进程共享同一 Redis：配额消耗互相可见（分布式语义核心）
    RedisRateLimiter x = new RedisRateLimiter(pool);
    RedisRateLimiter y = new RedisRateLimiter(pool);
    String key = freshKey();
    assertTrue(x.tryAcquire(key, 3, Duration.ofMinutes(1)));
    assertTrue(x.tryAcquire(key, 3, Duration.ofMinutes(1)));
    assertTrue(y.tryAcquire(key, 3, Duration.ofMinutes(1)), "另一实例用完最后一份配额");
    assertFalse(y.tryAcquire(key, 3, Duration.ofMinutes(1)), "另一实例应看到配额已耗尽");
  }

  @Test
  void rateLimiterSlidingWindowExpires() throws Exception {
    RedisRateLimiter rl = new RedisRateLimiter(pool);
    String key = freshKey();
    Duration window = Duration.ofMillis(800);
    assertTrue(rl.tryAcquire(key, 2, window));
    assertTrue(rl.tryAcquire(key, 2, window));
    assertFalse(rl.tryAcquire(key, 2, window));
    Thread.sleep(1000); // 窗口滑过：Lua 的 ZREMRANGEBYSCORE 清掉过期成员
    assertTrue(rl.tryAcquire(key, 2, window), "窗口滑过后应重新放行");
  }

  // ---------- 封禁：软硬双阈值 ----------

  @Test
  void hardThresholdTriggersBan() {
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(3, 100, Duration.ofMinutes(10), Duration.ofMinutes(10)));
    String key = freshKey();
    assertFalse(store.recordBlock(key, true), "第 1 次硬事件不触发");
    assertFalse(store.recordBlock(key, true), "第 2 次硬事件不触发");
    assertTrue(store.recordBlock(key, true), "第 3 次硬事件应触发封禁");
    assertTrue(store.isBanned(key), "触发后应处于封禁期");
  }

  @Test
  void softThresholdTriggersBan() {
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(100, 2, Duration.ofMinutes(10), Duration.ofMinutes(10)));
    String key = freshKey();
    assertFalse(store.recordBlock(key, false), "第 1 次软事件不触发");
    assertTrue(store.recordBlock(key, false), "第 2 次软事件应触发封禁");
    assertTrue(store.isBanned(key));
  }

  @Test
  void hardAndSoftTracksCountSeparately() {
    // 硬阈值 3、软阈值 3：2 硬 + 2 软分属两轨，任一轨都未达标
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(3, 3, Duration.ofMinutes(10), Duration.ofMinutes(10)));
    String key = freshKey();
    assertFalse(store.recordBlock(key, true));
    assertFalse(store.recordBlock(key, false));
    assertFalse(store.recordBlock(key, true));
    assertFalse(store.recordBlock(key, false), "软硬计数不应互串");
    assertTrue(store.recordBlock(key, true), "第 3 次硬事件应触发");
  }

  @Test
  void triggerClearsBothTracks() {
    // 硬 3 / 软 2：1 软 + 3 硬触发封禁；解封后再来 2 次硬事件不应立即触发（两轨计数已清零）
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(3, 2, Duration.ofMinutes(10), Duration.ofMinutes(10)));
    String key = freshKey();
    store.recordBlock(key, false);
    store.recordBlock(key, true);
    store.recordBlock(key, true);
    assertTrue(store.recordBlock(key, true), "第 3 次硬事件触发");
    assertTrue(store.unban(key), "解封应成功");
    assertFalse(store.recordBlock(key, true), "计数已清零：重新累计第 1 次");
    assertFalse(store.recordBlock(key, true), "计数已清零：重新累计第 2 次");
    assertTrue(store.recordBlock(key, true), "第 3 次再次触发");
  }

  @Test
  void banExpiresByTtl() throws Exception {
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(1, 1, Duration.ofMinutes(10), Duration.ofMillis(400)));
    String key = freshKey();
    assertTrue(store.recordBlock(key, true));
    assertTrue(store.isBanned(key), "封禁即时生效");
    Thread.sleep(700); // 等待 PSETEX TTL 过期
    assertFalse(store.isBanned(key), "TTL 到期后应自动解封");
  }

  // ---------- 管理端 ----------

  @Test
  void manualBanUnbanAndList() {
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(5, 15, Duration.ofMinutes(10), Duration.ofMinutes(1)));
    String k1 = freshKey();
    String k2 = freshKey();
    assertTrue(store.ban(k1, Duration.ofMinutes(5)));
    assertTrue(store.ban(k2, Duration.ofMinutes(2)));
    assertTrue(store.isBanned(k1));

    List<BanEntry> list = store.listBanned();
    BanEntry e1 = findEntry(list, k1);
    BanEntry e2 = findEntry(list, k2);
    assertNotNull(e1, "listBanned 应包含手动封禁的 k1");
    assertNotNull(e2, "listBanned 应包含手动封禁的 k2");
    assertTrue(e1.getRemainingMillis() > 0);
    assertTrue(list.indexOf(e1) < list.indexOf(e2), "应按剩余时间从长到短排序");
    assertTrue(e1.getBannedUntil() > System.currentTimeMillis(), "bannedUntil 应为未来时刻");

    assertTrue(store.unban(k1), "解封存在的封禁应返回 true");
    assertFalse(store.isBanned(k1));
    assertFalse(store.unban(k1), "重复解封应返回 false");
    store.unban(k2); // 清理
  }

  @Test
  void manualBanClearsCounters() {
    // 与内存版语义一致：手动 ban 同时清两轨计数，避免解封后立即被旧计数误触发
    RedisBanStore store = new RedisBanStore(pool,
        banConfig(3, 100, Duration.ofMinutes(10), Duration.ofMinutes(10)));
    String key = freshKey();
    store.recordBlock(key, true);
    store.recordBlock(key, true);
    assertTrue(store.ban(key, Duration.ofMinutes(1)));
    assertTrue(store.unban(key));
    assertFalse(store.recordBlock(key, true), "手动封禁应已清零硬轨计数");
    assertFalse(store.recordBlock(key, true));
    assertTrue(store.recordBlock(key, true), "重新累计满 3 次才触发");
  }

  @Test
  void banKeyFormatMatchesCore() {
    // BanStore.banKey 静态约定：ip:userId（userId>=0 为合法用户）或 ip:anon（userId<0 为匿名）
    assertEquals("10.0.0.1:42", com.tradediary.aiguard.ban.BanStore.banKey("10.0.0.1", 42));
    assertEquals("10.0.0.1:0", com.tradediary.aiguard.ban.BanStore.banKey("10.0.0.1", 0));
    assertEquals("10.0.0.1:anon", com.tradediary.aiguard.ban.BanStore.banKey("10.0.0.1", -1));
  }
}
