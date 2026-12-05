package com.tradediary.aiguard;

import com.tradediary.aiguard.rate.RateLimiter;
import com.tradediary.aiguard.rate.RedisRateLimiter;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import redis.clients.jedis.Jedis;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assumptions.abort;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 真实 Redis 装配回归测试（URI 重载 bug 当年缺的就是这类测试）：
 * 断言 RateLimiter 是 Redis 实现且超限请求真的 429——连接池配错时
 * fail-open 会全放行返回 200，本测试立即红。
 * Redis 不可达整类跳过（与 ai-guard-redis 集成测试同款门控）。
 */
@SpringBootTest(properties = {
    "ai.guard.enabled=true",
    "ai.guard.dry-run=false",
    "ai.guard.redis.enabled=true",
    "ai.guard.redis.uri=redis://${ai.guard.test.redis.host:127.0.0.1}:${ai.guard.test.redis.port:6379}",
    "ai.guard.rate-limit.capacity=2",
    "ai.guard.rate-limit.window=3s",
    "ai.guard.rate-limit.trust-forwarded-for=true",
    "ai.guard.auto-ban.enabled=false"
})
@AutoConfigureMockMvc
class AiGuardRedisLiveWiringTest {

  @BeforeAll
  static void probeRedis() {
    String host = System.getProperty("ai.guard.test.redis.host", "127.0.0.1");
    int port = Integer.parseInt(System.getProperty("ai.guard.test.redis.port", "6379"));
    try (Jedis probe = new Jedis(host, port, 500)) {
      probe.ping();
    } catch (Exception e) {
      abort("Redis " + host + ":" + port + " 不可达，跳过真实装配回归: " + e);
    }
  }

  @Autowired MockMvc mvc;
  @Autowired RateLimiter rateLimiter;

  /** 每次运行用唯一来源：window 仅 3s 且不清理 Redis 键，3s 内重跑会首个请求即 429 误红 */
  private static final String XFF = "10.99.0.11-" + System.currentTimeMillis();

  @Test
  void redisBackendActuallyRateLimits() throws Exception {
    assertSame(RedisRateLimiter.class, rateLimiter.getClass(), "应装配 Redis 版限流器");
    // 用专属 XFF 隔离限流键（TestApp 无 UserIdResolver，默认键是 ip:anon 会与其他测试相撞；
    // 单值 XFF 最右=最左，与 resolveIp 取最右段的语义兼容）
    // capacity=2：第 3 发必须被真实 Redis 限流；若池指向错误则 fail-open 放行、此断言必红
    mvc.perform(post("/api/ai/test").header("X-Forwarded-For", XFF))
        .andExpect(status().isOk());
    mvc.perform(post("/api/ai/test").header("X-Forwarded-For", XFF))
        .andExpect(status().isOk());
    mvc.perform(post("/api/ai/test").header("X-Forwarded-For", XFF))
        .andExpect(status().isTooManyRequests());
  }
}
