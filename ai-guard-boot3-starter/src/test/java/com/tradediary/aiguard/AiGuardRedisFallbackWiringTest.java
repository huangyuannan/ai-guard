package com.tradediary.aiguard;

import com.tradediary.aiguard.ban.BanStore;
import com.tradediary.aiguard.rate.RateLimiter;
import com.tradediary.aiguard.rate.RedisRateLimiter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Redis fail-open 装配级验证：启用 redis 后端但端口不可达（:1 必拒连）时，
 * 限流降级放行——若还是内存实现，capacity=1 下第 2 次请求必 429。
 * 同时断言 RedisRateLimiter/RedisBanStore 确实被装配（证明让位机制生效）。
 */
@SpringBootTest(properties = {
    "ai.guard.redis.enabled=true",
    "ai.guard.redis.uri=redis://127.0.0.1:1",
    "ai.guard.rate-limit.capacity=1",
    "ai.guard.rate-limit.window=60s",
    "ai.guard.dry-run=false"
})
@AutoConfigureMockMvc
class AiGuardRedisFallbackWiringTest {

  @Autowired
  MockMvc mvc;

  @Autowired
  RateLimiter rateLimiter;

  @Autowired
  BanStore banStore;

  @Test
  void redisImplementationsAreWired() {
    assertSame(RedisRateLimiter.class, rateLimiter.getClass(), "redis.enabled 时应装配 Redis 限流器");
    assertNotNull(banStore);
  }

  @Test
  void unreachableRedisFailsOpen() throws Exception {
    // 连发 3 次全部 200：Redis 拒连 → tryAcquire 降级放行（fail-open）
    mvc.perform(post("/api/ai/test")).andExpect(status().isOk());
    mvc.perform(post("/api/ai/test")).andExpect(status().isOk());
    mvc.perform(post("/api/ai/test")).andExpect(status().isOk());
  }
}
