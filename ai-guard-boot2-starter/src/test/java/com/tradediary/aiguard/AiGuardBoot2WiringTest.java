package com.tradediary.aiguard;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Boot 2 装配级最小验证：spring.factories 生效、限流超限 429、
 * 累计达到 auto-ban 阈值后封禁（后续请求 403）。
 */
@SpringBootTest(properties = {
    "ai.guard.rate-limit.capacity=1",
    "ai.guard.rate-limit.window=60s",
    "ai.guard.auto-ban.threshold=1",
    "ai.guard.auto-ban.rate-limit-threshold=1", // 429 为软事件，本用例走软轨触发封禁
    "ai.guard.auto-ban.duration=60s",
    "ai.guard.dry-run=false"
})
@AutoConfigureMockMvc
class AiGuardBoot2WiringTest {

  @Autowired
  MockMvc mvc;

  @Test
  void rateLimitThenAutoBanFlow() throws Exception {
    mvc.perform(post("/api/ai/test")).andExpect(status().isOk());                      // 1: 放行
    mvc.perform(post("/api/ai/test")).andExpect(status().isTooManyRequests())           // 2: 超限 429 并触发封禁
        .andExpect(content().json("{\"error\":\"请求过于频繁，请稍后再试\"}"));
    mvc.perform(post("/api/ai/test")).andExpect(status().isForbidden())                 // 3: 封禁期内 403
        .andExpect(content().json("{\"error\":\"请求异常次数过多，已被临时封禁，请稍后再试\"}"));
  }
}
