package com.tradediary.aiguard;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Micrometer 装配验证：应用提供 MeterRegistry bean 后，
 * AiGuardMetricsAutoConfiguration 生效，限流 429 计入 ai.guard.ratelimit.rejected。
 */
@SpringBootTest(properties = {
    "ai.guard.rate-limit.capacity=1",
    "ai.guard.rate-limit.window=60s",
    "ai.guard.dry-run=false"
})
@AutoConfigureMockMvc
@Import(AiGuardMetricsWiringTest.MetricsConfig.class)
class AiGuardMetricsWiringTest {

  @TestConfiguration
  static class MetricsConfig {
    @Bean
    MeterRegistry simpleMeterRegistry() {
      return new SimpleMeterRegistry();
    }
  }

  @Autowired
  MockMvc mvc;

  @Autowired
  MeterRegistry registry;

  @Test
  void rateLimitRejectRecordedInMicrometer() throws Exception {
    mvc.perform(post("/api/ai/test")).andExpect(status().isOk());
    mvc.perform(post("/api/ai/test")).andExpect(status().isTooManyRequests());
    assertEquals(1.0, registry.counter("ai.guard.ratelimit.rejected").count());
  }
}
