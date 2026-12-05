package com.tradediary.aiguard;

import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.audit.AuditRecorder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 自动封禁装配级验证：限流超限累计到阈值后来源被封禁，后续请求直接 403，
 * 并产生 AUTO_BAN 审计事件（BAN=触发、BLOCK=封禁期内被拒）。
 */
@SpringBootTest(properties = {
    "ai.guard.rate-limit.capacity=1",
    "ai.guard.rate-limit.window=60s",
    "ai.guard.auto-ban.threshold=2",
    "ai.guard.auto-ban.rate-limit-threshold=2", // 429 为软事件，本用例走软轨触发封禁
    "ai.guard.auto-ban.duration=60s",
    "ai.guard.dry-run=false"
})
@AutoConfigureMockMvc
@Import(AiGuardAutoBanWiringTest.CaptureConfig.class)
class AiGuardAutoBanWiringTest {

  @TestConfiguration
  static class CaptureConfig {
    final List<AuditEvent> events = Collections.synchronizedList(new ArrayList<>());

    @Bean
    List<AuditEvent> auditSink() {
      return events;
    }

    @Bean
    AuditRecorder capturingAuditRecorder() {
      return events::add;
    }
  }

  @Autowired
  MockMvc mvc;

  @Autowired
  @Qualifier("auditSink")
  List<AuditEvent> auditSink;

  @Test
  void repeatedOverLimitLeadsTo403() throws Exception {
    mvc.perform(post("/api/ai/test")).andExpect(status().isOk());       // 1: 放行
    mvc.perform(post("/api/ai/test")).andExpect(status().isTooManyRequests()); // 2: 超限 → block#1
    mvc.perform(post("/api/ai/test")).andExpect(status().isTooManyRequests()); // 3: 超限 → block#2 触发封禁
    mvc.perform(post("/api/ai/test"))
        .andExpect(status().isForbidden())                               // 4: 封禁期内 403
        .andExpect(content().json("{\"error\":\"请求异常次数过多，已被临时封禁，请稍后再试\"}"));

    long banEvents = auditSink.stream().filter(e -> "AUTO_BAN".equals(e.type())).count();
    assertTrue(banEvents >= 2, "应有 BAN + BLOCK 两类 AUTO_BAN 审计，实际 " + banEvents);
    assertTrue(auditSink.stream().anyMatch(e -> "AUTO_BAN".equals(e.type()) && "BAN".equals(e.action())));
    assertTrue(auditSink.stream().anyMatch(e -> "AUTO_BAN".equals(e.type()) && "BLOCK".equals(e.action())));
  }

  @Test
  void nonAiPathsNotBanned() throws Exception {
    // 上一个用例已把 127.0.0.1:anon 封禁，但 /other 不在护栏路径内，应照常放行
    for (int i = 0; i < 5; i++) {
      mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
          .get("/other")).andExpect(status().isOk());
    }
  }
}
