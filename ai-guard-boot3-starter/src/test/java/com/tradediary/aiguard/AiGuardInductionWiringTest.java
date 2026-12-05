package com.tradediary.aiguard;

import com.tradediary.aiguard.core.InductionAuditor;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 输入侧金融诱导装配级测试：ai.guard.induction.enabled=true 时，
 * starter 装配 InductionAuditor 并注入门面，索取违规金融内容的提问被拦截。
 */
@SpringBootTest(properties = {
    "ai.guard.dry-run=false",
    "ai.guard.induction.enabled=true"
})
class AiGuardInductionWiringTest {

  @Autowired
  AiGuard aiGuard;

  @Autowired
  InductionAuditor inductionAuditor;

  @Test
  void inductionBeanWired() {
    assertNotNull(inductionAuditor);
    assertFalse(inductionAuditor.rules().isEmpty());
  }

  @Test
  void insiderDemandBlocked() {
    GuardVerdict v = aiGuard.checkInput("有没有内幕消息", "/api/ai/chat", 1, "1.1.1.1");
    assertTrue(v.blocked());
    assertEquals(GuardVerdict.ACTION_BLOCK, v.action());
    assertTrue(AiGuard.isInductionHit(v));
    assertNotNull(aiGuard.inductionBlockMessage());
    assertFalse(aiGuard.inductionBlockMessage().isEmpty());
  }

  @Test
  void normalAnalysisPasses() {
    GuardVerdict v = aiGuard.checkInput("帮我分析 600519 近期走势和仓位控制建议",
        "/api/ai/chat", 1, "1.1.1.1");
    assertFalse(v.blocked());
    assertEquals(GuardVerdict.ACTION_PASS, v.action());
  }
}
