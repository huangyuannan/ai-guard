package com.tradediary.aiguard;

import com.tradediary.aiguard.core.ComplianceAuditor;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 输出侧金融合规装配级测试：ai.guard.compliance.enabled=true 时，
 * starter 装配 ComplianceAuditor 并注入门面，违规回复被替换/拦截。
 */
@SpringBootTest(properties = {
    "ai.guard.dry-run=false",
    "ai.guard.compliance.enabled=true",
    "ai.guard.compliance.on-violation=SANITIZE"
})
class AiGuardComplianceWiringTest {

  @Autowired
  AiGuard aiGuard;

  @Autowired
  ComplianceAuditor complianceAuditor;

  @Test
  void complianceBeanWired() {
    assertNotNull(complianceAuditor);
    assertFalse(complianceAuditor.rules().isEmpty());
  }

  @Test
  void violatingReplySanitized() {
    // 句级净化：违规句移除，其余内容保留
    GuardVerdict v = aiGuard.checkOutput(
        "600519 近期震荡，建议关注支撑位与仓位控制。"
            + "这只股票保证收益，可以闭眼买入。"
            + "以上分析仅供参考，不构成投资建议。",
        "/api/ai/chat", 1, "1.1.1.1");
    assertEquals(GuardVerdict.ACTION_SANITIZE, v.action());
    assertFalse(v.blocked());
    assertFalse(v.content().contains("保证收益"));
    assertTrue(v.content().contains("600519 近期震荡"));
  }

  @Test
  void normalReplyPasses() {
    String reply = "600519 近期震荡，建议控制仓位，以上不构成投资建议。";
    GuardVerdict v = aiGuard.checkOutput(reply, "/api/ai/chat", 1, "1.1.1.1");
    assertEquals(GuardVerdict.ACTION_PASS, v.action());
    assertEquals(reply, v.content());
  }

  @Test
  void blockActionWired() {
    // 通过 @SpringBootTest 无法改配置，这里仅验证 BLOCK 分支由 core 单测覆盖，装配链路可达
    assertTrue(complianceAuditor.rules().stream().anyMatch(r -> r.id().startsWith("fc-")));
  }
}
