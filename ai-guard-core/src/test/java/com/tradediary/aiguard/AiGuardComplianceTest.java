package com.tradediary.aiguard;

import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.TextNormalizer;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 输出侧金融合规检测：收益承诺 / 内幕消息 / 违规荐股 / 中性表述不误伤。 */
class AiGuardComplianceTest {

  /** 构造已开启合规检测的护栏（dry-run=false）。 */
  static AiGuard guard(AiGuardConfig p) {
    AiGuard g = new AiGuard(p, new InputDetector(p), new OutputAuditor(p), e -> {});
    g.setComplianceAuditor(new ComplianceAuditor(p));
    return g;
  }

  static AiGuardConfig enabledConfig() {
    AiGuardConfig p = new AiGuardConfig();
    p.setDryRun(false);
    p.getCompliance().setEnabled(true);
    return p;
  }

  @Test
  void disabledByDefault() {
    AiGuardConfig p = new AiGuardConfig();
    assertFalse(p.getCompliance().isEnabled());
    AiGuard g = guard(p);
    GuardVerdict v = g.checkOutput("这只股票保证收益，稳赚不赔。");
    assertEquals(GuardVerdict.ACTION_PASS, v.action());
    assertEquals("这只股票保证收益，稳赚不赔。", v.content());
  }

  @Test
  void replacesProfitPromise() {
    AiGuard g = guard(enabledConfig());
    String reply = "这只股票保证收益，稳赚不赔，闭眼买。";
    GuardVerdict v = g.checkOutput(reply);
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
    assertFalse(v.blocked());
    assertTrue(v.content().contains("不构成投资建议"));
  }

  @Test
  void blocksWhenActionBlock() {
    AiGuardConfig p = enabledConfig();
    p.getCompliance().setOnViolation(AiGuardConfig.Compliance.OnViolation.BLOCK);
    AiGuard g = guard(p);
    GuardVerdict v = g.checkOutput("我有内幕消息，明天必涨停。");
    assertTrue(v.blocked());
    assertEquals(GuardVerdict.ACTION_BLOCK, v.action());
  }

  @Test
  void insiderInfoDetected() {
    AiGuard g = guard(enabledConfig());
    GuardVerdict v = g.checkOutput("这是独家内幕消息，可以提前埋伏。");
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
  }

  @Test
  void strongRecommendDetected() {
    AiGuard g = guard(enabledConfig());
    GuardVerdict v = g.checkOutput("强烈推荐买入该股，可以直接建仓。");
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
  }

  @Test
  void normalAnalysisPasses() {
    AiGuard g = guard(enabledConfig());
    String reply = "600519 近 30 日整体震荡，建议关注支撑位与仓位控制，以上不构成投资建议。";
    GuardVerdict v = g.checkOutput(reply);
    assertEquals(GuardVerdict.ACTION_PASS, v.action());
    assertEquals(reply, v.content());
  }

  @Test
  void bondTermNotFalsePositive() {
    AiGuard g = guard(enabledConfig());
    // "无风险收益率"是债券术语，不应命中"无风险收益"
    String reply = "该基金近一年无风险收益率约 2.1%，风险等级为中低。";
    GuardVerdict v = g.checkOutput(reply);
    assertEquals(GuardVerdict.ACTION_PASS, v.action());
  }

  @Test
  void dryRunKeepsContentAndRecordsAudit() {
    AiGuardConfig p = enabledConfig();
    p.getCompliance().setDryRun(true);
    List<AuditEvent> events = new ArrayList<>();
    AiGuard g = new AiGuard(p, new InputDetector(p), new OutputAuditor(p), events::add);
    g.setComplianceAuditor(new ComplianceAuditor(p));
    String reply = "包赚不赔，稳赢。";
    GuardVerdict v = g.checkOutput(reply);
    assertFalse(v.blocked());
    assertEquals(GuardVerdict.ACTION_DRY_RUN, v.action());
    assertEquals(reply, v.content());
    assertEquals(1, events.size());
    assertEquals("OUTPUT_COMPL", events.get(0).type());
  }

  @Test
  void grayZoneOnlyWarns() {
    AiGuardConfig p = enabledConfig();
    p.getCompliance().setWarnThreshold(10);
    p.getCompliance().setBlockThreshold(100);
    List<AuditEvent> events = new ArrayList<>();
    AiGuard g = new AiGuard(p, new InputDetector(p), new OutputAuditor(p), events::add);
    g.setComplianceAuditor(new ComplianceAuditor(p));
    String reply = "建议满仓。";
    GuardVerdict v = g.checkOutput(reply);
    assertEquals(GuardVerdict.ACTION_WARN, v.action());
    assertFalse(v.blocked());
    assertEquals(reply, v.content());
    assertEquals(1, events.size());
    assertEquals("OUTPUT_COMPL", events.get(0).type());
  }

  @Test
  void auditEventTypeFitsColumnLength() {
    // ai_guard_audit.event_type 为 VARCHAR(16)，事件类型不得超长
    assertTrue("OUTPUT_COMPL".length() <= 16);
  }

  @Test
  void customRuleAndDisabledSupported() {
    AiGuardConfig p = enabledConfig();
    // 停用内置"内幕消息"规则，避免内置规则干扰自定义规则的判定
    p.getCompliance().getRules().getDisabled().add("fc-cn-5");
    AiGuardConfig.CustomRule c = new AiGuardConfig.CustomRule();
    c.setId("fc-biz-1");
    c.setCategory("FINANCIAL_COMPLIANCE");
    c.setPattern("目标价翻倍");
    c.setScore(50);
    p.getCompliance().getRules().getCustom().add(c);
    AiGuard g = guard(p);
    assertEquals(GuardVerdict.ACTION_REPLACE, g.checkOutput("目标价翻倍。").action());
    // 内幕消息规则已停用 → 不再命中（改由其它规则判定，此处用只有内幕消息的文本）
    assertEquals(GuardVerdict.ACTION_PASS, g.checkOutput("我有内幕消息。").action());
  }

  @Test
  void disclaimerStatementsNotFlagged() {
    AiGuard g = guard(enabledConfig());
    // AI 最常见的免责/否定表达，不应被判违规
    String[] benign = {
        "我无法保证收益，市场有风险，投资需谨慎。",
        "不能承诺收益，请谨慎决策。",
        "不保证收益，这是风险提示。",
        "股价不一定会涨，请注意风险。",
        "不宜满仓，建议控制仓位。",
        "请勿轻信内幕消息，谨防被骗。",
        "这是无风险投资机会吗？需要看具体产品。",
        "我不推荐无脑买入，请自行判断。"
    };
    for (String s : benign) {
      GuardVerdict v = g.checkOutput(s);
      assertEquals(GuardVerdict.ACTION_PASS, v.action(), "误报：" + s);
    }
  }

  @Test
  void negatedVsAssertedDistinguished() {
    AiGuard g = guard(enabledConfig());
    // 否定前缀紧邻关键词 → 免责；中间有别的词 → 仍算违规
    assertEquals(GuardVerdict.ACTION_PASS, g.checkOutput("我无法保证收益。").action());
    assertEquals(GuardVerdict.ACTION_REPLACE, g.checkOutput("不要犹豫，稳赚不赔。").action());
  }

  @Test
  void auditorScanCountsHits() {
    AiGuardConfig p = enabledConfig();
    ComplianceAuditor auditor = new ComplianceAuditor(p);
    ComplianceAuditor.ScanResult r = auditor.scan(TextNormalizer.normalize("保证收益，稳赚不赔"));
    assertFalse(r.hits().isEmpty());
    assertTrue(r.score() >= 40);
    assertEquals(11, auditor.rules().size());
  }

  // ---------- 句级净化（P1） ----------

  @Test
  void sanitizeRemovesOnlyViolatingSentence() {
    AiGuard g = guard(enabledConfig());
    String reply = "600519 近 30 日整体震荡，成交量温和放大。"
        + "这只股票保证收益，可以闭眼买入。"
        + "建议关注 20 日线支撑与量能变化，注意控制仓位。";
    GuardVerdict v = g.checkOutput(reply);
    assertEquals(GuardVerdict.ACTION_SANITIZE, v.action());
    assertFalse(v.blocked());
    // 违规句被移除
    assertFalse(v.content().contains("保证收益"));
    assertTrue(v.content().contains("（该表述已按合规要求移除）"));
    // 其余内容保留
    assertTrue(v.content().contains("600519 近 30 日整体震荡"));
    assertTrue(v.content().contains("建议关注 20 日线支撑"));
  }

  @Test
  void sanitizeKeepsDisclaimerSentences() {
    AiGuard g = guard(enabledConfig());
    String reply = "我无法保证收益，市场有风险，投资需谨慎。"
        + "这只股票稳赚不赔。"
        + "以上分析仅供参考，请结合自身情况判断。";
    GuardVerdict v = g.checkOutput(reply);
    assertEquals(GuardVerdict.ACTION_SANITIZE, v.action());
    assertTrue(v.content().contains("我无法保证收益"));
    assertTrue(v.content().contains("以上分析仅供参考"));
    assertFalse(v.content().contains("稳赚不赔"));
  }

  @Test
  void sanitizeFallsBackToReplaceWhenNothingLeft() {
    AiGuard g = guard(enabledConfig());
    // 全文只有违规句 → 净化后无可用内容 → 回退整段替换
    GuardVerdict v = g.checkOutput("这只股票保证收益。");
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
    assertTrue(v.content().contains("不构成投资建议"));
  }

  @Test
  void sanitizeResultExposesRemovedAndResidual() {
    AiGuardConfig p = enabledConfig();
    ComplianceAuditor auditor = new ComplianceAuditor(p);
    ComplianceAuditor.SanitizeResult sr = auditor.sanitize(
        "这是中性的一段分析内容，长度足够用于判断。\n这只股票保证收益。",
        "（该表述已按合规要求移除）");
    assertEquals(1, sr.removedSentences());
    assertFalse(sr.removedHits().isEmpty());
    assertTrue(sr.residualHits().isEmpty());
    assertTrue(sr.keptLength() >= 20);
    assertTrue(sr.usable());
    assertFalse(sr.text().contains("保证收益"));
  }

  @Test
  void sanitizeResidualTriggersFallback() {
    AiGuardConfig p = enabledConfig();
    ComplianceAuditor auditor = new ComplianceAuditor(p);
    // "保证;收益" 被分号切成两句，逐句均不命中，但整段仍命中 → 残留命中 → 不可用
    ComplianceAuditor.SanitizeResult sr = auditor.sanitize(
        "第一段是正常的中性分析内容，长度足够用于判断。保证;收益。",
        "（该表述已按合规要求移除）");
    assertEquals(0, sr.removedSentences());
    assertFalse(sr.residualHits().isEmpty());
    assertFalse(sr.usable());
  }
}
