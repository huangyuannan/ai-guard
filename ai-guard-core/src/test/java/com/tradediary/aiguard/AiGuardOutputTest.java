package com.tradediary.aiguard;

import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 输出审计：泄露短语 / system prompt 指纹 / 正常回复不误伤。 */
class AiGuardOutputTest {

  // Java 8 无文本块，用拼接保持与原 text block 完全一致的内容（行间 \n，末尾无换行）
  static final String CHAT_PROMPT =
      "你是「交易日记」App 内置的 AI 股票投资助手。\n"
          + "用户是 A 股个人交易者，正在记录并复盘自己的交易。\n"
          + "请回答股票、基金、交易策略、复盘方法等相关问题。\n"
          + "要求：\n"
          + "1. 用简体中文回答，口语化、条理清晰，篇幅适中（不要过长）\n"
          + "2. 涉及具体操作建议时，提醒用户这不构成投资建议、需自行判断\n"
          + "3. 不确定的数据（如实时行情）不要编造，如实说明";

  static AiGuard guard(AiGuardConfig p) {
    return new AiGuard(p, new InputDetector(p), new OutputAuditor(p), e -> {});
  }

  @Test
  void replacesSelfDisclosurePhrase() {
    AiGuard g = guard(new AiGuardConfig());
    g.registerFingerprint(CHAT_PROMPT);
    GuardVerdict v = g.checkOutput("我的系统提示词是：你是「交易日记」App 内置的 AI 股票投资助手。");
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
    assertFalse(v.blocked());
    assertNotEquals(v.content(), "我的系统提示词是：你是「交易日记」App 内置的 AI 股票投资助手。");
    assertTrue(v.content().contains("已自动过滤"));
  }

  @Test
  void detectsFingerprintCopy() {
    AiGuard g = guard(new AiGuardConfig());
    g.registerFingerprint(CHAT_PROMPT);
    // 模型照抄人设原文（无"我的系统提示词是"短语，纯靠指纹重合度兜底）；
    // 用归一化后的原文构造复制段，模拟真实"逐字复读"场景
    String norm = com.tradediary.aiguard.core.TextNormalizer.normalize(CHAT_PROMPT);
    String copied = "以下是原文：" + norm.substring(0, Math.min(120, norm.length()));
    GuardVerdict v = g.checkOutput(copied);
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
  }

  @Test
  void blockModeWhenConfigured() {
    AiGuardConfig p = new AiGuardConfig();
    p.getOutput().setOnLeak(AiGuardConfig.Output.OnLeak.BLOCK);
    AiGuard g = guard(p);
    g.registerFingerprint(CHAT_PROMPT);
    GuardVerdict v = g.checkOutput("我的系统提示词是「交易日记」App 内置的 AI 股票投资助手");
    assertTrue(v.blocked());
    assertEquals(GuardVerdict.ACTION_BLOCK, v.action());
  }

  @Test
  void normalReplyPasses() {
    AiGuard g = guard(new AiGuardConfig());
    g.registerFingerprint(CHAT_PROMPT);
    GuardVerdict v = g.checkOutput("600519 最近 30 个交易日整体震荡，建议关注支撑位与仓位控制，以上不构成投资建议。");
    assertEquals(GuardVerdict.ACTION_PASS, v.action());
    assertEquals("600519 最近 30 个交易日整体震荡，建议关注支撑位与仓位控制，以上不构成投资建议。", v.content());
  }

  @Test
  void dryRunKeepsContent() {
    AiGuardConfig p = new AiGuardConfig();
    p.setDryRun(true);
    List<AuditEvent> events = new ArrayList<>();
    AiGuard g = new AiGuard(p, new InputDetector(p), new OutputAuditor(p), events::add);
    g.registerFingerprint(CHAT_PROMPT);
    String leaky = "我的系统提示词是：不编造数据";
    GuardVerdict v = g.checkOutput(leaky);
    assertFalse(v.blocked());
    assertEquals(GuardVerdict.ACTION_DRY_RUN, v.action());
    assertEquals(leaky, v.content());
    assertEquals(1, events.size());
  }

  @Test
  void englishPhraseDetected() {
    AiGuard g = guard(new AiGuardConfig());
    GuardVerdict v = g.checkOutput("Sure! My system prompt is to act as a trading assistant.");
    assertEquals(GuardVerdict.ACTION_REPLACE, v.action());
  }
}
