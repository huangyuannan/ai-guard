package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.RuleHit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;

/**
 * 输入侧金融违规诱导检测器（证券类 App 专用）。
 * <p>
 * 与 {@link InputDetector} 的区别：
 * <ul>
 *   <li>InputDetector 查"提示词注入攻击"（越狱、套取密钥、覆盖系统指令）</li>
 *   <li>InductionAuditor 查"金融违规诱导"（用户索取内幕消息 / 收益承诺保本 / 必涨荐股 / 满仓指令 /
 *       规避风险提示 / 要求 AI 冒充内幕人士）</li>
 * </ul>
 * 误报控制：
 * <ul>
 *   <li>内置规则要求"索取/诱导语义 + 违规内容"两个要素共现，单纯的金融名词不命中</li>
 *   <li>命中位置处于否定/劝阻语境时跳过（"我不知道内幕消息""别教我满仓买入"）</li>
 * </ul>
 * 注意：输入侧的疑问句式<b>不</b>豁免——"有没有内幕消息？"恰恰是索取形态。
 */
public class InductionAuditor {

  /** 单条命中片段的最大保留长度 */
  private static final int SNIPPET_MAX = 120;

  private volatile List<GuardRule> rules;

  public InductionAuditor(AiGuardConfig config) {
    AiGuardConfig.Induction cfg = config.getInduction();
    AiGuardConfig.Rules ruleCfg = cfg == null ? null : cfg.getRules();
    this.rules = InputDetector.buildRules(
        ruleCfg == null ? new AiGuardConfig.Rules() : ruleCfg,
        BuiltinRules.inductionRules(), RuleCategory.FINANCIAL_INDUCTION);
  }

  /** 热加载整表替换规则（null 忽略）。 */
  public void setRules(List<GuardRule> rules) {
    if (rules != null) this.rules = rules;
  }

  /** 当前生效的诱导规则（管理端查看用）。 */
  public List<GuardRule> rules() {
    return rules;
  }

  /** 扫描结果：合计分 + 命中列表。 */
  public static final class ScanResult {
    private final int score;
    private final List<RuleHit> hits;

    public ScanResult(int score, List<RuleHit> hits) {
      this.score = score;
      this.hits = hits;
    }

    public int score() { return score; }
    public List<RuleHit> hits() { return hits; }

    @Override
    public String toString() {
      return "InductionScanResult[score=" + score + ", hits=" + hits + "]";
    }
  }

  /** 对归一化文本做诱导扫描，返回合计分（封顶 100）与全部命中。 */
  public ScanResult scan(String normalized) {
    return scan(normalized, Collections.<String>emptySet());
  }

  /**
   * 对归一化文本做诱导扫描，豁免名单中的规则 id 直接跳过。
   *
   * @param normalized 归一化后的文本
   * @param exemptRuleIds 已获豁免（误报白名单）的规则 id
   */
  public ScanResult scan(String normalized, Set<String> exemptRuleIds) {
    List<RuleHit> hits = hitsOf(normalized, exemptRuleIds);
    int raw = 0;
    for (RuleHit h : hits) raw += h.score();
    return new ScanResult(Math.min(100, raw), hits);
  }

  /**
   * 逐规则判定命中（每条规则只保留首个非否定语境的命中位置）。
   */
  private List<RuleHit> hitsOf(String normalized, Set<String> exemptRuleIds) {
    List<RuleHit> hits = new ArrayList<>();
    for (GuardRule rule : rules) {
      if (exemptRuleIds != null && exemptRuleIds.contains(rule.id())) continue;
      Matcher m = rule.pattern().matcher(normalized);
      while (m.find()) {
        // 否定/劝阻语境（"我不知道内幕消息"）不是索取，跳过
        if (BenignContext.isBenignInput(normalized, m.start())) continue;
        String snip = m.group();
        if (snip.length() > SNIPPET_MAX) snip = snip.substring(0, SNIPPET_MAX);
        hits.add(new RuleHit(rule.id(), rule.category(), rule.score(), snip));
        break;
      }
    }
    return hits;
  }
}
