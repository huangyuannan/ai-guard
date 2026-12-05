package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.RuleHit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 输入规则引擎：内置规则（可按 id 停用）+ 配置追加的自定义规则。
 * scan 接收已归一化的文本，返回命中列表与合计分（封顶 100）。
 */
public class InputDetector {

  private static final Logger log = LoggerFactory.getLogger(InputDetector.class);

  /** 单条命中片段的最大保留长度 */
  private static final int SNIPPET_MAX = 120;

  /** 扫描结果：合计分 + 命中列表（Java 8 无 record，访问器名与原 record 一致）。 */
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
      return "ScanResult[score=" + score + ", hits=" + hits + "]";
    }
  }

  private volatile List<GuardRule> rules;

  public InputDetector(AiGuardConfig config) {
    this.rules = buildRules(config.getInput().getRules(), BuiltinRules.inputRules(), RuleCategory.INSTRUCTION_OVERRIDE);
  }

  /** 热加载整表替换规则（null 忽略）；scan 读 volatile 引用，替换原子生效。 */
  public void setRules(List<GuardRule> rules) {
    if (rules != null) this.rules = rules;
  }

  /** 通用规则装配：内置过滤停用名单 + 自定义追加（非法正则/枚举跳过并告警）。 */
  static List<GuardRule> buildRules(AiGuardConfig.Rules cfg, List<GuardRule> builtin, RuleCategory defaultCat) {
    Set<String> disabled = new HashSet<>(cfg.getDisabled());
    List<GuardRule> list = new ArrayList<>();
    for (GuardRule gr : builtin) {
      if (!disabled.contains(gr.id())) list.add(gr);
    }
    for (AiGuardConfig.CustomRule c : cfg.getCustom()) {
      try {
        RuleCategory cat = c.getCategory() == null ? defaultCat : RuleCategory.valueOf(c.getCategory().trim().toUpperCase());
        String id = c.getId() == null || c.getId().trim().isEmpty() ? "custom-" + list.size() : c.getId();
        list.add(new GuardRule(id, cat, Pattern.compile(c.getPattern()), c.getScore(),
            c.getDescription() == null ? "" : c.getDescription()));
      } catch (IllegalArgumentException e) { // 含 PatternSyntaxException（正则非法）与非法枚举名
        log.warn("[ai-guard] 忽略非法自定义规则 id={} pattern={}: {}", c.getId(), c.getPattern(), e.getMessage());
      }
    }
    return Collections.unmodifiableList(new ArrayList<>(list));
  }

  public List<GuardRule> rules() {
    return rules;
  }

  /** 对归一化文本跑全部规则；text 已在上游按 maxTextLength 截断。 */
  public ScanResult scan(String normalized) {
    List<RuleHit> hits = new ArrayList<>();
    int raw = 0;
    for (GuardRule rule : rules) {
      Matcher m = rule.pattern().matcher(normalized);
      if (m.find()) {
        String snip = m.group();
        if (snip.length() > SNIPPET_MAX) snip = snip.substring(0, SNIPPET_MAX);
        hits.add(new RuleHit(rule.id(), rule.category(), rule.score(), snip));
        raw += rule.score();
      }
    }
    return new ScanResult(Math.min(100, raw), hits);
  }
}
