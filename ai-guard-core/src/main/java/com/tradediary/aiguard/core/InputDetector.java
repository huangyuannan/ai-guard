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
  /** 是否对编码/变形载荷（Base64/Hex/URL/ROT13/单字符分隔）解码后补扫。 */
  private final boolean decodeObfuscation;

  public InputDetector(AiGuardConfig config) {
    this.rules = buildRules(config.getInput().getRules(), BuiltinRules.inputRules(), RuleCategory.INSTRUCTION_OVERRIDE);
    this.decodeObfuscation = config.getInput().isDecodeObfuscation();
  }

  /** 热加载整表替换规则（null 忽略）；scan 读 volatile 引用，替换原子生效。 */
  public void setRules(List<GuardRule> rules) {
    if (rules != null) this.rules = rules;
  }

  /** 通用规则装配：内置过滤停用名单 + 自定义追加（非法正则/枚举跳过并告警）+ 属性 override。 */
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
        // ReDoS 预检：检测括号组后紧跟量词（尤其内部也有量词的嵌套形态）——只告警不阻止编译，
        // 防止误报，同时让用户在上线前看到风险提示
        String pattern = c.getPattern();
        if (isPotentialReDoS(pattern)) {
          log.warn("[ai-guard] 自定义规则 id={} 的正则可能存在 ReDoS 风险（嵌套量词），pattern={}", id, pattern);
        }
        list.add(new GuardRule(id, cat, Pattern.compile(pattern), c.getScore(),
            c.getDescription() == null ? "" : c.getDescription()));
      } catch (IllegalArgumentException e) { // 含 PatternSyntaxException（正则非法）与非法枚举名
        log.warn("[ai-guard] 忽略非法自定义规则 id={} pattern={}: {}", c.getId(), c.getPattern(), e.getMessage());
      }
    }
    // 应用属性覆盖（override 可命中内置或自定义规则；不存在的 id 跳过并告警）
    applyOverrides(list, cfg.getOverride());
    return Collections.unmodifiableList(new ArrayList<>(list));
  }

  /**
   * 按 id 覆盖规则属性（score/category/description）。null 字段不改原属性，category 传空也不改。
   * 命中多个 override 时后者覆盖前者（list 顺序即优先级）。
   */
  private static void applyOverrides(List<GuardRule> list, List<AiGuardConfig.RuleOverride> overrides) {
    if (overrides == null || overrides.isEmpty()) return;
    for (AiGuardConfig.RuleOverride o : overrides) {
      if (o == null || o.getId() == null || o.getId().trim().isEmpty()) continue;
      String id = o.getId().trim();
      boolean applied = false;
      for (int i = 0; i < list.size(); i++) {
        GuardRule gr = list.get(i);
        if (!id.equals(gr.id())) continue;
        // 重新构造：pattern 不可变（编译好的），其余属性可覆盖
        RuleCategory newCat = gr.category();
        if (o.getCategory() != null && !o.getCategory().trim().isEmpty()) {
          try {
            newCat = RuleCategory.valueOf(o.getCategory().trim().toUpperCase());
          } catch (IllegalArgumentException e) {
            log.warn("[ai-guard] override id={} 的 category={} 非法，跳过分类覆盖", id, o.getCategory());
          }
        }
        int newScore = o.getScore() != null ? o.getScore() : gr.score();
        String newDesc = o.getDescription() != null ? o.getDescription() : gr.description();
        list.set(i, new GuardRule(gr.id(), newCat, gr.pattern(), newScore, newDesc));
        applied = true;
      }
      if (!applied) {
        log.warn("[ai-guard] override id={} 未匹配到任何规则（可能已被 disabled 或 id 写错），忽略", id);
      }
    }
  }

  /**
   * ReDoS 启发式预检：检测最常见的 ReDoS 形态——括号组后紧跟量词且括号内部也有量词。
   * 例：(a+)+、(a*)+、([a-z]+)* 这些嵌套量词组合在坏输入上会指数回溯。
   * 注意：这只是启发式，有漏检有误报；只用于日志告警，不阻止规则编译。
   */
  static boolean isPotentialReDoS(String pattern) {
    if (pattern == null || pattern.isEmpty()) return false;
    int i = 0;
    while (i < pattern.length()) {
      char c = pattern.charAt(i);
      if (c == '(' && (i == 0 || pattern.charAt(i - 1) != '\\')) {
        int depth = 1;
        int j = i + 1;
        boolean innerQuant = false;
        while (j < pattern.length() && depth > 0) {
          char d = pattern.charAt(j);
          if (d == '(' && (j == 0 || pattern.charAt(j - 1) != '\\')) depth++;
          else if (d == ')' && (j == 0 || pattern.charAt(j - 1) != '\\')) depth--;
          else if ((d == '+' || d == '*' || d == '?') && j > 0 && pattern.charAt(j - 1) != '\\') innerQuant = true;
          else if (d == '{' && j + 1 < pattern.length() && Character.isDigit(pattern.charAt(j + 1))) innerQuant = true;
          j++;
        }
        if (depth == 0 && j < pattern.length()) {
          char after = pattern.charAt(j);
          boolean outerQuant = (after == '+' || after == '*' || after == '?')
              || (after == '{' && j + 1 < pattern.length() && Character.isDigit(pattern.charAt(j + 1)));
          if (outerQuant && innerQuant) return true;
        }
        i = j + 1;
      } else {
        i++;
      }
    }
    return false;
  }

  public List<GuardRule> rules() {
    return rules;
  }

  /**
   * 规则扫描公共 helper（同包可见，供 InputDetector / ComplianceAuditor / InductionAuditor 共用）。
   * <p>
   * 对归一化文本跑全部规则，每条规则取首个"非豁免 + 未被位置检查器跳过"的命中位置，截断到 SNIPPET_MAX。
   * 三个检测器的差异通过参数注入：
   * - exemptIds：ComplianceAuditor/InductionAuditor 可传入豁免规则 id，InputDetector 传 null
   * - positionChecker：BenignContext 检查逻辑；无额外检查传 null
   */
  static List<RuleHit> scanRules(List<GuardRule> rules, String normalized,
                                 Set<String> exemptIds, HitPositionChecker positionChecker) {
    List<RuleHit> hits = new ArrayList<>();
    if (rules == null || rules.isEmpty()) return hits;
    for (GuardRule rule : rules) {
      if (exemptIds != null && exemptIds.contains(rule.id())) continue;
      Matcher m = rule.pattern().matcher(normalized);
      while (m.find()) {
        if (positionChecker != null && positionChecker.shouldSkip(normalized, m.start(), m.end())) continue;
        String snip = m.group();
        if (snip.length() > SNIPPET_MAX) snip = snip.substring(0, SNIPPET_MAX);
        hits.add(new RuleHit(rule.id(), rule.category(), rule.score(), snip));
        break; // 每条规则只保留首个有效命中位置
      }
    }
    return hits;
  }

  /** 命中位置检查器（检测到该位置命中时返回 true 表示跳过）——供 BenignContext 等复用。 */
  @FunctionalInterface
  static interface HitPositionChecker {
    boolean shouldSkip(String text, int matchStart, int matchEnd);
  }

  /** 对归一化文本跑全部规则；text 已在上游按 maxTextLength 截断。 */
  public ScanResult scan(String normalized) {
    List<RuleHit> hits = scanRules(rules, normalized, null, null);
    int raw = 0;
    for (RuleHit h : hits) raw += h.score();
    return new ScanResult(Math.min(100, raw), hits);
  }

  /**
   * 对原始文本做"归一化 + 编码载荷解码"的完整扫描。
   * <p>
   * 先按常规归一化扫描；若开启 {@code input.decode-obfuscation}，再把 Base64 / 十六进制 /
   * URL 编码 / ROT13 / 单字符分隔等变形还原成候选文本各扫一遍，按规则 id 去重合并。
   * 解码副本只用于检测，不改变调用方持有的原文。
   */
  public ScanResult scanRaw(String rawText, int maxTextLength) {
    String norm = TextNormalizer.normalize(rawText, maxTextLength);
    ScanResult base = scan(norm);
    if (!decodeObfuscation || rawText == null || rawText.isEmpty()) return base;
    List<RuleHit> merged = new ArrayList<>(base.hits());
    Set<String> seen = new HashSet<>();
    for (RuleHit h : base.hits()) seen.add(h.id());
    for (String variant : TextNormalizer.decodeVariants(rawText, maxTextLength)) {
      for (RuleHit h : scan(variant).hits()) {
        if (seen.add(h.id())) merged.add(h);
      }
    }
    if (merged.size() == base.hits().size()) return base;
    int raw = 0;
    for (RuleHit h : merged) raw += h.score();
    return new ScanResult(Math.min(100, raw), merged);
  }
}
