package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.RuleHit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 输出侧金融合规检测器（证券类 App 专用）。
 * <p>
 * 与 {@link OutputAuditor} 的区别：
 * <ul>
 *   <li>OutputAuditor 查"AI 自述系统提示词"（配置泄露）</li>
 *   <li>ComplianceAuditor 查"违规金融表述"（收益承诺 / 保本暗示 / 内幕消息 / 违规荐股诱导）</li>
 * </ul>
 * 命中后的处理方式由调用方决定：
 * <ul>
 *   <li>SANITIZE：句级净化，仅移除违规句，其余内容保留（推荐）</li>
 *   <li>REPLACE：整段替换为合规声明</li>
 *   <li>BLOCK：直接拦截该回复</li>
 * </ul>
 */
public class ComplianceAuditor {

  /** 单条命中片段的最大保留长度 */
  private static final int SNIPPET_MAX = 120;

  /** 句末标点（中英文），用于句级切分。 */
  private static final Pattern SENTENCE_SPLIT = Pattern.compile("(?<=[。！？!?;；\n])");

  /** 违规句被移除后留下的占位说明（默认在 AiGuardConfig.Compliance 中可配）。 */
  static final String DEFAULT_PLACEHOLDER = "（该表述已按合规要求移除）";

  /** 净化后剩余有效内容少于该长度时，视为整篇不可用，交给调用方走整段替换。 */
  private static final int MIN_REMAINING_LENGTH = 20;

  private volatile List<GuardRule> rules;

  public ComplianceAuditor(AiGuardConfig config) {
    AiGuardConfig.Compliance cfg = config.getCompliance();
    AiGuardConfig.Rules ruleCfg = cfg == null ? null : cfg.getRules();
    this.rules = InputDetector.buildRules(
        ruleCfg == null ? new AiGuardConfig.Rules() : ruleCfg,
        BuiltinRules.complianceRules(), RuleCategory.FINANCIAL_COMPLIANCE);
  }

  /** 热加载整表替换规则（null 忽略）。 */
  public void setRules(List<GuardRule> rules) {
    if (rules != null) this.rules = rules;
  }

  /** 当前生效的合规规则（管理端查看用）。 */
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
      return "ComplianceScanResult[score=" + score + ", hits=" + hits + "]";
    }
  }

  /** 对归一化回复做合规扫描，返回合计分（封顶 100）与全部命中。 */
  public ScanResult scan(String normalized) {
    List<RuleHit> hits = hitsOf(normalized);
    int raw = 0;
    for (RuleHit h : hits) raw += h.score();
    return new ScanResult(Math.min(100, raw), hits);
  }

  /**
   * 逐规则判定命中（每条规则只保留首个非免责语境的命中位置）。
   */
  private List<RuleHit> hitsOf(String normalized) {
    return hitsOf(normalized, Collections.<String>emptySet());
  }

  /**
   * 逐规则判定命中，豁免名单中的规则 id 直接跳过。
   */
  private List<RuleHit> hitsOf(String normalized, Set<String> exemptRuleIds) {
    List<RuleHit> hits = new ArrayList<>();
    for (GuardRule rule : rules) {
      if (exemptRuleIds != null && exemptRuleIds.contains(rule.id())) continue;
      Matcher m = rule.pattern().matcher(normalized);
      // 逐个匹配位置判定：同一规则可能有多处命中，只要有一处不是免责语境即算违规
      while (m.find()) {
        if (BenignContext.isBenignOutput(normalized, m.start())) continue;
        if (BenignContext.isQuestion(normalized, m.end())) continue;
        String snip = m.group();
        if (snip.length() > SNIPPET_MAX) snip = snip.substring(0, SNIPPET_MAX);
        hits.add(new RuleHit(rule.id(), rule.category(), rule.score(), snip));
        break;
      }
    }
    return hits;
  }

  /**
   * 句级净化：只移除违规句，保留其余内容。
   * <p>
   * 做法：把<b>原文</b>按句末标点切句，逐句归一化后独立判定；违规句替换为占位说明，
   * 其余句子原样保留。这样偏移不受归一化（小写化/NFKC/空白折叠）影响。
   * <p>
   * 净化后若仍残留违规（跨句匹配等边角情况），或剩余有效内容过短，
   * 调用方应退回整段替换（见 {@link SanitizeResult#residualHits()}）。
   *
   * @param original AI 原始回复文本
   * @param placeholder 违规句的占位文案
   */
  public SanitizeResult sanitize(String original, String placeholder) {
    return sanitize(original, placeholder, Collections.<String>emptySet());
  }

  /**
   * 句级净化（可指定豁免规则 id，豁免规则命中的句子保留）。
   *
   * @param original AI 原始回复文本
   * @param placeholder 违规句的占位文案
   * @param exemptRuleIds 已获豁免（误报白名单）的规则 id，命中这些规则的句子不处理
   */
  public SanitizeResult sanitize(String original, String placeholder, Set<String> exemptRuleIds) {
    String ph = (placeholder == null || placeholder.trim().isEmpty())
        ? DEFAULT_PLACEHOLDER : placeholder;
    if (original == null || original.isEmpty()) {
      return new SanitizeResult(original, 0, Collections.<RuleHit>emptyList(),
          Collections.<RuleHit>emptyList(), 0);
    }
    List<int[]> spans = sentenceSpans(original);
    StringBuilder sb = new StringBuilder(original.length());
    List<RuleHit> removedHits = new ArrayList<>();
    int removed = 0;
    int kept = 0;
    for (int[] span : spans) {
      String sent = original.substring(span[0], span[1]);
      if (sent.trim().isEmpty()) {
        sb.append(sent);
        continue;
      }
      List<RuleHit> h = hitsOf(TextNormalizer.normalize(sent), exemptRuleIds);
      if (h.isEmpty()) {
        sb.append(sent);
        kept += sent.length();
        continue;
      }
      removedHits.addAll(h);
      removed++;
      // 占位文案后保留原句末标点/换行，避免与下一句粘连
      sb.append(ph).append(trailingPunctuation(sent));
    }
    String text = sb.toString();
    // 残留检测：净化结果仍命中说明存在跨句违规，调用方需整段替换
    List<RuleHit> residual = hitsOf(TextNormalizer.normalize(text), exemptRuleIds);
    return new SanitizeResult(text, removed, removedHits, residual, kept);
  }

  /** 取出句子末尾的标点/换行（若有），用于占位文案后保持原有排版。 */
  private static String trailingPunctuation(String sent) {
    if (sent == null || sent.isEmpty()) return "";
    char c = sent.charAt(sent.length() - 1);
    if (c == '。' || c == '！' || c == '？' || c == '!' || c == '?' || c == ';'
        || c == '；' || c == '\n') {
      return String.valueOf(c);
    }
    return "";
  }

  /** 句级切分，返回每句在原文中的 [start, end) 区间（含句末标点）。 */
  private static List<int[]> sentenceSpans(String text) {
    List<int[]> spans = new ArrayList<>();
    int start = 0;
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '。' || c == '！' || c == '？' || c == '!' || c == '?' || c == ';' || c == '；'
          || c == '\n') {
        spans.add(new int[]{start, i + 1});
        start = i + 1;
      }
    }
    if (start < text.length()) spans.add(new int[]{start, text.length()});
    if (spans.isEmpty()) spans.add(new int[]{0, text.length()});
    return spans;
  }

  /** 句级净化结果。 */
  public static final class SanitizeResult {
    private final String text;
    private final int removedSentences;
    private final List<RuleHit> removedHits;
    private final List<RuleHit> residualHits;
    private final int keptLength;

    SanitizeResult(String text, int removedSentences, List<RuleHit> removedHits,
                   List<RuleHit> residualHits, int keptLength) {
      this.text = text;
      this.removedSentences = removedSentences;
      this.removedHits = removedHits;
      this.residualHits = residualHits;
      this.keptLength = keptLength;
    }

    /** 净化后的文本（违规句已替换为占位文案）。 */
    public String text() { return text; }
    /** 被移除的句子数。 */
    public int removedSentences() { return removedSentences; }
    /** 被移除句子上的命中规则。 */
    public List<RuleHit> removedHits() { return removedHits; }
    /** 净化后仍残留的命中（非空说明需整段替换）。 */
    public List<RuleHit> residualHits() { return residualHits; }
    /** 保留下来的有效内容长度。 */
    public int keptLength() { return keptLength; }
    /** 是否可安全返回净化结果（无残留且剩余内容足够）。 */
    public boolean usable() {
      return residualHits.isEmpty() && keptLength >= MIN_REMAINING_LENGTH;
    }
  }

  // 免责/疑问语境判定统一走 BenignContext（与输入侧诱导检测共享同一词表，避免两份实现漂移）
}
