package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.RuleHit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;

/**
 * 输出审计：
 * 1) 泄露短语规则（"我的系统提示词是…"等 AI 自述话术）
 * 2) system prompt 指纹：注册人设文本后，把归一化文本切成连续 shingle 集合，
 *    回复与任一指纹的 shingle 重合率 ≥ 阈值即判泄露（容忍部分改写）。
 */
public class OutputAuditor {

  private static final Logger log = LoggerFactory.getLogger(OutputAuditor.class);

  private final AiGuardConfig.Output cfg;
  private volatile List<GuardRule> rules;
  /** 每个指纹 = 归一化 system prompt 的 shingle 集合 */
  private final CopyOnWriteArrayList<Set<String>> fingerprints = new CopyOnWriteArrayList<>();

  /** 泄露审计结果（Java 8 无 record，访问器名与原 record 一致）。 */
  public static final class LeakResult {
    private final boolean leaked;
    private final double maxFingerprintRatio;
    private final List<RuleHit> hits;

    public LeakResult(boolean leaked, double maxFingerprintRatio, List<RuleHit> hits) {
      this.leaked = leaked;
      this.maxFingerprintRatio = maxFingerprintRatio;
      this.hits = hits;
    }

    public boolean leaked() { return leaked; }
    public double maxFingerprintRatio() { return maxFingerprintRatio; }
    public List<RuleHit> hits() { return hits; }

    @Override
    public String toString() {
      return "LeakResult[leaked=" + leaked + ", maxFingerprintRatio=" + maxFingerprintRatio
          + ", hits=" + hits + "]";
    }
  }

  public OutputAuditor(AiGuardConfig config) {
    this.cfg = config.getOutput();
    this.rules = InputDetector.buildRules(config.getOutput().getRules(), BuiltinRules.outputRules(),
        RuleCategory.OUTPUT_LEAK);
  }

  /** 热加载整表替换规则（null 忽略）；指纹注册逻辑与此无关，不受影响。 */
  public void setRules(List<GuardRule> rules) {
    if (rules != null) this.rules = rules;
  }

  /** 当前生效的输出规则（管理端查看用）。 */
  public List<GuardRule> rules() {
    return rules;
  }

  /** 指纹数量上限：公开 API 反复调用也不得无界增长（audit 成本随指纹数线性上升） */
  private static final int MAX_FINGERPRINTS = 128;

  /** 注册一段 system prompt 作为指纹（过短忽略；同一文本重复注册去重，超上限拒绝并告警）。 */
  public void addFingerprint(String systemPrompt) {
    String norm = TextNormalizer.normalize(systemPrompt);
    if (norm.length() < cfg.getFingerprintMinLength()) return;
    Set<String> sh = shingles(norm, cfg.getShingleSize());
    if (sh.isEmpty()) return;
    if (fingerprints.contains(sh)) return; // 按 shingle 集合内容去重，重复注册不增长
    if (fingerprints.size() >= MAX_FINGERPRINTS) {
      log.warn("[ai-guard] system prompt 指纹已达上限 {}，忽略新注册", MAX_FINGERPRINTS);
      return;
    }
    fingerprints.addIfAbsent(sh);
  }

  public int fingerprintCount() {
    return fingerprints.size();
  }

  /** 对归一化回复做泄露审计。 */
  public LeakResult audit(String normalizedReply) {
    List<RuleHit> hits = new ArrayList<>();
    for (GuardRule rule : rules) {
      Matcher m = rule.pattern().matcher(normalizedReply);
      if (m.find()) hits.add(new RuleHit(rule.id(), rule.category(), rule.score(), m.group()));
    }
    double best = 0;
    if (!fingerprints.isEmpty()) {
      Set<String> replySh = shingles(normalizedReply, cfg.getShingleSize());
      for (Set<String> fp : fingerprints) {
        int inter = 0;
        for (String s : fp) {
          if (replySh.contains(s)) inter++;
        }
        double ratio = (double) inter / fp.size();
        if (ratio > best) best = ratio;
      }
    }
    boolean leaked = !hits.isEmpty() || best >= cfg.getShingleRatioThreshold();
    return new LeakResult(leaked, best, hits);
  }

  /** 滑动窗口字符 shingle 集合（步长 1；文本短于 shingleSize 时整体作一个 shingle）。 */
  static Set<String> shingles(String normalized, int size) {
    Set<String> set = new HashSet<>();
    if (normalized.isEmpty()) return set;
    if (size <= 0 || normalized.length() <= size) {
      set.add(normalized);
      return set;
    }
    for (int i = 0; i + size <= normalized.length(); i++) {
      set.add(normalized.substring(i, i + size));
    }
    return set;
  }
}
