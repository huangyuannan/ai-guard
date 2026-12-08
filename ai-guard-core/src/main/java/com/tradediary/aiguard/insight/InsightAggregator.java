package com.tradediary.aiguard.insight;

import com.tradediary.aiguard.audit.AuditEvent;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 观察期洞察聚合器：把审计事件按规则维度汇总，定位误报源。
 * <p>
 * 用途：护栏处于 dry-run 观察期时，需要回答"哪条规则误报最多、该改规则还是该豁免"。
 * 数据来源为审计事件流（event_type=ALLOWLIST 表示该规则因豁免被剔除）。
 * <p>
 * 纯计算，不依赖 Spring / 数据库，便于单测。
 */
public class InsightAggregator {

  /** ALLOWLIST 事件类型：命中规则因豁免被剔除。 */
  public static final String TYPE_ALLOWLIST = "ALLOWLIST";

  /** 默认聚合事件上限：防止把全量历史审计列表喂进来撑爆内存（endpoint 场景）。 */
  public static final int DEFAULT_MAX_EVENTS = 100_000;

  /** 报告里的误报率下限：超过该值视为"疑似误报规则"。 */
  private static final double SUSPECT_FP_RATE = 0.3;
  /** 疑似误报规则的最小样本数（样本太少不下结论）。 */
  private static final int SUSPECT_MIN_SAMPLES = 3;

  private final int maxEvents;

  public InsightAggregator() {
    this(DEFAULT_MAX_EVENTS);
  }

  /**
   * @param maxEvents 单次聚合最多处理的事件条数（取列表尾部即最近的 N 条）；
   *                  非正数表示不限容（调用方自行保证输入规模）。
   */
  public InsightAggregator(int maxEvents) {
    this.maxEvents = maxEvents <= 0 ? Integer.MAX_VALUE : maxEvents;
  }

  /**
   * 聚合审计事件（超过 maxEvents 时只聚合列表尾部最近的 N 条，报告 truncated=true）。
   *
   * @param events 审计事件（可按时间顺序任意排列）
   * @return 聚合报告
   */
  public InsightReport aggregate(List<AuditEvent> events) {
    Map<String, RuleStat> byRule = new LinkedHashMap<>();
    long total = 0;
    long exemptInstances = 0;
    boolean truncated = false;
    if (events != null && !events.isEmpty()) {
      int from = Math.max(0, events.size() - maxEvents);
      truncated = from > 0;
      for (int i = from; i < events.size(); i++) {
        AuditEvent e = events.get(i);
        if (e == null) continue;
        total++;
        boolean isExempt = TYPE_ALLOWLIST.equals(e.type());
        if (e.ruleIds() == null) continue;
        for (String ruleId : e.ruleIds()) {
          if (ruleId == null || ruleId.isEmpty()) continue;
          RuleStat st = byRule.get(ruleId);
          if (st == null) {
            st = new RuleStat(ruleId);
            byRule.put(ruleId, st);
          }
          if (isExempt) {
            exemptInstances++;
            st.addExempted(e.userId(), e.ip(), e.time());
          } else {
            st.addDetected(e.action(), e.userId(), e.ip(), e.time());
          }
        }
      }
    }
    return new InsightReport(total, exemptInstances, byRule, truncated);
  }

  /** 聚合报告。 */
  public static final class InsightReport {
    private final long totalEvents;
    /** 被豁免的"规则实例"总数（一条审计事件可能豁免多条规则） */
    private final long exemptInstances;
    private final Map<String, RuleStat> byRule;
    /** 输入超过 maxEvents 被截断（只聚合了尾部最近的 N 条） */
    private final boolean truncated;

    InsightReport(long totalEvents, long exemptInstances, Map<String, RuleStat> byRule, boolean truncated) {
      this.totalEvents = totalEvents;
      this.exemptInstances = exemptInstances;
      this.byRule = byRule;
      this.truncated = truncated;
    }

    public long totalEvents() { return totalEvents; }
    public long exemptInstances() { return exemptInstances; }
    public Map<String, RuleStat> byRule() { return byRule; }
    public boolean truncated() { return truncated; }

    /** 全部规则统计，按命中次数倒序。 */
    public List<RuleStat> rankedByHits() {
      List<RuleStat> list = new ArrayList<>(byRule.values());
      list.sort(Comparator.comparingInt(RuleStat::detected).reversed()
          .thenComparing(RuleStat::ruleId));
      return list;
    }

    /**
     * 疑似误报规则：样本数达阈值且误报率超阈值，按误报率倒序。
     * 这类规则应优先优化规则表达式，而不是靠豁免名单长期兜着。
     */
    public List<RuleStat> suspectedFalsePositives() {
      List<RuleStat> list = new ArrayList<>();
      for (RuleStat st : byRule.values()) {
        int samples = st.detected() + st.exempted();
        if (samples >= SUSPECT_MIN_SAMPLES && st.falsePositiveRate() >= SUSPECT_FP_RATE) {
          list.add(st);
        }
      }
      list.sort(Comparator.comparingDouble(RuleStat::falsePositiveRate).reversed()
          .thenComparingInt(RuleStat::exempted).reversed()
          .thenComparing(RuleStat::ruleId));
      return list;
    }

    /** 总体误报率（豁免规则实例数 / （命中 + 豁免））。 */
    public double overallFalsePositiveRate() {
      long detected = 0;
      for (RuleStat st : byRule.values()) detected += st.detected();
      long total = detected + exemptInstances;
      return total == 0 ? 0d : (double) exemptInstances / total;
    }
  }
}
