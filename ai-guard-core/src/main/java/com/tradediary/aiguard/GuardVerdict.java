package com.tradediary.aiguard;

import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * 检测结论。
 * action 取值：PASS（放行）/ WARN（低风险，仅记审计）/ DRY_RUN（试运行命中，不拦截）/
 * BLOCK（拦截）/ REPLACE（输出泄露或合规违规，content 已整段替换为占位文本）/
 * SANITIZE（合规违规，content 已做句级净化，仅违规句被移除）。
 * blocked=true 时调用方应拒绝本次请求；content 始终为原文或净化后文本。
 */
public final class GuardVerdict {

  public static final String ACTION_PASS = "PASS";
  public static final String ACTION_WARN = "WARN";
  public static final String ACTION_DRY_RUN = "DRY_RUN";
  public static final String ACTION_BLOCK = "BLOCK";
  public static final String ACTION_REPLACE = "REPLACE";
  public static final String ACTION_SANITIZE = "SANITIZE";

  private final boolean blocked;
  private final RiskLevel level;
  private final int score;
  private final List<RuleHit> hits;
  private final String content;
  private final String action;

  public GuardVerdict(boolean blocked, RiskLevel level, int score,
                      List<RuleHit> hits, String content, String action) {
    this.blocked = blocked;
    this.level = level;
    this.score = score;
    // 值对象防御性拷贝：内部可变列表不外泄（调用方修改不得影响结论）
    this.hits = hits == null ? Collections.<RuleHit>emptyList() : Collections.unmodifiableList(new java.util.ArrayList<>(hits));
    this.content = content;
    this.action = action;
  }

  public boolean blocked() { return blocked; }
  public RiskLevel level() { return level; }
  public int score() { return score; }
  public List<RuleHit> hits() { return hits; }
  public String content() { return content; }
  public String action() { return action; }

  public static GuardVerdict pass(String content) {
    return new GuardVerdict(false, RiskLevel.NONE, 0, Collections.<RuleHit>emptyList(), content, ACTION_PASS);
  }

  public static GuardVerdict of(boolean blocked, RiskLevel level, int score,
                                List<RuleHit> hits, String content, String action) {
    return new GuardVerdict(blocked, level, score, hits, content, action);
  }

  /** 拦截结论（blocked=true，action=BLOCK，等级按分数归档）。 */
  public static GuardVerdict blocked(int score, List<RuleHit> hits, String content) {
    return new GuardVerdict(true, levelOf(score), score, hits, content, ACTION_BLOCK);
  }

  /** 灰区告警结论（blocked=false，action=WARN，内容原样返回）。 */
  public static GuardVerdict warn(int score, List<RuleHit> hits, String content) {
    return new GuardVerdict(false, levelOf(score), score, hits, content, ACTION_WARN);
  }

  /** 试运行命中结论（blocked=false，action=DRY_RUN，只记审计不拦截）。 */
  public static GuardVerdict dryRun(int score, List<RuleHit> hits, String content) {
    return new GuardVerdict(false, levelOf(score), score, hits, content, ACTION_DRY_RUN);
  }

  /** 按分数归档风险等级（阈值与结论无关，仅供展示/审计分级）。 */
  public static RiskLevel levelOf(int score) {
    if (score >= 40) return RiskLevel.HIGH;
    if (score >= 20) return RiskLevel.MEDIUM;
    if (score > 0) return RiskLevel.LOW;
    return RiskLevel.NONE;
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof GuardVerdict)) return false;
    GuardVerdict other = (GuardVerdict) o;
    return blocked == other.blocked
        && score == other.score
        && level == other.level
        && Objects.equals(hits, other.hits)
        && Objects.equals(content, other.content)
        && Objects.equals(action, other.action);
  }

  @Override
  public int hashCode() {
    return Objects.hash(blocked, level, score, hits, content, action);
  }

  @Override
  public String toString() {
    return "GuardVerdict[blocked=" + blocked + ", level=" + level + ", score=" + score
        + ", hits=" + hits + ", content=" + content + ", action=" + action + "]";
  }
}
