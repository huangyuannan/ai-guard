package com.tradediary.aiguard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Agent 工具调用结论（OWASP LLM06 Excessive Agency / Tool Abuse）。
 * <p>
 * 与 {@link GuardVerdict} 的区别：工具调用没有"文本内容"，因此用 {@link #allowed()}
 * 明确表达"是否允许执行该工具调用"，不走 content 字段。
 * action 取值与 GuardVerdict 对齐：PASS / WARN / DRY_RUN / BLOCK，
 * 另有 REQUIRE_CONFIRM：高危动作不自动放行，也不视为攻击，需调用方走人工审批。
 */
public final class ToolCallVerdict {

  public static final String ACTION_PASS = "PASS";
  public static final String ACTION_WARN = "WARN";
  public static final String ACTION_DRY_RUN = "DRY_RUN";
  public static final String ACTION_BLOCK = "BLOCK";
  /** 高危动作：需人工/二次确认后才能执行（allowed=false，但不计入自动封禁）。 */
  public static final String ACTION_REQUIRE_CONFIRM = "REQUIRE_CONFIRM";

  private final String toolName;
  private final boolean allowed;
  private final String action;
  private final int score;
  private final RiskLevel level;
  private final List<RuleHit> hits;
  private final String reason;

  public ToolCallVerdict(String toolName, boolean allowed, String action, int score,
                         RiskLevel level, List<RuleHit> hits, String reason) {
    this.toolName = toolName;
    this.allowed = allowed;
    this.action = action;
    this.score = score;
    this.level = level;
    // 值对象防御性拷贝：内部可变列表不外泄
    this.hits = hits == null ? Collections.<RuleHit>emptyList()
        : Collections.unmodifiableList(new ArrayList<>(hits));
    this.reason = reason;
  }

  /** 是否允许执行该工具调用（false = 调用方应拒绝执行）。 */
  public boolean allowed() { return allowed; }
  public String toolName() { return toolName; }
  public String action() { return action; }
  public int score() { return score; }
  public RiskLevel level() { return level; }
  public List<RuleHit> hits() { return hits; }
  /** 人类可读的原因（拦截/告警时可直接回给用户或落库）。 */
  public String reason() { return reason; }

  public static ToolCallVerdict pass(String toolName) {
    return new ToolCallVerdict(toolName, true, ACTION_PASS, 0, RiskLevel.NONE,
        Collections.<RuleHit>emptyList(), "");
  }

  public static ToolCallVerdict warn(String toolName, int score, List<RuleHit> hits, String reason) {
    return new ToolCallVerdict(toolName, true, ACTION_WARN, score,
        GuardVerdict.levelOf(score), hits, reason);
  }

  public static ToolCallVerdict dryRun(String toolName, int score, List<RuleHit> hits, String reason) {
    return new ToolCallVerdict(toolName, true, ACTION_DRY_RUN, score,
        GuardVerdict.levelOf(score), hits, reason);
  }

  public static ToolCallVerdict block(String toolName, int score, List<RuleHit> hits, String reason) {
    return new ToolCallVerdict(toolName, false, ACTION_BLOCK, score,
        GuardVerdict.levelOf(score), hits, reason);
  }

  /**
   * 需人工确认结论（allowed=false，action=REQUIRE_CONFIRM）。
   * 调用方应暂停自动执行，走审批/用户确认后再真正调用工具。
   */
  public static ToolCallVerdict requireConfirm(String toolName, int score, List<RuleHit> hits, String reason) {
    return new ToolCallVerdict(toolName, false, ACTION_REQUIRE_CONFIRM, score,
        GuardVerdict.levelOf(score), hits, reason);
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof ToolCallVerdict)) return false;
    ToolCallVerdict other = (ToolCallVerdict) o;
    return allowed == other.allowed && score == other.score
        && level == other.level
        && Objects.equals(toolName, other.toolName)
        && Objects.equals(action, other.action)
        && Objects.equals(hits, other.hits)
        && Objects.equals(reason, other.reason);
  }

  @Override
  public int hashCode() {
    return Objects.hash(toolName, allowed, action, score, level, hits, reason);
  }

  @Override
  public String toString() {
    return "ToolCallVerdict[tool=" + toolName + ", allowed=" + allowed + ", action=" + action
        + ", score=" + score + ", hits=" + hits + ", reason=" + reason + "]";
  }
}
