package com.tradediary.aiguard.audit;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * 一条审计事件。
 * type：INPUT（输入检测）/ OUTPUT（输出审计）/ RATE_LIMIT（限流）。
 * action：PASS/WARN/DRY_RUN/BLOCK/REPLACE。userId 未知时为 0。
 */
public final class AuditEvent {

  /** textSnippet 最大长度兜底（即使调用方忘记截断也不会让大字段入库）。 */
  static final int MAX_SNIPPET_LENGTH = 500;

  private final Instant time;
  private final String type;
  private final long userId;
  private final String ip;
  private final String path;
  private final List<String> ruleIds;
  private final int score;
  private final String action;
  private final String textSnippet;
  /** 可选的分布式追踪 ID（由应用侧或 Spring Cloud Sleuth/Micrometer Tracing 填充）。 */
  private final String traceId;

  /** 旧构造器（traceId 置空，保持向后兼容）。 */
  public AuditEvent(Instant time, String type, long userId, String ip, String path,
                    List<String> ruleIds, int score, String action, String textSnippet) {
    this(time, type, userId, ip, path, ruleIds, score, action, textSnippet, null);
  }

  /** 新构造器，带 traceId。 */
  public AuditEvent(Instant time, String type, long userId, String ip, String path,
                    List<String> ruleIds, int score, String action, String textSnippet, String traceId) {
    this.time = time;
    this.type = type;
    this.userId = userId;
    this.ip = ip;
    this.path = path;
    this.ruleIds = ruleIds;
    this.score = score;
    this.action = action;
    // 构造时强制截断，防止调用方忘记控制长度导致大字段入库
    if (textSnippet != null && textSnippet.length() > MAX_SNIPPET_LENGTH) {
      this.textSnippet = textSnippet.substring(0, MAX_SNIPPET_LENGTH);
    } else {
      this.textSnippet = textSnippet == null ? "" : textSnippet;
    }
    this.traceId = traceId == null ? "" : traceId;
  }

  public Instant time() { return time; }
  public String type() { return type; }
  public long userId() { return userId; }
  public String ip() { return ip; }
  public String path() { return path; }
  public List<String> ruleIds() { return ruleIds; }
  public int score() { return score; }
  public String action() { return action; }
  public String textSnippet() { return textSnippet; }
  public String traceId() { return traceId; }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof AuditEvent)) return false;
    AuditEvent other = (AuditEvent) o;
    return userId == other.userId
        && score == other.score
        && Objects.equals(time, other.time)
        && Objects.equals(type, other.type)
        && Objects.equals(ip, other.ip)
        && Objects.equals(path, other.path)
        && Objects.equals(ruleIds, other.ruleIds)
        && Objects.equals(action, other.action)
        && Objects.equals(textSnippet, other.textSnippet)
        && Objects.equals(traceId, other.traceId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(time, type, userId, ip, path, ruleIds, score, action, textSnippet, traceId);
  }

  @Override
  public String toString() {
    return "AuditEvent[time=" + time + ", type=" + type + ", userId=" + userId + ", ip=" + ip
        + ", path=" + path + ", ruleIds=" + ruleIds + ", score=" + score + ", action=" + action
        + ", textSnippet=" + textSnippet
        + (traceId.isEmpty() ? "" : ", traceId=" + traceId) + "]";
  }
}
