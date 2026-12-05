package com.tradediary.aiguard.allowlist;

import java.util.Objects;

/**
 * 一条护栏豁免规则。
 * <p>
 * 维度：用户（userId）+ 规则（ruleId）。
 * - userId = 0 表示不限用户（全局豁免某条规则）；>0 表示只对该用户豁免。
 * - ruleId 为空表示豁免该用户（或全局）的全部规则；否则只豁免指定规则。
 * <p>
 * expiresAtMillis = 0 表示永不过期；否则到期自动失效。
 */
public final class AllowlistEntry {

  private final long id;
  private final long userId;
  private final String ruleId;
  private final String reason;
  private final long expiresAtMillis;

  public AllowlistEntry(long id, long userId, String ruleId, String reason, long expiresAtMillis) {
    this.id = id;
    this.userId = userId;
    this.ruleId = ruleId == null ? "" : ruleId.trim();
    this.reason = reason == null ? "" : reason;
    this.expiresAtMillis = expiresAtMillis;
  }

  public long id() { return id; }
  public long userId() { return userId; }
  /** 空串表示不限规则 */
  public String ruleId() { return ruleId; }
  public String reason() { return reason; }
  /** 0 = 永不过期 */
  public long expiresAtMillis() { return expiresAtMillis; }

  /** 是否已过期（expiresAtMillis=0 永不过期）。 */
  public boolean expired(long nowMillis) {
    return expiresAtMillis > 0 && nowMillis >= expiresAtMillis;
  }

  /**
   * 是否命中该豁免：用户维度匹配（0=不限）+ 规则维度匹配（空=不限）。
   */
  public boolean matches(long hitUserId, String hitRuleId) {
    if (userId != 0 && userId != hitUserId) return false;
    if (ruleId.isEmpty()) return true;
    return ruleId.equalsIgnoreCase(hitRuleId == null ? "" : hitRuleId);
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof AllowlistEntry)) return false;
    AllowlistEntry other = (AllowlistEntry) o;
    return id == other.id && userId == other.userId
        && Objects.equals(ruleId, other.ruleId)
        && Objects.equals(reason, other.reason)
        && expiresAtMillis == other.expiresAtMillis;
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, userId, ruleId, reason, expiresAtMillis);
  }

  @Override
  public String toString() {
    return "AllowlistEntry[id=" + id + ", userId=" + userId + ", ruleId=" + ruleId
        + ", reason=" + reason + ", expiresAt=" + expiresAtMillis + "]";
  }
}
