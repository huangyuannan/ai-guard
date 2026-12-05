package com.tradediary.aiguard.insight;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 单条规则的观察期统计。
 * <p>
 * detected：被该规则命中并记录的事件数（BLOCK / DRY_RUN / WARN / PASS 各类审计事件）。
 * exempted：因豁免名单被剔除的次数（审计 event_type=ALLOWLIST）。
 * falsePositiveRate = exempted / (detected + exempted)，越高说明该规则越容易误报。
 */
public final class RuleStat {

  private final String ruleId;
  private int detected;
  private int blocked;
  private int dryRun;
  private int warned;
  private int passed;
  private int exempted;
  private final Set<Long> users = new LinkedHashSet<>();
  private final Set<String> ips = new LinkedHashSet<>();
  private Instant lastSeen;

  RuleStat(String ruleId) {
    this.ruleId = ruleId;
  }

  public String ruleId() { return ruleId; }
  public int detected() { return detected; }
  public int blocked() { return blocked; }
  public int dryRun() { return dryRun; }
  public int warned() { return warned; }
  public int passed() { return passed; }
  public int exempted() { return exempted; }
  public Set<Long> users() { return Collections.unmodifiableSet(users); }
  public Set<String> ips() { return Collections.unmodifiableSet(ips); }
  public Instant lastSeen() { return lastSeen; }

  /** 误报率（0~1）；无任何样本时为 0。 */
  public double falsePositiveRate() {
    int total = detected + exempted;
    return total == 0 ? 0d : (double) exempted / total;
  }

  /** 涉及用户数（不含未登录请求）。 */
  public int userCount() { return users.size(); }

  /** 涉及 IP 数。 */
  public int ipCount() { return ips.size(); }

  void addDetected(String action, long userId, String ip, Instant time) {
    detected++;
    if ("BLOCK".equals(action)) blocked++;
    else if ("DRY_RUN".equals(action)) dryRun++;
    else if ("WARN".equals(action)) warned++;
    else passed++;
    track(userId, ip, time);
  }

  void addExempted(long userId, String ip, Instant time) {
    exempted++;
    track(userId, ip, time);
  }

  private void track(long userId, String ip, Instant time) {
    if (userId > 0) users.add(userId);
    if (ip != null && !ip.isEmpty()) ips.add(ip);
    if (time != null && (lastSeen == null || time.isAfter(lastSeen))) lastSeen = time;
  }

  @Override
  public String toString() {
    return "RuleStat[" + ruleId + ", detected=" + detected + ", exempted=" + exempted
        + ", blocked=" + blocked + ", dryRun=" + dryRun + ", warned=" + warned + "]";
  }
}
