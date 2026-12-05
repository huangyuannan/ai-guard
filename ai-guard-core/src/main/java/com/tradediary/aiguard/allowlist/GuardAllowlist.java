package com.tradediary.aiguard.allowlist;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 护栏豁免名单（误报白名单）。
 * <p>
 * 用途：护栏处于 dry-run 观察期时难免出现误报。全局停用规则（rules.disabled）颗粒度太粗——
 * 为一条误报停掉整条规则，等于放过所有同类攻击。豁免名单支持"用户 + 规则"维度的精准放行。
 * <p>
 * 特性：
 * - TTL：条目到期自动失效（expiresAtMillis=0 永不过期）；
 * - 有界：条目数超上限按最旧淘汰，防内存膨胀；
 * - 线程安全：写路径单锁；读路径（isExempt 热路径）走 volatile 不可变快照，无锁。
 */
public class GuardAllowlist {

  /** 默认条目上限 */
  public static final int DEFAULT_MAX_ENTRIES = 1000;

  private final int maxEntries;
  private final LinkedHashMap<Long, AllowlistEntry> entries;
  /** entries 的不可变快照：每次写操作后整表重建，读侧（每请求每命中）无锁遍历 */
  private volatile List<AllowlistEntry> snapshot = Collections.emptyList();

  public GuardAllowlist(int maxEntries) {
    this.maxEntries = maxEntries <= 0 ? DEFAULT_MAX_ENTRIES : maxEntries;
    this.entries = new LinkedHashMap<Long, AllowlistEntry>(64, 0.75f, true) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<Long, AllowlistEntry> eldest) {
        return size() > GuardAllowlist.this.maxEntries;
      }
    };
  }

  /**
   * 新增豁免条目（id 自动分配）。
   *
   * @param userId           用户维度，0 = 不限用户
   * @param ruleId           规则维度，空 = 不限规则
   * @param reason           备注（审计用）
   * @param expiresAtMillis  到期时间，0 = 永不过期
   * @return 新条目
   */
  public synchronized AllowlistEntry add(long userId, String ruleId, String reason, long expiresAtMillis) {
    long id = nextId();
    AllowlistEntry e = new AllowlistEntry(id, userId, ruleId, reason, expiresAtMillis);
    entries.put(id, e);
    rebuildSnapshot();
    return e;
  }

  /** 按 id 删除；返回是否删除成功。 */
  public synchronized boolean remove(long id) {
    boolean removed = entries.remove(id) != null;
    if (removed) rebuildSnapshot();
    return removed;
  }

  /** 清空全部条目。 */
  public synchronized void clear() {
    entries.clear();
    rebuildSnapshot();
  }

  /**
   * 判断某条命中是否被豁免（热路径：无锁，读 volatile 快照）。
   *
   * @param hitUserId 命中时的用户 ID（未登录为 <=0）
   * @param hitRuleId 命中的规则 id
   */
  public boolean isExempt(long hitUserId, String hitRuleId) {
    List<AllowlistEntry> view = snapshot;
    if (view.isEmpty()) return false;
    long now = System.currentTimeMillis();
    for (AllowlistEntry e : view) {
      if (e.expired(now)) continue;
      if (e.matches(hitUserId, hitRuleId)) return true;
    }
    return false;
  }

  /** 写操作后重建读快照（调用方持锁）。 */
  private void rebuildSnapshot() {
    snapshot = Collections.unmodifiableList(new ArrayList<>(entries.values()));
  }

  /** 当前有效条目（过期条目已剔除），按 id 倒序（新的在前）。 */
  public synchronized List<AllowlistEntry> list() {
    long now = System.currentTimeMillis();
    List<AllowlistEntry> out = new ArrayList<>();
    for (AllowlistEntry e : entries.values()) {
      if (!e.expired(now)) out.add(e);
    }
    Collections.reverse(out);
    return out;
  }

  /** 当前条目数（含未清理的过期条目）。 */
  public synchronized int size() { return entries.size(); }

  private long nextId() {
    long max = 0;
    for (Long id : entries.keySet()) {
      if (id > max) max = id;
    }
    return max + 1;
  }
}
