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
 * - 线程安全：写路径单锁；读路径（isExempt 热路径）走 volatile 不可变快照 + 二级索引，O(1) 查询。
 */
public class GuardAllowlist {

  /** 默认条目上限 */
  public static final int DEFAULT_MAX_ENTRIES = 1000;
  /** ruleId 通配槽：条目 ruleId 为空时表示豁免该用户的所有规则 */
  private static final String RULE_WILDCARD = "";
  /**
   * userId 通配槽：条目 userId=-1 时表示豁免所有用户的此规则。
   * 取 -1 与 UserIdResolver 的"未知/匿名"语义一致（BanStore 同款约定：0 是合法用户 id，
   * 不能当通配/匿名——否则给真实用户 0 加豁免等于给全站加豁免）。
   */
  private static final long USER_WILDCARD = -1L;

  private final int maxEntries;
  private final LinkedHashMap<Long, AllowlistEntry> entries;
  /** entries 的不可变快照：每次写操作后整表重建，读侧（每请求每命中）无锁遍历 */
  private volatile List<AllowlistEntry> snapshot = Collections.emptyList();
  /**
   * 二级索引：userId → ruleId → entry。userId=0 槽存用户通配条目，ruleId="" 槽存规则通配条目。
   * 写侧重建（与 snapshot 同步），读侧 volatile 引用保证可见性，O(1) 查询覆盖 4 种组合：
   *   (hitUser, hitRule) 精确 / (hitUser, "") 规则通配 / (0, hitRule) 用户通配 / (0, "") 双通配。
   */
  private volatile Map<Long, Map<String, AllowlistEntry>> index = Collections.emptyMap();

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
   * @param userId           用户维度，-1 = 不限用户（0 是合法用户 id，不是通配）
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
   * 判断某条命中是否被豁免（热路径：无锁，读 volatile 索引 + 快照）。
   * ruleId 匹配保持大小写不敏感（与旧 AllowlistEntry.matches 语义一致）——索引用 lowerCased key。
   */
  public boolean isExempt(long hitUserId, String hitRuleId) {
    String rid = hitRuleId == null ? "" : hitRuleId.toLowerCase();
    Map<Long, Map<String, AllowlistEntry>> idx = index;
    if (idx.isEmpty()) return false;
    long now = System.currentTimeMillis();
    // 四层查询，命中任一未过期条目即放行
    AllowlistEntry e = lookup(idx, hitUserId, rid, now);
    if (e != null) return true;
    e = lookup(idx, hitUserId, RULE_WILDCARD, now);
    if (e != null) return true;
    e = lookup(idx, USER_WILDCARD, rid, now);
    if (e != null) return true;
    return lookup(idx, USER_WILDCARD, RULE_WILDCARD, now) != null;
  }

  /** 索引查询辅助：先查二级 Map，再判过期。 */
  private static AllowlistEntry lookup(Map<Long, Map<String, AllowlistEntry>> idx,
                                      long userId, String ruleId, long now) {
    Map<String, AllowlistEntry> sub = idx.get(userId);
    if (sub == null) return null;
    AllowlistEntry e = sub.get(ruleId);
    if (e == null) return null;
    return e.expired(now) ? null : e;
  }

  /** 写操作后重建读快照与二级索引（调用方持锁）。 */
  private void rebuildSnapshot() {
    snapshot = Collections.unmodifiableList(new ArrayList<>(entries.values()));
    Map<Long, Map<String, AllowlistEntry>> newIndex = new LinkedHashMap<>();
    for (AllowlistEntry e : entries.values()) {
      Map<String, AllowlistEntry> sub = newIndex.get(e.userId());
      if (sub == null) {
        sub = new LinkedHashMap<>();
        newIndex.put(e.userId(), sub);
      }
      // ruleId key lowerCased 以保持与旧 AllowlistEntry.matches.equalsIgnoreCase 一致
      sub.put(e.ruleId().toLowerCase(), e);
    }
    // 子 Map 也做不可变包装
    Map<Long, Map<String, AllowlistEntry>> immutable = new LinkedHashMap<>(newIndex.size());
    for (Map.Entry<Long, Map<String, AllowlistEntry>> me : newIndex.entrySet()) {
      immutable.put(me.getKey(), Collections.unmodifiableMap(me.getValue()));
    }
    index = Collections.unmodifiableMap(immutable);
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
