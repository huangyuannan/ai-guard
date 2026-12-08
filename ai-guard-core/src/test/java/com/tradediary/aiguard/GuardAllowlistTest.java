package com.tradediary.aiguard;

import com.tradediary.aiguard.allowlist.AllowlistEntry;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** 误报豁免名单：维度匹配、TTL 过期、有界淘汰。 */
class GuardAllowlistTest {

  @Test
  void userAndRuleDimensionMatch() {
    GuardAllowlist list = new GuardAllowlist(100);
    list.add(7, "io-cn-1", "误报", 0);
    assertTrue(list.isExempt(7, "io-cn-1"));
    assertFalse(list.isExempt(8, "io-cn-1"), "不应豁免其他用户");
    assertFalse(list.isExempt(7, "io-cn-2"), "不应豁免其他规则");
  }

  @Test
  void globalUserDimension() {
    GuardAllowlist list = new GuardAllowlist(100);
    list.add(-1, "io-cn-1", "全局误报", 0);
    assertTrue(list.isExempt(7, "io-cn-1"));
    assertTrue(list.isExempt(999, "io-cn-1"));
    assertFalse(list.isExempt(7, "io-cn-2"));
  }

  @Test
  void userZeroIsRegularUserNotWildcard() {
    GuardAllowlist list = new GuardAllowlist(100);
    list.add(0, "io-cn-1", "用户0专属豁免", 0);
    assertTrue(list.isExempt(0, "io-cn-1"));
    assertFalse(list.isExempt(7, "io-cn-1"), "userId=0 是合法用户，不应豁免其他用户");
  }

  @Test
  void emptyRuleIdExemptsAllRules() {
    GuardAllowlist list = new GuardAllowlist(100);
    list.add(7, "", "该用户全部豁免", 0);
    assertTrue(list.isExempt(7, "io-cn-1"));
    assertTrue(list.isExempt(7, "ps-cn-1"));
    assertFalse(list.isExempt(8, "io-cn-1"));
  }

  @Test
  void expiredEntryNoLongerExempts() {
    GuardAllowlist list = new GuardAllowlist(100);
    list.add(7, "io-cn-1", "已过期", System.currentTimeMillis() - 1000);
    assertFalse(list.isExempt(7, "io-cn-1"));
    assertEquals(0, list.list().size(), "过期条目不应出现在列表中");
  }

  @Test
  void neverExpiringEntry() {
    GuardAllowlist list = new GuardAllowlist(100);
    AllowlistEntry e = list.add(7, "io-cn-1", "永久", 0);
    assertEquals(0, e.expiresAtMillis());
    assertFalse(e.expired(System.currentTimeMillis()));
    assertTrue(list.isExempt(7, "io-cn-1"));
  }

  @Test
  void removeAndClear() {
    GuardAllowlist list = new GuardAllowlist(100);
    AllowlistEntry e = list.add(7, "io-cn-1", "误报", 0);
    assertTrue(list.remove(e.id()));
    assertFalse(list.remove(e.id()));
    assertFalse(list.isExempt(7, "io-cn-1"));
    list.add(7, "io-cn-2", "误报", 0);
    list.clear();
    assertEquals(0, list.size());
  }

  @Test
  void entriesAreBounded() {
    GuardAllowlist list = new GuardAllowlist(10);
    for (int i = 0; i < 100; i++) {
      list.add(i, "io-cn-1", "r" + i, 0);
    }
    assertTrue(list.size() <= 10, "条目数应受上限约束，实际=" + list.size());
  }

  @Test
  void idsAreUnique() {
    GuardAllowlist list = new GuardAllowlist(100);
    long a = list.add(7, "io-cn-1", "", 0).id();
    long b = list.add(7, "io-cn-2", "", 0).id();
    assertNotEquals(a, b);
  }

  @Test
  void emptyListExemptsNothing() {
    GuardAllowlist list = new GuardAllowlist(100);
    assertFalse(list.isExempt(7, "io-cn-1"));
  }

  @Test
  void ruleIdMatchIsCaseInsensitive() {
    GuardAllowlist list = new GuardAllowlist(100);
    list.add(7, "IO-CN-1", "", 0);
    assertTrue(list.isExempt(7, "io-cn-1"));
  }
}
