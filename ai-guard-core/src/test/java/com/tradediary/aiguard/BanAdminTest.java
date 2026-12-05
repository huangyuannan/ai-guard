package com.tradediary.aiguard;

import com.tradediary.aiguard.ban.AutoBanManager;
import com.tradediary.aiguard.ban.BanAdmin;
import com.tradediary.aiguard.ban.BanAdminView;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/** 管理端封禁操作：手动封禁、解封、列表、默认时长。 */
class BanAdminTest {

  static AutoBanManager manager(AtomicLong clock) {
    AiGuardConfig.AutoBan cfg = new AiGuardConfig.AutoBan();
    cfg.setThreshold(3);
    cfg.setWindow(Duration.ofMinutes(10));
    cfg.setDuration(Duration.ofMinutes(15)); // 默认封禁时长
    return new AutoBanManager(cfg, clock::get);
  }

  @Test
  void manualBanUsesDefaultDuration() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    assertTrue(m.ban("1.2.3.4:7", null));
    assertTrue(m.isBanned("1.2.3.4:7"));
    List<BanAdmin.BanEntry> list = m.listBanned();
    assertEquals(1, list.size());
    assertEquals("1.2.3.4:7", list.get(0).getKey());
    assertEquals(Duration.ofMinutes(15).toMillis(), list.get(0).getRemainingMillis());
  }

  @Test
  void manualBanWithExplicitDuration() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    assertTrue(m.ban("k", Duration.ofMinutes(5)));
    assertEquals(Duration.ofMinutes(5).toMillis(), m.listBanned().get(0).getRemainingMillis());
    now.set(Duration.ofMinutes(6).toMillis());
    assertFalse(m.isBanned("k"), "指定时长到期自动解封");
    assertTrue(m.listBanned().isEmpty());
  }

  @Test
  void unbanRemovesBan() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    m.ban("k", Duration.ofMinutes(30));
    assertTrue(m.unban("k"));
    assertFalse(m.isBanned("k"));
    assertFalse(m.unban("k"), "重复解封返回 false");
    assertFalse(m.unban(""), "空 key 返回 false");
  }

  @Test
  void unbanReturnsFalseWhenNotBanned() {
    AutoBanManager m = manager(new AtomicLong(0));
    assertFalse(m.unban("never-banned"));
  }

  @Test
  void listSortedByRemainingDesc() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    m.ban("short", Duration.ofMinutes(1));
    m.ban("long", Duration.ofMinutes(60));
    List<BanAdmin.BanEntry> list = m.listBanned();
    assertEquals(2, list.size());
    assertEquals("long", list.get(0).getKey());
    assertEquals("short", list.get(1).getKey());
  }

  @Test
  void banRejectsBlankKey() {
    AutoBanManager m = manager(new AtomicLong(0));
    assertFalse(m.ban(null, Duration.ofMinutes(1)));
    assertFalse(m.ban("  ", Duration.ofMinutes(1)));
  }

  @Test
  void manualBanClearsBlockCounters() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    m.recordBlock("k");
    m.recordBlock("k");
    m.ban("k", Duration.ofMinutes(30));
    // 手动封禁后计数清零：解封后需重新累计阈值
    assertTrue(m.unban("k"));
    assertFalse(m.recordBlock("k"));
    assertFalse(m.recordBlock("k"));
    assertFalse(m.isBanned("k"));
  }

  @Test
  void banAdminViewDelegatesWhenSupported() {
    AutoBanManager m = manager(new AtomicLong(0));
    BanAdminView view = new BanAdminView(m);
    assertTrue(view.isSupported());
    assertTrue(view.ban("k", Duration.ofMinutes(2)));
    assertTrue(m.isBanned("k"));
    assertEquals(1, view.listBanned().size());
    assertTrue(view.unban("k"));
    assertFalse(m.isBanned("k"));
  }

  @Test
  void banAdminViewDegradesWhenUnsupported() {
    BanAdminView view = new BanAdminView(new com.tradediary.aiguard.ban.BanStore() {
      @Override public boolean isBanned(String key) { return false; }
      @Override public boolean recordBlock(String key, boolean hard) { return false; }
    });
    assertFalse(view.isSupported());
    assertTrue(view.listBanned().isEmpty());
    assertFalse(view.ban("k", Duration.ofMinutes(1)));
    assertFalse(view.unban("k"));
  }
}
