package com.tradediary.aiguard;

import com.tradediary.aiguard.ban.AutoBanManager;
import com.tradediary.aiguard.ban.BanStore;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/** 自动封禁：阈值触发、封禁时长、窗口过期、BAN 后计数清零。 */
class AutoBanManagerTest {

  static AutoBanManager manager(AtomicLong clock) {
    AiGuardConfig.AutoBan cfg = new AiGuardConfig.AutoBan();
    cfg.setThreshold(3);
    cfg.setWindow(Duration.ofMinutes(10));
    cfg.setDuration(Duration.ofMinutes(15));
    return new AutoBanManager(cfg, clock::get);
  }

  @Test
  void bansAfterThreshold() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    String key = BanStore.banKey("1.2.3.4", 7);
    assertEquals("1.2.3.4:7", key);
    assertFalse(m.recordBlock(key));
    assertFalse(m.recordBlock(key));
    assertFalse(m.isBanned(key));
    assertTrue(m.recordBlock(key), "第 3 次应触发封禁");
    assertTrue(m.isBanned(key));
    assertEquals(1, m.bannedCount());

    now.set(Duration.ofMinutes(14).toMillis());
    assertTrue(m.isBanned(key), "14 分钟仍在封禁期");
    now.set(Duration.ofMinutes(16).toMillis());
    assertFalse(m.isBanned(key), "超过 duration 自动解封");

    // 触发封禁后计数清零：再犯需重新累计 3 次
    assertFalse(m.recordBlock(key));
    assertFalse(m.recordBlock(key));
    assertFalse(m.isBanned(key));
    assertTrue(m.recordBlock(key));
  }

  @Test
  void blocksExpireOutsideWindow() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    String key = "k";
    m.recordBlock(key);
    m.recordBlock(key);
    now.set(Duration.ofMinutes(11).toMillis()); // 前两次滑出窗口
    assertFalse(m.recordBlock(key), "窗口外旧事件不累计");
    assertFalse(m.isBanned(key));
  }

  @Test
  void alreadyBannedDoesNotReTrigger() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now);
    String key = "k";
    m.recordBlock(key);
    m.recordBlock(key);
    assertTrue(m.recordBlock(key));
    assertFalse(m.recordBlock(key), "封禁期内重复记录不再触发 BAN 事件");
  }

  @Test
  void anonymousKeyFormat() {
    assertEquals("1.2.3.4:anon", BanStore.banKey("1.2.3.4", -1));
    // SPI 契约：-1 = 匿名；0 是合法用户 id，不再当匿名处理
    assertEquals("1.2.3.4:0", BanStore.banKey("1.2.3.4", 0));
  }

  static AutoBanManager manager(AtomicLong clock, int hardThreshold, int softThreshold) {
    AiGuardConfig.AutoBan cfg = new AiGuardConfig.AutoBan();
    cfg.setThreshold(hardThreshold);
    cfg.setRateLimitThreshold(softThreshold);
    cfg.setWindow(Duration.ofMinutes(10));
    cfg.setDuration(Duration.ofMinutes(15));
    return new AutoBanManager(cfg, clock::get);
  }

  @Test
  void softEventsUseHigherThreshold() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now, 3, 4);
    String key = "k";
    assertFalse(m.recordBlock(key, false));
    assertFalse(m.recordBlock(key, false));
    assertFalse(m.recordBlock(key, false), "软事件未达 rateLimitThreshold 不封");
    assertTrue(m.recordBlock(key, false), "第 4 次软事件触发封禁");
    assertTrue(m.isBanned(key));
  }

  @Test
  void hardEventsTriggerFast() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now, 2, 15);
    String key = "k";
    assertFalse(m.recordBlock(key, true));
    assertTrue(m.recordBlock(key, true), "硬事件 2 次即封，无需等软阈值 15");
    assertTrue(m.isBanned(key));
  }

  @Test
  void softHardDoNotCrossContaminate() {
    AtomicLong now = new AtomicLong(0);
    AutoBanManager m = manager(now, 3, 5);
    String key = "k";
    m.recordBlock(key, true);
    m.recordBlock(key, true); // hard=2 < 3
    for (int i = 0; i < 4; i++) assertFalse(m.recordBlock(key, false)); // soft=4 < 5
    assertFalse(m.isBanned(key), "软硬各自未达标，合计 6 次也不封");
    assertTrue(m.recordBlock(key, true), "补 1 次硬事件 → hard=3 触发");
    assertTrue(m.isBanned(key));
  }
}
