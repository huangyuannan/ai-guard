package com.tradediary.aiguard.ban;

import java.time.Duration;
import java.util.List;

/**
 * 封禁管理 SPI（管理端用）：在 BanStore 的判定/记账之外，提供运维视角的
 * 列举、手动封禁、手动解封。默认实现 AutoBanManager（内存）；
 * RedisBanStore 提供跨进程共享版；starter 装配的 BanAdmin bean 在
 * 应用自建 BanStore 且未实现本接口时为空实现（管理端返回"不支持"而非报错）。
 */
public interface BanAdmin {

  /** 一条封禁记录。 */
  final class BanEntry {
    private final String key;
    private final long bannedUntil;   // epoch millis
    private final long remainingMillis;

    public BanEntry(String key, long bannedUntil, long remainingMillis) {
      this.key = key;
      this.bannedUntil = bannedUntil;
      this.remainingMillis = remainingMillis;
    }

    public String getKey() { return key; }
    public long getBannedUntil() { return bannedUntil; }
    public long getRemainingMillis() { return remainingMillis; }
  }

  /** 当前处于封禁期的来源列表（按剩余时间从长到短）。 */
  List<BanEntry> listBanned();

  /**
   * 手动封禁一个来源 key。
   * @param duration 封禁时长；null 或非正数表示使用默认封禁时长
   * @return true=本次调用后该 key 处于封禁期
   */
  boolean ban(String key, Duration duration);

  /**
   * 手动解封。
   * @return true=确实解除了一个存在的封禁
   */
  boolean unban(String key);
}
