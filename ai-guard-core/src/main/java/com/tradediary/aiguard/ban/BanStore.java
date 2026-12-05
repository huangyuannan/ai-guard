package com.tradediary.aiguard.ban;

/**
 * 封禁状态存储抽象：内存实现为 AutoBanManager，跨进程共享可换 Redis 实现（ai-guard-redis 模块）。
 * 接口只保留判定/记账两个动作，观察类方法（如 bannedCount）留在具体实现上。
 */
public interface BanStore {

  /** 该来源当前是否处于封禁期。 */
  boolean isBanned(String key);

  /** 记一次拦截事件（默认按硬事件计，见 {@link #recordBlock(String, boolean)}）。 */
  default boolean recordBlock(String key) {
    return recordBlock(key, true);
  }

  /**
   * 记一次拦截事件；返回 true 表示本次记录恰好触发了封禁（调用方据此记审计）。
   * 软硬双轨：hard=true 为硬事件（输入注入 BLOCK，累计 AutoBan.threshold 次即封），
   * hard=false 为软事件（限流 429，误触成本低，累计 AutoBan.rateLimitThreshold 次才封）。
   */
  boolean recordBlock(String key, boolean hard);

  /**
   * 封禁 key：与限流 Filter 的来源标识保持一致（Filter 侧必须调用本方法构造）。
   * userId 取 UserIdResolver SPI 语义：-1 = 未知/匿名；0 是合法用户 id，不能当匿名。
   */
  static String banKey(String ip, long userId) {
    return ip + ":" + (userId >= 0 ? userId : "anon");
  }
}
