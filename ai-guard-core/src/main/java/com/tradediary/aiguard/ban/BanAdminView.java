package com.tradediary.aiguard.ban;

import java.time.Duration;
import java.util.Collections;
import java.util.List;

/**
 * 封禁管理视图（委派包装）：内部持有 BanStore，若其实现了 BanAdmin 则委派管理操作，否则降级为空操作。
 *
 * <p>刻意不实现 BanStore：若直接返回 RedisBanStore/AutoBanManager 这类同时实现
 * BanStore 与 BanAdmin 的对象，按 BanStore 类型注入会出现两个候选 bean（歧义）。
 * 用独立包装器承接管理语义，可保证 BanStore 注入点始终唯一。
 */
public class BanAdminView implements BanAdmin {

  private final BanAdmin delegate; // null 表示不支持管理操作

  public BanAdminView(BanStore store) {
    this.delegate = store instanceof BanAdmin ? (BanAdmin) store : null;
  }

  /** 管理操作是否可用（底层存储实现了 BanAdmin）。 */
  public boolean isSupported() {
    return delegate != null;
  }

  @Override
  public List<BanEntry> listBanned() {
    return delegate == null ? Collections.emptyList() : delegate.listBanned();
  }

  @Override
  public boolean ban(String key, Duration duration) {
    return delegate != null && delegate.ban(key, duration);
  }

  @Override
  public boolean unban(String key) {
    return delegate != null && delegate.unban(key);
  }
}
