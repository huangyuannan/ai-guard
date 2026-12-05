package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.alert.AlertDispatcher;
import com.tradediary.aiguard.alert.AlertEvent;
import com.tradediary.aiguard.alert.AlertNotifier;
import com.tradediary.aiguard.ban.BanStore;
import com.tradediary.aiguard.ban.RedisBanStore;
import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.rate.RateLimiter;
import com.tradediary.aiguard.rate.RedisRateLimiter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.JedisPoolConfig;

import java.net.URI;
import java.util.function.Consumer;

/**
 * Redis 分布式后端自动配置：ai.guard.redis.enabled=true 且 classpath 有 Jedis 时生效。
 * 提供 JedisPool + Redis 版 RateLimiter/BanStore；主自动配置（@AutoConfiguration(before=...)）
 * 经 ObjectProvider 拿到它们替换内存实现。Redis 故障 fail-open，不阻断业务。
 */
@AutoConfiguration(before = AiGuardAutoConfiguration.class)
@ConditionalOnClass(Jedis.class)
@ConditionalOnProperty(prefix = "ai.guard.redis", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(AiGuardProperties.class)
public class AiGuardRedisAutoConfiguration {

  /** 告警冷却状态要跨事件共享，dispatcher 每上下文单例（懒建） */
  private volatile AlertDispatcher failOpenDispatcher;

  // 类级已挂 redis.enabled 门控；@ConditionalOnProperty 不能在同一元素标两次，
  // 故总开关 ai.guard.enabled 门控加在各 bean 方法上（关闭时不建连接池）
  @Bean(destroyMethod = "close")
  @ConditionalOnMissingBean(JedisPool.class)
  @ConditionalOnProperty(prefix = "ai.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
  public JedisPool aiGuardJedisPool(AiGuardProperties props) {
    AiGuardConfig.Redis r = props.getRedis();
    JedisPoolConfig poolConfig = new JedisPoolConfig();
    poolConfig.setMaxTotal(r.getMaxTotal());
    poolConfig.setMaxIdle(r.getMaxIdle());
    poolConfig.setMinIdle(r.getMinIdle());
    // maxWait 必须有界：Redis 变慢导致池耗尽时，业务线程不能无限阻塞
    poolConfig.setMaxWaitMillis(r.getMaxWait().toMillis());
    poolConfig.setTestOnBorrow(false); // 借出不探活：故障检测交给 fail-open 路径，省一次 RTT
    int connTimeout = (int) r.getConnectTimeout().toMillis();
    // soTimeout 用独立的命令读超时 ai.guard.redis.timeout（默认 2s）：慢查询超此值即触发
    // fail-open，不再复用 connectTimeout——两者语义不同，应可分别调
    int soTimeout = (int) r.getTimeout().toMillis();
    // 注意：必须传 java.net.URI——(cfg, String, int) 重载是 (host, port)，
    // 把 URI 串当 host 会导致永远连不上（集成测试曾因此全量 fail-open）
    return new JedisPool(poolConfig, URI.create(r.getUri()), connTimeout, soTimeout);
  }

  @Bean
  @ConditionalOnMissingBean(RateLimiter.class)
  @ConditionalOnProperty(prefix = "ai.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
  public RateLimiter aiGuardRedisRateLimiter(JedisPool pool, AiGuardProperties props,
      ObjectProvider<GuardMetrics> metricsProvider, ObjectProvider<AlertNotifier> notifierProvider) {
    RedisRateLimiter limiter = new RedisRateLimiter(pool);
    limiter.setFailOpenListener(failOpenHook(props, metricsProvider, notifierProvider));
    return limiter;
  }

  @Bean
  @ConditionalOnMissingBean(BanStore.class)
  // 总开关 + 与内存版 BanStore（aiGuardAutoBanManager）同款 auto-ban 门控，保持软/硬事件计数语义一致。
  // ConditionalOnProperty 在 Boot 3.2 不可重复标注，两个开关合并为一条 name 列表（全部命中才装配）
  @ConditionalOnProperty(name = {"ai.guard.enabled", "ai.guard.auto-ban.enabled"},
      havingValue = "true", matchIfMissing = true)
  public BanStore aiGuardRedisBanStore(JedisPool pool, AiGuardProperties props,
      ObjectProvider<GuardMetrics> metricsProvider, ObjectProvider<AlertNotifier> notifierProvider) {
    RedisBanStore store = new RedisBanStore(pool, props.getAutoBan());
    store.setFailOpenListener(failOpenHook(props, metricsProvider, notifierProvider));
    return store;
  }

  /** fail-open 可观测性：指标计数 + 可选告警（AlertDispatcher 冷却去重防告警风暴）。 */
  private Consumer<String> failOpenHook(AiGuardProperties props,
      ObjectProvider<GuardMetrics> metricsProvider, ObjectProvider<AlertNotifier> notifierProvider) {
    return op -> {
      GuardMetrics metrics = metricsProvider.getIfAvailable();
      if (metrics != null) {
        metrics.recordRedisFailOpen(op);
      }
      AlertNotifier notifier = notifierProvider.getIfAvailable();
      if (notifier == null) return;
      AiGuardConfig.Alert alert = props.getAlert();
      if (alert != null && !alert.isEnabled()) return;
      AlertDispatcher dispatcher = failOpenDispatcher;
      if (dispatcher == null) {
        synchronized (this) {
          if (failOpenDispatcher == null) {
            failOpenDispatcher = new AlertDispatcher(notifier,
                alert == null ? null : alert.getCooldown(),
                alert == null ? 10000 : alert.getMaxEntries());
          }
          dispatcher = failOpenDispatcher;
        }
      }
      // source 键 = ip+userId 固定为空/0：同类型告警按冷却窗口合并，Redis 挂多久都只按窗口提醒
      dispatcher.dispatch(new AlertEvent(AlertEvent.TYPE_REDIS_FAILOPEN, 0, "", op,
          null, 0, "Redis 不可用，护栏已降级 fail-open（op=" + op + "），限流/封禁保护暂时无效"));
    };
  }
}
