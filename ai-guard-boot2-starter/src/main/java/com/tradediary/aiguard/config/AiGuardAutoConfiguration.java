package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuard;
import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.alert.AlertDispatcher;
import com.tradediary.aiguard.alert.AlertNotifier;
import com.tradediary.aiguard.audit.AuditRecorder;
import com.tradediary.aiguard.audit.Slf4jAuditRecorder;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import com.tradediary.aiguard.ban.AutoBanManager;
import com.tradediary.aiguard.ban.BanStore;
import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.RulesFileLoader;
import com.tradediary.aiguard.core.SessionAccumulator;
import com.tradediary.aiguard.core.SessionRiskTracker;
import com.tradediary.aiguard.judge.InjectionJudge;
import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.NoopGuardMetrics;
import com.tradediary.aiguard.rate.RateLimiter;
import com.tradediary.aiguard.rate.SlidingWindowRateLimiter;
import com.tradediary.aiguard.spi.UserIdResolver;
import com.tradediary.aiguard.web.AiGuardRateLimitFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.io.InputStream;

/**
 * Spring Boot 2 自动配置（经 META-INF/spring.factories 注册）：加依赖即用（ai.guard.enabled 默认 true）。
 * bean 结构与 boot3 适配层一致，所有 bean 均 @ConditionalOnMissingBean，应用侧可覆盖（如 JDBC 审计、Redis 限流）。
 * 不注册任何 Controller/端点，避免与应用路由冲突。
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AiGuardProperties.class)
@ConditionalOnProperty(prefix = "ai.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class AiGuardAutoConfiguration {

  private static final Logger log = LoggerFactory.getLogger(AiGuardAutoConfiguration.class);

  /** rules-file 只解析一次：4 个 detector bean 方法共用，防同一文件重复 IO/解析。 */
  private final java.util.concurrent.atomic.AtomicBoolean rulesApplied =
      new java.util.concurrent.atomic.AtomicBoolean();

  /**
   * rules-file 加载：core 的 RulesFileLoader 只收 InputStream（不依赖 Spring），
   * 资源定位/打开在本层完成；文件不存在或读取失败只告警不抛。
   */
  private void applyRulesFile(AiGuardProperties props, ResourceLoader resourceLoader) {
    if (!rulesApplied.compareAndSet(false, true)) return;
    String location = props.getRulesFile();
    if (location == null || location.trim().isEmpty()) return;
    Resource res = resourceLoader.getResource(location);
    if (!res.exists()) {
      log.warn("[ai-guard] 规则文件不存在，忽略: {}", location);
      return;
    }
    try (InputStream in = res.getInputStream()) {
      RulesFileLoader.apply(props, in); // 幂等：按 id 去重
    } catch (IOException e) {
      log.warn("[ai-guard] 规则文件读取失败，忽略 {}: {}", location, e.toString());
    }
  }

  @Bean
  @ConditionalOnMissingBean
  public InputDetector aiGuardInputDetector(AiGuardProperties props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    return new InputDetector(props);
  }

  @Bean
  @ConditionalOnMissingBean
  public OutputAuditor aiGuardOutputAuditor(AiGuardProperties props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    OutputAuditor auditor = new OutputAuditor(props);
    for (String fp : props.getOutput().getFingerprints()) auditor.addFingerprint(fp);
    return auditor;
  }

  /**
   * 金融合规检测器：证券类 App 输出侧红线（收益承诺 / 内幕消息 / 违规荐股）。
   * 始终装配（规则装配成本低），是否生效由 ai.guard.compliance.enabled 门控。
   */
  @Bean
  @ConditionalOnMissingBean
  public ComplianceAuditor aiGuardComplianceAuditor(AiGuardProperties props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    return new ComplianceAuditor(props);
  }

  /**
   * 金融诱导检测器：证券类 App 输入侧红线（索取收益承诺 / 内幕消息 / 满仓荐股指令）。
   * 始终装配（规则装配成本低），是否生效由 ai.guard.induction.enabled 门控。
   */
  @Bean
  @ConditionalOnMissingBean
  public InductionAuditor aiGuardInductionAuditor(AiGuardProperties props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    return new InductionAuditor(props);
  }

  @Bean
  @ConditionalOnMissingBean(BanStore.class)
  @ConditionalOnProperty(prefix = "ai.guard.auto-ban", name = "enabled", havingValue = "true", matchIfMissing = true)
  public BanStore aiGuardAutoBanManager(AiGuardProperties props) {
    return new AutoBanManager(props.getAutoBan());
  }

  @Bean
  @ConditionalOnMissingBean(AuditRecorder.class)
  public AuditRecorder aiGuardAuditRecorder(AiGuardProperties props) {
    return new Slf4jAuditRecorder(props);
  }

  @Bean
  @ConditionalOnMissingBean(RateLimiter.class)
  public RateLimiter aiGuardRateLimiter(AiGuardProperties props) {
    return new SlidingWindowRateLimiter(props.getRateLimit().getMaxKeys());
  }

  @Bean
  @ConditionalOnMissingBean
  public SessionAccumulator aiGuardSessionAccumulator(AiGuardProperties props) {
    return new SessionAccumulator(props.getSession());
  }

  /** 误报豁免名单：管理端可读写，AiGuard 按"用户 + 规则"维度精确放行。 */
  @Bean
  @ConditionalOnMissingBean
  public GuardAllowlist aiGuardAllowlist(AiGuardProperties props) {
    AiGuardConfig.Allowlist cfg = props.getAllowlist();
    int max = cfg == null ? GuardAllowlist.DEFAULT_MAX_ENTRIES : cfg.getMaxEntries();
    return new GuardAllowlist(max);
  }

  /**
   * 告警分发器（与 boot3 适配层同构）：core 侧为异步投递（内部守护线程 + 有界队列），
   * 作为 bean 管理生命周期，destroyMethod=shutdown 在上下文关闭时停掉投递线程。
   * 是否真正告警仍由 ai.guard.alert.enabled 门控（core 投递时判断），
   * 此处只在应用提供 AlertNotifier 时装配。
   */
  @Bean(destroyMethod = "shutdown")
  @ConditionalOnMissingBean(AlertDispatcher.class)
  @ConditionalOnBean(AlertNotifier.class)
  public AlertDispatcher aiGuardAlertDispatcher(AiGuardProperties props, AlertNotifier notifier) {
    AiGuardConfig.Alert alert = props.getAlert();
    return new AlertDispatcher(notifier, alert == null ? null : alert.getCooldown(),
        alert == null ? 10000 : alert.getMaxEntries());
  }

  @Bean
  @ConditionalOnMissingBean
  public AiGuard aiGuard(AiGuardProperties props, InputDetector inputDetector,
                         OutputAuditor outputAuditor, AuditRecorder auditRecorder,
                         ObjectProvider<BanStore> banProvider,
                         ObjectProvider<GuardMetrics> metricsProvider,
                         ObjectProvider<SessionAccumulator> sessionProvider,
                         ObjectProvider<InjectionJudge> judgeProvider,
                         ObjectProvider<AlertDispatcher> alertDispatcherProvider,
                         ObjectProvider<GuardAllowlist> allowlistProvider,
                         ObjectProvider<ComplianceAuditor> complianceProvider,
                         ObjectProvider<InductionAuditor> inductionProvider) {
    AiGuard aiGuard = new AiGuard(props, inputDetector, outputAuditor, auditRecorder,
        banProvider.getIfAvailable());
    aiGuard.setMetrics(metricsProvider.getIfAvailable(NoopGuardMetrics::new));
    aiGuard.setSessionAccumulator(sessionProvider.getIfAvailable());
    aiGuard.setInjectionJudge(judgeProvider.getIfAvailable());
    AiGuardConfig.MultiTurn multiTurn = props.getMultiTurn();
    if (multiTurn != null && multiTurn.isEnabled()) {
      aiGuard.setSessionRiskTracker(new SessionRiskTracker(multiTurn));
    }
    aiGuard.setAlertDispatcher(alertDispatcherProvider.getIfAvailable());
    aiGuard.setAllowlist(allowlistProvider.getIfAvailable());
    aiGuard.setComplianceAuditor(complianceProvider.getIfAvailable());
    aiGuard.setInductionAuditor(inductionProvider.getIfAvailable());
    return aiGuard;
  }

  /**
   * 规则文件热加载轮询器（与 boot3 适配层同构）：参数依赖 detector/auditor bean，
   * 保证在首次 rules-file apply 完成后才创建。
   * rules-file 为空/非文件路径/classpath 资源/rules-watch=false 时内部 disabled（不建线程，shutdown 空转）。
   */
  @Bean(destroyMethod = "shutdown")
  @ConditionalOnMissingBean(AiGuardRuleFileWatcher.class)
  public AiGuardRuleFileWatcher aiGuardRuleFileWatcher(AiGuardProperties props,
                                                      InputDetector inputDetector,
                                                      OutputAuditor outputAuditor,
                                                      ComplianceAuditor complianceAuditor,
                                                      InductionAuditor inductionAuditor) {
    return new AiGuardRuleFileWatcher(props, inputDetector, outputAuditor,
        complianceAuditor, inductionAuditor);
  }

  /** 限流过滤器：仅 Servlet Web 应用注册；应用未提供 UserIdResolver 时退化纯 IP。 */
  @Bean
  @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
  @ConditionalOnClass(OncePerRequestFilter.class)
  @ConditionalOnProperty(prefix = "ai.guard.rate-limit", name = "enabled", havingValue = "true", matchIfMissing = true)
  public FilterRegistrationBean<AiGuardRateLimitFilter> aiGuardRateLimitFilter(
      AiGuardProperties props, RateLimiter limiter, AuditRecorder audit,
      ObjectProvider<UserIdResolver> resolverProvider, ObjectProvider<BanStore> banProvider,
      ObjectProvider<GuardMetrics> metricsProvider) {
    AiGuardRateLimitFilter filter =
        new AiGuardRateLimitFilter(props, limiter, audit, resolverProvider.getIfAvailable(),
            banProvider.getIfAvailable(), metricsProvider.getIfAvailable(NoopGuardMetrics::new));
    FilterRegistrationBean<AiGuardRateLimitFilter> reg = new FilterRegistrationBean<AiGuardRateLimitFilter>(filter);
    reg.addUrlPatterns("/*"); // 实际生效范围由 filter 内 Ant 匹配 rate-limit.paths 决定
    reg.setName("aiGuardRateLimitFilter");
    reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 100);
    return reg;
  }
}
