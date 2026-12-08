package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuard;
import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.alert.AlertDispatcher;
import com.tradediary.aiguard.alert.AlertNotifier;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import com.tradediary.aiguard.audit.AuditRecorder;
import com.tradediary.aiguard.audit.Slf4jAuditRecorder;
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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;

import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * boot2/boot3 AutoConfiguration 的公共装配基类：除"Servlet 过滤器 + 规则文件轮询器"外，
 * 其余 bean 装配在两个代际间逐行相同，收敛到这里防漂移。
 * <p>
 * 只使用 Boot 2.x/3.x 二进制兼容的稳定注解 API（@Bean/@ConditionalOnXxx/ObjectProvider/
 * ResourceLoader），bean 方法参数取 {@link AiGuardConfig}（AiGuardProperties extends 它），
 * 由具体 starter 子类负责注册 Properties bean 与 javax/jakarta 侧的 Servlet 装配。
 * <p>
 * 本类不加类级配置注解——抽象类不会被组件扫描直接实例化，条件装配注解在子类上生效。
 */
public abstract class AiGuardCommonAutoConfiguration {

  private static final Logger log = LoggerFactory.getLogger(AiGuardCommonAutoConfiguration.class);

  /** rules-file 只解析一次：4 个 detector bean 方法共用，防同一文件重复 IO/解析。 */
  private final AtomicBoolean rulesApplied = new AtomicBoolean();

  /**
   * rules-file 加载：core 的 RulesFileLoader 只收 InputStream（不依赖 Spring），
   * 资源定位/打开在本层完成；文件不存在或读取失败只告警不抛。
   */
  protected void applyRulesFile(AiGuardConfig props, ResourceLoader resourceLoader) {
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
  public InputDetector aiGuardInputDetector(AiGuardConfig props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    return new InputDetector(props);
  }

  @Bean
  @ConditionalOnMissingBean
  public OutputAuditor aiGuardOutputAuditor(AiGuardConfig props, ResourceLoader resourceLoader) {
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
  public ComplianceAuditor aiGuardComplianceAuditor(AiGuardConfig props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    return new ComplianceAuditor(props);
  }

  /**
   * 金融诱导检测器：证券类 App 输入侧红线（索取收益承诺 / 内幕消息 / 满仓荐股指令）。
   * 始终装配（规则装配成本低），是否生效由 ai.guard.induction.enabled 门控。
   */
  @Bean
  @ConditionalOnMissingBean
  public InductionAuditor aiGuardInductionAuditor(AiGuardConfig props, ResourceLoader resourceLoader) {
    applyRulesFile(props, resourceLoader);
    return new InductionAuditor(props);
  }

  @Bean
  @ConditionalOnMissingBean(BanStore.class)
  @ConditionalOnProperty(prefix = "ai.guard.auto-ban", name = "enabled", havingValue = "true", matchIfMissing = true)
  public BanStore aiGuardAutoBanManager(AiGuardConfig props) {
    return new AutoBanManager(props.getAutoBan());
  }

  @Bean
  @ConditionalOnMissingBean(AuditRecorder.class)
  public AuditRecorder aiGuardAuditRecorder(AiGuardConfig props) {
    return new Slf4jAuditRecorder(props);
  }

  @Bean
  @ConditionalOnMissingBean(RateLimiter.class)
  public RateLimiter aiGuardRateLimiter(AiGuardConfig props) {
    return new SlidingWindowRateLimiter(props.getRateLimit().getMaxKeys());
  }

  @Bean
  @ConditionalOnMissingBean
  public SessionAccumulator aiGuardSessionAccumulator(AiGuardConfig props) {
    return new SessionAccumulator(props.getSession());
  }

  /** 误报豁免名单：管理端可读写，AiGuard 按"用户 + 规则"维度精确放行。 */
  @Bean
  @ConditionalOnMissingBean
  public GuardAllowlist aiGuardAllowlist(AiGuardConfig props) {
    AiGuardConfig.Allowlist cfg = props.getAllowlist();
    int max = cfg == null ? GuardAllowlist.DEFAULT_MAX_ENTRIES : cfg.getMaxEntries();
    return new GuardAllowlist(max);
  }

  /**
   * 告警分发器：core 侧为异步投递（内部守护线程 + 有界队列），作为 bean 管理生命周期，
   * destroyMethod=shutdown 在上下文关闭时停掉投递线程。是否真正告警仍由
   * ai.guard.alert.enabled 门控（core 投递时判断），此处只在应用提供 AlertNotifier 时装配。
   */
  @Bean(destroyMethod = "shutdown")
  @ConditionalOnMissingBean(AlertDispatcher.class)
  @ConditionalOnBean(AlertNotifier.class)
  public AlertDispatcher aiGuardAlertDispatcher(AiGuardConfig props, AlertNotifier notifier,
                                                ObjectProvider<GuardMetrics> metricsProvider) {
    AiGuardConfig.Alert alert = props.getAlert();
    AlertDispatcher dispatcher = new AlertDispatcher(notifier,
        alert == null ? null : alert.getCooldown(),
        alert == null ? 10000 : alert.getMaxEntries());
    dispatcher.setMetrics(metricsProvider.getIfAvailable(NoopGuardMetrics::new));
    return dispatcher;
  }

  @Bean
  @ConditionalOnMissingBean
  public AiGuard aiGuard(AiGuardConfig props, InputDetector inputDetector,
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
}
