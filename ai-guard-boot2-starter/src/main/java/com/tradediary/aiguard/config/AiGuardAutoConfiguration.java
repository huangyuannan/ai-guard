package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuard;
import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.NoopGuardMetrics;
import com.tradediary.aiguard.rate.RateLimiter;
import com.tradediary.aiguard.ban.BanStore;
import com.tradediary.aiguard.audit.AuditRecorder;
import com.tradediary.aiguard.spi.UserIdResolver;
import com.tradediary.aiguard.web.AiGuardRateLimitFilter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Spring Boot 2 自动配置（经 META-INF/spring.factories 注册）：加依赖即用（ai.guard.enabled 默认 true）。
 * 公共 bean 装配在 {@link AiGuardCommonAutoConfiguration}（与 boot3 共享，防两代漂移），
 * 本类只保留 javax 侧的过滤器注册与规则文件轮询器。
 * 不注册任何 Controller/端点，避免与应用路由冲突。
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AiGuardProperties.class)
@ConditionalOnProperty(prefix = "ai.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class AiGuardAutoConfiguration extends AiGuardCommonAutoConfiguration {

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
