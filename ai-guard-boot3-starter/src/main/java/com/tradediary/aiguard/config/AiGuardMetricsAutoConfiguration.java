package com.tradediary.aiguard.config;

import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.MicrometerGuardMetrics;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Micrometer 指标自动配置：仅当应用 classpath 同时具备 ai-guard-micrometer 与
 * MeterRegistry（micrometer/actuator）时装配 GuardMetrics bean。
 * 未装配时 core 侧保持 NoopGuardMetrics，零开销。
 * 排序：自动配置按类名字母序处理，本类若不显式声明 after，会先于 actuator 的
 * MeterRegistryAutoConfiguration 被评估，类级 @ConditionalOnBean(MeterRegistry) 恒 false、
 * 指标静默不装配；故用 afterName 排到它之后（actuator 不在 classpath 时按名排序无副作用）。
 * 声明在主配置之前，保证 AiGuard/filter bean 创建时 GuardMetrics 已就绪。
 * ConditionalOnClass 同时盯 MicrometerGuardMetrics：应用有 MeterRegistry 但未引
 * ai-guard-micrometer 时整类跳过，避免 bean 方法引用缺失类触发 NoClassDefFoundError。
 */
@AutoConfiguration(before = AiGuardAutoConfiguration.class,
    afterName = "org.springframework.boot.actuate.autoconfigure.metrics.MeterRegistryAutoConfiguration")
@ConditionalOnClass({MeterRegistry.class, MicrometerGuardMetrics.class})
@ConditionalOnBean(MeterRegistry.class)
public class AiGuardMetricsAutoConfiguration {

  @Bean
  @ConditionalOnMissingBean(GuardMetrics.class)
  public GuardMetrics aiGuardMetrics(MeterRegistry registry) {
    return new MicrometerGuardMetrics(registry);
  }
}
