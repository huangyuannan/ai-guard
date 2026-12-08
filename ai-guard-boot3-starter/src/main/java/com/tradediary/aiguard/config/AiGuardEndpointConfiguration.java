package com.tradediary.aiguard.config;

import com.tradediary.aiguard.alert.AlertDispatcher;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import com.tradediary.aiguard.ban.BanAdmin;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * ai-guard Actuator endpoint 条件装配：仅当应用引入 spring-boot-starter-actuator 且护栏 Bean 已装配时生效。
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(Endpoint.class)
@ConditionalOnBean({AlertDispatcher.class, GuardAllowlist.class})
class AiGuardEndpointConfiguration {

  @Bean
  @ConditionalOnMissingBean
  public AiGuardEndpoint aiGuardEndpoint(AiGuardProperties props,
                                        AlertDispatcher alertDispatcher,
                                        GuardAllowlist allowlist,
                                        ObjectProvider<BanAdmin> banAdminProvider) {
    return new AiGuardEndpoint(props, alertDispatcher, allowlist, banAdminProvider.getIfAvailable());
  }
}
