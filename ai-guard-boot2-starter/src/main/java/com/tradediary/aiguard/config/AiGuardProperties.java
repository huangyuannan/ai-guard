package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuardConfig;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Spring Boot 2 配置绑定入口：全部字段与默认值在 core 的 AiGuardConfig，
 * 本类只负责挂上 ai.guard 前缀（与 boot3 适配层同构，配置项完全一致）。
 */
@ConfigurationProperties(prefix = "ai.guard")
public class AiGuardProperties extends AiGuardConfig {
}
