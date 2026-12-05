package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuardConfig;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Spring Boot 3 配置绑定入口：全部字段与默认值在 core 的 AiGuardConfig，
 * 本类只负责挂上 ai.guard 前缀（空壳继承，前缀/默认值与拆分前完全一致）。
 */
@ConfigurationProperties(prefix = "ai.guard")
public class AiGuardProperties extends AiGuardConfig {
}
