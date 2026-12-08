package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuard;
import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.alert.AlertDispatcher;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import com.tradediary.aiguard.ban.BanAdmin;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ai-guard Actuator endpoint（可选暴露）：runtime 配置与实时状态。
 * 仅当应用同时引入 spring-boot-starter-actuator 时生效；无 actuator 时此类不会被加载。
 */
@Endpoint(id = "ai-guard")
public class AiGuardEndpoint {

  private final AiGuardConfig config;
  private final AlertDispatcher alertDispatcher;
  private final GuardAllowlist allowlist;
  private final BanAdmin banAdmin;

  public AiGuardEndpoint(AiGuardConfig config, AlertDispatcher alertDispatcher,
                         GuardAllowlist allowlist, BanAdmin banAdmin) {
    this.config = config;
    this.alertDispatcher = alertDispatcher;
    this.allowlist = allowlist;
    this.banAdmin = banAdmin;
  }

  @ReadOperation
  public Map<String, Object> summary() {
    Map<String, Object> m = new LinkedHashMap<>();

    // 配置摘要（不暴露敏感值如 signing-key 本身）
    Map<String, Object> cfg = new LinkedHashMap<>();
    cfg.put("audit.enabled", config.getAudit().isEnabled());
    cfg.put("audit.maskPii", config.getAudit().isMaskPii());
    cfg.put("audit.forceMaskPii", config.getAudit().isForceMaskPii());
    cfg.put("input.maxTextLength", config.getInput().getMaxTextLength());
    cfg.put("output.enabled", config.getOutput().isEnabled());
    cfg.put("judge.enabled", config.getJudge().isEnabled());
    cfg.put("multiTurn.enabled", config.getMultiTurn().isEnabled());
    cfg.put("autoBan.enabled", config.getAutoBan().isEnabled());
    cfg.put("rulesFile", config.getRulesFile());
    cfg.put("rulesWatch", config.isRulesWatch());
    cfg.put("rulesSigningKeyConfigured",
        config.getRulesSigningKey() != null && !config.getRulesSigningKey().trim().isEmpty());
    m.put("config", cfg);

    // 告警状态
    Map<String, Object> alert = new LinkedHashMap<>();
    if (alertDispatcher != null) {
      alert.put("droppedCount", alertDispatcher.droppedCount());
      alert.put("failureCount", alertDispatcher.failureCount());
      alert.put("cooldownCount", alertDispatcher.cooldownCount());
    }
    m.put("alert", alert);

    // 封禁/豁免状态
    if (banAdmin != null) {
      m.put("bannedCount", banAdmin.listBanned().size());
    }
    if (allowlist != null) {
      m.put("allowlistSize", allowlist.size());
    }

    return m;
  }
}
