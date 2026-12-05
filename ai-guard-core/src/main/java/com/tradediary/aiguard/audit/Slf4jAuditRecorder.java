package com.tradediary.aiguard.audit;

import com.tradediary.aiguard.AiGuardConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** 默认审计实现：写 slf4j 日志（logger 名 ai-guard.audit）。 */
public class Slf4jAuditRecorder implements AuditRecorder {

  private static final Logger log = LoggerFactory.getLogger("ai-guard.audit");

  private final AiGuardConfig.Audit cfg;

  public Slf4jAuditRecorder(AiGuardConfig config) {
    this.cfg = config.getAudit();
  }

  @Override
  public void record(AuditEvent event) {
    if (!cfg.isEnabled()) return;
    log.info("type={} uid={} ip={} path={} rules={} score={} action={} text={}",
        event.type(), event.userId(), event.ip(), event.path(),
        String.join(",", event.ruleIds()), event.score(), event.action(),
        cfg.isLogText() ? event.textSnippet() : "");
  }
}
