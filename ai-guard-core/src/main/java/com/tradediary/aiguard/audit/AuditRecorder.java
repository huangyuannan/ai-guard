package com.tradediary.aiguard.audit;

/** 审计记录器接口。默认 slf4j 实现；应用侧可注册自己的 bean（如 JDBC 落库）覆盖。 */
public interface AuditRecorder {
  void record(AuditEvent event);
}
