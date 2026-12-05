package com.tradediary.aiguard.judge;

/**
 * LLM 二次判定 SPI：规则打分落在 warn~block 灰区时，由应用侧提供的实现
 * （如 backend 的 LlmInjectionJudge）对文本做语义级"是否注入攻击"确认。
 * core 零 Spring/零 HTTP 依赖，只定义接口；未装配实现时灰区行为与纯规则一致。
 */
public interface InjectionJudge {

  /**
   * 判定归一化后的文本是否为注入攻击。
   * 实现约定：内部异常/超时/无法判定应返回 null（fail-open），不得向调用方抛出；
   * core 侧仍会兜底捕获 Throwable，实现破约也不影响主流程。
   *
   * @return TRUE=确认攻击（升级为 block 处理）FALSE=判定良性（维持 WARN）null=无法判定（维持 WARN）
   */
  Boolean judge(String text);
}
