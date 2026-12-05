package com.tradediary.aiguard.alert;

/**
 * 告警通知出口（core 只定义接口，零 Spring / 零 HTTP 依赖）。
 * 应用侧实现该接口即可把护栏的真实拦截事件送到消息中心、IM 或告警平台。
 * 实现约定：方法内不得抛异常——告警失败绝不能影响 AI 请求链路。
 */
public interface AlertNotifier {

  /** 护栏真实拦截或自动封禁时调用。 */
  void notify(AlertEvent event);
}
