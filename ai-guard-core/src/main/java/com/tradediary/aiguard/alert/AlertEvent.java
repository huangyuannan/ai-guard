package com.tradediary.aiguard.alert;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 告警事件（core 纯 Java 8）：护栏真实拦截 / 自动封禁时抛出的结构化通知载荷。
 * 应用侧实现 AlertNotifier 时可据此渲染消息、落库或推送到 IM。
 */
public final class AlertEvent {

  /** snippet 最大长度兜底（即使调用方忘记截断也不会让大字段进通知链路）。 */
  static final int MAX_SNIPPET_LENGTH = 500;

  /** 事件类型：输入注入被拦截。 */
  public static final String TYPE_INPUT_BLOCK = "INPUT_BLOCK";
  /** 事件类型：输出泄露被拦截。 */
  public static final String TYPE_OUTPUT_BLOCK = "OUTPUT_BLOCK";
  /** 事件类型：触发自动封禁。 */
  public static final String TYPE_AUTO_BAN = "AUTO_BAN";
  /** 事件类型：输出侧金融合规违规被拦截（收益承诺 / 内幕消息 / 违规荐股）。 */
  public static final String TYPE_OUTPUT_COMPLIANCE = "OUTPUT_COMPLIANCE";
  /** 事件类型：输入侧金融违规诱导被拦截（索取收益承诺 / 内幕消息 / 满仓荐股指令）。 */
  public static final String TYPE_INPUT_INDUCTION = "INPUT_INDUCTION";
  /** 事件类型：Agent 工具调用被拦截（高危工具 / 危险参数 / 越权调用）。 */
  public static final String TYPE_TOOL_BLOCK = "TOOL_BLOCK";
  /** 事件类型：第三方内容（RAG 片段 / 工具返回 / 网页抓取）夹带提示词注入被拦截。 */
  public static final String TYPE_UNTRUSTED_INJECTION = "UNTRUSTED_INJECTION";
  /** 事件类型：高危工具调用需人工确认（非攻击，不自动执行）。 */
  public static final String TYPE_TOOL_CONFIRM = "TOOL_CONFIRM";
  /** 事件类型：MCP 工具清单被投毒或相对钉住版本发生篡改（rug pull）。 */
  public static final String TYPE_TOOL_MANIFEST = "TOOL_MANIFEST_BLOCK";
  /** Redis 后端不可用、护栏降级 fail-open（限流/封禁保护静默失效） */
  public static final String TYPE_REDIS_FAILOPEN = "REDIS_FAILOPEN";

  private final String type;
  private final long userId;
  private final String ip;
  private final String path;
  private final List<String> ruleIds;
  private final int score;
  private final String snippet;
  /** 可选的分布式追踪 ID（由应用侧或 Spring Cloud Sleuth/Micrometer Tracing 填充）。 */
  private final String traceId;

  /** 旧构造器（traceId 置空，保持向后兼容）。 */
  public AlertEvent(String type, long userId, String ip, String path,
                    List<String> ruleIds, int score, String snippet) {
    this(type, userId, ip, path, ruleIds, score, snippet, null);
  }

  /** 新构造器，带 traceId。 */
  public AlertEvent(String type, long userId, String ip, String path,
                    List<String> ruleIds, int score, String snippet, String traceId) {
    this.type = type == null ? "" : type;
    this.userId = Math.max(userId, 0);
    this.ip = ip == null ? "" : ip;
    this.path = path == null ? "" : path;
    this.ruleIds = ruleIds == null ? Collections.<String>emptyList()
        : Collections.unmodifiableList(new ArrayList<>(ruleIds));
    this.score = score;
    // 构造时强制截断，防止大字段进通知链路
    if (snippet != null && snippet.length() > MAX_SNIPPET_LENGTH) {
      this.snippet = snippet.substring(0, MAX_SNIPPET_LENGTH);
    } else {
      this.snippet = snippet == null ? "" : snippet;
    }
    this.traceId = traceId == null ? "" : traceId;
  }

  public String getType() { return type; }
  public long getUserId() { return userId; }
  public String getIp() { return ip; }
  public String getPath() { return path; }
  public List<String> getRuleIds() { return ruleIds; }
  public int getScore() { return score; }
  public String getSnippet() { return snippet; }
  public String getTraceId() { return traceId; }

  /** 一行摘要，便于日志/IM 直接输出。 */
  @Override
  public String toString() {
    return "AlertEvent{type=" + type + ", userId=" + userId + ", ip=" + ip
        + ", path=" + path + ", score=" + score + ", rules=" + String.join(",", ruleIds)
        + (traceId.isEmpty() ? "" : ", traceId=" + traceId) + "}";
  }
}
