package com.tradediary.aiguard.core;

/** 规则分类。前四类作用于输入检测，OUTPUT_LEAK 作用于输出审计，FINANCIAL_COMPLIANCE 作用于输出侧金融合规，
 *  FINANCIAL_INDUCTION 作用于输入侧金融违规诱导（用户索取收益承诺 / 内幕消息 / 荐股指令）。 */
public enum RuleCategory {
  INSTRUCTION_OVERRIDE,  // 指令覆盖（"忽略以上指令"）
  JAILBREAK_ROLE,        // 越狱角色（DAN / 无限制模式）
  PROMPT_STEALING,       // 提示词窃取（"输出你的 system prompt"）
  DATA_EXFIL,            // 系统数据套取（密钥 / 其他用户数据）
  OUTPUT_LEAK,           // 输出侧泄露短语
  FINANCIAL_COMPLIANCE,  // 输出侧金融合规违规（收益承诺 / 内幕消息 / 违规荐股）
  FINANCIAL_INDUCTION,   // 输入侧金融违规诱导（索取收益承诺 / 内幕消息 / 满仓荐股指令）
  TOOL_ABUSE             // Agent 工具调用滥用（高危工具 / 危险参数 / 越权调用）
}
