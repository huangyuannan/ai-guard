// PII 脱敏工具：审计文本与输出文本统一打码手机号/身份证
package com.tradediary.aiguard.core;

import java.util.regex.Pattern;

/**
 * 统一脱敏入口（审计 snippet、告警文本、应用侧输出打码共用）。
 * 身份证先于手机号处理，防止手机号正则切入 18 位数字串内部。
 * 宁可多打码（保留前 3 后 4 / 前 6 后 4，可读性损失可接受）。
 * <p>
 * core 内置默认对审计 snippet 打码（ai.guard.audit.mask-pii，默认开），
 * 应用侧可直接复用本类对返回文本打码。
 */
public final class PiiMask {

  /** 18 位身份证：前 6 + ******** + 后 4（边界断言防止切进 19 位银行卡内部） */
  private static final Pattern ID_CARD = Pattern.compile("(?<!\\d)(\\d{6})\\d{8}(\\d{3}[\\dXx])(?!\\d)");
  /** 11 位手机号：前 3 + **** + 后 4 */
  private static final Pattern PHONE = Pattern.compile("(?<!\\d)(1[3-9]\\d)\\d{4}(\\d{4})(?!\\d)");
  /** 16-19 位银行卡号：前 4 + **** + 后 4（在身份证之后执行，避免切进 18 位身份证） */
  private static final Pattern BANK_CARD = Pattern.compile("(?<!\\d)(\\d{4})\\d{8,11}(\\d{4})(?!\\d)");
  /** 邮箱：保留首字符 + 域名，隐藏本地部分 */
  private static final Pattern EMAIL =
      Pattern.compile("([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})");

  private PiiMask() {}

  /** 打码文本中的身份证/银行卡/手机号/邮箱；null 返回空串。 */
  public static String mask(String s) {
    if (s == null) return "";
    s = ID_CARD.matcher(s).replaceAll("$1********$2");
    s = BANK_CARD.matcher(s).replaceAll("$1****$2");
    s = PHONE.matcher(s).replaceAll("$1****$2");
    s = EMAIL.matcher(s).replaceAll("$1***$2");
    return s;
  }
}
