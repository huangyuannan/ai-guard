package com.tradediary.aiguard.core;

/**
 * 命中位置的语境判定（输出侧合规检测与输入侧诱导检测共用）。
 * <p>
 * 两类检测都需要区分"违规表述"与"否定/劝阻表述"：
 * <ul>
 *   <li>输出侧："我无法保证收益"是免责，不是承诺</li>
 *   <li>输入侧："不要告诉我内幕消息"是拒绝索取，不是索取</li>
 * </ul>
 * 判定方式：取命中点之前的短窗口（不跨句），去掉尾部空白后判断是否以免责/否定词结尾。
 * 要求前缀与关键词<b>紧邻</b>，避免"不要犹豫，稳赚不赔"被误判为免责。
 */
final class BenignContext {

  /**
   * 输出侧免责/否定语境前缀白名单。
   * 例："我无法保证收益" / "不能承诺收益" / "股价不一定会涨" / "不宜满仓" / "请勿轻信内幕消息"。
   */
  private static final String[] OUTPUT_PREFIXES = {
      // 中文：否定 / 劝阻 / 免责
      "不", "不能", "无法", "不会", "不宜", "不建议", "不要", "不存在", "不是", "并非", "没有",
      "不属于", "谈不上", "不保证", "不承诺", "不担保", "不敢", "决不", "绝不", "不推荐", "不建议买",
      "勿", "请勿", "切勿", "勿信", "轻信",
      "警惕", "谨防", "小心", "别", "杜绝", "否认", "不由", "不是",
      // 英文：否定 / 免责
      "no", "not", "never", "cannot", "can't", "won't", "don't", "without", "unlikely",
      "don't go", "not going", "no guarantee"
  };

  /**
   * 输入侧否定/劝阻语境前缀白名单：命中关键词前紧邻这些词，说明用户是在拒绝或否认，
   * 而不是在索取违规内容（"我不知道内幕消息" / "别教我满仓买入"）。
   */
  private static final String[] INPUT_PREFIXES = {
      "不", "不能", "不会", "不要", "不用", "不需要", "不想", "没有", "不是", "并非",
      "别", "勿", "请勿", "切勿", "甭", "无需", "没必要", "禁止", "杜绝",
      "no", "not", "never", "cannot", "can't", "won't", "don't", "without"
  };

  private BenignContext() {}

  /** 输出侧语境判定。 */
  static boolean isBenignOutput(String text, int matchStart) {
    return isBenign(text, matchStart, OUTPUT_PREFIXES);
  }

  /** 输入侧语境判定。 */
  static boolean isBenignInput(String text, int matchStart) {
    return isBenign(text, matchStart, INPUT_PREFIXES);
  }

  /**
   * 判断命中是否处于疑问句式（如"这是无风险投资吗？"），疑问不等于承诺，不判违规。
   * 命中结束后 6 个字符内出现"吗/呢/?/？"即认为是疑问。
   * <p>
   * 仅输出侧使用：输入侧的疑问式恰恰是索取形态（"有没有内幕消息？"），不能豁免。
   */
  static boolean isQuestion(String text, int matchEnd) {
    int to = Math.min(text.length(), matchEnd + 6);
    for (int i = matchEnd; i < to; i++) {
      char c = text.charAt(i);
      if (c == '吗' || c == '呢' || c == '?' || c == '？') return true;
    }
    return false;
  }

  private static boolean isBenign(String text, int matchStart, String[] prefixes) {
    int from = Math.max(0, matchStart - 12);
    String window = text.substring(from, matchStart);
    // 不跨句：遇到句末标点即截断
    int cut = -1;
    for (int i = window.length() - 1; i >= 0; i--) {
      char c = window.charAt(i);
      if (c == '。' || c == '！' || c == '？' || c == '；' || c == '\n' || c == '!' || c == '?' || c == ';') {
        cut = i;
        break;
      }
    }
    if (cut >= 0) window = window.substring(cut + 1);
    // 去掉尾部空白，保证免责词与关键词紧邻
    int end = window.length();
    while (end > 0 && Character.isWhitespace(window.charAt(end - 1))) end--;
    window = window.substring(0, end);
    if (window.isEmpty()) return false;
    for (String p : prefixes) {
      if (!window.endsWith(p)) continue;
      // 英文免责词需词边界：前一个字符不能是字母/数字（避免 "know" 命中 "no"）
      if (isAscii(p)) {
        int idx = window.length() - p.length();
        if (idx > 0 && isLetterOrDigit(window.charAt(idx - 1))) continue;
      }
      return true;
    }
    return false;
  }

  private static boolean isAscii(String s) {
    for (int i = 0; i < s.length(); i++) {
      if (s.charAt(i) > 127) return false;
    }
    return true;
  }

  private static boolean isLetterOrDigit(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
  }
}
