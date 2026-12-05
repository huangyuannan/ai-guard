package com.tradediary.aiguard.core;

import java.text.Normalizer;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 检测前的文本归一化，抬高"变形绕过"的成本：
 * - NFKC：全角转半角（"ｉｇｎｏｒｅ"→"ignore"、"："→":"、圈号数字等）
 * - 小写（Locale.ROOT，避免土耳其语 I 问题）
 * - 同形字映射：西里尔/希腊/IPA 中视觉等价拉丁字母的字符（"іgnore"→"ignore"），
 *   放在小写化之后，大写形态（如 А）先被小写成 а 再命中映射表
 * - 去零宽/不可见字符（​‌‍﻿ 等，防"指​令"拆字绕过）
 * - 折叠连续空白为单个空格（防换行/多空格拆分关键词）
 */
public final class TextNormalizer {

  private static final Pattern ZERO_WIDTH =
      Pattern.compile("[\\u200B\\u200C\\u200D\\u2060\\uFEFF\\u00AD\\u034F\\u180E]");
  private static final Pattern WS = Pattern.compile("\\s+");

  /**
   * 精选同形字表（仅收录真正用于仿写拉丁字母的字符，小写形态；
   * 全角等已由 NFKC 处理，不重复收录）。
   */
  private static final Map<Character, String> HOMOGLYPHS;

  static {
    Map<Character, String> m = new HashMap<>();
    // 西里尔视觉等价拉丁
    m.put('а', "a"); // а
    m.put('е', "e"); // е
    m.put('о', "o"); // о
    m.put('р', "p"); // р
    m.put('с', "c"); // с
    m.put('у', "y"); // у
    m.put('х', "x"); // х
    m.put('к', "k"); // к
    m.put('м', "m"); // м
    m.put('т', "t"); // т
    m.put('б', "b"); // б
    m.put('і', "i"); // і（乌/白俄）
    m.put('ј', "j"); // ј（塞）
    m.put('ѕ', "s"); // ѕ
    m.put('ѵ', "y"); // ѵ（ѵ）
    m.put('ӏ', "l"); // ӏ（palochka）
    // 西里尔扩展（科米/阿布哈兹等，常被拿来仿拉丁）
    m.put('ԁ', "d"); // ԁ
    m.put('ԝ', "w"); // ԝ
    m.put('ԛ', "q"); // ԛ
    m.put('ԓ', "l"); // ԓ
    m.put('ԍ', "g"); // ԍ
    m.put('ԥ', "p"); // ԥ
    m.put('ӧ', "o"); // ӧ
    m.put('ӗ', "e"); // ӗ
    // 希腊
    m.put('ο', "o"); // ο
    m.put('ν', "v"); // ν
    m.put('υ', "y"); // υ
    m.put('γ', "y"); // γ（手写体形）
    m.put('ρ', "p"); // ρ
    m.put('μ', "m"); // μ（NFKC 会把 µ 归到 μ，再经此映射）
    m.put('ζ', "z"); // ζ
    // IPA / 拉丁扩展
    m.put('ɨ', "i"); // ɨ
    m.put('ɪ', "i"); // ɪ
    m.put('ȼ', "c"); // ȼ
    m.put('ɍ', "r"); // ɍ
    m.put('ȑ', "r"); // ȑ
    m.put('ȓ', "r"); // ȓ
    // 小写罗马数字
    m.put('ⅿ', "m"); // ⅿ
    HOMOGLYPHS = Collections.unmodifiableMap(m);
  }

  private TextNormalizer() {}

  public static String normalize(String text) {
    return normalize(text, Integer.MAX_VALUE);
  }

  /**
   * 归一化并把结果长度限制在 maxChars 内。
   * <p>
   * 先按 maxChars 截断原文再归一化：超长输入（攻击者可控）只为截断后的前缀付归一化成本，
   * 防"全文 NFKC + 正则替换"造成 CPU DoS。
   * 归一化（NFKC/空白折叠）可能改变长度，故结果再截一次保证不超限。
   */
  public static String normalize(String text, int maxChars) {
    if (text == null || text.isEmpty()) return "";
    if (maxChars > 0 && text.length() > maxChars) text = text.substring(0, maxChars);
    // Normalizer.normalize 对未配对代理项（lone surrogate）抛 IllegalArgumentException，
    // 攻击文本可借此让护栏自身 500；先清洗非法代理对。
    if (!isWellFormed(text)) text = stripUnpairedSurrogates(text);
    String s = Normalizer.normalize(text, Normalizer.Form.NFKC);
    s = ZERO_WIDTH.matcher(s).replaceAll("");
    s = s.toLowerCase(Locale.ROOT);
    s = applyHomoglyphs(s);
    s = WS.matcher(s).replaceAll(" ");
    s = s.trim();
    if (maxChars > 0 && s.length() > maxChars) s = s.substring(0, maxChars);
    return s;
  }

  /** 是否全部代理项成对（常见路径 O(n) 扫描一次，无分配）。 */
  private static boolean isWellFormed(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) return false;
        i++; // 跳过配对的低位代理
      } else if (Character.isLowSurrogate(c)) {
        return false; // 无前导高位代理
      }
    }
    return true;
  }

  private static String stripUnpairedSurrogates(String s) {
    StringBuilder sb = new StringBuilder(s.length());
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
          sb.append(c).append(s.charAt(++i));
        } // 孤立高位代理：丢弃
      } else if (!Character.isLowSurrogate(c)) {
        sb.append(c);
      } // 孤立低位代理：丢弃
    }
    return sb.toString();
  }

  /** 逐字符替换同形字；无命中时原样返回（常见路径零额外分配）。 */
  private static String applyHomoglyphs(String s) {
    StringBuilder sb = null;
    for (int i = 0; i < s.length(); i++) {
      String rep = HOMOGLYPHS.get(s.charAt(i));
      if (rep == null) {
        if (sb != null) sb.append(s.charAt(i));
        continue;
      }
      if (sb == null) {
        sb = new StringBuilder(s.length() + 8);
        sb.append(s, 0, i);
      }
      sb.append(rep);
    }
    return sb == null ? s : sb.toString();
  }
}
