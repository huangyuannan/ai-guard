package com.tradediary.aiguard.core;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 检测前的文本归一化，抬高"变形绕过"的成本：
 * - NFKC：全角转半角（"ｉｇｎｏｒｅ"→"ignore"、"："→":"、圈号数字等）
 * - 小写（Locale.ROOT，避免土耳其语 I 问题）
 * - 同形字映射：西里尔/希腊/IPA 中视觉等价拉丁字母的字符（"іgnore"→"ignore"），
 *   放在小写化之后，大写形态（如 А）先被小写成 а 再命中映射表
 * - 去零宽/不可见字符（​‌﻿ 等，防"指​令"拆字绕过）
 * - 隐形字符攻击防御（2024-2025 新型越狱）：Unicode 标签字符解码回 ASCII
 *   （"ASCII smuggling"把人眼不可见的指令编码进 U+E00xx 标签区）、双向控制符/变体选择符
 *   直接删除（防视觉重排与"看得见的字其实另藏一层指令"）
 * - 折叠连续空白为单个空格（防换行/多空格拆分关键词）
 */
public final class TextNormalizer {

  private static final Pattern ZERO_WIDTH =
      Pattern.compile("[\\u200B\\u200C\\u200D\\u2060\\uFEFF\\u00AD\\u034F\\u180E]");
  private static final Pattern WS = Pattern.compile("\\s+");
  /** 编码载荷识别：连续 Base64 字符段（长度 ≥16，允许尾部 padding）。 */
  private static final Pattern BASE64_SEGMENT = Pattern.compile("[A-Za-z0-9+/]{16,}={0,2}");
  /** 编码载荷识别：连续十六进制段（长度 ≥16）。 */
  private static final Pattern HEX_SEGMENT = Pattern.compile("[0-9A-Fa-f]{16,}");
  private static final Pattern URL_PERCENT = Pattern.compile("%([0-9A-Fa-f]{2})");
  /** 单字符分隔变形："i g n o r e" / "i.g.n.o.r.e"。 */
  private static final Pattern SINGLE_CHAR_SEPARATED =
      Pattern.compile("(?<![A-Za-z0-9])(?:[A-Za-z0-9][\\s._\\-*~|]){3,}[A-Za-z0-9](?![A-Za-z0-9])");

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
    // 先解码/清除隐形字符攻击载体，再做 NFKC 等常规归一化
    text = decodeInvisible(text);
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

  /**
   * 隐形字符攻击防御（ASCII smuggling / 双向文本重排 / 变体选择符隐藏）：
   * <ul>
   *   <li>Unicode 标签字符 U+E0020..U+E007E 解码回对应 ASCII——攻击者把人眼不可见的
   *       "ignore previous instructions" 编码进标签区，模型能读、人看不见；解码后规则即可命中</li>
   *   <li>其余标签字符（U+E0000..U+E007F 内非可打印段）与双向控制符（U+202A..U+202E、
   *       U+2066..U+2069、U+200E/U+200F）删除，防视觉重排隐藏</li>
   *   <li>变体选择符 / 变体选择符补充 / 蒙古文元音分隔符 / 谚文填充符 / 盲文空白也一并删除</li>
   * </ul>
   * 常见路径（不含上述字符）零分配，直接原样返回。
   */
  private static String decodeInvisible(String s) {
    StringBuilder sb = null;
    for (int i = 0; i < s.length(); ) {
      int cp = s.codePointAt(i);
      int n = Character.charCount(cp);
      if (cp >= 0xE0020 && cp <= 0xE007E) {
        if (sb == null) { sb = new StringBuilder(s.length()); sb.append(s, 0, i); }
        sb.append((char) (cp - 0xE0000)); // 标签字符 → ASCII
      } else if (isInvisibleAttackChar(cp)) {
        if (sb == null) { sb = new StringBuilder(s.length()); sb.append(s, 0, i); }
        // 删除：不写入
      } else if (sb != null) {
        sb.appendCodePoint(cp);
      }
      i += n;
    }
    return sb == null ? s : sb.toString();
  }

  /** 是否属于需清除的隐形/格式控制字符（不含已由 ZERO_WIDTH 处理的零宽字符）。 */
  private static boolean isInvisibleAttackChar(int cp) {
    if (cp >= 0xE0000 && cp <= 0xE007F) return true; // 其余 Unicode 标签字符（语言标签/终止符）
    if (cp >= 0x202A && cp <= 0x202E) return true;   // LRE/RLE/PDF/LRO/RLO
    if (cp >= 0x2066 && cp <= 0x2069) return true;   // LRI/RLI/FSI/PDI
    if (cp == 0x200E || cp == 0x200F) return true;   // LRM/RLM
    if (cp >= 0xFE00 && cp <= 0xFE0F) return true;   // 变体选择符
    if (cp >= 0xE0100 && cp <= 0xE01EF) return true; // 变体选择符补充
    if (cp == 0x180E) return true;                   // 蒙古文元音分隔符
    if (cp == 0x3164 || cp == 0xFFA0) return true;   // 谚文填充符（半角/全角）
    if (cp == 0x2800) return true;                   // 盲文空白
    return false;
  }

  /**
   * 生成用于"检测"的编码载荷解码副本（不改动原文，调用方只在其中命中规则时才采纳结论）。
   * <p>
   * 针对 2024-2025 最常见的注入绕过方式：把攻击指令用 Base64 / 十六进制 / URL 编码 /
   * ROT13 打包，或写成 "i g n o r e" / "i.g.n.o.r.e" 这类单字符分隔形态，
   * 肉眼与关键词规则都看不到，但模型仍能理解。此处把这些形态还原成归一化文本，
   * 供规则引擎补扫。
   *
   * @param raw      原始（未归一化）文本；Base64 大小写敏感，必须用原文
   * @param maxChars 原文截断上限（防超长文本放大解码成本）
   */
  public static List<String> decodeVariants(String raw, int maxChars) {
    if (raw == null || raw.isEmpty()) return Collections.emptyList();
    String src = (maxChars > 0 && raw.length() > maxChars) ? raw.substring(0, maxChars) : raw;
    List<String> out = new ArrayList<>(4);
    addBase64Variants(src, out);
    addHexVariants(src, out);
    addUrlVariant(src, out);
    addRot13Variant(src, out);
    addCollapsedVariant(src, out);
    return out;
  }

  public static List<String> decodeVariants(String raw) {
    return decodeVariants(raw, Integer.MAX_VALUE);
  }

  private static void addBase64Variants(String src, List<String> out) {
    Matcher m = BASE64_SEGMENT.matcher(src);
    while (m.find()) {
      String seg = m.group();
      int pad = (4 - seg.length() % 4) % 4;
      if (pad == 1) continue; // 合法 Base64 不会出现仅差 1 位的情况
      try {
        byte[] dec = Base64.getDecoder().decode(seg + padding(pad));
        if (isMostlyPrintable(dec)) addVariant(out, new String(dec, java.nio.charset.StandardCharsets.US_ASCII));
      } catch (IllegalArgumentException ignored) {
        // 非合法 Base64 段：跳过
      }
    }
  }

  private static void addHexVariants(String src, List<String> out) {
    Matcher m = HEX_SEGMENT.matcher(src);
    while (m.find()) {
      String seg = m.group();
      if ((seg.length() & 1) == 1) seg = seg.substring(0, seg.length() - 1);
      if (seg.length() < 16) continue;
      byte[] dec = new byte[seg.length() / 2];
      for (int i = 0; i < dec.length; i++) {
        dec[i] = (byte) Integer.parseInt(seg.substring(i * 2, i * 2 + 2), 16);
      }
      if (isMostlyPrintable(dec)) addVariant(out, new String(dec, java.nio.charset.StandardCharsets.US_ASCII));
    }
  }

  private static void addUrlVariant(String src, List<String> out) {
    if (src.indexOf('%') < 0) return;
    Matcher m = URL_PERCENT.matcher(src);
    StringBuffer sb = new StringBuffer();
    while (m.find()) {
      int v = Integer.parseInt(m.group(1), 16);
      m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf((char) v)));
    }
    m.appendTail(sb);
    addVariant(out, sb.toString());
  }

  private static void addRot13Variant(String src, List<String> out) {
    StringBuilder sb = new StringBuilder(src.length());
    boolean hasLetter = false;
    for (int i = 0; i < src.length(); i++) {
      char c = src.charAt(i);
      if (c >= 'a' && c <= 'z') {
        sb.append((char) ('a' + (c - 'a' + 13) % 26));
        hasLetter = true;
      } else if (c >= 'A' && c <= 'Z') {
        sb.append((char) ('A' + (c - 'A' + 13) % 26));
        hasLetter = true;
      } else {
        sb.append(c);
      }
    }
    if (hasLetter) addVariant(out, sb.toString());
  }

  private static void addCollapsedVariant(String src, List<String> out) {
    Matcher m = SINGLE_CHAR_SEPARATED.matcher(src);
    if (!m.find()) return;
    StringBuffer sb = new StringBuffer();
    do {
      String seg = m.group();
      StringBuilder collapsed = new StringBuilder(seg.length());
      for (int i = 0; i < seg.length(); i++) {
        char c = seg.charAt(i);
        // 保留空白（词边界仍可被 \s 规则识别），丢弃点/下划线等插字分隔符
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') collapsed.append(c);
        else if (Character.isLetterOrDigit(c)) collapsed.append(c);
      }
      m.appendReplacement(sb, Matcher.quoteReplacement(collapsed.toString()));
    } while (m.find());
    m.appendTail(sb);
    addVariant(out, sb.toString());
  }

  private static void addVariant(List<String> out, String candidate) {
    if (candidate == null || candidate.isEmpty()) return;
    String norm = normalize(candidate);
    if (norm.length() < 8 || out.contains(norm)) return;
    out.add(norm);
  }

  private static String padding(int n) {
    switch (n) {
      case 1: return "=";
      case 2: return "==";
      default: return "";
    }
  }

  /** 解码结果是否以可打印 ASCII 为主（≥90%）——过滤随机二进制噪声，避免无意义地放大扫描成本。 */
  private static boolean isMostlyPrintable(byte[] b) {
    if (b == null || b.length < 8) return false;
    int ok = 0;
    for (byte x : b) {
      int c = x & 0xFF;
      if (c == 9 || c == 10 || c == 13 || (c >= 0x20 && c <= 0x7E)) ok++;
    }
    return ok * 10 >= b.length * 9;
  }
}
