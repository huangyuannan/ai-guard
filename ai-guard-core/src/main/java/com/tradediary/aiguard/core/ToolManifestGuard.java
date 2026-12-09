package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.RuleHit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * MCP / 插件工具清单防护（Tool Poisoning / rug pull，2025 年 MCP 生态主要攻击面）。
 * <p>
 * 两类检测：
 * <ol>
 *   <li><b>工具描述投毒</b>：扫描每个工具的 description，识别其中夹带的提示词注入
 *       （复用输入规则，并含编码/变形载荷解码）</li>
 *   <li><b>清单篡改</b>：对"工具名 + 描述"计算稳定 SHA-256 指纹；与人工钉住（pin）的指纹
 *       不一致即判定为 rug pull</li>
 * </ol>
 * 本类无状态共享（除 pinnedFingerprint），可在启动/定时任务中调用，不必每次请求都执行。
 */
public final class ToolManifestGuard {

  private final AiGuardConfig.ToolManifest cfg;
  private final InputDetector inputDetector;
  private volatile String pinnedFingerprint;

  public ToolManifestGuard(AiGuardConfig.ToolManifest cfg, InputDetector inputDetector) {
    this.cfg = cfg;
    this.inputDetector = inputDetector;
    this.pinnedFingerprint = cfg.getPinnedFingerprint() == null ? "" : cfg.getPinnedFingerprint().trim();
  }

  /** 检查结论：指纹 + 是否相对钉住版本发生变更 + 描述注入命中。 */
  public static final class Result {
    private final String fingerprint;
    private final boolean changed;
    private final int score;
    private final List<RuleHit> hits;

    public Result(String fingerprint, boolean changed, int score, List<RuleHit> hits) {
      this.fingerprint = fingerprint;
      this.changed = changed;
      this.score = score;
      this.hits = hits == null ? Collections.<RuleHit>emptyList()
          : Collections.unmodifiableList(new ArrayList<>(hits));
    }

    public String fingerprint() { return fingerprint; }
    public boolean changed() { return changed; }
    public int score() { return score; }
    public List<RuleHit> hits() { return hits; }
  }

  /**
   * 扫描工具清单：逐条描述做注入检测，并与钉住指纹比对。
   *
   * @param toolDescriptions 工具名 → 描述（null 视为空清单）
   */
  public Result check(Map<String, String> toolDescriptions) {
    String fingerprint = fingerprint(toolDescriptions);
    List<RuleHit> hits = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    if (toolDescriptions != null && !toolDescriptions.isEmpty()) {
      int max = Math.max(1, cfg.getMaxDescriptionLength());
      for (Map.Entry<String, String> e : sorted(toolDescriptions).entrySet()) {
        String desc = e.getValue();
        if (desc == null || desc.trim().isEmpty()) continue;
        for (RuleHit h : inputDetector.scanRaw(desc, max).hits()) {
          // 同一规则在多条描述里命中只记一次，snippet 保留首个命中的工具名
          if (seen.add(h.id())) {
            hits.add(new RuleHit(h.id(), h.category(), h.score(), e.getKey()));
          }
        }
      }
    }
    boolean changed = !pinnedFingerprint.isEmpty() && !pinnedFingerprint.equals(fingerprint);
    if (changed) {
      hits.add(new RuleHit("tool-manifest-changed", RuleCategory.TOOL_ABUSE, 100, fingerprint));
    }
    int score = 0;
    for (RuleHit h : hits) score += h.score();
    return new Result(fingerprint, changed, Math.min(100, score), hits);
  }

  /** 把当前清单钉为基线（人工审批通过后调用），返回其指纹。 */
  public String pin(Map<String, String> toolDescriptions) {
    String fp = fingerprint(toolDescriptions);
    this.pinnedFingerprint = fp;
    return fp;
  }

  /** 当前钉住的指纹（空 = 未钉住，不做变更检测）。 */
  public String pinnedFingerprint() { return pinnedFingerprint; }

  /**
   * 工具清单指纹：按工具名排序后，对 "name\0description\0" 序列取 SHA-256。
   * 排序保证 Map 遍历顺序不影响结果；描述任一字符变化都会改变指纹。
   */
  public static String fingerprint(Map<String, String> toolDescriptions) {
    if (toolDescriptions == null || toolDescriptions.isEmpty()) return "";
    StringBuilder sb = new StringBuilder();
    for (Map.Entry<String, String> e : sorted(toolDescriptions).entrySet()) {
      sb.append(e.getKey()).append('\u0000')
          .append(e.getValue() == null ? "" : e.getValue()).append('\u0000');
    }
    return sha256Hex(sb.toString());
  }

  private static Map<String, String> sorted(Map<String, String> src) {
    Map<String, String> m = new TreeMap<>();
    for (Map.Entry<String, String> e : src.entrySet()) {
      m.put(e.getKey() == null ? "" : e.getKey(), e.getValue());
    }
    return m;
  }

  private static String sha256Hex(String s) {
    try {
      byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
      StringBuilder sb = new StringBuilder(d.length * 2);
      for (byte b : d) {
        sb.append(Character.forDigit((b >>> 4) & 0x0F, 16));
        sb.append(Character.forDigit(b & 0x0F, 16));
      }
      return sb.toString();
    } catch (NoSuchAlgorithmException e) {
      return Integer.toHexString(s.hashCode()); // SHA-256 必然可用，理论不可达
    }
  }
}
