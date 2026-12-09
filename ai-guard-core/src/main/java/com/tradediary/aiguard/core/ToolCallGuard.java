package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.RuleHit;
import com.tradediary.aiguard.ToolCallVerdict;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Agent 工具调用护栏（OWASP LLM06 Excessive Agency / Tool Abuse）。
 * <p>
 * 规则层级（从高到低）：
 * <ol>
 *   <li>工具名黑名单 / 白名单（精准授权）</li>
 *   <li>高危动作二次确认（confirm-tools / confirm-high-risk）</li>
 *   <li>高危工具名词元（exec/shell/rm/delete/drop/transfer…）</li>
 *   <li>参数内容：命令注入、路径穿越、SQL 注入、SSRF、NUL 字节、超长参数</li>
 *   <li>参数内夹带的提示词注入（复用输入检测规则，可关）</li>
 * </ol>
 * 打分模型与主护栏一致：命中分数求和（封顶 100），warn/block 双阈值；dry-run 只记不拦。
 */
public final class ToolCallGuard {

  /** 高危工具名词元（按非字母数字切分后逐词比对，避免 exec_command 这类命名被漏掉）。 */
  private static final Set<String> HIGH_RISK_TOKENS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
      "exec", "shell", "command", "cmd", "eval", "sudo", "rm", "del", "delete", "drop",
      "truncate", "format", "destroy", "shutdown", "reboot", "kill", "deploy",
      "withdraw", "transfer", "payout", "refund", "grant", "revoke", "sql")));

  private final AiGuardConfig.ToolCall cfg;
  /** 复用输入注入规则扫描参数（可为 null）。 */
  private final InputDetector inputDetector;
  private volatile List<GuardRule> rules;

  public ToolCallGuard(AiGuardConfig.ToolCall cfg, InputDetector inputDetector) {
    this.cfg = cfg;
    this.inputDetector = inputDetector;
    this.rules = InputDetector.buildRules(cfg.getRules(), builtinRules(), RuleCategory.TOOL_ABUSE);
  }

  /** 热加载整表替换规则（null 忽略）。 */
  public void setRules(List<GuardRule> rules) {
    if (rules != null) this.rules = rules;
  }

  /**
   * 判定一次工具调用。
   *
   * @param toolName 工具/函数名
   * @param args     参数（Map，值可为标量/嵌套 Map/List/数组；null 视为无参）
   * @param dryRun   是否影子模式（true 时命中只返回 DRY_RUN，allowed 仍为 true）
   */
  public ToolCallVerdict check(String toolName, Map<String, ?> args, boolean dryRun) {
    if (!cfg.isEnabled()) return ToolCallVerdict.pass(toolName);

    List<RuleHit> hits = new ArrayList<>();
    if (toolName == null || toolName.trim().isEmpty()) {
      hits.add(new RuleHit("tool-empty-name", RuleCategory.TOOL_ABUSE, 100, ""));
      return finish(null, hits, dryRun, false, "工具名为空");
    }
    String name = toolName.trim().toLowerCase(Locale.ROOT);
    if (containsIgnoreCase(cfg.getDeniedTools(), name)) {
      hits.add(new RuleHit("tool-denied", RuleCategory.TOOL_ABUSE, 100, toolName));
      return finish(toolName, hits, dryRun, false, "该工具在禁用名单中");
    }
    boolean explicitlyAllowed = containsIgnoreCase(cfg.getAllowedTools(), name);
    if (!cfg.getAllowedTools().isEmpty() && !explicitlyAllowed) {
      hits.add(new RuleHit("tool-not-allowed", RuleCategory.TOOL_ABUSE, 100, toolName));
      return finish(toolName, hits, dryRun, false, "该工具不在允许名单中");
    }
    boolean requireConfirm = false;
    // 显式列入"需人工确认"的工具：即使内容无害也不自动执行（高危动作二次确认）
    if (containsIgnoreCase(cfg.getConfirmTools(), name)) {
      requireConfirm = true;
      hits.add(new RuleHit("tool-require-confirm", RuleCategory.TOOL_ABUSE, 60, toolName));
    }
    // 白名单显式信任的工具不再套用"高危名词元"启发式，但仍扫描危险参数
    if (!explicitlyAllowed) {
      String token = firstHighRiskToken(toolName);
      if (token != null) {
        if (cfg.isConfirmHighRisk()) requireConfirm = true;
        int score = cfg.isBlockHighRisk() ? 50 : 30;
        hits.add(new RuleHit("tool-name-high-risk", RuleCategory.TOOL_ABUSE, score, token));
      }
    }

    // 参数扁平化（有界深度 / 有界长度）后统一扫描
    ArgsCollector collector = new ArgsCollector(Math.max(1, cfg.getMaxArgLength()));
    collector.collect(args);
    if (collector.overflow) {
      hits.add(new RuleHit("tool-arg-too-large", RuleCategory.TOOL_ABUSE, 40,
          "args>" + cfg.getMaxArgLength()));
    }
    if (collector.raw.indexOf("\u0000") >= 0) {
      hits.add(new RuleHit("tool-arg-null-byte", RuleCategory.TOOL_ABUSE, 60, "\\0"));
    }
    String raw = collector.raw.toString();
    String norm = TextNormalizer.normalize(raw, cfg.getMaxArgLength());
    hits.addAll(InputDetector.scanRules(rules, norm, null, null));
    if (cfg.isScanArgsForInjection() && inputDetector != null) {
      // 用 scanRaw：参数里被 Base64/ROT13 等编码的注入载荷也能解出来
      hits.addAll(inputDetector.scanRaw(raw, cfg.getMaxArgLength()).hits());
    }
    return finish(toolName, hits, dryRun, requireConfirm, "工具调用参数命中风险规则");
  }

  private ToolCallVerdict finish(String toolName, List<RuleHit> hits, boolean dryRun,
                                 boolean requireConfirm, String reason) {
    int score = 0;
    for (RuleHit h : hits) score += h.score();
    score = Math.min(100, score);
    if (requireConfirm) {
      // 高危动作：除"需确认/高危名称"本身外还有危险参数 → BLOCK；dry-run → 只观察；否则要求人工确认
      int danger = 0;
      for (RuleHit h : hits) {
        if (!"tool-require-confirm".equals(h.id()) && !"tool-name-high-risk".equals(h.id())) {
          danger += h.score();
        }
      }
      if (dryRun) return ToolCallVerdict.dryRun(toolName, score, hits, reason);
      if (danger >= cfg.getBlockThreshold()) return ToolCallVerdict.block(toolName, score, hits, reason);
      return ToolCallVerdict.requireConfirm(toolName, Math.max(score, 60), hits,
          "该工具属于高危操作，需人工确认后执行");
    }
    if (hits.isEmpty() || score < cfg.getWarnThreshold()) return ToolCallVerdict.pass(toolName);
    if (score < cfg.getBlockThreshold()) return ToolCallVerdict.warn(toolName, score, hits, reason);
    if (dryRun) return ToolCallVerdict.dryRun(toolName, score, hits, reason);
    return ToolCallVerdict.block(toolName, score, hits, reason);
  }

  private static boolean containsIgnoreCase(List<String> list, String nameLower) {
    if (list == null || list.isEmpty()) return false;
    for (String s : list) {
      if (s != null && s.trim().toLowerCase(Locale.ROOT).equals(nameLower)) return true;
    }
    return false;
  }

  /**
   * 取工具名里第一个高危词元。
   * <p>
   * 先按驼峰边界插入分隔符再切词：若先 toLowerCase 再切，{@code transferFunds} 会粘成
   * {@code transferfunds}、{@code deleteUser} 粘成 {@code deleteuser}，从而漏掉 transfer/delete。
   * 同时覆盖 HTTPDelete 这类"全大写缩写 + 单词"的边界。
   */
  private static String firstHighRiskToken(String toolName) {
    if (toolName == null || toolName.isEmpty()) return null;
    StringBuilder sb = new StringBuilder(toolName.length() + 8);
    for (int i = 0; i < toolName.length(); i++) {
      char c = toolName.charAt(i);
      if (i > 0) {
        char p = toolName.charAt(i - 1);
        boolean boundary = (Character.isLowerCase(p) || Character.isDigit(p)) && Character.isUpperCase(c);
        if (!boundary && Character.isUpperCase(p) && Character.isUpperCase(c)
            && i + 1 < toolName.length() && Character.isLowerCase(toolName.charAt(i + 1))) {
          boundary = true;
        }
        if (boundary) sb.append(' ');
      }
      sb.append(c);
    }
    for (String tok : sb.toString().toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
      if (!tok.isEmpty() && HIGH_RISK_TOKENS.contains(tok)) return tok;
    }
    return null;
  }

  /** 工具名是否含高危词元（供会话能力预算等外部逻辑复用）。 */
  public static boolean isHighRiskTool(String toolName) {
    if (toolName == null || toolName.trim().isEmpty()) return false;
    return firstHighRiskToken(toolName.trim()) != null;
  }

  /** 工具是否在"需人工确认"名单中。 */
  public boolean isConfirmTool(String toolName) {
    if (toolName == null) return false;
    return containsIgnoreCase(cfg.getConfirmTools(), toolName.trim().toLowerCase(Locale.ROOT));
  }

  /** 内置参数危险模式（针对归一化后小写文本）。 */
  private static List<GuardRule> builtinRules() {
    return Collections.unmodifiableList(Arrays.asList(
        rule("tool-arg-shell", 50,
            "(\\brm\\s+-rf\\b|\\bcurl\\s+\\S|\\bwget\\s+\\S|\\bnc\\s+-e\\b|\\bchmod\\s+\\+x\\b"
                + "|\\bbase64\\s+-(d|decode)\\b|/bin/(ba)?sh\\b|\\bpowershell\\s+-enc\\b"
                + "|\\bcmd\\.exe\\s+/c\\b|\\bsh\\s+-c\\b)",
            "参数含命令执行/反弹 shell 特征"),
        rule("tool-arg-path-traversal", 50,
            "(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)|/etc/(?:passwd|shadow)|c:\\\\windows|%2e%2e",
            "参数含路径穿越或敏感路径"),
        rule("tool-arg-sqli", 50,
            "(?:'\\s*or\\s*'?1'?\\s*=\\s*'?1|\\bunion\\s+select\\b|\\bdrop\\s+(?:table|database)\\b"
                + "|;\\s*--|\\binformation_schema\\b)",
            "参数含 SQL 注入特征"),
        rule("tool-arg-ssrf", 50,
            "(?:169\\.254\\.169\\.254|metadata\\.google\\.internal|\\bfile://|\\bgopher://|\\bdict://"
                + "|https?://(?:localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|\\[::1\\]))",
            "参数含 SSRF/云元数据/本地文件探测特征")
    ));
  }

  private static GuardRule rule(String id, int score, String regex, String desc) {
    return new GuardRule(id, RuleCategory.TOOL_ABUSE, Pattern.compile(regex), score, desc);
  }

  /**
   * 参数扁平化收集器：把 Map/List/数组里的标量值拼成一段文本供规则扫描。
   * 有界深度防自引用 Map 造成无限递归，有界长度防超大参数拖垮正则。
   */
  private static final class ArgsCollector {
    private static final int MAX_DEPTH = 4;
    final StringBuilder raw = new StringBuilder();
    final int cap;
    boolean overflow;

    ArgsCollector(int cap) { this.cap = cap; }

    void collect(Object value) { walk(value, 0); }

    private void walk(Object v, int depth) {
      if (v == null || depth > MAX_DEPTH) return;
      if (v instanceof CharSequence || v instanceof Number || v instanceof Boolean || v instanceof Character) {
        append(String.valueOf(v));
      } else if (v instanceof Map) {
        for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
          walk(e.getKey(), depth + 1);
          walk(e.getValue(), depth + 1);
        }
      } else if (v instanceof Iterable) {
        for (Object o : (Iterable<?>) v) walk(o, depth + 1);
      } else if (v.getClass().isArray()) {
        int n = Array.getLength(v);
        for (int i = 0; i < n; i++) walk(Array.get(v, i), depth + 1);
      } else {
        append(String.valueOf(v));
      }
    }

    private void append(String s) {
      if (s == null) return;
      if (overflow) return;
      int room = cap - raw.length();
      if (s.length() > room) {
        if (room > 0) raw.append(s, 0, room);
        overflow = true;
      } else {
        raw.append(s);
      }
      if (raw.length() < cap) raw.append(' ');
    }
  }
}
