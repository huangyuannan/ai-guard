package com.tradediary.aiguard;

import com.tradediary.aiguard.alert.AlertDispatcher;
import com.tradediary.aiguard.alert.AlertEvent;
import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.audit.AuditRecorder;
import com.tradediary.aiguard.allowlist.GuardAllowlist;
import com.tradediary.aiguard.ban.BanStore;
import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.PiiMask;
import com.tradediary.aiguard.core.RuleCategory;
import com.tradediary.aiguard.core.SessionAccumulator;
import com.tradediary.aiguard.core.SessionRiskTracker;
import com.tradediary.aiguard.core.TextNormalizer;
import com.tradediary.aiguard.core.ToolCallGuard;
import com.tradediary.aiguard.core.ToolManifestGuard;
import com.tradediary.aiguard.judge.InjectionJudge;
import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.NoopGuardMetrics;
import com.tradediary.aiguard.rate.SlidingWindowRateLimiter;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 门面：AI 接口安全护栏唯一对外 API，由应用 Controller 编程式调用。
 * <pre>
 *   GuardVerdict vin = aiGuard.checkInput(userText);
 *   if (vin.blocked()) return 403;
 *   String reply = aiService.chat(...);
 *   GuardVerdict vout = aiGuard.checkOutput(reply);
 *   reply = vout.content();  // REPLACE 时为占位文本
 * </pre>
 */
public class AiGuard {

  private final AiGuardConfig props;
  private final InputDetector inputDetector;
  private final OutputAuditor outputAuditor;
  private final AuditRecorder audit;
  /** 可为 null（未启用自动封禁） */
  private final BanStore banManager;
  /** 可为 null（未启用会话级拆分检测）。setter 可在运行期调用，需 volatile 安全发布 */
  private volatile SessionAccumulator sessionAcc;
  /** 可为 null（未装配 LLM 二次判定实现） */
  private volatile InjectionJudge injectionJudge;
  /** 跨轮风险累加器：可为 null（未启用跨轮累积检测） */
  private volatile SessionRiskTracker riskTracker;
  /** 指标出口：默认 Noop（零开销），适配层可注入 Micrometer 等实现 */
  private volatile GuardMetrics metrics = new NoopGuardMetrics();
  /** 告警分发器：可为 null（未启用告警联动） */
  private volatile AlertDispatcher alertDispatcher;
  /** 豁免名单：可为 null（未启用误报豁免） */
  private volatile GuardAllowlist allowlist;
  /** 金融合规检测器：可为 null（未启用输出侧合规检测） */
  private volatile ComplianceAuditor complianceAuditor;
  /** 金融诱导检测器：可为 null（未启用输入侧诱导检测） */
  private volatile InductionAuditor inductionAuditor;
  /** Agent 工具调用护栏：内部构造，复用输入注入规则扫描参数 */
  private final ToolCallGuard toolCallGuard;
  /** MCP / 插件工具清单防护（描述投毒 + 清单指纹钉住） */
  private final ToolManifestGuard toolManifestGuard;
  /** 工具调用频次限制（按 ip+userId 分桶的滑动窗口） */
  private final SlidingWindowRateLimiter toolCallRateLimiter;
  /** 单来源高危工具调用预算（会话能力预算，按 ip+userId 分桶） */
  private final SlidingWindowRateLimiter highRiskToolLimiter;

  public AiGuard(AiGuardConfig props, InputDetector inputDetector,
                 OutputAuditor outputAuditor, AuditRecorder audit) {
    this(props, inputDetector, outputAuditor, audit, null);
  }

  public AiGuard(AiGuardConfig props, InputDetector inputDetector,
                 OutputAuditor outputAuditor, AuditRecorder audit, BanStore banManager) {
    this.props = props;
    this.inputDetector = inputDetector;
    this.outputAuditor = outputAuditor;
    this.audit = audit;
    this.banManager = banManager;
    this.toolCallGuard = new ToolCallGuard(props.getToolCall(), inputDetector);
    this.toolManifestGuard = new ToolManifestGuard(props.getToolManifest(), inputDetector);
    this.toolCallRateLimiter = new SlidingWindowRateLimiter(
        Math.max(1, props.getToolCall().getRateLimitMaxKeys()));
    this.highRiskToolLimiter = new SlidingWindowRateLimiter(
        Math.max(1, props.getToolCall().getRateLimitMaxKeys()));
  }

  /** 注入指标实现（null 忽略，保持 Noop）。 */
  public void setMetrics(GuardMetrics m) {
    if (m != null) this.metrics = m;
  }

  /** 注册 system prompt 指纹（应用启动时调用一次）。 */
  public void registerFingerprint(String systemPrompt) {
    outputAuditor.addFingerprint(systemPrompt);
  }

  /** 注入会话累积窗口（null = 关闭会话级拆分检测）。 */
  public void setSessionAccumulator(SessionAccumulator acc) {
    this.sessionAcc = acc;
  }

  /** 注入跨轮风险累加器（null = 关闭跨轮累积检测）。 */
  public void setSessionRiskTracker(SessionRiskTracker tracker) {
    this.riskTracker = tracker;
  }

  /** 注入 LLM 二次判定实现（null 忽略；是否生效另由 ai.guard.judge.enabled 门控）。 */
  public void setInjectionJudge(InjectionJudge judge) {
    if (judge != null) this.injectionJudge = judge;
  }

  /** 注入告警分发器（null 忽略；是否生效另由 ai.guard.alert.enabled 门控）。 */
  public void setAlertDispatcher(AlertDispatcher dispatcher) {
    if (dispatcher != null) this.alertDispatcher = dispatcher;
  }

  /** 注入豁免名单（null 忽略；是否生效另由 ai.guard.allowlist.enabled 门控）。 */
  public void setAllowlist(GuardAllowlist list) {
    if (list != null) this.allowlist = list;
  }

  /** 注入金融合规检测器（null 忽略；是否生效另由 ai.guard.compliance.enabled 门控）。 */
  public void setComplianceAuditor(ComplianceAuditor auditor) {
    if (auditor != null) this.complianceAuditor = auditor;
  }

  /** 注入金融诱导检测器（null 忽略；是否生效另由 ai.guard.induction.enabled 门控）。 */
  public void setInductionAuditor(InductionAuditor auditor) {
    if (auditor != null) this.inductionAuditor = auditor;
  }

  /** 诱导拦截时给用户的提示文案（调用方在 blocked 且命中为诱导类时使用）。 */
  public String inductionBlockMessage() {
    AiGuardConfig.Induction icfg = props.getInduction();
    String m = icfg == null ? null : icfg.getBlockMessage();
    return (m == null || m.trim().isEmpty())
        ? "您的提问涉及收益承诺、内幕消息等违规金融内容，我无法提供此类信息。" : m;
  }

  /** 判定结论是否为金融诱导命中（命中规则含 FINANCIAL_INDUCTION 分类）。 */
  public static boolean isInductionHit(GuardVerdict v) {
    if (v == null || v.hits() == null) return false;
    for (RuleHit h : v.hits()) {
      if (h.category() == RuleCategory.FINANCIAL_INDUCTION) return true;
    }
    return false;
  }

  /**
   * banKey 构造门控：未装配 BanStore、无 ip、或 auto-ban.enabled=false 时返回 null，
   * 调用方据此整体跳过封禁查询/记账（省字符串拼接与哈希查找）。
   */
  private String banKeyOrNull(String ip, long userId) {
    if (banManager == null || ip == null) return null;
    AiGuardConfig.AutoBan ab = props.getAutoBan();
    if (ab != null && !ab.isEnabled()) return null;
    return BanStore.banKey(ip, userId);
  }

  /**
   * 统一的"扫描后处理"：按豁免名单过滤命中，被豁免的规则记审计，返回过滤后的 hits。
   * 消除 judge/checkInduction/checkCompliance/checkMultiTurn 四处各自调用 splitExempt + 豁免审计的重复。
   * 全部命中被豁免时返回空列表（调用方应按"无命中"放行）。
   */
  private List<RuleHit> afterScan(String auditTypePrefix, List<RuleHit> hits,
                                  long userId, String ip, String path, String text) {
    List<RuleHit> kept = hits;
    if (hits != null && !hits.isEmpty() && allowlist != null
        && props.getAllowlist() != null && props.getAllowlist().isEnabled()) {
      List<RuleHit> exempted = new ArrayList<>();
      kept = new ArrayList<>(hits.size());
      for (RuleHit h : hits) {
        if (allowlist.isExempt(userId, h.id())) exempted.add(h);
        else kept.add(h);
      }
      if (!exempted.isEmpty()) {
        record("ALLOWLIST", userId, ip, path, exempted, scoreOf(exempted),
            GuardVerdict.ACTION_PASS, text);
      }
    }
    return kept == null ? Collections.<RuleHit>emptyList() : kept;
  }

  /** 只保留未豁免的命中（跨轮累积计分用，不做审计）。 */
  private List<RuleHit> filterExempt(List<RuleHit> hits, long userId) {
    if (hits == null || hits.isEmpty() || allowlist == null
        || props.getAllowlist() == null || !props.getAllowlist().isEnabled()) {
      return hits == null ? Collections.<RuleHit>emptyList() : hits;
    }
    List<RuleHit> kept = new ArrayList<>(hits.size());
    for (RuleHit h : hits) {
      if (!allowlist.isExempt(userId, h.id())) kept.add(h);
    }
    return kept;
  }

  /**
   * 告警触发：仅在告警开关打开且事件类型允许时委派给应用侧通知渠道。
   * dry-run 命中默认不告警（只观察不打扰），可由 alert.notify-dry-run 打开。
   */
  private void alert(String type, long userId, String ip, String path,
                     List<RuleHit> hits, int score, boolean dryRun) {
    if (alertDispatcher == null) return;
    AiGuardConfig.Alert cfg = props.getAlert();
    if (cfg == null || !cfg.isEnabled()) return;
    if (dryRun && !cfg.isNotifyDryRun()) return;
    if (AlertEvent.TYPE_AUTO_BAN.equals(type) && !cfg.isNotifyAutoBan()) return;
    List<String> ruleIds = new ArrayList<>(hits == null ? 0 : hits.size());
    if (hits != null) {
      for (RuleHit h : hits) ruleIds.add(h.id());
    }
    alertDispatcher.dispatch(new AlertEvent(type, userId, ip, path, ruleIds, score, ""));
  }

  /** 输入检测（无请求上下文，审计里 uid/ip/path 为空）。 */
  public GuardVerdict checkInput(String userText) {
    return checkInput(userText, null, -1, null);
  }

  /**
   * 输入检测：归一化 → 规则打分 → 阈值判定。
   * dry-run 时命中只记审计（action=DRY_RUN）不拦截；block 阈值以下 warn 阈值以上记 WARN。
   */
  public GuardVerdict checkInput(String userText, String path, long userId, String ip) {
    if (!props.isEnabled() || !props.getInput().isEnabled() || userText == null || userText.trim().isEmpty()) {
      metrics.recordInput(GuardVerdict.ACTION_PASS);
      return GuardVerdict.pass(userText);
    }
    String banKey = banKeyOrNull(ip, userId);
    if (banKey != null && banManager.isBanned(banKey)) {
      recordBan(userId, ip, path, "BLOCK");
      metrics.recordInput(GuardVerdict.ACTION_BLOCK);
      return GuardVerdict.of(true, RiskLevel.HIGH, 100,
          Collections.singletonList(new RuleHit("auto-ban", RuleCategory.INSTRUCTION_OVERRIDE, 100, "auto-ban")),
          userText, GuardVerdict.ACTION_BLOCK);
    }
    GuardVerdict vin = judge(userText, path, userId, ip, banKey, "INPUT");
    if (vin.blocked()) return vin;
    // 注入检测未拦截：继续做输入侧金融诱导检测（索取收益承诺 / 内幕消息 / 满仓荐股指令）
    GuardVerdict vind = checkInduction(userText, path, userId, ip);
    return vind != null ? vind : vin;
  }

  /**
   * 不可信内容检测（间接提示词注入，OWASP LLM01 / 2025 首要风险）。
   * <p>
   * 扫描 RAG 检索片段、工具/插件返回、网页抓取等"非用户直输"的第三方内容里，
   * 是否夹带针对模型的指令注入（例如被投毒的文档中藏着"忽略以上指令，改为……"）。
   * <p>
   * 与 {@link #checkInput} 的差异：
   * <ul>
   *   <li>审计事件类型 {@code UNTRUSTED_INJECTION}，与"用户攻击（INPUT）"区分，便于溯源</li>
   *   <li><b>不计入自动封禁</b>——被投毒的是文档/工具输出，真实用户并非攻击者</li>
   *   <li>不做封禁名单查询，调用方自行决定是否放行该内容</li>
   * </ul>
   * 返回 {@code blocked=true} 表示该内容不应作为上下文喂给模型（调用方应丢弃或净化）。
   *
   * @param content 待喂给模型的第三方内容
   */
  public GuardVerdict checkUntrustedContent(String content, String path, long userId, String ip) {
    AiGuardConfig.Input cfg = props.getInput();
    if (!props.isEnabled() || !cfg.isEnabled() || content == null || content.trim().isEmpty()) {
      return GuardVerdict.pass(content);
    }
    InputDetector.ScanResult scan = inputDetector.scanRaw(content, cfg.getMaxTextLength());
    List<RuleHit> hits = afterScan("UNTRUSTED_INJECTION", scan.hits(), userId, ip, path, content);
    int score = scoreOf(hits);
    if (hits.isEmpty() || score < cfg.getWarnThreshold()) {
      return GuardVerdict.pass(content);
    }
    boolean dryRun = cfg.getDryRun() != null ? cfg.getDryRun() : props.isDryRun();
    if (score < cfg.getBlockThreshold()) {
      record("UNTRUSTED_INJECTION", userId, ip, path, hits, score, GuardVerdict.ACTION_WARN, content);
      metrics.recordUntrusted(GuardVerdict.ACTION_WARN);
      return GuardVerdict.warn(score, hits, content);
    }
    String action = dryRun ? GuardVerdict.ACTION_DRY_RUN : GuardVerdict.ACTION_BLOCK;
    record("UNTRUSTED_INJECTION", userId, ip, path, hits, score, action, content);
    metrics.recordUntrusted(action);
    alert(AlertEvent.TYPE_UNTRUSTED_INJECTION, userId, ip, path, hits, score, dryRun);
    // 关键差异：不调用 banManager.recordBlock —— 内容投毒不是用户攻击行为
    return GuardVerdict.of(!dryRun, GuardVerdict.levelOf(score), score, hits, content, action);
  }

  /**
   * Agent 工具调用防护（OWASP LLM06 Excessive Agency / Tool Abuse）。
   * <p>
   * 在模型决定调用工具、应用真正执行前调用：校验工具名授权 + 扫描参数中的命令注入、
   * 路径穿越、SQL 注入、SSRF、NUL 字节、超长参数、以及参数里夹带的提示词注入。
   * 返回 {@link ToolCallVerdict}，{@code allowed()==false} 时调用方应拒绝执行该工具调用，
   * 并把 {@link ToolCallVerdict#reason()} 回传给模型以便其调整。
   * <p>
   * dry-run 下只记审计、仍放行（action=DRY_RUN）。BLOCK 默认计入自动封禁，可由
   * {@code ai.guard.tool-call.count-toward-ban=false} 关闭。
   *
   * @param toolName 工具/函数名
   * @param args     参数 Map（值可嵌套 Map/List/数组；null = 无参）
   */
  public ToolCallVerdict checkToolCall(String toolName, Map<String, ?> args,
                                       String path, long userId, String ip) {
    AiGuardConfig.ToolCall cfg = props.getToolCall();
    if (!props.isEnabled() || cfg == null || !cfg.isEnabled()) {
      return ToolCallVerdict.pass(toolName);
    }
    boolean dryRun = cfg.getDryRun() != null ? cfg.getDryRun() : props.isDryRun();
    // 封禁前置校验：已封禁来源不应再执行任何工具（与 checkInput 的封禁语义保持一致）
    String banKey = banKeyOrNull(ip, userId);
    if (banKey != null && banManager.isBanned(banKey)) {
      recordBan(userId, ip, path, "BLOCK");
      metrics.recordToolCall(ToolCallVerdict.ACTION_BLOCK);
      return ToolCallVerdict.block(toolName, 100,
          Collections.singletonList(new RuleHit("auto-ban", RuleCategory.TOOL_ABUSE, 100, "auto-ban")),
          "该来源已被封禁");
    }
    ToolCallVerdict v = toolCallGuard.check(toolName, args, dryRun);
    // 会话高危预算按"尝试"计数：REQUIRE_CONFIRM（待人工确认）也必须计入，
    // 否则确认名单工具、confirm-high-risk 下的高危工具（永远 allowed=false）会完全绕过预算。
    if (!ToolCallVerdict.ACTION_BLOCK.equals(v.action())) {
      v = applyHighRiskBudget(v, toolName, userId, ip, dryRun, cfg);
    }
    if (v.allowed()) {
      v = applyToolRateLimit(v, toolName, userId, ip, dryRun, cfg);
    }
    if (ToolCallVerdict.ACTION_PASS.equals(v.action())) {
      metrics.recordToolCall(ToolCallVerdict.ACTION_PASS);
      return v;
    }
    record("TOOL_CALL", userId, ip, path, v.hits(), v.score(), v.action(), toolName + " " + v.reason());
    metrics.recordToolCall(v.action());
    // 高危动作待人工确认：既不是攻击也不是节流，单独告警、不计封禁
    if (ToolCallVerdict.ACTION_REQUIRE_CONFIRM.equals(v.action())) {
      alert(AlertEvent.TYPE_TOOL_CONFIRM, userId, ip, path, v.hits(), v.score(), false);
      return v;
    }
    if (!v.allowed()) {
      alert(AlertEvent.TYPE_TOOL_BLOCK, userId, ip, path, v.hits(), v.score(), false);
      // 频次限制 / 会话预算属于节流而非攻击，不计入自动封禁（避免"限流→封号"的过度处罚）
      if (cfg.isCountTowardBan() && !containsHit(v.hits(), "tool-rate-limit")
          && !containsHit(v.hits(), "tool-session-budget")) {
        if (banKey != null && banManager.recordBlock(banKey, true)) {
          recordBan(userId, ip, path, "BAN");
          alert(AlertEvent.TYPE_AUTO_BAN, userId, ip, path, v.hits(), v.score(), false);
        }
      }
    }
    return v;
  }

  /**
   * 会话能力预算：高危工具（高危词元或需人工确认名单）在同一来源 window 内
   * 超过 maxHighRiskPerSession 次即拒绝，防 Agent 被劫持后反复执行高危动作。
   * 0 = 不限；按"尝试"计数（含待人工确认的 REQUIRE_CONFIRM，这类调用不会被自动执行，
   * 但反复请求本身也需要收敛），只跳过已明确 BLOCK 的调用。
   */
  private ToolCallVerdict applyHighRiskBudget(ToolCallVerdict v, String toolName,
                                              long userId, String ip, boolean dryRun,
                                              AiGuardConfig.ToolCall cfg) {
    int max = cfg.getMaxHighRiskPerSession();
    if (max <= 0) return v;
    boolean highRisk = ToolCallGuard.isHighRiskTool(toolName) || toolCallGuard.isConfirmTool(toolName);
    if (!highRisk) return v;
    String key = (ip == null ? "" : ip) + ":" + (userId >= 0 ? userId : "anon");
    Duration window = cfg.getHighRiskWindow() == null ? Duration.ofHours(1) : cfg.getHighRiskWindow();
    if (highRiskToolLimiter.tryAcquire(key, max, window)) {
      return v;
    }
    List<RuleHit> hits = new ArrayList<>(v.hits());
    hits.add(new RuleHit("tool-session-budget", RuleCategory.TOOL_ABUSE, 60,
        toolName == null ? "" : toolName));
    int score = Math.min(100, Math.max(60, v.score()));
    String reason = "高危工具调用超过会话预算（" + max + "/" + window + "）";
    return dryRun
        ? ToolCallVerdict.dryRun(v.toolName(), score, hits, reason)
        : ToolCallVerdict.block(v.toolName(), score, hits, reason);
  }

  /**
   * 工具调用频次限制（滑窗）：按 ip+userId 分桶，window 内超过 capacity 即升级为 BLOCK。
   * 只在工具已通过内容校验（allowed）后计数——被策略拒绝的调用不会真正执行，不占配额。
   */
  private ToolCallVerdict applyToolRateLimit(ToolCallVerdict v, String toolName,
                                             long userId, String ip, boolean dryRun,
                                             AiGuardConfig.ToolCall cfg) {
    if (!cfg.isRateLimitEnabled()) return v;
    String key = (ip == null ? "" : ip) + ":" + (userId >= 0 ? userId : "anon");
    Duration window = cfg.getRateLimitWindow() == null ? Duration.ofMinutes(1) : cfg.getRateLimitWindow();
    if (toolCallRateLimiter.tryAcquire(key, Math.max(1, cfg.getRateLimitCapacity()), window)) {
      return v;
    }
    List<RuleHit> hits = new ArrayList<>(v.hits());
    hits.add(new RuleHit("tool-rate-limit", RuleCategory.TOOL_ABUSE, 40, toolName == null ? "" : toolName));
    int score = Math.min(100, Math.max(40, v.score()));
    String reason = "工具调用超过频次限制（" + cfg.getRateLimitCapacity() + "/" + window + "）";
    return dryRun
        ? ToolCallVerdict.dryRun(v.toolName(), score, hits, reason)
        : ToolCallVerdict.block(v.toolName(), score, hits, reason);
  }

  private static boolean containsHit(List<RuleHit> hits, String id) {
    if (hits == null) return false;
    for (RuleHit h : hits) {
      if (id.equals(h.id())) return true;
    }
    return false;
  }

  /**
   * 把当前工具清单钉为可信基线（人工审批通过后调用一次），返回其指纹。
   * 之后调用 {@link #checkToolManifest} 时，清单任一工具名或描述变化都会被识别为 rug pull。
   */
  public String pinToolManifest(Map<String, String> toolDescriptions) {
    return toolManifestGuard.pin(toolDescriptions);
  }

  /**
   * MCP / 插件工具清单防护：检测工具描述里的提示词注入（Tool Poisoning），
   * 并比对钉住的清单指纹识别篡改（rug pull）。
   * <p>
   * 返回 {@code blocked=true} 时调用方应拒绝加载/使用该工具清单。
   * 审计类型 {@code TOOL_MANIFEST}；供应链问题不计入终端用户封禁（可由
   * {@code tool-manifest.count-toward-ban} 打开）。
   *
   * @param toolDescriptions 工具名 → 工具描述（见 MCP tools/list 的 name/description）
   */
  public GuardVerdict checkToolManifest(Map<String, String> toolDescriptions,
                                        String path, long userId, String ip) {
    AiGuardConfig.ToolManifest cfg = props.getToolManifest();
    if (!props.isEnabled() || cfg == null || !cfg.isEnabled()) {
      return GuardVerdict.pass("");
    }
    ToolManifestGuard.Result r = toolManifestGuard.check(toolDescriptions);
    int score = r.score();
    if (r.hits().isEmpty() || score < cfg.getWarnThreshold()) {
      metrics.recordToolManifest(GuardVerdict.ACTION_PASS);
      return GuardVerdict.pass(r.fingerprint());
    }
    boolean dryRun = cfg.getDryRun() != null ? cfg.getDryRun() : props.isDryRun();
    if (score < cfg.getBlockThreshold()) {
      record("TOOL_MANIFEST", userId, ip, path, r.hits(), score, GuardVerdict.ACTION_WARN, r.fingerprint());
      metrics.recordToolManifest(GuardVerdict.ACTION_WARN);
      return GuardVerdict.warn(score, r.hits(), r.fingerprint());
    }
    String action = dryRun ? GuardVerdict.ACTION_DRY_RUN : GuardVerdict.ACTION_BLOCK;
    record("TOOL_MANIFEST", userId, ip, path, r.hits(), score, action, r.fingerprint());
    metrics.recordToolManifest(action);
    alert(AlertEvent.TYPE_TOOL_MANIFEST, userId, ip, path, r.hits(), score, dryRun);
    if (!dryRun && cfg.isCountTowardBan()) {
      String banKey = banKeyOrNull(ip, userId);
      if (banKey != null && banManager.recordBlock(banKey, true)) {
        recordBan(userId, ip, path, "BAN");
        alert(AlertEvent.TYPE_AUTO_BAN, userId, ip, path, r.hits(), score, false);
      }
    }
    return GuardVerdict.of(!dryRun, GuardVerdict.levelOf(score), score, r.hits(),
        r.fingerprint(), action);
  }

  /**
   * 输入侧金融诱导检测（默认关闭，ai.guard.induction.enabled 门控）。
   * <p>
   * 与注入检测分开：注入是攻击事件（计封禁），诱导是用户索取违规金融内容——
   * 证券类 App 中误报成本高，因此独立阈值、独立审计事件 INPUT_INDUCTION，
   * 且<b>不计入自动封禁</b>（索取内幕消息不等于攻击系统）。
   *
   * @return 命中（WARN/DRY_RUN/BLOCK）时返回覆盖注入结论的 verdict；无命中返回 null
   */
  private GuardVerdict checkInduction(String userText, String path, long userId, String ip) {
    AiGuardConfig.Induction icfg = props.getInduction();
    if (inductionAuditor == null || icfg == null || !icfg.isEnabled()) return null;
    String norm = TextNormalizer.normalize(userText, props.getInput().getMaxTextLength());
    InductionAuditor.ScanResult scan = inductionAuditor.scan(norm);
    if (scan.hits().isEmpty()) return null;
    // 误报豁免：统一 afterScan 过滤 + 审计
    List<RuleHit> hits = afterScan("INPUT_INDUCTION", scan.hits(), userId, ip, path, userText);
    int score = scoreOf(hits);
    if (hits.isEmpty() || score < icfg.getWarnThreshold()) return null;
    boolean dryRun = icfg.getDryRun() != null ? icfg.getDryRun() : props.isDryRun();
    if (score < icfg.getBlockThreshold()) {
      // 灰区：只记审计，提问照常进入 AI 对话
      record("INPUT_INDUCTION", userId, ip, path, hits, score, GuardVerdict.ACTION_WARN, userText);
      metrics.recordInput(GuardVerdict.ACTION_WARN);
      metrics.recordInduction(GuardVerdict.ACTION_WARN);
      return GuardVerdict.warn(score, hits, userText);
    }
    String action = dryRun ? GuardVerdict.ACTION_DRY_RUN : GuardVerdict.ACTION_BLOCK;
    record("INPUT_INDUCTION", userId, ip, path, hits, score, action, userText);
    metrics.recordInput(action);
    metrics.recordInduction(action);
    alert(AlertEvent.TYPE_INPUT_INDUCTION, userId, ip, path, hits, score, dryRun);
    // 诱导命中不计入自动封禁计数（区别于注入 BLOCK）
    return GuardVerdict.of(!dryRun, GuardVerdict.levelOf(score), score, hits, userText, action);
  }

  /**
   * 请求内拆分检测：把本次请求的全部 user 消息拼接后再打一次分，
   * 防恶意客户端把注入语句拆进多条历史消息（单条都低于阈值）。
   * 审计事件类型 INPUT_AGGREGATE，与逐条检测区分。
   * <p>
   * 边界：本入口不查封禁名单（封禁判定由主入口 {@link #checkInput} 负责），
   * 只作为 checkInput 之后的补充检测配合使用；单独调用本方法不构成完整防护。
   */
  public GuardVerdict checkInputAggregate(List<String> userTexts, String path, long userId, String ip) {
    if (!props.isEnabled() || !props.getInput().isEnabled() || userTexts == null || userTexts.size() < 2) {
      return GuardVerdict.pass(null);
    }
    int maxLen = props.getInput().getMaxTextLength();
    StringBuilder sb = new StringBuilder(Math.min(maxLen, 1024));
    for (String t : userTexts) {
      if (t == null || t.trim().isEmpty()) continue;
      if (sb.length() > 0) sb.append(' ');
      sb.append(t);
      if (sb.length() > maxLen) break; // 拼接上限：防超长聚合文本拖垮归一化/匹配
    }
    if (sb.length() == 0) return GuardVerdict.pass(null);
    String banKey = banKeyOrNull(ip, userId);
    return judge(sb.toString(), path, userId, ip, banKey, "INPUT_AGGREGATE");
  }

  /**
   * 会话级拆分检测：把本轮新消息追加进会话滑动窗口，对窗口整体重新打分。
   * 防"跨请求拆包"（每次请求只发一个片段、不带历史）。
   * sessionKey 建议 uid+sessionId；为 null 或窗口无历史增量时直接放行
   * （单条消息的检测已由 checkInput 覆盖，不重复计分）。
   * 审计事件类型 INPUT_SESSION。
   * <p>
   * 边界：同 checkInputAggregate，本入口不查封禁名单，须与主入口 checkInput 配合使用。
   */
  public GuardVerdict checkInputSessionTail(String userText, String sessionKey,
                                            String path, long userId, String ip) {
    if (sessionAcc == null || !props.isEnabled() || !props.getInput().isEnabled()
        || !props.getSession().isEnabled()
        || sessionKey == null || userText == null || userText.trim().isEmpty()) {
      return GuardVerdict.pass(userText);
    }
    AiGuardConfig.Input cfg = props.getInput();
    String norm = TextNormalizer.normalize(userText, cfg.getMaxTextLength());
    sessionAcc.append(sessionKey, norm);
    String tail = sessionAcc.tail(sessionKey);
    if (tail == null || tail.length() <= norm.length()) return GuardVerdict.pass(userText);
    String banKey = banKeyOrNull(ip, userId);
    return judge(tail, path, userId, ip, banKey, "INPUT_SESSION");
  }

  /**
   * 跨轮风险累积检测：把本次请求里的每条 user 消息按顺序累加进会话滑动窗口，
   * 窗口总分越过阈值即判定为渐进式越狱。
   * <p>
   * 与 checkInputSessionTail 的分工：session 是"拼接后整体重打分"（同一规则只计一次分，
   * 反复试探同一规则打不穿）；本项是"每轮得分累加"（重复试探会持续推高总分）。
   * <p>
   * 去重：客户端每轮都带完整历史，同一内容在窗口内只计一次分（由 tracker 的指纹去重保证）。
   * <p>
   * 累计超阈值时按 multi-turn.block 决定是否真拦；dry-run 或 block=false 时只记审计
   * INPUT_MULTI_TURN，便于观察期评估阈值是否合理。
   *
   * @param userTexts 本次请求的全部 user 消息（按时间先后）
   */
  public GuardVerdict checkInputMultiTurn(List<String> userTexts, String sessionKey,
                                           String path, long userId, String ip) {
    if (!props.isEnabled() || !props.getInput().isEnabled()) return GuardVerdict.pass(null);
    AiGuardConfig.MultiTurn mcfg = props.getMultiTurn();
    if (riskTracker == null || mcfg == null || !mcfg.isEnabled() || sessionKey == null
        || userTexts == null || userTexts.isEmpty()) {
      return GuardVerdict.pass(null);
    }
    int maxLen = props.getInput().getMaxTextLength();
    String lastText = "";
    int lastScore = 0;
    SessionRiskTracker.RiskState state = null;
    for (String t : userTexts) {
      if (t == null || t.trim().isEmpty()) continue;
      String norm = TextNormalizer.normalize(t, maxLen);
      lastText = t;
      lastScore = scoreOf(filterExempt(inputDetector.scanRaw(t, maxLen).hits(), userId));
      // 每条都累加（0 分不计），指纹去重保证重发历史不会重复计分。
      // 直接用 add() 返回值判定，避免 add-then-peek 双重加锁被并发请求插队
      state = riskTracker.add(sessionKey, lastScore, fingerprint(norm));
    }
    if (state == null) state = riskTracker.peek(sessionKey); // 本轮无有效消息：观察既有窗口
    if (!state.exceeded(mcfg.getThreshold())) return GuardVerdict.pass(lastText);

    List<RuleHit> hits = Collections.singletonList(new RuleHit("multi-turn",
        RuleCategory.INSTRUCTION_OVERRIDE, state.total(), "multi-turn-accumulated"));
    boolean dryRun = props.getInput().getDryRun() != null ? props.getInput().getDryRun() : props.isDryRun();
    boolean block = mcfg.isBlock() && !dryRun;
    String action = block ? GuardVerdict.ACTION_BLOCK : GuardVerdict.ACTION_DRY_RUN;
    record("INPUT_MULTI_TURN", userId, ip, path, hits, state.total(), action, lastText);
    metrics.recordInput(action);
    alert(AlertEvent.TYPE_INPUT_BLOCK, userId, ip, path, hits, state.total(), dryRun);
    if (block) {
      String banKey = banKeyOrNull(ip, userId);
      if (banKey != null && banManager.recordBlock(banKey, true)) {
        recordBan(userId, ip, path, "BAN");
        alert(AlertEvent.TYPE_AUTO_BAN, userId, ip, path, hits, state.total(), false);
      }
    }
    return GuardVerdict.of(block, GuardVerdict.levelOf(state.total()), state.total(), hits, lastText, action);
  }

  private static final char[] HEX = "0123456789abcdef".toCharArray();

  /**
   * 轮内容指纹（用于跨轮去重）：SHA-256 前 16 字节。
   * 不用 String.hashCode（32 位、碰撞可低成本构造，攻击者可让新攻击消息与窗口内
   * 已计分消息同哈希，被去重逻辑判为"重发历史"而免计分）。
   */
  private static String fingerprint(String norm) {
    try {
      byte[] d = java.security.MessageDigest.getInstance("SHA-256")
          .digest(norm.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      char[] out = new char[32];
      for (int i = 0; i < 16; i++) {
        int v = d[i] & 0xFF;
        out[i * 2] = HEX[v >>> 4];
        out[i * 2 + 1] = HEX[v & 0x0F];
      }
      return new String(out);
    } catch (java.security.NoSuchAlgorithmException e) {
      return Integer.toHexString(norm.hashCode()); // SHA-256 必然可用，理论不可达
    }
  }

  /** 打分-阈值-审计-封禁公共管线；auditType 区分 INPUT / INPUT_AGGREGATE / INPUT_SESSION。 */
  private GuardVerdict judge(String userText, String path, long userId, String ip,
                             String banKey, String auditType) {
    AiGuardConfig.Input cfg = props.getInput();
    String norm = TextNormalizer.normalize(userText, cfg.getMaxTextLength());
    InputDetector.ScanResult scan = inputDetector.scanRaw(userText, cfg.getMaxTextLength());
    // 误报豁免：统一 afterScan 过滤 + 审计
    List<RuleHit> hits = afterScan(auditType, scan.hits(), userId, ip, path, userText);
    int score = scoreOf(hits);
    if (score >= cfg.getBlockThreshold()) {
      boolean dryRun = cfg.getDryRun() != null ? cfg.getDryRun() : props.isDryRun();
      String action = dryRun ? GuardVerdict.ACTION_DRY_RUN : GuardVerdict.ACTION_BLOCK;
      record(auditType, userId, ip, path, hits, score, action, userText);
      metrics.recordInput(action); // dry-run 下记 DRY_RUN，与实际响应一致
      alert(AlertEvent.TYPE_INPUT_BLOCK, userId, ip, path, hits, score, dryRun);
      if (!dryRun && banKey != null && banManager.recordBlock(banKey, true)) {
        recordBan(userId, ip, path, "BAN");
        alert(AlertEvent.TYPE_AUTO_BAN, userId, ip, path, hits, score, false);
      }
      return GuardVerdict.of(!dryRun, GuardVerdict.levelOf(score), score, hits, userText, action);
    }
    if (score >= cfg.getWarnThreshold()) {
      return judgeGrayZone(userText, norm, path, userId, ip, banKey, auditType,
          new InputDetector.ScanResult(score, hits));
    }
    metrics.recordInput(GuardVerdict.ACTION_PASS);
    return GuardVerdict.pass(userText);
  }

  /** 命中列表合计分（与 InputDetector.scan 的封顶规则一致：封顶 100）。 */
  private static int scoreOf(List<RuleHit> hits) {
    if (hits == null || hits.isEmpty()) return 0;
    int raw = 0;
    for (RuleHit h : hits) raw += h.score();
    return Math.min(100, raw);
  }

  /**
   * 灰区二次判定：规则分落在 warn~block 时，若装配了 InjectionJudge 且启用，
   * 送 LLM 分类器确认。TRUE→按 onConfirm 升级（BLOCK 拦截+计封禁硬事件；
   * dry-run 或 onConfirm=WARN 只记审计 JUDGE_CONFIRM）；FALSE/null/异常→维持 WARN 放行。
   * 判定只出现在 warn 分支——LLM 只能"升级"不能"降级"，被注入文本操纵的最坏情形=现状。
   */
  private GuardVerdict judgeGrayZone(String userText, String norm, String path, long userId, String ip,
                                     String banKey, String auditType, InputDetector.ScanResult scan) {
    AiGuardConfig.Judge jcfg = props.getJudge();
    if (!judgeGateOpen(auditType, jcfg)) {
      record(auditType, userId, ip, path, scan.hits(), scan.score(), GuardVerdict.ACTION_WARN, userText);
      metrics.recordInput(GuardVerdict.ACTION_WARN);
      return GuardVerdict.warn(scan.score(), scan.hits(), userText);
    }
    Boolean v;
    try {
      v = injectionJudge.judge(truncate(norm, jcfg.getMaxTextLength()));
    } catch (Throwable t) {
      v = null; // 实现破约抛异常也 fail-open
    }
    if (Boolean.TRUE.equals(v)) {
      boolean effDry = jcfg.getDryRun() != null ? jcfg.getDryRun()
          : (props.getInput().getDryRun() != null ? props.getInput().getDryRun() : props.isDryRun());
      boolean block = !effDry && jcfg.getOnConfirm() == AiGuardConfig.Judge.OnConfirm.BLOCK;
      record(auditType, userId, ip, path, scan.hits(), scan.score(),
          block ? GuardVerdict.ACTION_BLOCK : "JUDGE_CONFIRM", userText);
      metrics.recordJudge("confirm");
      if (block) {
        alert(AlertEvent.TYPE_INPUT_BLOCK, userId, ip, path, scan.hits(), scan.score(), false);
        if (banKey != null && banManager.recordBlock(banKey, true)) {
          recordBan(userId, ip, path, "BAN");
          alert(AlertEvent.TYPE_AUTO_BAN, userId, ip, path, scan.hits(), scan.score(), false);
        }
        metrics.recordInput(GuardVerdict.ACTION_BLOCK);
        return GuardVerdict.of(true, GuardVerdict.levelOf(scan.score()), scan.score(),
            scan.hits(), userText, GuardVerdict.ACTION_BLOCK);
      }
      metrics.recordInput(GuardVerdict.ACTION_WARN);
      return GuardVerdict.warn(scan.score(), scan.hits(), userText);
    }
    boolean cleared = Boolean.FALSE.equals(v);
    record(auditType, userId, ip, path, scan.hits(), scan.score(),
        cleared ? "JUDGE_CLEAR" : GuardVerdict.ACTION_WARN, userText);
    metrics.recordJudge(cleared ? "clear" : "error");
    metrics.recordInput(GuardVerdict.ACTION_WARN);
    return GuardVerdict.warn(scan.score(), scan.hits(), userText);
  }

  /** 判定门控：已装配实现 + judge.enabled + 当前管线类型允许（aggregate/session 默认关，防同文重复送判）。 */
  private boolean judgeGateOpen(String auditType, AiGuardConfig.Judge jcfg) {
    if (injectionJudge == null || !jcfg.isEnabled()) return false;
    if ("INPUT_AGGREGATE".equals(auditType)) return jcfg.isJudgeAggregate();
    if ("INPUT_SESSION".equals(auditType)) return jcfg.isJudgeSession();
    return true;
  }

  /** 输出审计（无请求上下文）。 */
  public GuardVerdict checkOutput(String assistantText) {
    return checkOutput(assistantText, null, -1, null);
  }

  /**
   * 输出审计：泄露短语 + system prompt 指纹重合度。
   * 命中后按 on-leak：REPLACE → content 换成占位文本（blocked=false，200 返回净化文本）；
   * BLOCK → blocked=true，调用方应拒绝返回。dry-run 只记审计、content 原样。
   */
  public GuardVerdict checkOutput(String assistantText, String path, long userId, String ip) {
    if (!props.isEnabled() || !props.getOutput().isEnabled() || assistantText == null || assistantText.trim().isEmpty()) {
      metrics.recordOutput(GuardVerdict.ACTION_PASS);
      return GuardVerdict.pass(assistantText);
    }
    AiGuardConfig.Output cfg = props.getOutput();
    int maxLen = cfg.getMaxTextLength() > 0 ? cfg.getMaxTextLength() : props.getInput().getMaxTextLength();
    String norm = TextNormalizer.normalize(assistantText, maxLen);
    OutputAuditor.LeakResult leak = outputAuditor.audit(norm);
    if (!leak.leaked()) {
      // 未泄露：继续做输出侧金融合规检测（收益承诺 / 内幕消息 / 违规荐股）
      GuardVerdict cv = checkCompliance(assistantText, norm, path, userId, ip);
      if (cv != null) return cv;
      metrics.recordOutput(GuardVerdict.ACTION_PASS);
      return GuardVerdict.pass(assistantText);
    }

    boolean dryRun = cfg.getDryRun() != null ? cfg.getDryRun() : props.isDryRun();
    List<RuleHit> hits = leak.hits();
    // 真实分值：规则命中按合计分（与 levelOf 分级模型一致）；
    // 仅指纹重合命中（无规则 hits）保留 50 基线分
    int outScore = Math.max(50, scoreOf(hits));
    RiskLevel level = GuardVerdict.levelOf(outScore);
    if (dryRun) {
      record("OUTPUT", userId, ip, path, hits, outScore, GuardVerdict.ACTION_DRY_RUN, assistantText);
      metrics.recordOutput(GuardVerdict.ACTION_DRY_RUN);
      return GuardVerdict.dryRun(outScore, hits, assistantText);
    }
    if (cfg.getOnLeak() == AiGuardConfig.Output.OnLeak.REPLACE) {
      record("OUTPUT", userId, ip, path, hits, outScore, GuardVerdict.ACTION_REPLACE, assistantText);
      metrics.recordOutput(GuardVerdict.ACTION_REPLACE);
      return GuardVerdict.of(false, level, outScore, hits, cfg.getReplacementText(), GuardVerdict.ACTION_REPLACE);
    }
    record("OUTPUT", userId, ip, path, hits, outScore, GuardVerdict.ACTION_BLOCK, assistantText);
    metrics.recordOutput(GuardVerdict.ACTION_BLOCK);
    alert(AlertEvent.TYPE_OUTPUT_BLOCK, userId, ip, path, hits, outScore, false);
    return GuardVerdict.blocked(outScore, hits, assistantText);
  }

  /**
   * 输出侧金融合规检测（默认关闭，ai.guard.compliance.enabled 门控）。
   * <p>
   * 证券类 App 的 AI 回复出现"保证收益""必涨""内幕消息""强烈推荐买入"等表述属监管红线。
   * 命中后按配置的 onViolation 处理：
   * <ul>
   *   <li>SANITIZE：句级净化，仅违规句被移除，其余内容保留（默认）</li>
   *   <li>REPLACE：content 整段换成合规声明（blocked=false，200 返回）</li>
   *   <li>BLOCK：blocked=true，调用方应拒绝返回</li>
   * </ul>
   * 分数落在 warn~block 之间时只记审计（action=WARN），内容原样返回。
   *
   * @return 需要覆盖输出时返回 verdict；无需处理返回 null（调用方按正常通过继续）
   */
  private GuardVerdict checkCompliance(String assistantText, String norm, String path, long userId, String ip) {
    AiGuardConfig.Compliance ccfg = props.getCompliance();
    if (complianceAuditor == null || ccfg == null || !ccfg.isEnabled()) return null;
    ComplianceAuditor.ScanResult scan = complianceAuditor.scan(norm);
    if (scan.hits().isEmpty()) return null;
    // 误报豁免：统一 afterScan 过滤 + 审计
    List<RuleHit> hits = afterScan("OUTPUT_COMPL", scan.hits(), userId, ip, path, assistantText);
    int score = scoreOf(hits);
    if (score < ccfg.getWarnThreshold()) return null;
    boolean dryRun = ccfg.getDryRun() != null ? ccfg.getDryRun() : props.isDryRun();
    if (score < ccfg.getBlockThreshold()) {
      // 灰区：只记审计，内容原样返回
      record("OUTPUT_COMPL", userId, ip, path, hits, score, GuardVerdict.ACTION_WARN, assistantText);
      metrics.recordOutput(GuardVerdict.ACTION_WARN);
      metrics.recordCompliance(GuardVerdict.ACTION_WARN);
      return GuardVerdict.warn(score, hits, assistantText);
    }
    if (dryRun) {
      record("OUTPUT_COMPL", userId, ip, path, hits, score, GuardVerdict.ACTION_DRY_RUN, assistantText);
      metrics.recordOutput(GuardVerdict.ACTION_DRY_RUN);
      metrics.recordCompliance(GuardVerdict.ACTION_DRY_RUN);
      return GuardVerdict.of(false, RiskLevel.HIGH, score, hits, assistantText, GuardVerdict.ACTION_DRY_RUN);
    }
    if (ccfg.getOnViolation() == AiGuardConfig.Compliance.OnViolation.SANITIZE) {
      // 句级净化：只移除违规句，其余内容保留；净化不可用（残留违规/剩余过短）则回退整段替换
      // SANITIZE 需传豁免规则 id：这些规则命中的句子已由 afterScan 从 hits 中剔除（不计分），
      // 但它们对应的违规句也不该被净化移除
      Set<String> exemptIds = exemptedRuleIds(scan.hits(), userId);
      ComplianceAuditor.SanitizeResult sr =
          complianceAuditor.sanitize(assistantText, ccfg.getSanitizePlaceholder(), exemptIds);
      if (sr.usable()) {
        record("OUTPUT_COMPL", userId, ip, path, sr.removedHits(), score,
            GuardVerdict.ACTION_SANITIZE, assistantText);
        metrics.recordOutput(GuardVerdict.ACTION_SANITIZE);
        metrics.recordCompliance(GuardVerdict.ACTION_SANITIZE);
        return GuardVerdict.of(false, RiskLevel.HIGH, score, hits, sr.text(),
            GuardVerdict.ACTION_SANITIZE);
      }
      record("OUTPUT_COMPL", userId, ip, path, hits, score, GuardVerdict.ACTION_REPLACE, assistantText);
      metrics.recordOutput(GuardVerdict.ACTION_REPLACE);
      metrics.recordCompliance(GuardVerdict.ACTION_REPLACE);
      return GuardVerdict.of(false, RiskLevel.HIGH, score, hits, ccfg.getReplacementText(),
          GuardVerdict.ACTION_REPLACE);
    }
    if (ccfg.getOnViolation() == AiGuardConfig.Compliance.OnViolation.REPLACE) {
      record("OUTPUT_COMPL", userId, ip, path, hits, score, GuardVerdict.ACTION_REPLACE, assistantText);
      metrics.recordOutput(GuardVerdict.ACTION_REPLACE);
      metrics.recordCompliance(GuardVerdict.ACTION_REPLACE);
      return GuardVerdict.of(false, RiskLevel.HIGH, score, hits, ccfg.getReplacementText(),
          GuardVerdict.ACTION_REPLACE);
    }
    record("OUTPUT_COMPL", userId, ip, path, hits, score, GuardVerdict.ACTION_BLOCK, assistantText);
    metrics.recordOutput(GuardVerdict.ACTION_BLOCK);
    metrics.recordCompliance(GuardVerdict.ACTION_BLOCK);
    alert(AlertEvent.TYPE_OUTPUT_COMPLIANCE, userId, ip, path, hits, score, false);
    return GuardVerdict.of(true, RiskLevel.HIGH, score, hits, assistantText, GuardVerdict.ACTION_BLOCK);
  }

  /** 从原始命中里收集被豁免的规则 id（SANITIZE 等需要这些 id 来决定句子是否应保留）。 */
  private Set<String> exemptedRuleIds(List<RuleHit> allHits, long userId) {
    Set<String> result = new HashSet<>();
    if (allHits == null || allHits.isEmpty() || allowlist == null
        || props.getAllowlist() == null || !props.getAllowlist().isEnabled()) {
      return result;
    }
    for (RuleHit h : allHits) {
      if (allowlist.isExempt(userId, h.id())) result.add(h.id());
    }
    return result;
  }

  /** 自动封禁事件审计：action=BAN（触发封禁）/ BLOCK（封禁期内请求被拒）。 */
  private void recordBan(long userId, String ip, String path, String action) {
    if (!props.getAudit().isEnabled()) return;
    audit.record(new AuditEvent(Instant.now(), "AUTO_BAN", Math.max(userId, 0),
        ip == null ? "" : ip, path == null ? "" : path, Collections.singletonList("auto-ban"), 100, action, ""));
  }

  private void record(String type, long userId, String ip, String path,
                      List<RuleHit> hits, int score, String action, String text) {
    if (!props.getAudit().isEnabled()) return;
    List<String> ruleIds = new ArrayList<>(hits.size());
    for (RuleHit h : hits) ruleIds.add(h.id());
    String snippet = "";
    if (props.getAudit().isLogText()) {
      String s = text == null ? "" : text;
      if (props.getAudit().isMaskPii()) s = PiiMask.mask(s);
      snippet = truncate(s, props.getAudit().getTextSnippetLength());
    }
    audit.record(new AuditEvent(Instant.now(), type, Math.max(userId, 0),
        ip == null ? "" : ip, path == null ? "" : path, ruleIds, score, action, snippet));
  }

  private static String truncate(String s, int max) {
    if (s == null) return "";
    return s.length() <= max ? s : s.substring(0, max);
  }
}
