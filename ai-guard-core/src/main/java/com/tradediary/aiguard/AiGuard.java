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
import com.tradediary.aiguard.judge.InjectionJudge;
import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.NoopGuardMetrics;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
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
      lastScore = scoreOf(filterExempt(inputDetector.scan(norm).hits(), userId));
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
    InputDetector.ScanResult scan = inputDetector.scan(norm);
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
