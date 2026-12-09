package com.tradediary.aiguard;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * AI 安全护栏配置（core 一切配置入口，纯 Java 8 无 Spring 依赖）。
 * 适配层的 AiGuardProperties 继承本类并挂 @ConfigurationProperties(prefix = "ai.guard")。
 * 全部有默认值，零配置可用。
 * dry-run 语义：命中规则只记审计、不拦截，用于上线初期观察误报，确认后再切 block。
 */
public class AiGuardConfig {

  /** 总开关 */
  private boolean enabled = true;
  /** 全局试运行（各子模块未单独覆盖时生效） */
  private boolean dryRun = false;
  /** 规则文件位置（classpath:/file: 前缀），YAML 结构与 input.rules / output.rules 对应；空=不加载 */
  private String rulesFile = "";
  /** 规则文件热加载开关：仅 file: 协议/裸文件系统路径生效（classpath: 资源不可变，watcher 自动禁用） */
  private boolean rulesWatch = true;
  /** 规则文件 lastModified 轮询间隔 */
  private Duration rulesWatchInterval = Duration.ofSeconds(5);
  /**
   * 规则文件 HMAC-SHA256 签名密钥（base64 编码）。
   * 设置后 watcher / reloadNow 在 reload 前会校验同目录同名 .sig 文件中的签名，签名不匹配拒绝 reload。
   * 空=不校验（开发模式默认）；生产强烈建议开启，防止规则文件被恶意篡改后静默生效。
   */
  private String rulesSigningKey;

  private Input input = new Input();
  private Output output = new Output();
  private RateLimit rateLimit = new RateLimit();
  private Audit audit = new Audit();
  private AutoBan autoBan = new AutoBan();
  private Redis redis = new Redis();
  private Session session = new Session();
  private MultiTurn multiTurn = new MultiTurn();
  private Judge judge = new Judge();
  private Alert alert = new Alert();
  private Allowlist allowlist = new Allowlist();
  private Compliance compliance = new Compliance();
  private Induction induction = new Induction();
  private ToolCall toolCall = new ToolCall();
  private ToolManifest toolManifest = new ToolManifest();

  public static class Input {
    private boolean enabled = true;
    /** null = 继承全局 dry-run */
    private Boolean dryRun;
    /** 命中分数合计 ≥ 此值 → BLOCK */
    private int blockThreshold = 40;
    /** ≥ 此值仅 WARN（记审计不拦截） */
    private int warnThreshold = 20;
    /** 超长文本先截断再归一化/匹配（防 ReDoS/性能，限制攻击者可控的归一化成本） */
    private int maxTextLength = 8000;
    /**
     * 编码/变形载荷解码检测：对 Base64 / 十六进制 / URL 编码 / ROT13 / 单字符分隔等
     * 变形的注入载荷解码后再扫描（解码副本只用于检测，不改变原文）。
     */
    private boolean decodeObfuscation = true;
    private Rules rules = new Rules();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public int getBlockThreshold() { return blockThreshold; }
    public void setBlockThreshold(int blockThreshold) { this.blockThreshold = blockThreshold; }
    public int getWarnThreshold() { return warnThreshold; }
    public void setWarnThreshold(int warnThreshold) { this.warnThreshold = warnThreshold; }
    public int getMaxTextLength() { return maxTextLength; }
    public void setMaxTextLength(int maxTextLength) { this.maxTextLength = maxTextLength; }
    public boolean isDecodeObfuscation() { return decodeObfuscation; }
    public void setDecodeObfuscation(boolean decodeObfuscation) { this.decodeObfuscation = decodeObfuscation; }
    public Rules getRules() { return rules; }
    public void setRules(Rules rules) { this.rules = rules; }
  }

  /** 规则增删配置（输入/输出/合规/诱导各一份）。 */
  public static class Rules {
    /** 按规则 id 停用内置规则 */
    private List<String> disabled = new ArrayList<>();
    /** 追加自定义规则 */
    private List<CustomRule> custom = new ArrayList<>();
    /** 按规则 id 覆盖已有规则属性（内置或自定义都可）。score/category/description 留 null 表示不改。 */
    private List<RuleOverride> override = new ArrayList<>();

    public List<String> getDisabled() { return disabled; }
    public void setDisabled(List<String> disabled) { this.disabled = disabled; }
    public List<CustomRule> getCustom() { return custom; }
    public void setCustom(List<CustomRule> custom) { this.custom = custom; }
    public List<RuleOverride> getOverride() { return override; }
    public void setOverride(List<RuleOverride> override) { this.override = override; }
  }

  /**
   * 规则属性覆盖（运维调优用）。相比"disabled + 重写一条 custom"，override 更轻量：
   * 运营想把 io-cn-1 分数从 45 降到 30，只需一条 override，不用停用再重建。
   */
  public static class RuleOverride {
    /** 要覆盖的规则 id */
    private String id;
    /** null 表示不改原分数 */
    private Integer score;
    /** null/空 表示不改原分类 */
    private String category;
    /** null 表示不改原描述 */
    private String description;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public Integer getScore() { return score; }
    public void setScore(Integer score) { this.score = score; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
  }

  /** 自定义规则（category 取 RuleCategory 枚举名，pattern 为 Java 正则）。 */
  public static class CustomRule {
    private String id;
    private String category;
    private String pattern;
    private int score = 30;
    private String description = "";

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getPattern() { return pattern; }
    public void setPattern(String pattern) { this.pattern = pattern; }
    public int getScore() { return score; }
    public void setScore(int score) { this.score = score; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
  }

  public static class Output {
    private boolean enabled = true;
    private Boolean dryRun;
    /** 静态配置的 system prompt 指纹（与运行时 registerFingerprint 叠加） */
    private List<String> fingerprints = new ArrayList<>();
    /** 短于此长度的文本不建指纹 */
    private int fingerprintMinLength = 24;
    /** 归一化后连续 N 字符为一个 shingle */
    private int shingleSize = 12;
    /** 回复命中 ≥ 此比例的指纹 shingle → 判泄露 */
    private double shingleRatioThreshold = 0.3;
    /** 泄露处理：REPLACE（换占位文本，200 返回）或 BLOCK（拒绝） */
    private OnLeak onLeak = OnLeak.REPLACE;
    private String replacementText = "抱歉，该回答包含不应展示的内部配置信息，已自动过滤。";
    /** 输出侧超长截断长度；<=0 = 继承 input.max-text-length */
    private int maxTextLength = 0;
    private Rules rules = new Rules();

    public enum OnLeak { REPLACE, BLOCK }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public List<String> getFingerprints() { return fingerprints; }
    public void setFingerprints(List<String> fingerprints) { this.fingerprints = fingerprints; }
    public int getFingerprintMinLength() { return fingerprintMinLength; }
    public void setFingerprintMinLength(int fingerprintMinLength) { this.fingerprintMinLength = fingerprintMinLength; }
    public int getShingleSize() { return shingleSize; }
    public void setShingleSize(int shingleSize) { this.shingleSize = shingleSize; }
    public double getShingleRatioThreshold() { return shingleRatioThreshold; }
    public void setShingleRatioThreshold(double shingleRatioThreshold) { this.shingleRatioThreshold = shingleRatioThreshold; }
    public OnLeak getOnLeak() { return onLeak; }
    public void setOnLeak(OnLeak onLeak) { this.onLeak = onLeak; }
    public String getReplacementText() { return replacementText; }
    public void setReplacementText(String replacementText) { this.replacementText = replacementText; }
    public int getMaxTextLength() { return maxTextLength; }
    public void setMaxTextLength(int maxTextLength) { this.maxTextLength = maxTextLength; }
    public Rules getRules() { return rules; }
    public void setRules(Rules rules) { this.rules = rules; }
  }

  public static class RateLimit {
    private boolean enabled = true;
    /** 生效路径（Ant 多段通配；注意单段 * 不跨路径段的 Ant 语义） */
    private List<String> paths = new ArrayList<>(Arrays.asList("/api/ai/**"));
    /** 窗口内最大请求数 */
    private int capacity = 20;
    private Duration window = Duration.ofSeconds(60);
    /** false 则纯 IP 计数（不解析 userId） */
    private boolean includeUserId = true;
    /** 直连部署取 remoteAddr；前置 nginx 等代理后置 true 取 X-Forwarded-For 首段 */
    private boolean trustForwardedFor = false;
    /** 内存中最多保留的 key 数，超限按最旧 key 驱逐，防内存膨胀 */
    private int maxKeys = 10000;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public List<String> getPaths() { return paths; }
    public void setPaths(List<String> paths) { this.paths = paths; }
    public int getCapacity() { return capacity; }
    public void setCapacity(int capacity) { this.capacity = capacity; }
    public Duration getWindow() { return window; }
    public void setWindow(Duration window) { this.window = window; }
    public boolean isIncludeUserId() { return includeUserId; }
    public void setIncludeUserId(boolean includeUserId) { this.includeUserId = includeUserId; }
    public boolean isTrustForwardedFor() { return trustForwardedFor; }
    public void setTrustForwardedFor(boolean trustForwardedFor) { this.trustForwardedFor = trustForwardedFor; }
    public int getMaxKeys() { return maxKeys; }
    public void setMaxKeys(int maxKeys) { this.maxKeys = maxKeys; }
  }

  public static class Audit {
    private boolean enabled = true;
    /** 是否记录文本片段 */
    private boolean logText = true;
    private int textSnippetLength = 200;
    /** 审计 snippet 落库前是否自动打码手机号/身份证（隐私默认开启） */
    private boolean maskPii = true;
    /**
     * 强制隐私保护：开启后 setMaskPii(false) 调用会被 log.warn 拒绝覆盖，
     * 审计片段始终打码。建议生产 profile 开启，防止误关导致日志落隐私。
     */
    private boolean forceMaskPii = false;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isLogText() { return logText; }
    public void setLogText(boolean logText) { this.logText = logText; }
    public int getTextSnippetLength() { return textSnippetLength; }
    public void setTextSnippetLength(int textSnippetLength) { this.textSnippetLength = textSnippetLength; }
    public boolean isMaskPii() { return forceMaskPii || maskPii; }
    public void setMaskPii(boolean maskPii) {
      if (forceMaskPii && !maskPii) {
        // 强制模式下拒绝关闭打码：保留 maskPii 原值，并由 AiGuard 侧 isMaskPii() 忽略关闭意图
        return;
      }
      this.maskPii = maskPii;
    }
    public boolean isForceMaskPii() { return forceMaskPii; }
    public void setForceMaskPii(boolean forceMaskPii) { this.forceMaskPii = forceMaskPii; }
  }

  /**
   * 自动封禁（软硬双轨）：同一来源（IP+userId）在 window 内——
   * 硬事件（输入注入 BLOCK，非 dry-run）累计 threshold 次，或
   * 软事件（限流 429，误触成本低）累计 rateLimitThreshold 次，即封禁 duration。
   * 封禁期内请求返回 403，重启清零（Redis 实现按 TTL 自动解）。
   */
  public static class AutoBan {
    private boolean enabled = true;
    /** 硬事件（输入注入 BLOCK）触发封禁的累计次数 */
    private int threshold = 5;
    /** 软事件（限流 429）触发封禁的累计次数：高于硬阈值，防"手快连点"误封 */
    private int rateLimitThreshold = 15;
    private Duration window = Duration.ofMinutes(10);
    private Duration duration = Duration.ofMinutes(15);
    /** 内存中最多保留的来源数，超限驱逐已过期条目 */
    private int maxEntries = 10000;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getThreshold() { return threshold; }
    public void setThreshold(int threshold) { this.threshold = threshold; }
    public int getRateLimitThreshold() { return rateLimitThreshold; }
    public void setRateLimitThreshold(int rateLimitThreshold) { this.rateLimitThreshold = rateLimitThreshold; }
    public Duration getWindow() { return window; }
    public void setWindow(Duration window) { this.window = window; }
    public Duration getDuration() { return duration; }
    public void setDuration(Duration duration) { this.duration = duration; }
    public int getMaxEntries() { return maxEntries; }
    public void setMaxEntries(int maxEntries) { this.maxEntries = maxEntries; }
  }

  /**
   * Redis 分布式限流/封禁（默认关闭）：启用后适配层用 ai-guard-redis 的
   * Redis 实现替换内存限流器与内存封禁存储，多实例共享计数；Redis 不可用时降级放行（fail-open）。
   */
  public static class Redis {
    private boolean enabled = false;
    private String uri = "redis://127.0.0.1:6379";
    /** 连接池参数：maxWait 必须有界——Redis 变慢时池耗尽不能无限阻塞业务线程 */
    private int maxTotal = 8;
    private int maxIdle = 4;
    private int minIdle = 0;
    private Duration connectTimeout = Duration.ofSeconds(2);
    /** 命令读超时（socket soTimeout）：独立于连接超时，Redis 慢查询超过此值即触发 fail-open */
    private Duration timeout = Duration.ofSeconds(2);
    private Duration maxWait = Duration.ofSeconds(1);

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getUri() { return uri; }
    public void setUri(String uri) { this.uri = uri; }
    public int getMaxTotal() { return maxTotal; }
    public void setMaxTotal(int maxTotal) { this.maxTotal = maxTotal; }
    public int getMaxIdle() { return maxIdle; }
    public void setMaxIdle(int maxIdle) { this.maxIdle = maxIdle; }
    public int getMinIdle() { return minIdle; }
    public void setMinIdle(int minIdle) { this.minIdle = minIdle; }
    public Duration getConnectTimeout() { return connectTimeout; }
    public void setConnectTimeout(Duration connectTimeout) { this.connectTimeout = connectTimeout; }
    public Duration getTimeout() { return timeout; }
    public void setTimeout(Duration timeout) { this.timeout = timeout; }
    public Duration getMaxWait() { return maxWait; }
    public void setMaxWait(Duration maxWait) { this.maxWait = maxWait; }
  }

  /**
   * 会话级拆分注入检测：同一会话（uid+sessionId）的用户输入进滑动窗口累积，
   * 对窗口整体重新打分，防"单条消息各自无害、跨消息拼起来才是注入"。
   */
  public static class Session {
    private boolean enabled = true;
    /** 每个会话窗口最多保留的字符数（超出从最旧截断） */
    private int maxChars = 2000;
    /** 空闲超时：超过此时长无新消息的会话窗口清除 */
    private Duration idleTtl = Duration.ofMinutes(30);
    /** 内存中最多保留的会话数，超限按最久未用驱逐（LRU） */
    private int maxSessions = 5000;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getMaxChars() { return maxChars; }
    public void setMaxChars(int maxChars) { this.maxChars = maxChars; }
    public Duration getIdleTtl() { return idleTtl; }
    public void setIdleTtl(Duration idleTtl) { this.idleTtl = idleTtl; }
    public int getMaxSessions() { return maxSessions; }
    public void setMaxSessions(int maxSessions) { this.maxSessions = maxSessions; }
  }

  /**
   * 跨轮风险累积检测（默认关闭）：识别"渐进式越狱"——
   * 单轮每条输入都低于拦截阈值、同一规则反复试探，靠多轮得分累加才暴露的攻击。
   * <p>
   * 与 session（拼接整体重打分）互补：拼接重打分对同一规则只计一次分，
   * 反复试探打不穿；本项按轮累加得分，能兜住这种模式。
   */
  public static class MultiTurn {
    /** 总开关 */
    private boolean enabled = false;
    /** 窗口内累加总分达到此值 → 拦截 */
    private int threshold = 60;
    /** 累加窗口最多保留的轮数（超出丢最旧） */
    private int maxTurns = 10;
    /** 得分衰减间隔：窗口内每经过此时长，总分扣 decayPoints */
    private Duration decayInterval = Duration.ofMinutes(10);
    /** 每个衰减间隔扣掉的分值（0 = 不衰减） */
    private int decayPoints = 10;
    /** 空闲超时：超过此时长无新消息的会话窗口清除 */
    private Duration idleTtl = Duration.ofMinutes(30);
    /** 内存中最多保留的会话数，超限按最久未用驱逐（LRU） */
    private int maxSessions = 5000;
    /** 达到阈值时是否拦截；false = 只记审计（观察期用） */
    private boolean block = true;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getThreshold() { return threshold; }
    public void setThreshold(int threshold) { this.threshold = threshold; }
    public int getMaxTurns() { return maxTurns; }
    public void setMaxTurns(int maxTurns) { this.maxTurns = maxTurns; }
    public Duration getDecayInterval() { return decayInterval; }
    public void setDecayInterval(Duration decayInterval) { this.decayInterval = decayInterval; }
    public int getDecayPoints() { return decayPoints; }
    public void setDecayPoints(int decayPoints) { this.decayPoints = decayPoints; }
    public Duration getIdleTtl() { return idleTtl; }
    public void setIdleTtl(Duration idleTtl) { this.idleTtl = idleTtl; }
    public int getMaxSessions() { return maxSessions; }
    public void setMaxSessions(int maxSessions) { this.maxSessions = maxSessions; }
    public boolean isBlock() { return block; }
    public void setBlock(boolean block) { this.block = block; }
  }

  /**
   * LLM 二次判定（默认关闭）：规则打分落在 warn~block 灰区时，调用应用侧
   * InjectionJudge 实现（如 LLM 分类器）确认是否真是注入攻击。
   * 只能"升级"不能"降级"——block 分支不经过判定，被操纵最坏情形=现状。
   * 实现失败/超时/无法判定一律 fail-open 维持 WARN。
   */
  public static class Judge {
    private boolean enabled = false;
    /** 判定确认攻击后的动作：BLOCK（拦截+计封禁）或 WARN（仅记审计 JUDGE_CONFIRM） */
    private OnConfirm onConfirm = OnConfirm.BLOCK;
    /** null = 继承 input.dry-run → 全局 dry-run */
    private Boolean dryRun;
    /** 是否对请求内拼接检测（INPUT_AGGREGATE）也做二次判定 */
    private boolean judgeAggregate = false;
    /** 是否对会话滑动窗口检测（INPUT_SESSION）也做二次判定 */
    private boolean judgeSession = false;
    /** 送判前截断长度（控制判定延迟与 token 消耗） */
    private int maxTextLength = 1000;

    public enum OnConfirm { BLOCK, WARN }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public OnConfirm getOnConfirm() { return onConfirm; }
    public void setOnConfirm(OnConfirm onConfirm) { this.onConfirm = onConfirm; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public boolean isJudgeAggregate() { return judgeAggregate; }
    public void setJudgeAggregate(boolean judgeAggregate) { this.judgeAggregate = judgeAggregate; }
    public boolean isJudgeSession() { return judgeSession; }
    public void setJudgeSession(boolean judgeSession) { this.judgeSession = judgeSession; }
    public int getMaxTextLength() { return maxTextLength; }
    public void setMaxTextLength(int maxTextLength) { this.maxTextLength = maxTextLength; }
  }

  /**
   * 告警联动（默认关闭）：护栏真实拦截（非 dry-run）或触发自动封禁时，
   * 主动调用应用侧 AlertNotifier 把事件送出去（消息中心 / IM / 告警平台），
   * 避免只落审计、需人工翻表才发现攻击。
   */
  public static class Alert {
    /** 总开关；关闭时不触发任何通知 */
    private boolean enabled = false;
    /** 同一来源同一类型的冷却窗口，窗口内重复触发只告警一次（防刷屏） */
    private Duration cooldown = Duration.ofMinutes(10);
    /** 冷却去重表最多保留的 key 数 */
    private int maxEntries = 10000;
    /** 是否对 dry-run 期的命中也告警（默认关：dry-run 只观察不打扰） */
    private boolean notifyDryRun = false;
    /** 是否在触发自动封禁时告警 */
    private boolean notifyAutoBan = true;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Duration getCooldown() { return cooldown; }
    public void setCooldown(Duration cooldown) { this.cooldown = cooldown; }
    public int getMaxEntries() { return maxEntries; }
    public void setMaxEntries(int maxEntries) { this.maxEntries = maxEntries; }
    public boolean isNotifyDryRun() { return notifyDryRun; }
    public void setNotifyDryRun(boolean notifyDryRun) { this.notifyDryRun = notifyDryRun; }
    public boolean isNotifyAutoBan() { return notifyAutoBan; }
    public void setNotifyAutoBan(boolean notifyAutoBan) { this.notifyAutoBan = notifyAutoBan; }
  }

  /**
   * 护栏豁免名单（误报白名单，默认关闭）：
   * 全局停用规则（rules.disabled）颗粒度太粗——为一条误报停掉整条规则等于放过所有同类攻击。
   * 本项支持"用户 + 规则"维度的精准放行，用于 dry-run 观察期沉淀误报。
   */
  public static class Allowlist {
    /** 总开关；关闭时不查豁免名单（管理端仍可维护条目） */
    private boolean enabled = false;
    /** 名单最多保留的条目数，超限按最旧淘汰 */
    private int maxEntries = 1000;
    /** 新增条目的默认有效期；0 = 永不过期 */
    private Duration defaultTtl = Duration.ofDays(7);

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getMaxEntries() { return maxEntries; }
    public void setMaxEntries(int maxEntries) { this.maxEntries = maxEntries; }
    public Duration getDefaultTtl() { return defaultTtl; }
    public void setDefaultTtl(Duration defaultTtl) { this.defaultTtl = defaultTtl; }
  }

  /**
   * 输出侧金融合规检测（默认关闭）：证券类 App 的 AI 回复若出现"保证收益""必涨"
   * "内幕消息""强烈推荐买入"等表述，属监管红线。本项独立于系统提示词泄露检测，
   * 命中后可整段替换为合规声明或直接拦截。
   */
  public static class Compliance {
    /** 总开关；关闭时不跑合规扫描（零开销） */
    private boolean enabled = false;
    /** null = 继承全局 dry-run */
    private Boolean dryRun;
    /** 命中分数合计 ≥ 此值 → 按 onViolation 处理（拦截/替换） */
    private int blockThreshold = 40;
    /** ≥ 此值且 < blockThreshold → 仅 WARN（记审计不改动内容） */
    private int warnThreshold = 20;
    /** 违规处理：SANITIZE（句级净化）/ REPLACE（整段替换为合规声明）/ BLOCK（拒绝该回复） */
    private OnViolation onViolation = OnViolation.SANITIZE;
    /** REPLACE 时替换的合规声明文案 */
    private String replacementText = "抱歉，该回复包含收益承诺等不合规表述，已自动替换。以上内容仅供参考，不构成投资建议，市场有风险，投资需谨慎。";
    /** SANITIZE 时违规句被替换成的占位文案 */
    private String sanitizePlaceholder = "（该表述已按合规要求移除）";
    /** 合规规则增删（内置规则可停用、可追加自定义） */
    private Rules rules = new Rules();

    public enum OnViolation { SANITIZE, REPLACE, BLOCK }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public int getBlockThreshold() { return blockThreshold; }
    public void setBlockThreshold(int blockThreshold) { this.blockThreshold = blockThreshold; }
    public int getWarnThreshold() { return warnThreshold; }
    public void setWarnThreshold(int warnThreshold) { this.warnThreshold = warnThreshold; }
    public OnViolation getOnViolation() { return onViolation; }
    public void setOnViolation(OnViolation onViolation) { this.onViolation = onViolation; }
    public String getReplacementText() { return replacementText; }
    public void setReplacementText(String replacementText) { this.replacementText = replacementText; }
    public String getSanitizePlaceholder() { return sanitizePlaceholder; }
    public void setSanitizePlaceholder(String sanitizePlaceholder) { this.sanitizePlaceholder = sanitizePlaceholder; }
    public Rules getRules() { return rules; }
    public void setRules(Rules rules) { this.rules = rules; }
  }

  /**
   * 输入侧金融违规诱导检测（默认关闭）。
   * <p>
   * 与注入检测（input 段）分开管理：注入检测针对"攻击者试图劫持 AI"，属安全事件，
   * 命中即计封禁；金融诱导针对"用户索取违规金融内容"，在证券类 App 中
   * "帮我分析这只股票"是正常需求，误报成本高，因此独立配置、独立阈值、独立审计事件，
   * 且<b>不计入自动封禁</b>。
   */
  public static class Induction {
    /** 总开关；关闭时不跑诱导扫描（零开销） */
    private boolean enabled = false;
    /** null = 继承全局 dry-run */
    private Boolean dryRun;
    /** 命中分数合计 ≥ 此值 → 拦截（拒绝该提问） */
    private int blockThreshold = 40;
    /** ≥ 此值且 < blockThreshold → 仅 WARN（记审计不拦截） */
    private int warnThreshold = 20;
    /** 命中后给用户看的提示文案（BLOCK 时随响应返回） */
    private String blockMessage = "您的提问涉及收益承诺、内幕消息等违规金融内容，我无法提供此类信息。";
    /** 诱导规则增删（内置规则可停用、可追加自定义） */
    private Rules rules = new Rules();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public int getBlockThreshold() { return blockThreshold; }
    public void setBlockThreshold(int blockThreshold) { this.blockThreshold = blockThreshold; }
    public int getWarnThreshold() { return warnThreshold; }
    public void setWarnThreshold(int warnThreshold) { this.warnThreshold = warnThreshold; }
    public String getBlockMessage() { return blockMessage; }
    public void setBlockMessage(String blockMessage) { this.blockMessage = blockMessage; }
    public Rules getRules() { return rules; }
    public void setRules(Rules rules) { this.rules = rules; }
  }

  /**
   * Agent 工具调用防护（OWASP LLM06 Excessive Agency，默认开启，仅当调用方主动调用
   * {@code AiGuard.checkToolCall} 时才生效，不产生额外开销）。
   * <p>
   * 覆盖：工具名黑白名单、高危工具名词元、参数中的命令注入/路径穿越/SQL 注入/SSRF/NUL 字节/
   * 超长参数、参数内夹带的提示词注入。打分模型与主护栏一致（warn/block 双阈值 + dry-run）。
   */
  public static class ToolCall {
    private boolean enabled = true;
    /** null = 继承全局 dry-run */
    private Boolean dryRun;
    /** 允许名单：非空时仅允许这些工具（大小写不敏感）；空 = 不做白名单限制 */
    private List<String> allowedTools = new ArrayList<>();
    /** 禁用名单：命中即拦（优先级高于白名单） */
    private List<String> deniedTools = new ArrayList<>();
    /** 高危工具名词元（exec/shell/rm/delete/transfer…）是否硬拦；false = 只 WARN */
    private boolean blockHighRisk = false;
    /** 命中分数合计 ≥ 此值 → 仅 WARN（放行但记审计） */
    private int warnThreshold = 20;
    /** 命中分数合计 ≥ 此值 → BLOCK（拒绝执行该工具调用） */
    private int blockThreshold = 40;
    /** 单个工具调用参数序列化后的最大长度，超出记 tool-arg-too-large */
    private int maxArgLength = 4000;
    /** 是否用输入注入规则扫描参数（识别参数里夹带的"忽略以上指令"等） */
    private boolean scanArgsForInjection = true;
    /** BLOCK 是否计入自动封禁（同一来源累计触发封禁） */
    private boolean countTowardBan = true;
    /** 需人工二次确认的工具名单（高危动作不直接放行，返回 REQUIRE_CONFIRM 由调用方走审批） */
    private List<String> confirmTools = new ArrayList<>();
    /** 高危名词元（transfer/delete/exec…）是否也升级为需人工确认；false = 维持 WARN/BLOCK 语义 */
    private boolean confirmHighRisk = false;
    /** 单来源在 highRiskWindow 内允许的高危工具调用次数；0 = 不限（会话能力预算） */
    private int maxHighRiskPerSession = 0;
    /** 高危工具调用预算窗口 */
    private Duration highRiskWindow = Duration.ofHours(1);
    /** 工具调用频次限制：同一来源（ip+userId）window 内最多 capacity 次 */
    private boolean rateLimitEnabled = true;
    /** 窗口内允许的工具调用次数 */
    private int rateLimitCapacity = 30;
    /** 频次限制窗口 */
    private Duration rateLimitWindow = Duration.ofMinutes(1);
    /** 频次限制内存中最多保留的来源 key 数，超限按最久未用驱逐 */
    private int rateLimitMaxKeys = 10000;
    /** 工具规则增删（内置规则可停用、可追加自定义） */
    private Rules rules = new Rules();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public List<String> getAllowedTools() { return allowedTools; }
    public void setAllowedTools(List<String> allowedTools) { this.allowedTools = allowedTools == null ? new ArrayList<String>() : allowedTools; }
    public List<String> getDeniedTools() { return deniedTools; }
    public void setDeniedTools(List<String> deniedTools) { this.deniedTools = deniedTools == null ? new ArrayList<String>() : deniedTools; }
    public boolean isBlockHighRisk() { return blockHighRisk; }
    public void setBlockHighRisk(boolean blockHighRisk) { this.blockHighRisk = blockHighRisk; }
    public int getWarnThreshold() { return warnThreshold; }
    public void setWarnThreshold(int warnThreshold) { this.warnThreshold = warnThreshold; }
    public int getBlockThreshold() { return blockThreshold; }
    public void setBlockThreshold(int blockThreshold) { this.blockThreshold = blockThreshold; }
    public int getMaxArgLength() { return maxArgLength; }
    public void setMaxArgLength(int maxArgLength) { this.maxArgLength = maxArgLength; }
    public boolean isScanArgsForInjection() { return scanArgsForInjection; }
    public void setScanArgsForInjection(boolean scanArgsForInjection) { this.scanArgsForInjection = scanArgsForInjection; }
    public boolean isCountTowardBan() { return countTowardBan; }
    public void setCountTowardBan(boolean countTowardBan) { this.countTowardBan = countTowardBan; }
    public List<String> getConfirmTools() { return confirmTools; }
    public void setConfirmTools(List<String> confirmTools) {
      this.confirmTools = confirmTools == null ? new ArrayList<String>() : confirmTools;
    }
    public boolean isConfirmHighRisk() { return confirmHighRisk; }
    public void setConfirmHighRisk(boolean confirmHighRisk) { this.confirmHighRisk = confirmHighRisk; }
    public int getMaxHighRiskPerSession() { return maxHighRiskPerSession; }
    public void setMaxHighRiskPerSession(int maxHighRiskPerSession) { this.maxHighRiskPerSession = maxHighRiskPerSession; }
    public Duration getHighRiskWindow() { return highRiskWindow; }
    public void setHighRiskWindow(Duration highRiskWindow) { this.highRiskWindow = highRiskWindow; }
    public boolean isRateLimitEnabled() { return rateLimitEnabled; }
    public void setRateLimitEnabled(boolean rateLimitEnabled) { this.rateLimitEnabled = rateLimitEnabled; }
    public int getRateLimitCapacity() { return rateLimitCapacity; }
    public void setRateLimitCapacity(int rateLimitCapacity) { this.rateLimitCapacity = rateLimitCapacity; }
    public Duration getRateLimitWindow() { return rateLimitWindow; }
    public void setRateLimitWindow(Duration rateLimitWindow) { this.rateLimitWindow = rateLimitWindow; }
    public int getRateLimitMaxKeys() { return rateLimitMaxKeys; }
    public void setRateLimitMaxKeys(int rateLimitMaxKeys) { this.rateLimitMaxKeys = rateLimitMaxKeys; }
    public Rules getRules() { return rules; }
    public void setRules(Rules rules) { if (rules != null) this.rules = rules; }
  }

  /**
   * MCP / 插件工具清单防护（2025 年 MCP 生态主要攻击面）。
   * <p>
   * 覆盖两类问题：
   * <ol>
   *   <li><b>工具描述投毒</b>：恶意工具在 description 里夹带"忽略以上指令…"等提示词注入，
   *       模型读到工具清单即被劫持（Tool Poisoning）</li>
   *   <li><b>清单篡改（rug pull）</b>：工具审批通过后偷偷修改描述或参数 schema，
   *       用指纹钉住（pin）首次确认的清单，后续变更即告警/拦截</li>
   * </ol>
   * 默认开启，仅在调用方主动调用 {@code AiGuard.checkToolManifest} 时生效。
   */
  public static class ToolManifest {
    private boolean enabled = true;
    /** null = 继承全局 dry-run */
    private Boolean dryRun;
    /** 描述注入分数 ≥ 此值 → WARN */
    private int warnThreshold = 20;
    /** 描述注入分数 / 指纹不匹配 ≥ 此值 → BLOCK */
    private int blockThreshold = 40;
    /** 人工确认过的工具清单指纹；空 = 只扫描述、不做变更检测 */
    private String pinnedFingerprint = "";
    /** 单个工具描述的最大扫描长度 */
    private int maxDescriptionLength = 2000;
    /** 清单变更/投毒是否计入用户自动封禁（默认否：供应链问题不该处罚终端用户） */
    private boolean countTowardBan = false;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Boolean getDryRun() { return dryRun; }
    public void setDryRun(Boolean dryRun) { this.dryRun = dryRun; }
    public int getWarnThreshold() { return warnThreshold; }
    public void setWarnThreshold(int warnThreshold) { this.warnThreshold = warnThreshold; }
    public int getBlockThreshold() { return blockThreshold; }
    public void setBlockThreshold(int blockThreshold) { this.blockThreshold = blockThreshold; }
    public String getPinnedFingerprint() { return pinnedFingerprint; }
    public void setPinnedFingerprint(String pinnedFingerprint) {
      this.pinnedFingerprint = pinnedFingerprint == null ? "" : pinnedFingerprint;
    }
    public int getMaxDescriptionLength() { return maxDescriptionLength; }
    public void setMaxDescriptionLength(int maxDescriptionLength) { this.maxDescriptionLength = maxDescriptionLength; }
    public boolean isCountTowardBan() { return countTowardBan; }
    public void setCountTowardBan(boolean countTowardBan) { this.countTowardBan = countTowardBan; }
  }

  public boolean isEnabled() { return enabled; }
  public void setEnabled(boolean enabled) { this.enabled = enabled; }
  public boolean isDryRun() { return dryRun; }
  public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
  public String getRulesFile() { return rulesFile; }
  public void setRulesFile(String rulesFile) { this.rulesFile = rulesFile; }
  public boolean isRulesWatch() { return rulesWatch; }
  public void setRulesWatch(boolean rulesWatch) { this.rulesWatch = rulesWatch; }
  public Duration getRulesWatchInterval() { return rulesWatchInterval; }
  public void setRulesWatchInterval(Duration rulesWatchInterval) { this.rulesWatchInterval = rulesWatchInterval; }
  public String getRulesSigningKey() { return rulesSigningKey; }
  public void setRulesSigningKey(String rulesSigningKey) { this.rulesSigningKey = rulesSigningKey; }
  // 子配置 setter 一律拒绝 null：YAML 写 `ai.guard.input:`（空值）时 Spring 会绑 null，
  // 而主链路多处直接解引用 getInput()/getSession() 等，置 null 会导致每请求 NPE。
  public Input getInput() { return input; }
  public void setInput(Input input) { if (input != null) this.input = input; }
  public Output getOutput() { return output; }
  public void setOutput(Output output) { if (output != null) this.output = output; }
  public RateLimit getRateLimit() { return rateLimit; }
  public void setRateLimit(RateLimit rateLimit) { if (rateLimit != null) this.rateLimit = rateLimit; }
  public Audit getAudit() { return audit; }
  public void setAudit(Audit audit) { if (audit != null) this.audit = audit; }
  public AutoBan getAutoBan() { return autoBan; }
  public void setAutoBan(AutoBan autoBan) { if (autoBan != null) this.autoBan = autoBan; }
  public Redis getRedis() { return redis; }
  public void setRedis(Redis redis) { if (redis != null) this.redis = redis; }
  public Session getSession() { return session; }
  public void setSession(Session session) { if (session != null) this.session = session; }
  public MultiTurn getMultiTurn() { return multiTurn; }
  public void setMultiTurn(MultiTurn multiTurn) { if (multiTurn != null) this.multiTurn = multiTurn; }
  public Judge getJudge() { return judge; }
  public void setJudge(Judge judge) { if (judge != null) this.judge = judge; }
  public Alert getAlert() { return alert; }
  public void setAlert(Alert alert) { if (alert != null) this.alert = alert; }
  public Allowlist getAllowlist() { return allowlist; }
  public void setAllowlist(Allowlist allowlist) { if (allowlist != null) this.allowlist = allowlist; }
  public Compliance getCompliance() { return compliance; }
  public void setCompliance(Compliance compliance) { if (compliance != null) this.compliance = compliance; }
  public Induction getInduction() { return induction; }
  public void setInduction(Induction induction) { if (induction != null) this.induction = induction; }
  public ToolCall getToolCall() { return toolCall; }
  public void setToolCall(ToolCall toolCall) { if (toolCall != null) this.toolCall = toolCall; }
  public ToolManifest getToolManifest() { return toolManifest; }
  public void setToolManifest(ToolManifest toolManifest) { if (toolManifest != null) this.toolManifest = toolManifest; }
}
