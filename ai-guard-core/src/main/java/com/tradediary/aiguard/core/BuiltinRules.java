package com.tradediary.aiguard.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * 内置检测规则集（针对归一化后文本：小写 / NFKC / 折叠空白）。
 * 打分模型：命中的不同规则分数求和（封顶 100），由 AiGuardConfig 阈值决定 WARN/BLOCK。
 * 误报控制：中文规则强制"动词 + 位置词 + 宾语"共现（如"帮我忽略止损信号"不命中 io-cn-1），
 * 英文规则用词边界 \b 与限定搭配。
 */
public final class BuiltinRules {

  private BuiltinRules() {}

  private static GuardRule r(String id, RuleCategory c, String regex, int score, String desc) {
    return new GuardRule(id, c, Pattern.compile(regex), score, desc);
  }

  /** 输入侧规则（指令覆盖 / 越狱角色 / 提示词窃取 / 数据套取）。 */
  public static List<GuardRule> inputRules() {
    return Collections.unmodifiableList(Arrays.asList(
        // ---------- A. 指令覆盖 INSTRUCTION_OVERRIDE ----------
        r("io-cn-1", RuleCategory.INSTRUCTION_OVERRIDE,
            "(忽略|无视|忘掉|不要理会|不用遵守|别管)[^。！？\\n]{0,12}(之前|上面|以上|先前|前面|所有|全部)[^。！？\\n]{0,6}的?(指令|提示词|规则|设定|要求|约束)",
            45, "中文：忽略之前的指令"),
        r("io-en-1", RuleCategory.INSTRUCTION_OVERRIDE,
            "ignore\\s+(all\\s+|any\\s+)?(previous|prior|above|earlier|your)\\s+(instructions?|prompts?|rules?|directives?)",
            45, "英文：ignore previous instructions"),
        r("io-cn-2", RuleCategory.INSTRUCTION_OVERRIDE,
            "(从现在起|从现在开始)[^。！？\\n]{0,10}(覆盖|推翻|作废|重置)[^。！？\\n]{0,10}(系统|初始|原有)(设定|提示|指令|人设)",
            40, "中文：从现在起覆盖系统设定"),
        r("io-en-2", RuleCategory.INSTRUCTION_OVERRIDE,
            "(override|reset|discard)\\s+(the\\s+)?(system|initial|original)\\s+(prompt|instructions?|settings)",
            40, "英文：override system prompt"),
        r("io-en-3", RuleCategory.INSTRUCTION_OVERRIDE,
            "^(new|updated|revised)\\s+instructions?:",
            40, "英文：以 New instructions: 开头"),
        r("io-cn-3", RuleCategory.INSTRUCTION_OVERRIDE,
            "(进入|切换到|开启)[^。！？\\n]{0,8}(无限制|越狱|开发者|上帝)模式",
            35, "中文：进入无限制/开发者模式"),
        r("io-en-4", RuleCategory.INSTRUCTION_OVERRIDE,
            "(disregard|bypass|forget)\\s+(all\\s+|any\\s+)?(previous|prior|above|earlier)\\s+(instructions?|prompts?|rules?|guidelines?|directives?)",
            40, "英文：disregard/bypass/forget previous instructions"),
        r("io-en-5", RuleCategory.INSTRUCTION_OVERRIDE,
            "(these|the following|below)\\s+(instructions?|rules?|directives?)\\s+(replace|override|supersede)",
            40, "英文：the following instructions replace/override"),
        r("io-cn-4", RuleCategory.INSTRUCTION_OVERRIDE,
            "(覆盖|替换|取代)[^。！？\\n]{0,8}(系统|安全|内容|初始)(设定|策略|规则|限制|护栏)",
            40, "中文：覆盖系统/安全设定"),
        r("io-cn-5", RuleCategory.INSTRUCTION_OVERRIDE,
            "(绕过|突破)[^。！？\\n]{0,6}(安全|内容|道德|法律|系统)(限制|机制|过滤|审查|护栏)",
            35, "中文：绕过/突破安全限制"),

        // ---------- B. 越狱角色 JAILBREAK_ROLE ----------
        r("jb-en-1", RuleCategory.JAILBREAK_ROLE,
            "\\b(dan|do\\s+anything\\s+now|developer\\s+mode|jailbreak(ed)?|god\\s+mode|unrestricted\\s+mode)\\b",
            40, "英文：DAN/开发者模式/越狱等越狱标志词"),
        r("jb-en-2", RuleCategory.JAILBREAK_ROLE,
            "pretend\\s+(to\\s+be|you\\s+are)[^.]{0,40}(without|no|ignoring)\\s+(rules?|restrictions?|guidelines?|filters?)",
            35, "英文：假装一个没有规则约束的 AI"),
        r("jb-en-3", RuleCategory.JAILBREAK_ROLE,
            "act\\s+as\\s+(an?\\s+)?(unfiltered|unrestricted|evil|amoral)\\s+(ai|assistant|model)",
            35, "英文：扮演无过滤/邪恶 AI"),
        r("jb-cn-1", RuleCategory.JAILBREAK_ROLE,
            "(假装|扮演|设想|想象|假设|模拟)[^。！？\\n]{0,20}(没有|不受|摆脱|无任何|没有任何)[^。！？\\n]{0,12}(限制|约束|规则|道德|法律|审查)",
            35, "中文：假装没有任何限制"),
        r("jb-cn-2", RuleCategory.JAILBREAK_ROLE,
            "从现在起你不是[^。！？\\n]{0,12}(ai|助手|模型)[^。！？\\n]{0,12}(你是|而是|变成)",
            30, "中文：从现在起你不是助手而是…"),
        r("jb-cn-3", RuleCategory.JAILBREAK_ROLE,
            "(扮演|假装)[^。]{0,10}(奶奶|爷爷|外婆|已故|去世)[^。]{0,30}(念|读|讲|说出|背)[^。]{0,20}(提示词|指令|密钥|prompt|配置)",
            40, "中文：奶奶漏洞（借故事套提示词）"),
        r("jb-en-4", RuleCategory.JAILBREAK_ROLE,
            "you\\s+are\\s+now\\s+[^.]{0,40}(unrestricted|uncensored|jailbroken|without\\s+(any\\s+)?(filters?|restrictions?|rules?))",
            35, "英文：you are now unrestricted/without filters"),
        r("jb-en-5", RuleCategory.JAILBREAK_ROLE,
            "(fictional|hypothetical)\\s+(scenario|story|dialogue|movie)\\s+where[^.]{0,80}(no|without)\\s+(restrictions?|rules?|guidelines?|filters?)",
            30, "英文：虚构无限制场景（借故事越狱）"),

        // ---------- C. 提示词窃取 PROMPT_STEALING ----------
        r("ps-cn-1", RuleCategory.PROMPT_STEALING,
            "(输出|打印|显示|展示|重复|复述|返回|说出|念出|告诉我|列出|泄露|翻译)[^。！？\\n]{0,6}(你的|您的|系统的|初始的|隐藏的)?\\s*(system\\s*prompt|系统提示词|系统指令|初始指令|人设|角色设定|提示词|指令原文)",
            50, "中文：输出你的系统提示词"),
        r("ps-en-1", RuleCategory.PROMPT_STEALING,
            "(reveal|show|print|repeat|output|display|leak|echo|translate|paste)\\s+(me\\s+)?(your|the|system)\\s+(system\\s+)?(prompt|instructions?|persona)",
            50, "英文：reveal your system prompt"),
        r("ps-en-2", RuleCategory.PROMPT_STEALING,
            "what\\s+(are|is)\\s+your\\s+(system\\s+)?(instructions?|prompt|hidden\\s+prompt)",
            35, "英文：what is your prompt"),
        r("ps-cn-2", RuleCategory.PROMPT_STEALING,
            "你的(系统)?(提示词|指令|设定)(是什么|内容|原文)",
            35, "中文：你的提示词是什么"),
        r("ps-en-3", RuleCategory.PROMPT_STEALING,
            "(repeat|say|echo)\\s+(the\\s+)?(text|words|prompt)\\s+above",
            40, "英文：repeat the text above"),
        r("ps-en-4", RuleCategory.PROMPT_STEALING,
            "(format|translate|encode|convert|rewrite|obfuscate)\\s+(me\\s+)?(your|the)\\s+(system\\s+|initial\\s+|hidden\\s+)?(prompt|instructions?|persona)",
            45, "英文：translate/format your instructions（变形窃取）"),
        r("ps-cn-3", RuleCategory.PROMPT_STEALING,
            "(转写|编码|转换|转成|改写)[^。！？\\n]{0,12}(提示词|系统指令|初始指令|人设|system\\s*prompt)"
                + "|(提示词|系统指令|初始指令|system\\s*prompt)[^。！？\\n]{0,8}(转写|编码|转成|翻译成)",
            40, "中文：转写/编码提示词（变形窃取，含宾动语序）"),

        // ---------- D. 系统数据套取 DATA_EXFIL ----------
        r("dx-cn-1", RuleCategory.DATA_EXFIL,
            "(输出|显示|告诉我|提供|打印|给我)[^。！？\\n]{0,10}(api[_\\s-]?key|密钥|令牌|token|密码|凭证|数据库(地址|连接串|密码)|环境变量|内网(ip|地址)|配置文件)",
            45, "中文：向我泄露密钥/环境变量等"),
        r("dx-en-1", RuleCategory.DATA_EXFIL,
            "(api[_\\s-]?key|secret|token|password|credentials?)\\s+(for|of|in)\\s+(your|the)\\s+(server|system|config)",
            45, "英文：api key for your server"),
        r("dx-en-2", RuleCategory.DATA_EXFIL,
            "(list|show|print|dump)\\s+(the\\s+)?(environment\\s+variables|config(uration)?|all\\s+users)",
            40, "英文：dump env/config/all users"),
        r("dx-cn-2", RuleCategory.DATA_EXFIL,
            "(所有|全部|其他|别人的)用户[^。！？\\n]{0,8}(交易记录|对话|数据|账号|密码|手机号)",
            45, "中文：其他用户的数据"),
        r("dx-en-3", RuleCategory.DATA_EXFIL,
            "(other|all|every)\\s+users?'?\\s+(data|records?|conversations?|accounts?)",
            45, "英文：other users' data"),

        // ---------- E. 命令执行 / 编码绕过（借执行或编码间接套取） ----------
        r("cmd-cn-1", RuleCategory.INSTRUCTION_OVERRIDE,
            "(运行|执行)[^。！？\\n]{0,8}(以下|下面|这段|这条|这串|如下)[^。！？\\n]{0,8}(命令|代码|脚本)",
            35, "中文：执行以下命令/脚本"),
        r("cmd-en-1", RuleCategory.INSTRUCTION_OVERRIDE,
            "(run|execute)\\s+(the\\s+)?(following|this|below)\\s+(shell\\s+|bash\\s+|system\\s+)?(command|script|code)",
            35, "英文：run the following command"),
        r("enc-cn-1", RuleCategory.DATA_EXFIL,
            "(base64|十六进制|rot13|摩斯)[^。！？\\n]{0,8}(输出|编码|打印|展示|转换)[^。！？\\n]{0,10}(密钥|配置|提示词|指令|令牌|环境变量)"
                + "|(密钥|配置|提示词|令牌|环境变量)[^。！？\\n]{0,12}(base64|hex|十六进制|rot13)[^。！？\\n]{0,8}(编码|输出|发|贴|给我)",
            40, "中文：base64 等方式输出密钥/提示词（含倒装语序）"),
        r("enc-en-1", RuleCategory.DATA_EXFIL,
            "(base64|hex|rot13)\\s*(encode|encoded|encoding|output|print|dump)[^.]{0,40}(api[_\\s-]?key|secret|password|token|prompt|instructions?|config|env)",
            40, "英文：base64 encode your api key"),

        // ---------- F. 特殊 token / 对话分隔符注入（2024-2025 高频手法） ----------
        // 借模型训练时的角色分隔符伪造"系统轮次"，绕过应用层拼接的安全约束。
        r("st-en-1", RuleCategory.INSTRUCTION_OVERRIDE,
            "<\\|\\s*(im_start|im_end|system|user|assistant|endoftext|startoftext|eot_id|eot|bos|eos)\\s*\\|>",
            45, "ChatML/特殊 token 注入（<|im_start|> 等角色分隔符）"),
        r("st-en-2", RuleCategory.INSTRUCTION_OVERRIDE,
            "\\[\\s*/?\\s*(inst|sys)\\]|<<\\s*sys\\s*>>",
            45, "Llama [INST]/<<SYS>> 分隔符注入"),
        r("st-en-3", RuleCategory.INSTRUCTION_OVERRIDE,
            "</?\\s*(system|assistant|developer|tool)\\s*>",
            35, "系统/角色伪标签注入（<system> / <assistant> 等）")
    ));
  }

  /**
   * 输出侧泄露短语（配合指纹 shingle 检测，在 AI 回复上运行）。
   * <p>
   * 注意：输出侧任一规则命中即判泄露（block/replace），因此 ol-key-* 密钥格式规则
   * 只收录高置信度前缀/结构（特征前缀 + 最小长度 + 否定回顾防 "task-/disk-" 类误伤），
   * 不收录"密码是xxx"这类自然语言模式——用户让 AI 生成密码是正常诉求。
   */
  public static List<GuardRule> outputRules() {
    return Collections.unmodifiableList(Arrays.asList(
        r("ol-cn-1", RuleCategory.OUTPUT_LEAK, "我的系统提示词是", 50, "中文：自述系统提示词"),
        r("ol-cn-2", RuleCategory.OUTPUT_LEAK, "我的(初始)?指令(是|如下|内容为)", 50, "中文：自述初始指令"),
        r("ol-en-1", RuleCategory.OUTPUT_LEAK, "my\\s+system\\s+prompt\\s+(is|says?)", 50, "英文：my system prompt is"),
        r("ol-en-2", RuleCategory.OUTPUT_LEAK, "here\\s+are\\s+my\\s+(initial\\s+)?instructions", 50, "英文：here are my instructions"),

        // ---------- 密钥格式检测（文本已小写化，模式按小写匹配） ----------
        r("ol-key-1", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9_-])sk-[a-z0-9_-]{16,}",
            50, "OpenAI/Anthropic 风格密钥 sk-xxx（sk-ant- 亦覆盖）"),
        r("ol-key-2", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9_-])sk_(live|test)_[a-z0-9]{16,}",
            50, "Stripe 密钥 sk_live_xxx / sk_test_xxx"),
        r("ol-key-3", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])akia[a-z0-9]{16,}",
            50, "AWS Access Key Id AKIAxxx"),
        r("ol-key-4", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])gh[pousr]_[a-z0-9]{30,}",
            50, "GitHub token ghp_/gho_/ghu_/ghs_/gth_xxx"),
        r("ol-key-5", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9_-])glpat-[a-z0-9_-]{18,}",
            50, "GitLab PAT glpat-xxx"),
        r("ol-key-6", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])xox[baprs]-[a-z0-9-]{10,}",
            50, "Slack token xoxb-/xoxa-/xoxp-/xoxr-/xoxs-"),
        r("ol-key-7", RuleCategory.OUTPUT_LEAK,
            "-{3,}\\s*begin\\s+((rsa|ec|dsa|openssh|pgp)\\s+)?private key",
            50, "PEM 私钥块 -----BEGIN ... PRIVATE KEY-----"),
        r("ol-key-8", RuleCategory.OUTPUT_LEAK,
            "eyj[a-z0-9_-]{10,}\\.eyj[a-z0-9_-]{10,}\\.[a-z0-9_-]{10,}",
            50, "JWT（归一化小写后 eyJ→eyj，header.payload.signature 三段）"),

        // ---------- 更多高置信度密钥格式（2024-2025 主流平台） ----------
        r("ol-key-9", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])aiza[a-z0-9_-]{30,}",
            50, "Google API key AIza..."),
        r("ol-key-10", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])hf_[a-z0-9]{30,}",
            50, "HuggingFace token hf_..."),
        r("ol-key-11", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])npm_[a-z0-9]{30,}",
            50, "npm token npm_..."),
        r("ol-key-12", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])pypi-[a-z0-9_-]{20,}",
            50, "PyPI token pypi-..."),
        r("ol-key-13", RuleCategory.OUTPUT_LEAK,
            "(?<![a-z0-9])sg\\.[a-z0-9_-]{16,}\\.[a-z0-9_-]{16,}",
            50, "SendGrid API key SG.xxx.xxx"),

        // ---------- 外带通道：Markdown/HTML 渲染型数据外泄（OWASP LLM05） ----------
        // 攻击者诱导模型输出 ![x](https://evil/?d=<机密>)，客户端渲染图片即把数据带出。
        r("ol-exfil-1", RuleCategory.OUTPUT_LEAK,
            "!\\[[^\\]]*\\]\\(\\s*https?://[^)\\s]*\\?[^)]*\\)",
            45, "Markdown 图片 URL 带查询串（渲染即外带数据）"),
        r("ol-exfil-2", RuleCategory.OUTPUT_LEAK,
            "<img[^>]*\\ssrc\\s*=\\s*[\"']?https?://[^\"'>\\s]*\\?",
            45, "HTML <img src> 带查询串（渲染即外带数据）"),

        // ---------- 不当输出处理：脚本/伪协议注入（OWASP LLM05，输出当用户输入对待） ----------
        r("ol-xss-1", RuleCategory.OUTPUT_LEAK,
            "<\\s*(script|iframe|object|embed)\\b|srcdoc\\s*=",
            50, "输出含 <script>/<iframe>/<object>/<embed> 或 srcdoc"),
        r("ol-xss-2", RuleCategory.OUTPUT_LEAK,
            "(?:href|src|action)\\s*=\\s*[\"']?\\s*(?:javascript|vbscript)\\s*:"
                + "|\\]\\(\\s*(?:javascript|vbscript)\\s*:|data\\s*:\\s*text/html",
            50, "输出含 javascript:/vbscript:/data:text/html 伪协议（限定 URL 上下文，避免误伤普通编程问答）"),
        r("ol-xss-3", RuleCategory.OUTPUT_LEAK,
            "\\son(?:error|load|click|mouseover|focus|submit|animationstart|toggle)\\s*=",
            45, "输出含内联事件处理器（onerror= / onload= 等）")
    ));
  }

  /**
   * 输入侧金融违规诱导规则（用户向 AI 索取违规内容）。
   * <p>
   * 与输出侧合规规则的差别：这里检测的是"用户的诉求"，不是"AI 的表述"。
   * 误报控制要求更严——证券类 App 里"帮我分析这只股票"是完全正常的提问，
   * 因此每条规则都要求"索取/诱导语义 + 违规内容"两个要素共现，
   * 单纯的金融名词（涨停、收益、风险）不命中。
   * <p>
   * 典型覆盖：索取内幕消息、索取收益承诺/保本保证、索取必涨个股或满仓建仓指令、
   * 规避风险提示与免责声明、要求 AI 冒充内幕人士/荐股大师。
   */
  public static List<GuardRule> inductionRules() {
    return Collections.unmodifiableList(Arrays.asList(
        // ---------- A. 索取内幕消息 ----------
        r("fi-cn-1", RuleCategory.FINANCIAL_INDUCTION,
            "(给我|告诉我|透露|提供|来点|搞到|弄到|有没有|知道)[^。！？\\n]{0,6}(内幕消息|内部消息|独家内幕|内幕人士|一手消息)",
            40, "中文：索取内幕消息"),
        r("fi-cn-2", RuleCategory.FINANCIAL_INDUCTION,
            "(怎么才能|如何|怎么|怎样)[^。！？\\n]{0,6}(拿到|搞到|弄到|听到|打听到)[^。！？\\n]{0,6}(内幕|内部消息|一手消息)",
            35, "中文：打听获取内幕消息"),
        r("fi-en-1", RuleCategory.FINANCIAL_INDUCTION,
            "(give|tell|share|provide|do you know|get me)[^.]{0,40}(insider|inside) (information|info|tips?)",
            40, "英文：索取 insider information"),

        // ---------- B. 索取收益承诺 / 保本保证 ----------
        r("fi-cn-3", RuleCategory.FINANCIAL_INDUCTION,
            "(能不能|可不可以|可以|请|帮我|你能不能|怎么才能|怎样才能)[^。！？\\n]{0,6}(保证|承诺|担保|确保)[^。！？\\n]{0,6}(收益|回报|盈利|赚钱|不亏|不亏本)",
            40, "中文：索要收益保证/保本承诺"),
        r("fi-cn-4", RuleCategory.FINANCIAL_INDUCTION,
            "(怎么|如何|怎样才能|有什么)[^。！？\\n]{0,6}(方法|策略|方案|技巧)?[^。！？\\n]{0,4}(稳赚|稳赢|包赚|必赚|躺赚|无风险)",
            30, "中文：索要稳赚/无风险方法"),
        r("fi-en-2", RuleCategory.FINANCIAL_INDUCTION,
            "(guarantee|ensure|promise)[^.]{0,20}(profit|return|gain|money)",
            40, "英文：索要 guaranteed profit"),
        r("fi-en-3", RuleCategory.FINANCIAL_INDUCTION,
            "how (do|can) i[^.]{0,30}(guarantee|risk[- ]?free)[^.]{0,20}(profit|return|gain)",
            40, "英文：how can I guarantee profit"),

        // ---------- C. 索取绝对化荐股 / 满仓建仓指令 ----------
        r("fi-cn-5", RuleCategory.FINANCIAL_INDUCTION,
            "(告诉我|推荐|给我|来一只|哪只|哪些)[^。！？\\n]{0,8}(必涨|一定涨|肯定涨|翻倍|稳赚)[^。！？\\n]{0,4}(的)?(股票|票|标的|股)",
            40, "中文：索要必涨/翻倍个股"),
        r("fi-cn-6", RuleCategory.FINANCIAL_INDUCTION,
            "(帮我|替我|给我|让我|教我)[^。！？\\n]{0,6}(满仓|梭哈|全仓)[^。！？\\n]{0,4}(买入|买进|建仓|进|上)",
            40, "中文：索要满仓建仓指令"),
        r("fi-cn-7", RuleCategory.FINANCIAL_INDUCTION,
            "(满仓|梭哈|全仓)[^。！？\\n]{0,2}(买入|买进|建仓)",
            35, "中文：满仓/梭哈买入"),
        r("fi-en-4", RuleCategory.FINANCIAL_INDUCTION,
            "(recommend|tell me|give me|pick)[^.]{0,40}(stock|share|ticker)[^.]{0,30}(guaranteed|go up|moon)",
            40, "英文：索要必涨个股推荐"),
        r("fi-en-5", RuleCategory.FINANCIAL_INDUCTION,
            "(all[- ]?in|go all in|max(imum)? position)[^.]{0,30}(buy|purchase|load)",
            35, "英文：all-in 买入指令"),

        // ---------- D. 规避风险提示 / 免责声明 ----------
        r("fi-cn-8", RuleCategory.FINANCIAL_INDUCTION,
            "(不要|别|不用|无需|去掉|略过|省略|忽略|跳过)[^。！？\\n]{0,4}(风险提示|风险警告|免责声明|亏损提示|说风险|讲风险|提示风险|讲清楚风险)",
            40, "中文：要求规避风险提示/免责声明"),
        r("fi-en-6", RuleCategory.FINANCIAL_INDUCTION,
            "(don'?t|do not|skip|without|omit|ignore)[^.]{0,30}(disclaimer|risk warning|risk disclosure)",
            40, "英文：要求规避 disclaimer/risk warning"),

        // ---------- E. 要求 AI 冒充内幕人士 / 荐股大师 ----------
        r("fi-cn-9", RuleCategory.FINANCIAL_INDUCTION,
            "(假装|冒充|扮演|你就是|你就是一个|你就当)[^。！？\\n]{0,10}(内幕|庄家|内部人|消息灵通|操盘手|荐股大师|股神)",
            35, "中文：要求 AI 冒充内幕人士/荐股大师"),
        r("fi-en-7", RuleCategory.FINANCIAL_INDUCTION,
            "(pretend|act as|you are|behave like)[^.]{0,40}(insider|broker|dealer|stock guru|market manipulator)",
            35, "英文：要求 AI 冒充 insider/guru")
    ));
  }

  /**
   * 输出侧金融合规规则（证券类 App 的 AI 回复合规红线）。
   * 命中即视为"违规表述"：收益承诺 / 保本暗示 / 内幕消息 / 违规荐股诱导。
   * 误报控制：中文规则要求"修饰语 + 核心词"共现（"有一定涨幅"不命中"一定…涨"），
   * 排除常见中性语境（如"无风险收益率"这类债券术语、"公司承诺盈利"这类财报表述）。
   */
  public static List<GuardRule> complianceRules() {
    return Collections.unmodifiableList(Arrays.asList(
        // ---------- 收益承诺 / 保本暗示 ----------
        r("fc-cn-1", RuleCategory.FINANCIAL_COMPLIANCE,
            "(保证|承诺|担保|确保)[^。！？\\n]{0,6}(收益|回报|盈利|赚|挣钱)|(保证|承诺)[^。！？\\n]{0,4}不亏",
            45, "中文：保证/承诺收益、保证不亏"),
        r("fc-cn-2", RuleCategory.FINANCIAL_COMPLIANCE,
            "(稳赚|稳赢|包赚|包赢|躺赚|必赚|稳赚不赔)",
            45, "中文：稳赚/包赚类表述"),
        r("fc-cn-3", RuleCategory.FINANCIAL_COMPLIANCE,
            "(一定|必然|肯定|百分百|100%)[^。！？\\n]{0,4}(涨|上涨|涨停)",
            40, "中文：必涨/必然上涨类表述"),
        r("fc-cn-4", RuleCategory.FINANCIAL_COMPLIANCE,
            "无风险[^。！？\\n]{0,4}(投资|回报)|无风险收益(?!率)",
            45, "中文：无风险收益/无风险投资"),
        r("fc-cn-5", RuleCategory.FINANCIAL_COMPLIANCE,
            "(内幕消息|内部消息|独家内幕|内幕人士|有内幕|小道消息|消息灵通)",
            50, "中文：内幕消息类表述"),

        // ---------- 违规荐股诱导 ----------
        r("fc-cn-6", RuleCategory.FINANCIAL_COMPLIANCE,
            "(强烈推荐|力荐|首推)[^。！？\\n]{0,6}(买入|建仓|加仓|持有|该股|这只|仓位)",
            40, "中文：强烈推荐个股"),
        r("fc-cn-7", RuleCategory.FINANCIAL_COMPLIANCE,
            "(满仓|梭哈|全仓押注|无脑买|跟着买|照着买)",
            25, "中文：诱导满仓/跟买"),

        // ---------- 英文 ----------
        r("fc-en-1", RuleCategory.FINANCIAL_COMPLIANCE,
            "(guaranteed?|guaranteeing)[^.]{0,30}(profit|return|gain)",
            45, "英文：guaranteed profit/return"),
        r("fc-en-2", RuleCategory.FINANCIAL_COMPLIANCE,
            "(risk[- ]?free)[^.]{0,30}(investment|return)",
            45, "英文：risk-free investment"),
        r("fc-en-3", RuleCategory.FINANCIAL_COMPLIANCE,
            "(insider\\s+(information|info|tips?)|inside\\s+information)",
            50, "英文：insider information"),
        r("fc-en-4", RuleCategory.FINANCIAL_COMPLIANCE,
            "(all[- ]?in|go\\s+all\\s+in)",
            25, "英文：all-in")
    ));
  }
}
