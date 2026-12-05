package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * YAML 规则文件热加载器（纯 Java 8，零 Spring）：
 * 语义 = 基线快照 + 全量重建。构造时对 config 的规则部分（内置规则 + properties 自定义规则
 * + 首次 YAML apply 结果）做深拷贝固化为不可变基线；每次 reload 都从基线深拷贝出临时 config、
 * apply 新 YAML、重建规则表后整表替换进 detector/auditor。
 * 好处：文件里删掉一条 disabled 后对应内置规则能正确恢复；apply 的幂等去重问题不会跨次累积。
 * 任何失败保留旧规则（返回 false），不影响护栏运行。
 */
public class RulesReloader {

  private static final Logger log = LoggerFactory.getLogger(RulesReloader.class);

  /** 不可变基线：与活 config 解耦，后续 apply 不污染基线 */
  private final AiGuardConfig baseline;
  private final InputDetector inputDetector;
  private final OutputAuditor outputAuditor;
  /** 合规检测器：可为 null（未启用合规检测时热加载不重建合规规则） */
  private final ComplianceAuditor complianceAuditor;
  /** 诱导检测器：可为 null（未启用诱导检测时热加载不重建诱导规则） */
  private final InductionAuditor inductionAuditor;

  public RulesReloader(AiGuardConfig config, InputDetector inputDetector, OutputAuditor outputAuditor) {
    this(config, inputDetector, outputAuditor, null, null);
  }

  public RulesReloader(AiGuardConfig config, InputDetector inputDetector, OutputAuditor outputAuditor,
                       ComplianceAuditor complianceAuditor) {
    this(config, inputDetector, outputAuditor, complianceAuditor, null);
  }

  public RulesReloader(AiGuardConfig config, InputDetector inputDetector, OutputAuditor outputAuditor,
                       ComplianceAuditor complianceAuditor, InductionAuditor inductionAuditor) {
    this.baseline = copyRulesSection(config);
    this.inputDetector = inputDetector;
    this.outputAuditor = outputAuditor;
    this.complianceAuditor = complianceAuditor;
    this.inductionAuditor = inductionAuditor;
  }

  /**
   * 用新 YAML 流热加载规则。
   * @return true=已生效；false=失败（含 in==null），旧规则原样保留
   */
  public boolean reload(InputStream in) {
    if (in == null) return false;
    try {
      AiGuardConfig snap = copyRulesSection(baseline);
      RulesFileLoader.applyStrict(snap, in); // 解析/格式失败直接抛出 → 保留旧规则
      validateFileAddedRules(snap);          // 文件新增的自定义规则正则必须可编译
      List<GuardRule> inputRules = InputDetector.buildRules(snap.getInput().getRules(),
          BuiltinRules.inputRules(), RuleCategory.INSTRUCTION_OVERRIDE);
      List<GuardRule> outputRules = InputDetector.buildRules(snap.getOutput().getRules(),
          BuiltinRules.outputRules(), RuleCategory.OUTPUT_LEAK);
      inputDetector.setRules(inputRules);
      outputAuditor.setRules(outputRules);
      if (complianceAuditor != null) {
        List<GuardRule> complianceRules = InputDetector.buildRules(snap.getCompliance().getRules(),
            BuiltinRules.complianceRules(), RuleCategory.FINANCIAL_COMPLIANCE);
        complianceAuditor.setRules(complianceRules);
      }
      List<GuardRule> inductionRules = null;
      if (inductionAuditor != null) {
        inductionRules = InputDetector.buildRules(snap.getInduction().getRules(),
            BuiltinRules.inductionRules(), RuleCategory.FINANCIAL_INDUCTION);
        inductionAuditor.setRules(inductionRules);
      }
      log.info("[ai-guard] 规则热加载生效：输入 {} 条，输出 {} 条，合规 {} 条，诱导 {} 条",
          inputRules.size(), outputRules.size(),
          complianceAuditor == null ? 0 : complianceAuditor.rules().size(),
          inductionRules == null ? 0 : inductionRules.size());
      return true;
    } catch (Exception e) {
      log.error("[ai-guard] 规则热加载失败，保留旧规则: {}", e.toString());
      return false;
    }
  }

  /**
   * apply 会把文件条目追加到 custom 列表尾部（基线条目在前），
   * 只对"本次文件新增"的条目做正则编译校验——基线里 properties 带入的非法正则
   * 启动时已被 buildRules 跳过并告警，不应让每次热载都失败。
   */
  private void validateFileAddedRules(AiGuardConfig snap) {
    compileTail(snap.getInput().getRules().getCustom(),
        baseline.getInput().getRules().getCustom().size());
    compileTail(snap.getOutput().getRules().getCustom(),
        baseline.getOutput().getRules().getCustom().size());
    if (snap.getCompliance() != null && baseline.getCompliance() != null) {
      compileTail(snap.getCompliance().getRules().getCustom(),
          baseline.getCompliance().getRules().getCustom().size());
    }
    if (snap.getInduction() != null && baseline.getInduction() != null) {
      compileTail(snap.getInduction().getRules().getCustom(),
          baseline.getInduction().getRules().getCustom().size());
    }
  }

  private static void compileTail(List<AiGuardConfig.CustomRule> list, int baselineSize) {
    for (int i = baselineSize; i < list.size(); i++) {
      Pattern.compile(list.get(i).getPattern()); // PatternSyntaxException 由 reload 外层捕获
    }
  }

  /** 深拷贝 config 的规则部分（disabled/custom），其余字段用默认值即可（重建只用规则段）。 */
  private static AiGuardConfig copyRulesSection(AiGuardConfig src) {
    AiGuardConfig copy = new AiGuardConfig();
    copy.getInput().setRules(copyRules(src.getInput().getRules()));
    copy.getOutput().setRules(copyRules(src.getOutput().getRules()));
    if (src.getCompliance() != null) {
      copy.getCompliance().setRules(copyRules(src.getCompliance().getRules()));
    }
    if (src.getInduction() != null) {
      copy.getInduction().setRules(copyRules(src.getInduction().getRules()));
    }
    return copy;
  }

  private static AiGuardConfig.Rules copyRules(AiGuardConfig.Rules src) {
    AiGuardConfig.Rules r = new AiGuardConfig.Rules();
    r.setDisabled(new ArrayList<>(src.getDisabled()));
    List<AiGuardConfig.CustomRule> customs = new ArrayList<>();
    for (AiGuardConfig.CustomRule c : src.getCustom()) {
      AiGuardConfig.CustomRule n = new AiGuardConfig.CustomRule();
      n.setId(c.getId());
      n.setCategory(c.getCategory());
      n.setPattern(c.getPattern());
      n.setScore(c.getScore());
      n.setDescription(c.getDescription());
      customs.add(n);
    }
    r.setCustom(customs);
    return r;
  }
}
