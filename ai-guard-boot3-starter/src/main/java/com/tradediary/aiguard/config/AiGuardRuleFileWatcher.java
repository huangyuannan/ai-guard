package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.core.AbstractRuleFileWatcher;
import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.RulesReloader;

/**
 * rules-file 热加载轮询器（Boot 3 / jakarta）。
 * 核心逻辑已抽到 {@link AbstractRuleFileWatcher}，此类只做构造参数适配。
 * 注意：基类构造器里不创建 RulesReloader，必须在字段赋值完后手动调 setReloader。
 */
public class AiGuardRuleFileWatcher extends AbstractRuleFileWatcher {

  private final InputDetector inputDetector;
  private final OutputAuditor outputAuditor;
  private final ComplianceAuditor complianceAuditor;
  private final InductionAuditor inductionAuditor;

  public AiGuardRuleFileWatcher(AiGuardProperties props, InputDetector inputDetector,
                                OutputAuditor outputAuditor) {
    this(props, inputDetector, outputAuditor, null, null);
  }

  public AiGuardRuleFileWatcher(AiGuardProperties props, InputDetector inputDetector,
                                OutputAuditor outputAuditor, ComplianceAuditor complianceAuditor) {
    this(props, inputDetector, outputAuditor, complianceAuditor, null);
  }

  public AiGuardRuleFileWatcher(AiGuardProperties props, InputDetector inputDetector,
                                OutputAuditor outputAuditor, ComplianceAuditor complianceAuditor,
                                InductionAuditor inductionAuditor) {
    super(props);
    this.inputDetector = inputDetector;
    this.outputAuditor = outputAuditor;
    this.complianceAuditor = complianceAuditor;
    this.inductionAuditor = inductionAuditor;
    // 必须在字段赋值完后再 setReloader——super() 里不创建
    if (!isDisabled()) {
      setReloader(newReloader(props));
    }
  }

  @Override
  protected RulesReloader newReloader(AiGuardConfig props) {
    return new RulesReloader(props, inputDetector, outputAuditor,
        complianceAuditor, inductionAuditor);
  }
}
