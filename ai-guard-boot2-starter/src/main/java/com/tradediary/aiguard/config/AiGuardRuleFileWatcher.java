package com.tradediary.aiguard.config;

import com.tradediary.aiguard.AiGuardConfig;
import com.tradediary.aiguard.core.AbstractRuleFileWatcher;
import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.RulesReloader;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;

/**
 * rules-file 热加载轮询器（Boot 2 / javax）。
 * 核心逻辑已抽到 {@link AbstractRuleFileWatcher}，此类只做构造参数适配 + Java 8 兼容 readAll。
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

  /** Java 8 兼容：readAllBytes 替代（读整个文件到内存；规则 YAML 通常 < 1MB）。 */
  @Override
  protected byte[] readAll(File f) throws java.io.IOException {
    long len = f.length();
    if (len > Integer.MAX_VALUE) throw new java.io.IOException("规则文件过大: " + f.length());
    byte[] buf = new byte[(int) len];
    try (InputStream in = new FileInputStream(f)) {
      int off = 0;
      while (off < buf.length) {
        int n = in.read(buf, off, buf.length - off);
        if (n < 0) throw new java.io.IOException("文件截断");
        off += n;
      }
    }
    return buf;
  }
}
