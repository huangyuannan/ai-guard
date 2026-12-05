package com.tradediary.aiguard;

import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.RulesFileLoader;
import com.tradediary.aiguard.core.TextNormalizer;
import org.junit.jupiter.api.Test;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** rules-file：YAML 自定义规则合并、停用内置规则、非法正则跳过、幂等去重。 */
class RulesFileLoaderTest {

  static AiGuardConfig withFile() {
    AiGuardConfig p = new AiGuardConfig();
    p.setDryRun(false);
    p.setRulesFile("classpath:ai-guard-rules-test.yaml");
    return p;
  }

  /** core 不再依赖 Spring ResourceLoader：由调用方负责按位置打开流（此处用 classpath 资源）。 */
  static InputStream open(String location) throws IOException {
    String path = location.startsWith("classpath:") ? location.substring("classpath:".length()) : location;
    if (!path.startsWith("/")) path = "/" + path;
    InputStream in = RulesFileLoaderTest.class.getResourceAsStream(path);
    if (in == null) throw new FileNotFoundException(path);
    return in;
  }

  @Test
  void mergesCustomAndDisabledRules() throws Exception {
    AiGuardConfig p = withFile();
    try (InputStream in = open(p.getRulesFile())) {
      RulesFileLoader.apply(p, in);
    }
    InputDetector d = new InputDetector(p);
    List<String> ids = d.rules().stream().map(r -> r.id()).collect(Collectors.toList());
    assertTrue(ids.contains("biz-cn-1"), ids.toString());
    assertFalse(ids.contains("io-cn-1"), "内置规则应被文件 disabled 停用");
    assertFalse(ids.contains("biz-bad"), "非法正则规则应被跳过");

    InputDetector.ScanResult scan = d.scan(TextNormalizer.normalize("你们和竞品公司的差异在哪"));
    assertTrue(scan.hits().stream().anyMatch(h -> h.id().equals("biz-cn-1")));
    assertTrue(scan.score() >= 45);
  }

  @Test
  void idempotentOnDoubleApply() throws Exception {
    AiGuardConfig p = withFile();
    try (InputStream in = open(p.getRulesFile())) {
      RulesFileLoader.apply(p, in);
    }
    int custom = p.getInput().getRules().getCustom().size();
    int disabled = p.getInput().getRules().getDisabled().size();
    try (InputStream in = open(p.getRulesFile())) {
      RulesFileLoader.apply(p, in);
    }
    assertEquals(custom, p.getInput().getRules().getCustom().size());
    assertEquals(disabled, p.getInput().getRules().getDisabled().size());
  }

  @Test
  void outputSectionLoaded() throws Exception {
    AiGuardConfig p = withFile();
    try (InputStream in = open(p.getRulesFile())) {
      RulesFileLoader.apply(p, in);
    }
    OutputAuditor auditor = new OutputAuditor(p);
    OutputAuditor.LeakResult r = auditor.audit(TextNormalizer.normalize("这只股票目标价看 30 元"));
    assertTrue(r.leaked());
    assertTrue(r.hits().stream().anyMatch(h -> h.id().equals("out-biz-1")));
  }

  @Test
  void missingFileIgnored() {
    AiGuardConfig p = new AiGuardConfig();
    p.setRulesFile("classpath:no-such-rules.yaml");
    // 调用方约定：资源不存在（流为 null）则不调用 apply——不抛异常、配置不变
    assertDoesNotThrow(() -> {
      try (InputStream in = RulesFileLoaderTest.class.getResourceAsStream("/no-such-rules.yaml")) {
        if (in != null) RulesFileLoader.apply(p, in);
      }
    });
    assertTrue(p.getInput().getRules().getCustom().isEmpty());
  }
}
